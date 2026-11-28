"""Shared helpers: severity levels, data loading, version comparison, air-gap guard."""
from __future__ import annotations

import contextlib
import ipaddress
import json
import os
import re
import socket
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

PKG_DIR = Path(__file__).resolve().parent
DATA_DIR = PKG_DIR / "data"
PLAYBOOK_DIR = PKG_DIR / "playbooks"

# Plain-language status levels, lowest to highest.
LEVELS = ["OK", "WARNING", "ACTION NEEDED", "CRITICAL"]
LEVEL_RANK = {name: i for i, name in enumerate(LEVELS)}

LEVEL_MEANING = {
    "OK": "Nothing to worry about.",
    "WARNING": "Worth fixing soon, not an emergency.",
    "ACTION NEEDED": "Please fix this; it makes an attack noticeably easier.",
    "CRITICAL": "Fix now; this is actively dangerous.",
}


def worst(levels) -> str:
    levels = [lvl for lvl in levels if lvl in LEVEL_RANK]
    return max(levels, key=LEVEL_RANK.__getitem__) if levels else "OK"


def at_least(level: str, floor: str) -> bool:
    return LEVEL_RANK.get(level, 0) >= LEVEL_RANK.get(floor, 0)


EVIDENCE_GRADES = ("verified_package", "banner_only", "config_observed", "code_pattern", "event_observed")
EVIDENCE_TEXT = {
    "verified_package": "verified - installed package version checked against the distro's security data",
    "banner_only": "possible \u2014 version match only; your distro may have patched it",
    "config_observed": "observed - read directly from this machine's sockets, settings or files",
    "code_pattern": "source-code match - not verified at runtime",
    "event_observed": "event seen directly in a log, process or network signal",
}
BANNER_ONLY_MAX = "WARNING"  # banner_only can never exceed WARNING; only verified_package may go higher
# Grades whose severity is capped at WARNING, no exceptions.
CAPPED_GRADES = {"banner_only": BANNER_ONLY_MAX, "code_pattern": "WARNING"}


@dataclass
class Finding:
    """One finding. ``evidence_grade`` says how we know (see EVIDENCE_GRADES).

    banner_only and code_pattern findings are capped at WARNING with no exceptions; the rule's own severity
    is kept in ``details["rule_severity"]`` so the cap is visible.
    """
    id: str
    title: str
    severity: str
    what_we_found: str
    why_it_matters: str
    what_to_do: str
    attack: List[str] = field(default_factory=list)
    source: str = "local"
    action: Optional[Dict[str, Any]] = None
    details: Dict[str, Any] = field(default_factory=dict)
    reference: Optional[str] = None
    evidence_grade: Optional[str] = None
    check_id: str = ""
    cve: Optional[str] = None
    package_name: Optional[str] = None
    installed_version: Optional[str] = None
    fixed_version: Optional[str] = None
    data_snapshot_sha256: Optional[str] = None  # distro security snapshot used for THIS finding, else None
    rules_sha256: Optional[str] = None  # bundled rules file the finding came from, else None
    kev: Optional[Dict[str, Any]] = None  # CISA KEV status from the offline snapshot; null if no CVE or no snapshot
    epss: Optional[Dict[str, Any]] = None  # FIRST EPSS score from the offline snapshot; null if no CVE or no snapshot

    def __post_init__(self) -> None:
        if self.evidence_grade is not None and self.evidence_grade not in EVIDENCE_GRADES:
            raise ValueError(f"unknown evidence grade {self.evidence_grade!r}")
        cap = CAPPED_GRADES.get(self.evidence_grade or "")
        if cap and LEVEL_RANK.get(self.severity, 0) > LEVEL_RANK[cap]:
            self.details.setdefault("rule_severity", self.severity)
            self.severity = cap
        if self.evidence_grade == "code_pattern" and "not verified at runtime" not in self.why_it_matters:
            self.why_it_matters = f"{self.why_it_matters} (Source-code match, not verified at runtime.)".strip()
        if self.evidence_grade == "banner_only":
            phrase = EVIDENCE_TEXT["banner_only"]
            if phrase.lower() not in self.why_it_matters.lower():
                self.why_it_matters = f"{self.why_it_matters} Possible \u2014 version match only; your distro may have patched it."
        if self.evidence_grade == "verified_package" and not (self.package_name and self.installed_version):
            raise ValueError("verified_package needs package_name and installed_version read from the package database")
        self.check_id = self.check_id or self.id

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["source_url"] = self.reference
        d["fix_text"] = self.what_to_do
        return d


def file_sha256(path) -> str:
    import hashlib
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def ruleset_sha256() -> str:
    """sha256 of the bundled ruleset file every rule-based finding comes from."""
    if "_ruleset_sha" not in _cache:
        _cache["_ruleset_sha"] = file_sha256(DATA_DIR / "local_vulns.json")
    return _cache["_ruleset_sha"]


_cache: Dict[str, Any] = {}


def load_json(name: str) -> Dict[str, Any]:
    if name not in _cache:
        with open(DATA_DIR / name, "r", encoding="utf-8") as fh:
            _cache[name] = json.load(fh)
    return _cache[name]


def attack_kb() -> Dict[str, Any]:
    return load_json("attack_kb.json")


def local_vulns() -> Dict[str, Any]:
    return load_json("local_vulns.json")


def parse_version(text: str) -> tuple:
    """'8.9p1' -> (8, 9, 1); '1.9.5p2' -> (1, 9, 5, 2); '1.3.5a' -> (1, 3, 5, 1)."""
    text = text.strip().lower()
    parts: List[int] = []
    for token in re.split(r"[.p\-_]", text):
        if not token:
            continue
        m = re.match(r"(\d+)([a-z]?)", token)
        if not m:
            break
        parts.append(int(m.group(1)))
        if m.group(2):
            parts.append(ord(m.group(2)) - ord("a") + 1)
    return tuple(parts) or (0,)


def version_cmp(a: str, b: str) -> int:
    va, vb = parse_version(a), parse_version(b)
    n = max(len(va), len(vb))
    va, vb = va + (0,) * (n - len(va)), vb + (0,) * (n - len(vb))
    return (va > vb) - (va < vb)


def version_in_ranges(version: str, ranges: List[Dict[str, str]]) -> bool:
    for r in ranges:
        if version_cmp(version, r.get("min", "0")) >= 0 and version_cmp(version, r["max_exclusive"]) < 0:
            return True
    return False


_LOCAL_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")]


def is_local_address(host: str) -> bool:
    """True for loopback, private (RFC1918/ULA) and link-local addresses: traffic that stays inside an air-gapped site."""
    try:
        ip = ipaddress.ip_address(host.split("%")[0])
    except ValueError:
        return host in ("localhost",)
    if getattr(ip, "ipv4_mapped", None):
        ip = ip.ipv4_mapped
    return ip.is_loopback or ip.is_link_local or ip.is_unspecified or any(ip in n for n in _LOCAL_NETS if n.version == ip.version)


class AirGapViolation(RuntimeError):
    pass


@contextlib.contextmanager
def airgap_guard(enabled: bool = True) -> Iterator[None]:
    """Block any socket connection to a public (internet) address while active.

    Loopback and private-LAN addresses stay allowed so the box can still check its own
    services and talk to an on-site VulnHunter bridge.
    """
    if not enabled:
        yield
        return
    orig_connect = socket.socket.connect
    orig_connect_ex = socket.socket.connect_ex
    orig_getaddrinfo = socket.getaddrinfo

    def _check(address):
        if isinstance(address, tuple) and address and isinstance(address[0], str):
            if not is_local_address(address[0]):
                raise AirGapViolation(f"blocked outbound connection to {address[0]} (air-gap guard)")

    def connect(self, address):
        _check(address)
        return orig_connect(self, address)

    def connect_ex(self, address):
        _check(address)
        return orig_connect_ex(self, address)

    def getaddrinfo(host, *args, **kwargs):
        if isinstance(host, (bytes, bytearray)):
            host = host.decode()
        if host and not is_local_address(str(host)):
            try:
                ipaddress.ip_address(str(host))
            except ValueError:
                raise AirGapViolation(f"blocked DNS lookup for {host} (air-gap guard)")
        return orig_getaddrinfo(host, *args, **kwargs)

    socket.socket.connect = connect
    socket.socket.connect_ex = connect_ex
    socket.getaddrinfo = getaddrinfo
    try:
        yield
    finally:
        socket.socket.connect = orig_connect
        socket.socket.connect_ex = orig_connect_ex
        socket.getaddrinfo = orig_getaddrinfo


def euid() -> int:
    return os.geteuid() if hasattr(os, "geteuid") else -1
