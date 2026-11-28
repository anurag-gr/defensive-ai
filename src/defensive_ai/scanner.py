"""Vulnerability scanning: VulnHunter integration plus a built-in, read-only local scanner.

VulnHunter (https://github.com/capitalone/VulnHunter, Apache-2.0) is an agentic *source-code*
scanner that runs as Claude Code skills and needs a frontier model, so it cannot run on an
air-gapped box by itself. defensive-ai therefore connects to it in three optional ways and
always falls back to its own offline scanner:

1. ``VULNHUNTER_RESULTS_DIR``  - import a ``*_VULNHUNT_RESULTS_*`` folder produced elsewhere
   (its README.md summary table: ID | Title | CWE | Severity | Exploit Test | Status).
2. ``VULNHUNTER_URL``          - an on-site bridge service implementing the small JSON contract
   documented in docs/VULNHUNTER_BRIDGE.md (POST /scan -> {"findings": [...]}).
3. ``VULNHUNTER_CMD``          - a local command that prints the same JSON to stdout.
"""
from __future__ import annotations

import glob
import json
import os
import re
import shlex
import shutil
import socket
import stat
import subprocess
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from .common import Finding, is_local_address, local_vulns, ruleset_sha256, version_in_ranges, worst
from .ai_infra import check_ai_infra, known_ai_ports
from .verified import container_packages, load_snapshots, verdict
from .platform_hints import distro_from_os_release, fix_plan, published_ports

# --------------------------------------------------------------------------------------
# Listening sockets
# --------------------------------------------------------------------------------------

TCP_LISTEN = "0A"
UDP_UNCONN = "07"


@dataclass
class Listener:
    proto: str
    address: str
    port: int

    @property
    def exposed(self) -> bool:
        """True when reachable from other machines (not loopback-only)."""
        return not (self.address.startswith("127.") or self.address in ("::1",))

    @property
    def all_interfaces(self) -> bool:
        return self.address in ("0.0.0.0", "::")


def _hex_to_ipv4(h: str) -> str:
    b = bytes.fromhex(h)
    return ".".join(str(x) for x in b[::-1])


def _hex_to_ipv6(h: str) -> str:
    raw = b"".join(bytes.fromhex(h[i:i + 8])[::-1] for i in range(0, 32, 8))
    return socket.inet_ntop(socket.AF_INET6, raw)


def read_proc_listeners(proc_root: str = "/proc") -> List[Listener]:
    found: Dict[Tuple[str, str, int], Listener] = {}
    for name, proto, v6, state in (("tcp", "tcp", False, TCP_LISTEN), ("tcp6", "tcp", True, TCP_LISTEN),
                                   ("udp", "udp", False, UDP_UNCONN), ("udp6", "udp", True, UDP_UNCONN)):
        path = Path(proc_root) / "net" / name
        if not path.exists():
            continue
        for line in path.read_text().splitlines()[1:]:
            cols = line.split()
            if len(cols) < 4 or cols[3] != state:
                continue
            addr_hex, port_hex = cols[1].split(":")
            try:
                addr = _hex_to_ipv6(addr_hex) if v6 else _hex_to_ipv4(addr_hex)
            except (ValueError, OSError):
                continue
            if addr.startswith("::ffff:"):
                addr = addr[7:]
            lst = Listener(proto, addr, int(port_hex, 16))
            found[(lst.proto, lst.address, lst.port)] = lst
    return sorted(found.values(), key=lambda x: (x.proto, x.port, x.address))


def read_netstat_listeners(runner: Callable = subprocess.run) -> List[Listener]:
    """Fallback for systems without /proc (macOS/BSD/Windows)."""
    if not shutil.which("netstat"):
        return []
    try:
        out = runner(["netstat", "-an"], capture_output=True, text=True, timeout=10).stdout
    except Exception:
        return []
    result = []
    for line in out.splitlines():
        cols = line.split()
        if len(cols) < 4 or not cols[0].lower().startswith(("tcp", "udp")):
            continue
        if cols[0].lower().startswith("tcp") and "LISTEN" not in line.upper():
            continue
        local = cols[3] if not cols[1].isdigit() or len(cols) > 4 else cols[1]
        m = re.match(r"^(.*)[.:](\d+)$", local)
        if not m:
            continue
        addr = m.group(1).strip("[]")
        addr = {"*": "0.0.0.0", "0.0.0.0": "0.0.0.0", "": "0.0.0.0"}.get(addr, addr)
        result.append(Listener("tcp" if cols[0].lower().startswith("tcp") else "udp", addr, int(m.group(2))))
    return result


def grab_banner(port: int, host: str = "127.0.0.1", timeout: float = 0.5) -> str:
    """Read the greeting a local service sends on connect. Loopback only; never sends data."""
    if not is_local_address(host):
        return ""
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            return s.recv(256).decode("utf-8", "replace").strip()
    except (OSError, socket.timeout):
        return ""


# --------------------------------------------------------------------------------------
# Local checks
# --------------------------------------------------------------------------------------

def _p(root: str, path: str) -> Path:
    return Path(root) / path.lstrip("/")


def check_ports(listeners: List[Listener], skip_ports: Optional[set] = None) -> List[Finding]:
    db = local_vulns()
    rules = {(r["port"], r["proto"]): r for r in db["port_rules"]}
    findings: List[Finding] = []
    unknown: List[str] = []
    seen = set()
    for lst in listeners:
        key = (lst.port, lst.proto)
        rule = rules.get(key)
        if not lst.exposed:
            continue
        if key in seen or lst.port in (skip_ports or set()):
            continue
        seen.add(key)
        if rule is None:
            unknown.append(f"{lst.proto}/{lst.port}")
            continue
        sev = rule.get("exposed_severity", rule["severity"])
        where = "every network connection on this machine" if lst.all_interfaces else f"address {lst.address}"
        findings.append(Finding(
            id=f"PORT-{lst.proto.upper()}-{lst.port}", title=f"{rule['service']} is reachable from the network",
            severity=sev,
            what_we_found=f"{rule['service']} is listening on port {lst.port}/{lst.proto} on {where}.",
            why_it_matters=rule["plain"], what_to_do=rule["fix"], attack=rule["attack"],
            action={"type": rule["action"], "port": lst.port, "proto": lst.proto},
            details={"address": lst.address, "port": lst.port, "proto": lst.proto,
                     "observed": f"listening socket {lst.address}:{lst.port}/{lst.proto} in /proc/net"},
            evidence_grade="config_observed", check_id=f"port:{lst.proto}/{lst.port}",
            reference=rule.get("url"), rules_sha256=ruleset_sha256()))
    if unknown:
        findings.append(Finding(
            id="PORT-OTHER", title=f"{len(unknown)} other service(s) are reachable from the network",
            severity="WARNING",
            what_we_found="These ports accept connections from other machines: " + ", ".join(unknown[:25]),
            why_it_matters="Every open port is a door. Doors you do not use should be closed.",
            what_to_do="Confirm each one is needed; close or firewall the rest.", attack=["T1046"],
            action={"type": "review_ports", "ports": unknown}, details={"ports": unknown},
            evidence_grade="config_observed", check_id="port:other"))
    return findings


def check_banners(listeners: List[Listener], banner_fn: Callable[[int], str] = grab_banner,
                  limit: int = 40, containers_fn: Optional[Callable[[], Dict[int, Dict[str, Any]]]] = None,
                  verify: bool = True, container_pkgs_fn: Callable = container_packages,
                  snapshots_fn: Callable = load_snapshots) -> List[Finding]:
    """Match service greetings against version rules.

    ``containers_fn`` returns {host_port: container info} and is called at most once, and only when a
    rule matched, so the fix text can say "rebuild the image" instead of guessing a host package manager.
    """
    db = local_vulns()
    findings: List[Finding] = []
    ports = sorted({lst.port for lst in listeners if lst.proto == "tcp"})[:limit]
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=16) as pool:
        banners = dict(zip(ports, pool.map(banner_fn, ports)))
    containers: Optional[Dict[int, Dict[str, Any]]] = None
    installed_cache: Dict[str, Any] = {}
    snapshots = None
    for port in ports:
        banner = banners.get(port)
        if not banner:
            continue
        for rule in db["banner_rules"]:
            m = re.search(rule["regex"], banner)
            if m and version_in_ranges(m.group(1), rule["affected"]):
                if containers is None:
                    try:
                        containers = containers_fn() if containers_fn else {}
                    except Exception:
                        containers = {}
                plan = fix_plan(rule["product"], port=port, banner=banner, containers=containers)
                v = None
                pkg_name = rule.get("deb_package")
                cinfo = containers.get(port) or {}
                if verify and pkg_name and cinfo.get("container") and rule["id"].startswith("CVE-"):
                    if cinfo["container"] not in installed_cache:
                        installed_cache[cinfo["container"]] = container_pkgs_fn(cinfo["container"], [pkg_name])
                    inst = installed_cache[cinfo["container"]]
                    if inst:
                        if snapshots is None:
                            snapshots = snapshots_fn()
                        v = verdict(rule["id"], pkg_name, inst, snapshots)
                if v is not None:
                    findings.append(_verified_finding(rule, port, banner, m.group(1), plan, v))
                    continue
                findings.append(Finding(
                    id=f"{rule['id']}-{port}",
                    title=f"{rule['product']} {m.group(1)} on port {port}: possible {rule['id']} (version match only)",
                    severity=rule["severity"],
                    what_we_found=f"The service on port {port} reports itself as '{banner[:80]}'.",
                    why_it_matters=rule["plain"],
                    what_to_do=f"{rule['fix']} {plan['text']}", attack=rule["attack"],
                    action={"type": "update_package", "package": rule["product"], "port": port, "platform": plan},
                    details={"banner": banner[:200], "reported_version": m.group(1), "port": port,
                             "rule_ranges": rule["affected"],
                             **({"platform_evidence": plan["evidence"]} if plan["evidence"] else {})},
                    reference=rule.get("url"), evidence_grade="banner_only", check_id=f"banner:{rule['id']}",
                    cve=rule["id"] if rule["id"].startswith("CVE-") else None,
                    rules_sha256=ruleset_sha256()))
    return findings


def _verified_finding(rule, port, banner, reported, plan, v) -> Finding:
    """A banner rule matched and the installed package was checked against the distro snapshot."""
    where = f"{v['distro'].capitalize()} {v['release']}"
    common = dict(
        action={"type": "update_package", "package": rule["product"], "port": port, "platform": plan},
        details={"banner": banner[:200], "reported_version": reported, "port": port, "distro": v["distro"],
                 "release": v["release"], "source_package": v["source_package"], "tracker_status": v["status"],
                 "read_with": v["how"], "snapshot_file": v["snapshot_path"].rsplit("/", 1)[-1],
                 "snapshot_downloaded_at": v["snapshot_downloaded_at"],
                 **({"platform_evidence": plan["evidence"]} if plan["evidence"] else {})},
        reference=v["source_url"], evidence_grade="verified_package", check_id=f"package:{rule['id']}",
        cve=rule["id"], package_name=v["package_name"], installed_version=v["installed_version"],
        fixed_version=v["fixed_version"], data_snapshot_sha256=v["snapshot_sha256"], rules_sha256=ruleset_sha256(),
        attack=rule["attack"])
    found = (f"The service on port {port} reports '{banner[:80]}'. `{v['how']}` shows {v['package_name']} "
             f"{v['installed_version']} on {where}.")
    if v["vulnerable"]:
        fixed = (f"{where} fixed it in {v['fixed_version']}" if v["fixed_version"]
                 else f"{where} has no fixed version yet")
        return Finding(
            id=f"{rule['id']}-{port}", title=f"{rule['product']} on port {port} is vulnerable to {rule['id']} "
            f"(installed package {v['installed_version']} checked)", severity=rule["severity"],
            what_we_found=f"{found} The distro's security data says this version is affected ({fixed}).",
            why_it_matters=rule["plain"],
            what_to_do=(f"Update {v['package_name']} to {v['fixed_version']} or later. {plan['text']}"
                        if v["fixed_version"] else f"{rule['fix']} {plan['text']}"), **common)
    return Finding(
        id=f"{rule['id']}-{port}", title=f"{rule['product']} on port {port}: not affected by {rule['id']} "
        f"(installed package {v['installed_version']} checked)", severity="OK",
        what_we_found=(f"{found} The version string alone matched {rule['id']}, but the distro's security data says "
                       + (f"it was fixed in {v['fixed_version']}." if v["status"] == "fixed" else "this release is not affected.")),
        why_it_matters="Distros backport fixes without changing the upstream version number, so the banner was misleading.",
        what_to_do="Nothing to do for this CVE.", **common)


def _sshd_settings(root: str) -> Optional[Dict[str, str]]:
    main = _p(root, "/etc/ssh/sshd_config")
    if not main.exists():
        return None
    files = [main]
    files += sorted(Path(p) for p in glob.glob(str(_p(root, "/etc/ssh/sshd_config.d/*.conf"))))
    settings: Dict[str, str] = {}
    # sshd uses the first value it sees; Include lines usually come first, so read drop-ins first.
    ordered = files[1:] + files[:1]
    for f in ordered:
        try:
            text = f.read_text(errors="replace")
        except OSError:
            continue
        for line in text.splitlines():
            line = line.split("#", 1)[0].strip()
            if not line or line.lower().startswith(("match ", "include ")):
                if line.lower().startswith("match "):
                    break
                continue
            parts = line.split(None, 1)
            if len(parts) == 2:
                settings.setdefault(parts[0].lower(), parts[1].strip().lower())
    return settings


def check_sshd(root: str = "/") -> List[Finding]:
    settings = _sshd_settings(root)
    if settings is None:
        return []
    findings = []
    for rule in local_vulns()["sshd_rules"]:
        key = rule["key"]
        value = settings.get(key)
        bad = False
        if "bad" in rule:
            bad = (value in rule["bad"]) or (value is None and rule.get("default_bad", False))
        if "max" in rule:
            try:
                bad = int(value if value is not None else 6) > rule["max"]
            except ValueError:
                bad = False
        if bad:
            shown = value if value is not None else "not set (the default allows it)"
            findings.append(Finding(
                id=f"SSHD-{key.upper()}", title=f"SSH setting '{key}' is risky",
                severity=rule["severity"], what_we_found=f"In the SSH server settings, {key} is {shown}.",
                why_it_matters=rule["plain"], what_to_do=rule["fix"], attack=rule["attack"],
                action={"type": "harden_ssh", "setting": rule["setting"]},
                details={key: value, "observed": "sshd_config (and sshd_config.d/*.conf)"},
                evidence_grade="config_observed", check_id=f"sshd:{key}", rules_sha256=ruleset_sha256()))
    return findings


def check_firewall(root: str = "/", runner: Callable = subprocess.run, is_root: Optional[bool] = None) -> List[Finding]:
    ufw = _p(root, "/etc/ufw/ufw.conf")
    if ufw.exists() and re.search(r"^\s*ENABLED\s*=\s*yes", ufw.read_text(errors="replace"), re.M | re.I):
        return []
    nft = _p(root, "/etc/nftables.conf")
    if nft.exists() and re.search(r"policy\s+drop", nft.read_text(errors="replace")):
        return []
    if is_root is None:
        is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    if root == "/" and is_root:
        for cmd in (["nft", "list", "ruleset"], ["iptables", "-S"]):
            if shutil.which(cmd[0]):
                try:
                    out = runner(cmd, capture_output=True, text=True, timeout=10).stdout
                except Exception:
                    continue
                if re.search(r"policy drop|-P INPUT DROP|-j DROP|\bdrop\b", out):
                    return []
    return [Finding(
        id="FIREWALL-OFF", title="No active firewall was detected", severity="ACTION NEEDED",
        what_we_found="We could not find an enabled firewall (ufw or nftables with a 'drop' policy).",
        why_it_matters="Without a firewall, every service on this machine is reachable by anything on the network.",
        what_to_do="Turn on a firewall that blocks incoming connections by default and allows only what you need.",
        attack=["T1562.004"], action={"type": "enable_firewall"}, evidence_grade="config_observed",
        check_id="firewall:off",
        details={"observed": "no ufw.conf with ENABLED=yes, no nftables.conf with a drop policy"
                 + ("; live nft/iptables rules had no drop rule" if (root == "/" and is_root) else
                    "; live rules not read (needs root on /)")})]


def _mode_exceeds(mode: int, max_mode: str) -> bool:
    return bool((mode & 0o777) & ~int(max_mode, 8))


def check_permissions(root: str = "/") -> List[Finding]:
    db = local_vulns()
    findings = []
    for rule in db["permission_rules"]:
        p = _p(root, rule["path"])
        try:
            st = p.stat()
        except OSError:
            continue
        if _mode_exceeds(st.st_mode, rule["max_mode"]):
            findings.append(Finding(
                id=f"PERM-{rule['path']}", title=f"{rule['path']} has unsafe permissions",
                severity=rule["severity"],
                what_we_found=f"{rule['path']} has permissions {oct(st.st_mode & 0o777)[2:]} (safe maximum is {rule['max_mode']}).",
                why_it_matters=rule["plain"], what_to_do=f"Run: chmod {rule['max_mode']} {rule['path']}",
                attack=rule["attack"], action={"type": "fix_permissions", "path": rule["path"], "mode": rule["max_mode"]},
                evidence_grade="config_observed", check_id=f"perm:{rule['path']}",
                details={"mode": oct(st.st_mode & 0o777)[2:]}, rules_sha256=ruleset_sha256()))
    for pattern in db["key_globs"]:
        for f in glob.glob(str(_p(root, "/" + pattern))):
            if f.endswith(".pub"):
                continue
            try:
                mode = os.stat(f).st_mode
            except OSError:
                continue
            if stat.S_ISREG(mode) and mode & 0o077:
                rel = "/" + os.path.relpath(f, root) if root != "/" else f
                findings.append(Finding(
                    id=f"KEY-{rel}", title=f"Private key {rel} can be read by others", severity="ACTION NEEDED",
                    what_we_found=f"The secret key file {rel} has permissions {oct(mode & 0o777)[2:]}.",
                    why_it_matters="Anyone who can read this key can log in as its owner.",
                    what_to_do=f"Run: chmod 600 {rel} (and replace the key if it may have been copied).",
                    attack=["T1552.004"], action={"type": "fix_permissions", "path": rel, "mode": "600"},
                    evidence_grade="config_observed", check_id="perm:private-key", details={"mode": oct(mode & 0o777)[2:]}))
    for pattern in db["authorized_keys_globs"]:
        for f in glob.glob(str(_p(root, "/" + pattern))):
            try:
                mode = os.stat(f).st_mode
            except OSError:
                continue
            if mode & 0o022:
                rel = "/" + os.path.relpath(f, root) if root != "/" else f
                findings.append(Finding(
                    id=f"AUTHKEYS-{rel}", title=f"{rel} can be changed by others", severity="ACTION NEEDED",
                    what_we_found=f"{rel} has permissions {oct(mode & 0o777)[2:]}.",
                    why_it_matters="Someone could add their own key and get a permanent back door.",
                    what_to_do=f"Run: chmod 600 {rel}", attack=["T1098.004"],
                    action={"type": "fix_permissions", "path": rel, "mode": "600"},
                    evidence_grade="config_observed", check_id="perm:authorized_keys",
                    details={"mode": oct(mode & 0o777)[2:]}))
    return findings


def check_components(runner: Callable = subprocess.run, which: Callable = shutil.which,
                     root: str = "/") -> List[Finding]:
    findings = []
    host_distro = None
    for rule in local_vulns()["component_rules"]:
        if not which(rule["command"][0]):
            continue
        try:
            proc = runner(rule["command"], capture_output=True, text=True, timeout=5)
            out = (proc.stdout or "") + (proc.stderr or "")
        except Exception:
            continue
        m = re.search(rule["regex"], out)
        if m and version_in_ranges(m.group(1), rule["affected"]):
            host_distro = host_distro or distro_from_os_release(root) or {}
            plan = fix_plan(rule["component"], host_distro=host_distro or None)
            findings.append(Finding(
                id=rule["id"], title=f"{rule['component']} {m.group(1)}: possible {rule['id']} (version match only)",
                severity=rule["severity"],
                what_we_found=f"Installed {rule['component']} reports version {m.group(1)}.",
                why_it_matters=rule["plain"], what_to_do=f"{rule['fix']} {plan['text']}", attack=rule["attack"],
                action={"type": "update_package", "package": rule["component"], "platform": plan},
                details={"reported_version": m.group(1), "observed": f"output of `{' '.join(rule['command'])}`",
                         "rule_ranges": rule["affected"]},
                reference=rule.get("url"), evidence_grade="banner_only", check_id=f"component:{rule['id']}",
                cve=rule["id"] if rule["id"].startswith("CVE-") else None, rules_sha256=ruleset_sha256()))
    return findings


# --------------------------------------------------------------------------------------
# VulnHunter connector
# --------------------------------------------------------------------------------------

VH_SEVERITY = {"high+": "CRITICAL", "critical": "CRITICAL", "high": "ACTION NEEDED", "medium": "WARNING",
               "low": "OK", "informational": "OK", "info": "OK"}


def _vh_finding(item: Dict[str, Any]) -> Finding:
    sev = VH_SEVERITY.get(str(item.get("severity", "medium")).lower(), "WARNING")
    cwe = item.get("cwe", "")
    title = item.get("title", "VulnHunter finding")
    loc = item.get("location") or item.get("file") or ""
    return Finding(
        id=str(item.get("id", "VULN")), title=f"[VulnHunter] {title}", severity=sev,
        what_we_found=f"VulnHunter confirmed an exploitable flaw{(' in ' + loc) if loc else ''}" + (f" ({cwe})." if cwe else "."),
        why_it_matters="VulnHunter only reports flaws it could back with a working proof of concept, so this is real, not a guess.",
        what_to_do=item.get("fix") or "Open the VulnHunter report for the proposed fix and apply it.",
        attack=["T1190"], source="vulnhunter", action={"type": "code_fix", "finding": item.get("id")},
        details={k: v for k, v in item.items() if k in ("cwe", "status", "exploit_test", "location", "poc")},
        evidence_grade="code_pattern", check_id=f"vulnhunter:{item.get('id', 'VULN')}")


def parse_vulnhunt_readme(text: str) -> List[Dict[str, Any]]:
    """Parse the summary table VulnHunter's phase4_report writes into README.md."""
    rows = []
    for line in text.splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) >= 4 and re.match(r"^\[?VULN-\d+", cells[0]):
            ident = re.sub(r"[\[\]]|\(.*?\)", "", cells[0]).strip()
            rows.append({"id": ident, "title": cells[1], "cwe": cells[2], "severity": cells[3],
                         "exploit_test": cells[4] if len(cells) > 4 else "",
                         "status": cells[5] if len(cells) > 5 else ""})
    return rows


@dataclass
class VulnHunterStatus:
    mode: str  # "results-dir" | "bridge-url" | "command" | "unavailable"
    available: bool
    message: str
    findings: List[Finding] = field(default_factory=list)


class VulnHunterConnector:
    def __init__(self, url: Optional[str] = None, cmd: Optional[str] = None, results_dir: Optional[str] = None,
                 allow_remote: bool = False, timeout: float = 30.0):
        self.url = url if url is not None else os.environ.get("VULNHUNTER_URL")
        self.cmd = cmd if cmd is not None else os.environ.get("VULNHUNTER_CMD")
        self.results_dir = results_dir if results_dir is not None else os.environ.get("VULNHUNTER_RESULTS_DIR")
        self.allow_remote = allow_remote
        self.timeout = timeout

    def describe(self) -> str:
        if self.results_dir:
            return f"import results from {self.results_dir}"
        if self.url:
            return f"bridge service at {self.url}"
        if self.cmd:
            return f"local command '{self.cmd}'"
        if shutil.which("vulnhunter") or shutil.which("vh"):
            return "VulnHunter launcher found on PATH, but VULNHUNTER_CMD is not set"
        return "not configured (using the built-in offline scanner)"

    def run(self, target: str = ".") -> VulnHunterStatus:
        try:
            if self.results_dir:
                return self._from_results(self.results_dir)
            if self.url:
                return self._from_url(target)
            if self.cmd:
                return self._from_cmd(target)
            auto = sorted(glob.glob(os.path.join(target, "*_VULNHUNT_RESULTS_*")))
            if auto:
                return self._from_results(auto[-1])
        except Exception as exc:  # any connector failure means: fall back, never crash
            return VulnHunterStatus("unavailable", False, f"VulnHunter could not be reached ({exc}); used the built-in scanner instead.")
        return VulnHunterStatus("unavailable", False, "VulnHunter is not set up here; used the built-in offline scanner.")

    def _from_results(self, path: str) -> VulnHunterStatus:
        readme = Path(path) / "README.md"
        if not readme.exists():
            raise FileNotFoundError(f"{readme} not found")
        rows = parse_vulnhunt_readme(readme.read_text(errors="replace"))
        return VulnHunterStatus("results-dir", True, f"Imported {len(rows)} VulnHunter finding(s) from {path}.",
                                [_vh_finding(r) for r in rows])

    def _from_url(self, target: str) -> VulnHunterStatus:
        host = urlparse(self.url).hostname or ""
        if not self.allow_remote and not is_local_address(host):
            raise PermissionError(f"{host} is not on the local network; refusing in air-gapped mode")
        req = urllib.request.Request(self.url.rstrip("/") + "/scan", data=json.dumps({"target": target}).encode(),
                                     headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # noqa: S310 - local-only, checked above
            data = json.loads(resp.read().decode())
        items = data.get("findings", [])
        return VulnHunterStatus("bridge-url", True, f"VulnHunter bridge returned {len(items)} finding(s).",
                                [_vh_finding(i) for i in items])

    def _from_cmd(self, target: str) -> VulnHunterStatus:
        args = shlex.split(self.cmd) + [target]
        proc = subprocess.run(args, capture_output=True, text=True, timeout=self.timeout)
        if proc.returncode != 0:
            raise RuntimeError(f"command exited with {proc.returncode}")
        items = json.loads(proc.stdout or "{}").get("findings", [])
        return VulnHunterStatus("command", True, f"VulnHunter command returned {len(items)} finding(s).",
                                [_vh_finding(i) for i in items])


# --------------------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------------------

@dataclass
class ScanResult:
    engine: str
    engine_message: str
    findings: List[Finding]
    listeners: List[Listener]
    scan_time: str = ""

    @property
    def overall(self) -> str:
        return worst(f.severity for f in self.findings)

    def to_dict(self) -> Dict[str, Any]:
        return {"engine": self.engine, "engine_message": self.engine_message, "overall": self.overall,
                "listeners": [l.__dict__ for l in self.listeners],
                "scan_time": self.scan_time,
                "findings": [dict(f.to_dict(), scan_time=self.scan_time) for f in self.findings]}


def scan(root: str = "/", proc_root: Optional[str] = None, target: str = ".", use_vulnhunter: bool = True,
         grab_banners: bool = True, connector: Optional[VulnHunterConnector] = None,
         banner_fn: Callable[[int], str] = grab_banner, runner: Callable = subprocess.run,
         check_installed: Optional[bool] = None,
         containers_fn: Optional[Callable[[], Dict[int, Dict[str, Any]]]] = None,
         verify_packages: bool = True) -> ScanResult:
    """Run VulnHunter (if configured) plus the local scanner. Read-only; changes nothing."""
    proc_root = proc_root or (str(Path(root) / "proc") if root != "/" else "/proc")
    listeners = read_proc_listeners(proc_root)
    if not listeners and root == "/" and not Path("/proc/net/tcp").exists():
        listeners = read_netstat_listeners(runner)
    findings: List[Finding] = []
    ai_findings = check_ai_infra(listeners, root)
    skip = {f.details.get("port") for f in ai_findings if f.details.get("port")}
    skip |= known_ai_ports(root)
    findings += check_ports(listeners, skip_ports=skip)
    if grab_banners:
        if containers_fn is None and root == "/":
            def containers_fn() -> Dict[int, Dict[str, Any]]:
                return published_ports(proc_root, runner)
        findings += check_banners([l for l in listeners], banner_fn, containers_fn=containers_fn,
                                  verify=verify_packages)
    findings += check_sshd(root)
    findings += ai_findings
    findings += check_firewall(root, runner)
    findings += check_permissions(root)
    if check_installed if check_installed is not None else root == "/":
        findings += check_components(runner, root=root)

    engine, message = "local", "Built-in offline scanner."
    if use_vulnhunter:
        status = (connector or VulnHunterConnector()).run(target)
        message = status.message
        if status.available:
            engine = "vulnhunter+local"
            findings += status.findings
    order = {"CRITICAL": 0, "ACTION NEEDED": 1, "WARNING": 2, "OK": 3}
    findings.sort(key=lambda f: (order.get(f.severity, 9), f.id))
    from .kev_epss import enrich_findings
    enrich_findings(findings)  # offline KEV / EPSS; never fetches
    from datetime import datetime, timezone
    return ScanResult(engine, message, findings, listeners,
                      datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"))
