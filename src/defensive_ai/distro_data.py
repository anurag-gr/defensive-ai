"""Offline distro security snapshots: build them (``defensive-ai update-data``, the only command that uses the
network) and load them during scans (never any network).

Snapshot file format ``defensive-ai-distro-snapshot-v1``::

    {"format": ..., "distro": "ubuntu"|"debian", "downloaded_at": ISO time, "license": ...,
     "sources": [{"url", "sha256", "bytes", "release"}],
     "packages": {SOURCE_PACKAGE: {RELEASE_CODENAME: {CVE: {"status", "fixed_version", "priority", "url"}}}}}

status: "fixed" (vulnerable below fixed_version), "not_affected", "open" (affected, no fix yet).
Ubuntu data: Canonical's CVE OVAL (https://security-metadata.canonical.com/oval/, CC BY-SA 4.0). Its CVE OVAL only
lists CVEs that affect a release, so a CVE missing for a release gives *no verdict* (not "not affected").
Debian data: Debian Security Tracker JSON (https://security-tracker.debian.org/tracker/data/json). No data license
is stated by Debian, so the repo does not ship it; ``update-data --distro debian`` writes it to the user data dir.
"""
from __future__ import annotations

import bz2
import hashlib
import json
import os
import re
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from .common import DATA_DIR

FORMAT = "defensive-ai-distro-snapshot-v1"
UBUNTU_RELEASES = ("focal", "jammy", "noble")
DEBIAN_RELEASES = ("bullseye", "bookworm", "trixie")
UBUNTU_OVAL_URL = "https://security-metadata.canonical.com/oval/com.ubuntu.{release}.cve.oval.xml.bz2"
DEBIAN_JSON_URL = "https://security-tracker.debian.org/tracker/data/json"
UBUNTU_LICENSE = ("Ubuntu OVAL data, Copyright (C) Canonical Ltd., CC BY-SA 4.0 "
                  "(https://security-metadata.canonical.com/oval/LICENSE). This file is a filtered extract.")
DEBIAN_LICENSE = "Debian Security Tracker data: no license stated by the source (not redistributed by this repo)."
DEFAULT_PACKAGES = ("openssh",)
BUNDLED_DIR = DATA_DIR / "distro"


def user_data_dir() -> Path:
    base = os.environ.get("XDG_DATA_HOME") or os.path.join(os.path.expanduser("~"), ".local", "share")
    return Path(base) / "defensive-ai" / "distro"


def snapshot_name(distro: str) -> str:
    return {"ubuntu": "ubuntu-oval.json", "debian": "debian-tracker.json"}[distro]


# ------------------------------------------------------------------------------------------- building

_NS = {"o": "http://oval.mitre.org/XMLSchema/oval-definitions-5",
       "l": "http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"}
_CRIT = re.compile(r"^(?P<src>\S+) source package in (?P<rel>\w+), (?P<what>.*?)(?: \(note: '(?P<note>[^']*)'\))?\.?$")


def parse_ubuntu_oval(xml_bytes: bytes, release: str, packages: Iterable[str]) -> Dict[str, Dict[str, Any]]:
    """{source_package: {CVE: entry}} for one release, from Canonical's CVE OVAL XML."""
    wanted = set(packages)
    root = ET.fromstring(xml_bytes)
    states = {}
    for st in root.iter(f"{{{_NS['l']}}}dpkginfo_state"):
        evr = st.find("l:evr", _NS)
        if evr is not None and evr.get("operation") == "less than":
            states[st.get("id")] = (evr.text or "").strip()
    tests = {}
    for t in root.iter(f"{{{_NS['l']}}}dpkginfo_test"):
        s = t.find("l:state", _NS)
        tests[t.get("id")] = s.get("state_ref") if s is not None else None
    out: Dict[str, Dict[str, Any]] = {}
    for d in root.iter(f"{{{_NS['o']}}}definition"):
        if d.get("class") != "vulnerability":
            continue
        cves = [r.get("ref_id") for r in d.iter(f"{{{_NS['o']}}}reference") if r.get("source") == "CVE"]
        if not cves:
            continue
        adv = d.find(".//o:advisory/o:cve", _NS)
        priority = adv.get("priority") if adv is not None else None
        for c in d.iter(f"{{{_NS['o']}}}criterion"):
            m = _CRIT.match(c.get("comment", ""))
            if not m or m.group("src") not in wanted or m.group("rel") != release:
                continue
            what = m.group("what")
            fixed = states.get(tests.get(c.get("test_ref")) or "")
            if "has been fixed" in what and fixed:
                entry = {"status": "fixed", "fixed_version": fixed}
            elif "may need fixing" in what or "needs" in what:
                entry = {"status": "open", "fixed_version": None}
            elif "not affected" in what:
                entry = {"status": "not_affected", "fixed_version": None}
            else:
                continue
            for cve in cves:
                out.setdefault(m.group("src"), {})[cve] = {**entry, "priority": priority,
                                                           "url": f"https://ubuntu.com/security/{cve}"}
    return out


def parse_debian_tracker(data: Dict[str, Any], releases: Iterable[str], packages: Iterable[str]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for src in packages:
        for cve, e in (data.get(src) or {}).items():
            if not cve.startswith("CVE-"):
                continue
            for rel, r in (e.get("releases") or {}).items():
                if rel not in releases:
                    continue
                st, fv = r.get("status"), r.get("fixed_version")
                if st == "resolved" and fv == "0":
                    entry = {"status": "not_affected", "fixed_version": None}
                elif st == "resolved" and fv:
                    entry = {"status": "fixed", "fixed_version": fv}
                elif st == "open":
                    entry = {"status": "open", "fixed_version": None}
                else:
                    continue  # undetermined: no verdict
                out.setdefault(src, {}).setdefault(rel, {})[cve] = {
                    **entry, "priority": r.get("urgency"), "url": f"https://security-tracker.debian.org/tracker/{cve}"}
    return out


def _fetch(url: str, timeout: float = 300) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "defensive-ai update-data"})
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 (https URLs above only)
        return r.read()


def build_snapshot(distro: str, packages: Iterable[str] = DEFAULT_PACKAGES,
                   fetch=_fetch, now: Optional[str] = None) -> Dict[str, Any]:
    packages = list(packages)
    snap: Dict[str, Any] = {"format": FORMAT, "distro": distro,
                            "downloaded_at": now or datetime.now().astimezone().isoformat(timespec="seconds"),
                            "packages_filter": packages, "sources": [], "packages": {}}
    if distro == "ubuntu":
        snap["license"] = UBUNTU_LICENSE
        for rel in UBUNTU_RELEASES:
            url = UBUNTU_OVAL_URL.format(release=rel)
            raw = fetch(url)
            snap["sources"].append({"url": url, "release": rel, "bytes": len(raw),
                                    "sha256": hashlib.sha256(raw).hexdigest()})
            for src, cves in parse_ubuntu_oval(bz2.decompress(raw), rel, packages).items():
                snap["packages"].setdefault(src, {})[rel] = cves
    elif distro == "debian":
        snap["license"] = DEBIAN_LICENSE
        raw = fetch(DEBIAN_JSON_URL)
        snap["sources"].append({"url": DEBIAN_JSON_URL, "release": ",".join(DEBIAN_RELEASES), "bytes": len(raw),
                                "sha256": hashlib.sha256(raw).hexdigest()})
        snap["packages"] = parse_debian_tracker(json.loads(raw), DEBIAN_RELEASES, packages)
    else:
        raise ValueError(f"unknown distro {distro!r}")
    return snap


def write_snapshot(snap: Dict[str, Any], out_dir: Path) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    p = out_dir / snapshot_name(snap["distro"])
    p.write_text(json.dumps(snap, indent=1, sort_keys=True) + "\n")
    return p


LOCK_PATH = DATA_DIR / "LOCK.json"


def lock_entry(snap: Dict[str, Any], path: Path) -> Dict[str, Any]:
    return {"distro": snap["distro"], "file": path.name, "downloaded_at": snap["downloaded_at"],
            "snapshot_sha256": hashlib.sha256(path.read_bytes()).hexdigest(), "license": snap["license"],
            "packages_filter": snap.get("packages_filter"), "sources": snap["sources"],
            "in_git": path.resolve().parent == BUNDLED_DIR.resolve()}


def update_lock(entry: Dict[str, Any], lock_path: Path = LOCK_PATH) -> None:
    """Record date + sha256 of a snapshot in LOCK.json (committed), whether or not the snapshot itself is in git."""
    lock = json.loads(lock_path.read_text()) if lock_path.is_file() else {
        "description": "Distro security snapshots used for verified_package findings. Written by "
                       "`defensive-ai update-data --lock`. snapshot_sha256 is what findings report as "
                       "data_snapshot_sha256. Snapshots with in_git=false live outside the repo "
                       "(~/.local/share/defensive-ai/distro/).", "snapshots": {}}
    lock["snapshots"][entry.get("id") or entry["distro"]] = entry
    lock_path.write_text(json.dumps(lock, indent=2, sort_keys=True) + "\n")


# -------------------------------------------------------------------------------------------- loading

def load_snapshot(distro: str, dirs: Optional[List[Path]] = None) -> Optional[Dict[str, Any]]:
    """Newest snapshot for ``distro`` from the user data dir or the bundled data. Adds ``_path`` and ``_sha256``."""
    best = None
    for d in dirs if dirs is not None else [user_data_dir(), BUNDLED_DIR]:
        p = Path(d) / snapshot_name(distro)
        if not p.is_file():
            continue
        raw = p.read_bytes()
        try:
            snap = json.loads(raw)
        except ValueError:
            continue
        if snap.get("format") != FORMAT:
            continue
        snap["_path"], snap["_sha256"] = str(p), hashlib.sha256(raw).hexdigest()
        if best is None or snap.get("downloaded_at", "") > best.get("downloaded_at", ""):
            best = snap
    return best
