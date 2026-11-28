"""Offline CISA KEV and FIRST EPSS snapshots.

Scans never use the network. Refresh with ``defensive-ai update-data --set kev`` / ``--set epss``
(the only command that fetches).

CISA KEV is U.S. government public-domain data (CC0 1.0). A compact extract is shipped in this
package; LOCK.json records the download date and the sha256 of the *full* official JSON as well
as of the extract.

FIRST EPSS is not shipped. FIRST's Get the Data / FAQ pages say scores are published freely and
that attribution is requested, but they do not grant a clear license to bundle the dataset in a
third-party repository. The FIRST Services Terms of Use (https://www.first.org/about/policies/terms,
v1.0.0, September 2023) grant a limited, revocable license to view, copy, print, and distribute
Content only for vulnerability disclosure, cybersecurity incident response, or preventative
cybersecurity uses, with proprietary notices retained; those Terms define "Services" as FIRST
member services, and the daily CSV is hosted at epss.empiricalsecurity.com. Because redistribution
is not clearly allowed, this repo does not commit EPSS data: ``update-data --set epss`` writes a
snapshot into the user's own data directory, and only the date and full-file sha256 are recorded
in LOCK.json (the same pattern as Debian Security Tracker data).
"""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import urllib.request
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from .common import DATA_DIR, local_vulns

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_LICENSE_URL = "https://www.cisa.gov/sites/default/files/licenses/kev/license.txt"
KEV_CATALOG_URL = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
KEV_LICENSE = (
    "CISA Known Exploited Vulnerabilities (KEV) Catalog is U.S. government public-domain data, "
    "distributed under Creative Commons 0 1.0 "
    f"({KEV_LICENSE_URL}). Use of the information does not authorize use of the CISA Logo or "
    "DHS Seal, and is not an endorsement by CISA or DHS."
)
KEV_FORMAT = "defensive-ai-kev-snapshot-v1"
KEV_DETAIL_FIELDS = ("dateAdded", "vendorProject", "product", "vulnerabilityName",
                     "knownRansomwareCampaignUse")

EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
EPSS_DATA_URL = "https://www.first.org/epss/data"
EPSS_FAQ_URL = "https://www.first.org/epss/faq"
EPSS_TERMS_URL = "https://www.first.org/about/policies/terms"
EPSS_LICENSE = (
    "FIRST EPSS scores are published freely at " + EPSS_DATA_URL + " (FAQ: " + EPSS_FAQ_URL + "); "
    "attribution is requested when EPSS data is used in publications or products. "
    "FIRST Services Terms of Use (" + EPSS_TERMS_URL + ", Version 1.0.0, effective September 2023) "
    "grant a nonexclusive, nontransferable, revocable, limited license to view, copy, print, and "
    "distribute Content retrieved from FIRST's Services only for vulnerability disclosure, "
    "cybersecurity incident response, or preventative cybersecurity uses, provided proprietary "
    "notices are retained. Those Terms define Services as FIRST member services; the daily CSV is "
    "hosted at epss.empiricalsecurity.com and is not clearly covered by a license to bundle or "
    "redistribute the dataset in a third-party repository. This repository therefore does not "
    "redistribute EPSS data."
)
EPSS_FORMAT = "defensive-ai-epss-snapshot-v1"

UA = "defensive-ai update-data"


def user_feeds_dir() -> Path:
    base = os.environ.get("XDG_DATA_HOME") or os.path.join(os.path.expanduser("~"), ".local", "share")
    return Path(base) / "defensive-ai" / "feeds"


def cves_from_rules(db: Optional[Dict[str, Any]] = None) -> List[str]:
    """CVE IDs in the bundled ruleset (banner and component rules)."""
    db = db or local_vulns()
    found = set()
    for key in ("banner_rules", "component_rules"):
        for r in db.get(key) or []:
            for val in (r.get("id"), r.get("cve")):
                if isinstance(val, str) and val.startswith("CVE-"):
                    found.add(val)
    return sorted(found)


def _fetch(url: str, timeout: float = 300) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 (https URLs above only)
        return r.read()


def _now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def build_kev_snapshot(raw: bytes, cves: Optional[Iterable[str]] = None,
                       now: Optional[str] = None) -> Dict[str, Any]:
    """Compact extract: date_added for every catalog CVE (so in_catalog is accurate), details for rules' CVEs."""
    data = json.loads(raw)
    wanted = set(cves if cves is not None else cves_from_rules())
    dates: Dict[str, str] = {}
    details: Dict[str, Any] = {}
    for v in data.get("vulnerabilities") or []:
        cve = v.get("cveID")
        if not cve:
            continue
        if v.get("dateAdded"):
            dates[cve] = v["dateAdded"]
        if cve in wanted:
            details[cve] = {k: v.get(k) for k in KEV_DETAIL_FIELDS}
    return {
        "format": KEV_FORMAT,
        "downloaded_at": now or _now(),
        "license": KEV_LICENSE,
        "catalog_version": data.get("catalogVersion"),
        "date_released": data.get("dateReleased"),
        "count_in_catalog": int(data.get("count") or len(dates)),
        "cves_filter": sorted(wanted),
        "fields_kept": list(KEV_DETAIL_FIELDS),
        "sources": [{"url": KEV_URL, "sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)}],
        "dates_added": dict(sorted(dates.items())),
        "vulnerabilities": dict(sorted(details.items())),
    }


def build_epss_snapshot(raw: bytes, cves: Optional[Iterable[str]] = None,
                        now: Optional[str] = None) -> Dict[str, Any]:
    """Filtered snapshot of the daily CSV. raw is the official .csv.gz (or uncompressed CSV)."""
    wanted = set(cves if cves is not None else cves_from_rules())
    if raw[:2] == b"\x1f\x8b":
        text = gzip.decompress(raw).decode("utf-8", "replace")
    else:
        text = raw.decode("utf-8", "replace")
    model = score_date = None
    scores: Dict[str, Any] = {}
    for line in io.StringIO(text):
        line = line.strip()
        if not line:
            continue
        if line.startswith("#"):
            # #model_version:v2026.06.15,score_date:2026-11-27T12:00:25Z
            for part in line[1:].split(","):
                if ":" in part:
                    k, v = part.split(":", 1)
                    if k.strip() == "model_version":
                        model = v.strip()
                    elif k.strip() == "score_date":
                        score_date = v.strip()
            continue
        if line.lower().startswith("cve,"):
            continue
        cols = line.split(",")
        if len(cols) < 3:
            continue
        cve, epss, perc = cols[0].strip(), cols[1].strip(), cols[2].strip()
        if cve not in wanted:
            continue
        try:
            scores[cve] = {"epss": float(epss), "percentile": float(perc)}
        except ValueError:
            continue
    return {
        "format": EPSS_FORMAT,
        "downloaded_at": now or _now(),
        "license": EPSS_LICENSE,
        "model_version": model,
        "score_date": score_date,
        "cves_filter": sorted(wanted),
        "sources": [{"url": EPSS_URL, "sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)}],
        "scores": dict(sorted(scores.items())),
    }


def write_snapshot(snap: Dict[str, Any], out_dir: Path, name: str) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    p = out_dir / name
    p.write_text(json.dumps(snap, indent=1, sort_keys=True) + "\n")
    return p


def lock_entry(kind: str, snap: Dict[str, Any], path: Path, in_git: bool) -> Dict[str, Any]:
    return {
        "id": kind,
        "file": path.name,
        "downloaded_at": snap["downloaded_at"],
        "snapshot_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "license": snap["license"],
        "in_git": in_git,
        "cves_filter": snap.get("cves_filter"),
        "sources": snap["sources"],
        **({"catalog_version": snap["catalog_version"], "date_released": snap.get("date_released"),
            "count_in_catalog": snap.get("count_in_catalog")} if kind == "kev" else {}),
        **({"model_version": snap.get("model_version"), "score_date": snap.get("score_date")}
           if kind == "epss" else {}),
    }


def _load(kind: str, filename: str, fmt: str, dirs: Optional[List[Path]] = None) -> Optional[Dict[str, Any]]:
    best = None
    for d in dirs if dirs is not None else [user_feeds_dir(), DATA_DIR]:
        p = Path(d) / filename
        if not p.is_file():
            continue
        raw = p.read_bytes()
        try:
            snap = json.loads(raw)
        except ValueError:
            continue
        if snap.get("format") != fmt:
            continue
        snap["_path"], snap["_sha256"] = str(p), hashlib.sha256(raw).hexdigest()
        if best is None or snap.get("downloaded_at", "") > best.get("downloaded_at", ""):
            best = snap
    return best


def load_kev(dirs: Optional[List[Path]] = None) -> Optional[Dict[str, Any]]:
    """Offline KEV snapshot. Never fetches."""
    return _load("kev", "kev.json", KEV_FORMAT, dirs)


def load_epss(dirs: Optional[List[Path]] = None) -> Optional[Dict[str, Any]]:
    """Offline EPSS snapshot. Never fetches. None if the user has not run update-data --set epss."""
    return _load("epss", "epss.json", EPSS_FORMAT, dirs)


def lookup_kev(cve: Optional[str], snap: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
    if not cve:
        return None
    if snap is None:
        snap = load_kev()
    if not snap:
        return None
    dates = snap.get("dates_added") or {}
    details = (snap.get("vulnerabilities") or {}).get(cve) or {}
    in_catalog = cve in dates
    return {
        "in_catalog": in_catalog,
        "date_added": dates.get(cve) or details.get("dateAdded"),
        "name": details.get("vulnerabilityName"),
        "catalog_version": snap.get("catalog_version"),
        "snapshot_date": snap.get("date_released") or snap.get("downloaded_at"),
        "snapshot_sha256": snap.get("_sha256"),
        "source": KEV_CATALOG_URL,
    }


def lookup_epss(cve: Optional[str], snap: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
    if not cve:
        return None
    if snap is None:
        snap = load_epss()
    if not snap:
        return None  # no snapshot installed; scans do not fetch
    row = (snap.get("scores") or {}).get(cve)
    if not row:
        return {
            "score": None,
            "percentile": None,
            "in_snapshot": False,
            "model_version": snap.get("model_version"),
            "score_date": snap.get("score_date"),
            "snapshot_sha256": snap.get("_sha256"),
            "source": EPSS_DATA_URL,
        }
    return {
        "score": row["epss"],
        "percentile": row["percentile"],
        "in_snapshot": True,
        "model_version": snap.get("model_version"),
        "score_date": snap.get("score_date"),
        "snapshot_sha256": snap.get("_sha256"),
        "source": EPSS_DATA_URL,
    }


def enrich_findings(findings) -> None:
    """Attach kev / epss from the offline snapshots. Never fetches. Missing data stays null."""
    kev_snap = load_kev()
    epss_snap = load_epss()
    for f in findings:
        cve = getattr(f, "cve", None) if not isinstance(f, dict) else f.get("cve")
        if isinstance(f, dict):
            f["kev"] = lookup_kev(cve, kev_snap)
            f["epss"] = lookup_epss(cve, epss_snap)
        else:
            f.kev = lookup_kev(cve, kev_snap)
            f.epss = lookup_epss(cve, epss_snap)


def update_kev(out_dir: Path, fetch=None, now: Optional[str] = None,
               cves: Optional[Iterable[str]] = None) -> Dict[str, Any]:
    raw = (fetch or _fetch)(KEV_URL)
    snap = build_kev_snapshot(raw, cves=cves, now=now)
    path = write_snapshot(snap, out_dir, "kev.json")
    return {"path": path, "snap": snap, "raw": raw}


def update_epss(out_dir: Path, fetch=None, now: Optional[str] = None,
                cves: Optional[Iterable[str]] = None) -> Dict[str, Any]:
    raw = (fetch or _fetch)(EPSS_URL)
    snap = build_epss_snapshot(raw, cves=cves, now=now)
    path = write_snapshot(snap, out_dir, "epss.json")
    return {"path": path, "snap": snap, "raw": raw}
