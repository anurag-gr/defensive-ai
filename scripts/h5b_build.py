#!/usr/bin/env python3
"""Fetch official openssh .debs and build H5b corpus images (after PREREGISTRATION.md H5b commit)."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
H5B = ROOT / "corpus" / "h5b"
DEBS = Path(os.environ.get("H5B_DEB_CACHE", "/workspace/defensive-ai-artifacts/h5b-debs"))
UA = "defensive-ai-research/0.1 (H5b corpus build)"
LP = "https://launchpad.net/ubuntu/+archive/primary/+files/"
PKGS = ("openssh-server", "openssh-client", "openssh-sftp-server")

sys.path.insert(0, str(ROOT / "src"))
from defensive_ai.debversion import compare as deb_cmp  # noqa: E402

# Base images pinned to the same digests as the H5 corpus, plus debian:13 pulled 2026-11-27.
BASES = {
    "focal": "ubuntu@sha256:8feb4d8ca5354def3d8fce243717141ce31e2c428701f6682bd2fafe15388214",
    "jammy": "ubuntu@sha256:b000e69a50ff940390233025e7a337fb8469b509e2334fa4d018ac30f3e18cdb",
    "noble": "ubuntu@sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b",
    "bullseye": "debian@sha256:6f519a81440354a85eb592c5f32109ab80605f6b892455983a6f618bf87fabe9",
    "bookworm": "debian@sha256:1d04200c2ece1d4d75a2a6f8e11ebce7d86a2ae28b34bb2c9cbb3ee9f4953e75",
    "trixie": "debian@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2",
}

# Frozen list from PREREGISTRATION.md H5b section (commit 59bc635).
# reuse=True: already built for H5; do not rebuild.
IMAGES = [
    # focal
    ("ubuntu-20.04-vulnerable", "focal", "20.04", "1:8.2p1-4", "ubuntu", True),
    ("ubuntu-20.04-8.2p1-4ubuntu0.1", "focal", "20.04", "1:8.2p1-4ubuntu0.1", "ubuntu", False),
    ("ubuntu-20.04-8.2p1-4ubuntu0.2", "focal", "20.04", "1:8.2p1-4ubuntu0.2", "ubuntu", False),
    ("ubuntu-20.04-8.2p1-4ubuntu0.3", "focal", "20.04", "1:8.2p1-4ubuntu0.3", "ubuntu", False),
    ("ubuntu-20.04-8.2p1-4ubuntu0.4", "focal", "20.04", "1:8.2p1-4ubuntu0.4", "ubuntu", False),
    ("ubuntu-20.04-8.2p1-4ubuntu0.5", "focal", "20.04", "1:8.2p1-4ubuntu0.5", "ubuntu", False),
    ("ubuntu-20.04-8.2p1-4ubuntu0.7", "focal", "20.04", "1:8.2p1-4ubuntu0.7", "ubuntu", False),
    ("ubuntu-20.04-8.2p1-4ubuntu0.8", "focal", "20.04", "1:8.2p1-4ubuntu0.8", "ubuntu", False),
    ("ubuntu-20.04-8.2p1-4ubuntu0.9", "focal", "20.04", "1:8.2p1-4ubuntu0.9", "ubuntu", False),
    ("ubuntu-20.04-8.2p1-4ubuntu0.10", "focal", "20.04", "1:8.2p1-4ubuntu0.10", "ubuntu", False),
    ("ubuntu-20.04-8.2p1-4ubuntu0.11", "focal", "20.04", "1:8.2p1-4ubuntu0.11", "ubuntu", False),
    ("ubuntu-20.04-8.2p1-4ubuntu0.12", "focal", "20.04", "1:8.2p1-4ubuntu0.12", "ubuntu", False),
    ("ubuntu-20.04-current", "focal", "20.04", "1:8.2p1-4ubuntu0.13", "ubuntu", True),
    # jammy
    ("ubuntu-22.04-vulnerable", "jammy", "22.04", "1:8.9p1-3", "ubuntu", True),
    ("ubuntu-22.04-8.9p1-3ubuntu0.1", "jammy", "22.04", "1:8.9p1-3ubuntu0.1", "ubuntu", False),
    ("ubuntu-22.04-8.9p1-3ubuntu0.3", "jammy", "22.04", "1:8.9p1-3ubuntu0.3", "ubuntu", False),
    ("ubuntu-22.04-8.9p1-3ubuntu0.4", "jammy", "22.04", "1:8.9p1-3ubuntu0.4", "ubuntu", False),
    ("ubuntu-22.04-8.9p1-3ubuntu0.5", "jammy", "22.04", "1:8.9p1-3ubuntu0.5", "ubuntu", False),
    ("ubuntu-22.04-8.9p1-3ubuntu0.6", "jammy", "22.04", "1:8.9p1-3ubuntu0.6", "ubuntu", False),
    ("ubuntu-22.04-8.9p1-3ubuntu0.7", "jammy", "22.04", "1:8.9p1-3ubuntu0.7", "ubuntu", False),
    ("ubuntu-22.04-8.9p1-3ubuntu0.10", "jammy", "22.04", "1:8.9p1-3ubuntu0.10", "ubuntu", False),
    ("ubuntu-22.04-8.9p1-3ubuntu0.11", "jammy", "22.04", "1:8.9p1-3ubuntu0.11", "ubuntu", False),
    ("ubuntu-22.04-8.9p1-3ubuntu0.13", "jammy", "22.04", "1:8.9p1-3ubuntu0.13", "ubuntu", False),
    ("ubuntu-22.04-8.9p1-3ubuntu0.14", "jammy", "22.04", "1:8.9p1-3ubuntu0.14", "ubuntu", False),
    ("ubuntu-22.04-8.9p1-3ubuntu0.15", "jammy", "22.04", "1:8.9p1-3ubuntu0.15", "ubuntu", False),
    ("ubuntu-22.04-8.9p1-3ubuntu0.16", "jammy", "22.04", "1:8.9p1-3ubuntu0.16", "ubuntu", False),
    ("ubuntu-22.04-8.9p1-3ubuntu0.17", "jammy", "22.04", "1:8.9p1-3ubuntu0.17", "ubuntu", False),
    ("ubuntu-22.04-current", "jammy", "22.04", "1:8.9p1-3ubuntu0.18", "ubuntu", True),
    # noble
    ("ubuntu-24.04-vulnerable", "noble", "24.04", "1:9.6p1-3ubuntu13", "ubuntu", True),
    ("ubuntu-24.04-9.6p1-3ubuntu13.3", "noble", "24.04", "1:9.6p1-3ubuntu13.3", "ubuntu", False),
    ("ubuntu-24.04-9.6p1-3ubuntu13.4", "noble", "24.04", "1:9.6p1-3ubuntu13.4", "ubuntu", False),
    ("ubuntu-24.04-9.6p1-3ubuntu13.5", "noble", "24.04", "1:9.6p1-3ubuntu13.5", "ubuntu", False),
    ("ubuntu-24.04-9.6p1-3ubuntu13.7", "noble", "24.04", "1:9.6p1-3ubuntu13.7", "ubuntu", False),
    ("ubuntu-24.04-9.6p1-3ubuntu13.8", "noble", "24.04", "1:9.6p1-3ubuntu13.8", "ubuntu", False),
    ("ubuntu-24.04-9.6p1-3ubuntu13.9", "noble", "24.04", "1:9.6p1-3ubuntu13.9", "ubuntu", False),
    ("ubuntu-24.04-9.6p1-3ubuntu13.11", "noble", "24.04", "1:9.6p1-3ubuntu13.11", "ubuntu", False),
    ("ubuntu-24.04-9.6p1-3ubuntu13.12", "noble", "24.04", "1:9.6p1-3ubuntu13.12", "ubuntu", False),
    ("ubuntu-24.04-9.6p1-3ubuntu13.13", "noble", "24.04", "1:9.6p1-3ubuntu13.13", "ubuntu", False),
    ("ubuntu-24.04-9.6p1-3ubuntu13.14", "noble", "24.04", "1:9.6p1-3ubuntu13.14", "ubuntu", False),
    ("ubuntu-24.04-9.6p1-3ubuntu13.15", "noble", "24.04", "1:9.6p1-3ubuntu13.15", "ubuntu", False),
    ("ubuntu-24.04-9.6p1-3ubuntu13.16", "noble", "24.04", "1:9.6p1-3ubuntu13.16", "ubuntu", False),
    ("ubuntu-24.04-9.6p1-3ubuntu13.18", "noble", "24.04", "1:9.6p1-3ubuntu13.18", "ubuntu", False),
    ("ubuntu-24.04-9.6p1-3ubuntu13.19", "noble", "24.04", "1:9.6p1-3ubuntu13.19", "ubuntu", False),
    ("ubuntu-24.04-current", "noble", "24.04", "1:9.6p1-3ubuntu13.20", "ubuntu", True),
    # debian
    ("debian-11-vulnerable", "bullseye", "11", "1:8.4p1-5", "debian", True),
    ("debian-11-current", "bullseye", "11", "1:8.4p1-5+deb11u7", "debian", True),
    ("debian-12-vulnerable", "bookworm", "12", "1:9.2p1-2", "debian", True),
    ("debian-12-9.2p1-2+deb12u1", "bookworm", "12", "1:9.2p1-2+deb12u1", "debian", False),
    ("debian-12-9.2p1-2+deb12u2", "bookworm", "12", "1:9.2p1-2+deb12u2", "debian", False),
    ("debian-12-9.2p1-2+deb12u3", "bookworm", "12", "1:9.2p1-2+deb12u3", "debian", False),
    ("debian-12-9.2p1-2+deb12u4", "bookworm", "12", "1:9.2p1-2+deb12u4", "debian", False),
    ("debian-12-9.2p1-2+deb12u5", "bookworm", "12", "1:9.2p1-2+deb12u5", "debian", False),
    ("debian-12-9.2p1-2+deb12u6", "bookworm", "12", "1:9.2p1-2+deb12u6", "debian", False),
    ("debian-12-9.2p1-2+deb12u7", "bookworm", "12", "1:9.2p1-2+deb12u7", "debian", False),
    ("debian-12-9.2p1-2+deb12u8", "bookworm", "12", "1:9.2p1-2+deb12u8", "debian", False),
    ("debian-12-9.2p1-2+deb12u9", "bookworm", "12", "1:9.2p1-2+deb12u9", "debian", False),
    ("debian-12-current", "bookworm", "12", "1:9.2p1-2+deb12u10", "debian", True),
    ("debian-13-10.0p1-7", "trixie", "13", "1:10.0p1-7", "debian", False),
    ("debian-13-10.0p1-7+deb13u1", "trixie", "13", "1:10.0p1-7+deb13u1", "debian", False),
    ("debian-13-10.0p1-7+deb13u2", "trixie", "13", "1:10.0p1-7+deb13u2", "debian", False),
    ("debian-13-10.0p1-7+deb13u3", "trixie", "13", "1:10.0p1-7+deb13u3", "debian", False),
    ("debian-13-current", "trixie", "13", "1:10.0p1-7+deb13u4", "debian", False),
]

CVES = ["CVE-2024-6387", "CVE-2018-15473", "CVE-2023-48795", "CVE-2021-41617", "CVE-2025-26466"]
RAW_JSON_SHA = "4f9cae25829dee5366e35b94a3d429e84583bd3ce75a27acaab4e07215d0a820"
SNAP_SHA = "1d73ae4e7c3b944e226deed6b80ae95ce22456d319e68be70bfbbd4074cbdf2a"
PREREG = "59bc635a9a08e2d41219b5f41295c59da34359ac"

# Ubuntu tracker rows already read for H5 on 2026-11-27 (first openssh source-package row).
UBUNTU = {
    "focal": {
        "CVE-2024-6387": dict(kind="not_affected", fixed=None, status="not-affected (introduced in v8.5p1)",
                              basis="Ubuntu status 'not-affected' for this release"),
        "CVE-2018-15473": dict(kind="not_affected", fixed=None, status="not-affected ()",
                               basis="Ubuntu status 'not-affected' for this release"),
        "CVE-2023-48795": dict(kind="fixed", fixed="1:8.2p1-4ubuntu0.10", status="released 1:8.2p1-4ubuntu0.10",
                               basis="installed version compared with Ubuntu's fixed version for this release (dpkg ordering)"),
        "CVE-2021-41617": dict(kind="fixed", fixed="1:8.2p1-4ubuntu0.11", status="released 1:8.2p1-4ubuntu0.11",
                               basis="installed version compared with Ubuntu's fixed version for this release (dpkg ordering)"),
        "CVE-2025-26466": dict(kind="not_affected", fixed=None, status="not-affected (code not present)",
                               basis="Ubuntu status 'not-affected' for this release"),
    },
    "jammy": {
        "CVE-2024-6387": dict(kind="fixed", fixed="1:8.9p1-3ubuntu0.10", status="released 1:8.9p1-3ubuntu0.10",
                              basis="installed version compared with Ubuntu's fixed version for this release (dpkg ordering)"),
        "CVE-2018-15473": dict(kind="derived", fixed=None, status="jammy not listed",
                               basis="derived: release not listed by Ubuntu; its first openssh version is newer than the upstream fix (OpenSSH 7.8). Open question.",
                               derived_rule="upstream fixed in 7.8; release ships 8.9p1/9.6p1"),
        "CVE-2023-48795": dict(kind="fixed", fixed="1:8.9p1-3ubuntu0.5", status="released 1:8.9p1-3ubuntu0.5",
                               basis="installed version compared with Ubuntu's fixed version for this release (dpkg ordering)"),
        "CVE-2021-41617": dict(kind="not_affected", fixed=None, status="not-affected (1:8.9p1-3)",
                               basis="Ubuntu status 'not-affected' for this release"),
        "CVE-2025-26466": dict(kind="not_affected", fixed=None, status="not-affected (code not present)",
                               basis="Ubuntu status 'not-affected' for this release"),
    },
    "noble": {
        "CVE-2024-6387": dict(kind="fixed", fixed="1:9.6p1-3ubuntu13.3", status="released 1:9.6p1-3ubuntu13.3",
                              basis="installed version compared with Ubuntu's fixed version for this release (dpkg ordering)"),
        "CVE-2018-15473": dict(kind="derived", fixed=None, status="noble not listed",
                               basis="derived: release not listed by Ubuntu; its first openssh version is newer than the upstream fix (OpenSSH 7.8). Open question.",
                               derived_rule="upstream fixed in 7.8; release ships 8.9p1/9.6p1"),
        "CVE-2023-48795": dict(kind="fixed", fixed="1:9.6p1-3ubuntu1", status="released 1:9.6p1-3ubuntu1",
                               basis="installed version compared with Ubuntu's fixed version for this release (dpkg ordering)"),
        "CVE-2021-41617": dict(kind="not_affected", fixed=None, status="not-affected (1:9.0p1-1ubuntu7)",
                               basis="Ubuntu status 'not-affected' for this release"),
        "CVE-2025-26466": dict(kind="fixed", fixed="1:9.6p1-3ubuntu13.8", status="released 1:9.6p1-3ubuntu13.8",
                               basis="installed version compared with Ubuntu's fixed version for this release (dpkg ordering)"),
    },
}

SSH_CONF = "PasswordAuthentication no\\nKbdInteractiveAuthentication no\\nPermitRootLogin no\\n"
SSH_SETUP = (
    "mkdir -p /run/sshd /etc/ssh/sshd_config.d "
    f"&& printf '{SSH_CONF}' > /etc/ssh/sshd_config.d/00-corpus.conf"
)


def no_epoch(ver: str) -> str:
    return ver.split(":", 1)[1] if ver[:2].endswith(":") or (len(ver) > 1 and ver[1] == ":") else ver


def filename(pkg: str, ver: str) -> str:
    return f"{pkg}_{no_epoch(ver)}_amd64.deb"


def docker_tag(name: str) -> str:
    """Docker tags cannot contain '+'. Frozen image names are unchanged; see H5b addendum."""
    return "dai-corpus:" + name.replace("+", "_")


def lp_url(pkg: str, ver: str) -> str:
    return LP + filename(pkg, ver)


def fetch(url: str, dest: Path, retries: int = 5) -> tuple[str, int]:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists() and dest.stat().st_size > 0:
        return hashlib.sha256(dest.read_bytes()).hexdigest(), dest.stat().st_size
    last = None
    for i in range(retries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=60) as r:
                data = r.read()
            if not data:
                raise RuntimeError(f"empty body from {url}")
            tmp = dest.with_suffix(dest.suffix + ".part")
            tmp.write_bytes(data)
            tmp.replace(dest)
            return hashlib.sha256(data).hexdigest(), len(data)
        except Exception as e:
            last = e
            time.sleep(1.5 * (i + 1))
    raise RuntimeError(f"failed to fetch {url}: {last}")


def snapshot_binfiles(pkg: str, ver: str) -> dict:
    url = f"https://snapshot.debian.org/mr/binary/{pkg}/{ver}/binfiles"
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=45) as r:
        data = json.loads(r.read())
    amd = [x for x in data.get("result", []) if x.get("architecture") in ("amd64", "all")]
    if not amd:
        raise RuntimeError(f"no amd64 file for {pkg} {ver}")
    return amd[0]


def download_all() -> dict:
    """Download every .deb needed for new images; return per-image url/sha maps."""
    DEBS.mkdir(parents=True, exist_ok=True)
    jobs = []
    meta = {}
    # Debian snapshot hashes for new debian images
    deb_hash = {}
    for name, series, release, ver, distro, reuse in IMAGES:
        if reuse or distro != "debian":
            continue
        for pkg in PKGS:
            info = snapshot_binfiles(pkg, ver)
            time.sleep(0.05)
            sha1 = info["hash"]
            url = f"https://snapshot.debian.org/file/{sha1}"
            dest = DEBS / filename(pkg, ver)
            jobs.append((name, pkg, ver, url, dest, "debian"))
            deb_hash[(pkg, ver)] = (url, sha1)
        print(f"snapshot index {series} {ver}", flush=True)

    for name, series, release, ver, distro, reuse in IMAGES:
        if reuse or distro != "ubuntu":
            continue
        for pkg in PKGS:
            url = lp_url(pkg, ver)
            dest = DEBS / filename(pkg, ver)
            jobs.append((name, pkg, ver, url, dest, "ubuntu"))

    out = {name: {"deb_urls": {}, "deb_sha256": {}, "deb_bytes": {}} for name, *_ in IMAGES if not _[-1]}
    failed = []
    print(f"downloading {len(jobs)} debs to {DEBS}", flush=True)
    with ThreadPoolExecutor(max_workers=8) as ex:
        futs = {ex.submit(fetch, url, dest): (name, pkg, ver, url, dest, kind) for name, pkg, ver, url, dest, kind in jobs}
        done = 0
        for fut in as_completed(futs):
            name, pkg, ver, url, dest, kind = futs[fut]
            done += 1
            try:
                sha, size = fut.result()
                rec = out[name]
                rec["deb_urls"][pkg] = url
                rec["deb_sha256"][pkg] = sha
                rec["deb_bytes"][pkg] = size
                print(f"  [{done}/{len(jobs)}] {dest.name} {size} {sha[:12]}", flush=True)
            except Exception as e:
                failed.append((name, pkg, ver, url, str(e)))
                print(f"  FAIL {pkg} {ver}: {e}", flush=True)
    if failed:
        raise SystemExit(f"{len(failed)} downloads failed: {failed}")
    return out


def write_ground_truth():
    h5 = json.loads((ROOT / "corpus" / "ground_truth.json").read_text())
    h5_by = {(l["image"], l["cve"]): l for l in h5["labels"]}
    snap = json.loads(Path.home().joinpath(".local/share/defensive-ai/distro/debian-tracker.json").read_text())
    labels = []
    for name, series, release, ver, distro, reuse in IMAGES:
        for cve in CVES:
            if reuse and (name, cve) in h5_by:
                lab = dict(h5_by[(name, cve)])
                labels.append(lab)
                continue
            if distro == "ubuntu":
                rule = UBUNTU[series][cve]
                src = "derived" if rule["kind"] == "derived" else "tracker"
                if rule["kind"] == "fixed":
                    lab_v = "affected" if deb_cmp(ver, rule["fixed"]) < 0 else "not_affected"
                else:
                    lab_v = "not_affected"
                item = {
                    "image": name, "codename": series, "cve": cve, "installed_version": ver,
                    "source_url": f"https://ubuntu.com/security/{cve}",
                    "fixed_version": rule["fixed"], "tracker_status": rule["status"],
                    "label": lab_v, "basis": rule["basis"], "label_source": src,
                }
                if "derived_rule" in rule:
                    item["derived_rule"] = rule["derived_rule"]
                labels.append(item)
                continue
            # Debian bookworm / trixie from locked snapshot
            row = snap["packages"]["openssh"][series][cve]
            status, fixed, url = row["status"], row.get("fixed_version"), row["url"]
            field = f'["openssh"]["{cve}"]["releases"]["{series}"]'
            if status == "not_affected":
                lab_v, tstat, basis = "not_affected", "not affected", "tracker row for this release says '(not affected)'"
                field += '["status"]'
            else:
                tstat = f"fixed in {fixed}"
                lab_v = "affected" if deb_cmp(ver, fixed) < 0 else "not_affected"
                basis = "installed version compared with the tracker's fixed version for this release (dpkg ordering)"
                field += '["fixed_version"]'
                # Match H5 wording for bookworm CVEs whose HTML page has no row
                if series == "bookworm" and cve in ("CVE-2018-15473", "CVE-2021-41617"):
                    tstat = (
                        f"bookworm: resolved, fixed_version {fixed} (Debian Security Tracker JSON, "
                        f"sha256 {RAW_JSON_SHA}, downloaded 2026-11-27T14:04:37-05:00; "
                        f"the HTML page shows no bookworm row)"
                    )
                    basis = "installed version compared with the tracker's bookworm fixed_version (JSON)"
                elif series == "trixie":
                    tstat = (
                        f"trixie: {status}, fixed_version {fixed} (locked Debian snapshot sha256 {SNAP_SHA}, "
                        f"from tracker JSON sha256 {RAW_JSON_SHA})"
                    )
                    basis = "installed version compared with the locked snapshot's fixed_version for this release (dpkg ordering)"
            labels.append({
                "image": name, "codename": series, "cve": cve, "installed_version": ver,
                "source_url": url, "fixed_version": fixed, "tracker_status": tstat,
                "label": lab_v, "basis": basis, "label_source": "tracker",
                "tracker_json_sha256": RAW_JSON_SHA, "tracker_json_field": field,
            })
    n_aff = sum(1 for l in labels if l["label"] == "affected")
    n_der = sum(1 for l in labels if l["label_source"] == "derived")
    n_trk = sum(1 for l in labels if l["label_source"] == "tracker")
    doc = {
        "description": (
            "H5b ground truth per (image, CVE). Same labeling rule as H5, applied to the frozen "
            "62-image list in PREREGISTRATION.md (commit 59bc635). Ubuntu labels use the CVE tracker "
            "rows read 2026-11-27; Debian bookworm/trixie use the locked snapshot; debian-11 keeps "
            "the H5 labels. The original ten H5 labels are copied unchanged."
        ),
        "retrieved": "2026-11-27",
        "preregistration_commit": PREREG,
        "cves": CVES,
        "n": len(labels),
        "n_affected": n_aff,
        "n_not_affected": len(labels) - n_aff,
        "n_tracker": n_trk,
        "n_derived": n_der,
        "debian_tracker_json_sha256": RAW_JSON_SHA,
        "debian_snapshot_sha256": SNAP_SHA,
        "label_sources": h5["label_sources"],
        "labels": labels,
    }
    H5B.mkdir(parents=True, exist_ok=True)
    (H5B / "ground_truth.json").write_text(json.dumps(doc, indent=2) + "\n")
    print(f"wrote ground_truth n={len(labels)} affected={n_aff} derived={n_der}", flush=True)
    return doc


def write_versions(fetch_meta: dict):
    images = []
    h5_ver = {i["image"]: i for i in json.loads((ROOT / "corpus" / "versions.json").read_text())["images"]}
    for name, series, release, ver, distro, reuse in IMAGES:
        if reuse and name in h5_ver:
            rec = dict(h5_ver[name])
            rec["h5_reuse"] = True
            images.append(rec)
            continue
        rec = {
            "image": name,
            "base": BASES[series],
            "codename": series,
            "release": release,
            "openssh_server_version": ver,
            "source_package": "openssh",
            "origin": "Launchpad librarian (primary archive +files)" if distro == "ubuntu" else "snapshot.debian.org",
            "h5_reuse": False,
        }
        meta = fetch_meta[name]
        rec["deb_urls"] = meta["deb_urls"]
        rec["deb_sha256"] = meta["deb_sha256"]
        rec["deb_bytes"] = meta["deb_bytes"]
        images.append(rec)
    doc = {
        "generated": "2026-11-27",
        "preregistration_commit": PREREG,
        "description": "Frozen H5b image list (62 official openssh-server versions). New images fetched after commit 59bc635 from Launchpad / snapshot.debian.org only.",
        "images": images,
    }
    (H5B / "versions.json").write_text(json.dumps(doc, indent=2) + "\n")
    print("wrote versions.json", len(images), flush=True)
    return doc


def docker(*args, check=True):
    env = os.environ.copy()
    env.setdefault("DOCKER_HOST", "tcp://127.0.0.1:2375")
    return subprocess.run(["docker", *args], env=env, check=check, text=True, capture_output=True)


def image_exists(tag: str) -> bool:
    return docker("image", "inspect", tag, check=False).returncode == 0


def build_bases():
    for series, base in BASES.items():
        if series == "bullseye":
            continue  # only reused H5 images
        tag = f"dai-h5b-base:{series}"
        if image_exists(tag):
            print(f"base exists {tag}", flush=True)
            continue
        df = f"""FROM {base}
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server \\
 && {SSH_SETUP} \\
 && rm -rf /var/lib/apt/lists/*
"""
        ctx = Path("/tmp/h5b/bases") / series
        ctx.mkdir(parents=True, exist_ok=True)
        (ctx / "Dockerfile").write_text(df)
        print(f"building base {tag}", flush=True)
        r = docker("build", "-t", tag, str(ctx), check=False)
        if r.returncode != 0:
            sys.stderr.write(r.stdout + "\n" + r.stderr)
            raise SystemExit(f"base build failed: {tag}")
        print(f"built {tag}", flush=True)


def build_image(name: str, series: str, ver: str):
    tag = docker_tag(name)
    dfdir = Path("/tmp/h5b/ctx") / name
    dfdir.mkdir(parents=True, exist_ok=True)
    files = " ".join(filename(p, ver) for p in PKGS)
    df = f"""FROM dai-h5b-base:{series}
ENV DEBIAN_FRONTEND=noninteractive
COPY {files} /tmp/debs/
RUN dpkg -i /tmp/debs/*.deb \\
 && apt-mark hold openssh-server openssh-client openssh-sftp-server >/dev/null \\
 && rm -rf /tmp/debs \\
 && dpkg-query -W -f='${{Package}} ${{Version}}\\n' openssh-server openssh-client openssh-sftp-server
EXPOSE 22
# Nobody can log in: password and keyboard-interactive logins are off and no keys are installed.
CMD ["/usr/sbin/sshd", "-D", "-e"]
"""
    (dfdir / "Dockerfile").write_text(df)
    # Build context is the deb cache (real files). Docker COPY cannot follow
    # symlinks that point outside a smaller context.
    r = docker("build", "-t", tag, "-f", str(dfdir / "Dockerfile"), str(DEBS), check=False)
    if r.returncode != 0:
        return False, (r.stdout or "") + "\n" + (r.stderr or "")
    # confirm installed version
    insp = docker("run", "--rm", tag, "dpkg-query", "-W", "-f", "${Version}", "openssh-server")
    got = insp.stdout.strip()
    if got != ver:
        return False, f"version mismatch: wanted {ver} got {got}"
    return True, got


def build_all():
    build_bases()
    todo = [(n, s, v) for n, s, rel, v, d, reuse in IMAGES if not reuse]
    ok, failed = [], []
    # sequential is safer for dind; bases are cached so each build is fast
    for i, (name, series, ver) in enumerate(todo, 1):
        tag = docker_tag(name)
        if image_exists(tag):
            # still verify version
            insp = docker("run", "--rm", tag, "dpkg-query", "-W", "-f", "${Version}", "openssh-server", check=False)
            if insp.returncode == 0 and insp.stdout.strip() == ver:
                print(f"[{i}/{len(todo)}] exists {name} {ver}", flush=True)
                ok.append(name)
                continue
        print(f"[{i}/{len(todo)}] building {name} {ver}", flush=True)
        success, info = build_image(name, series, ver)
        if success:
            print(f"  ok {info}", flush=True)
            ok.append(name)
        else:
            print(f"  FAIL {name}\n{info[-2000:]}", flush=True)
            failed.append((name, info[-2000:]))
    # confirm reused images still present
    missing_reuse = []
    for n, s, rel, v, d, reuse in IMAGES:
        if reuse and not image_exists(docker_tag(n)):
            missing_reuse.append(n)
    if missing_reuse:
        failed.extend((n, "reused H5 image missing") for n in missing_reuse)
    print(f"built {len(ok)}/{len(todo)} new; failed {len(failed)}; missing reuse {missing_reuse}", flush=True)
    return ok, failed


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if "fetch" in argv or "all" in argv or not argv:
        meta = download_all()
        (H5B).mkdir(parents=True, exist_ok=True)
        (Path("/tmp/h5b") / "fetch_meta.json").write_text(json.dumps(meta, indent=2))
        write_versions(meta)
        write_ground_truth()
    else:
        meta = json.loads((Path("/tmp/h5b") / "fetch_meta.json").read_text()) if (Path("/tmp/h5b") / "fetch_meta.json").exists() else {}
        if "labels" in argv or "versions" in argv:
            if not meta and (H5B / "versions.json").exists():
                # reconstruct fetch meta from versions
                vers = json.loads((H5B / "versions.json").read_text())
                meta = {i["image"]: i for i in vers["images"] if not i.get("h5_reuse")}
            write_versions(meta)
            write_ground_truth()
    if "build" in argv or "all" in argv or not argv:
        ok, failed = build_all()
        (Path("/tmp/h5b") / "build_status.json").write_text(json.dumps({"ok": ok, "failed": [(a, b) for a, b in failed]}, indent=2))
        if failed:
            raise SystemExit(f"{len(failed)} image builds failed")
    print("h5b_build done", flush=True)


if __name__ == "__main__":
    main()
