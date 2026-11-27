"""verified_package: read the installed package version and match it against an offline distro snapshot.

Sources of installed versions (read-only):
* a Docker container that serves the port, on a *local* daemon: ``docker exec <c> dpkg-query -W ...`` and
  ``docker exec <c> cat /etc/os-release`` (the same local-only rule as platform_hints.docker_ps_ports).
Nothing here touches the network; the snapshot is a file (see distro_data).
"""
from __future__ import annotations

import shutil
import subprocess
from typing import Any, Callable, Dict, Optional

from . import distro_data
from .debversion import compare
from .platform_hints import _local_docker_env

DPKG_FMT = "${Package}\\t${Version}\\t${source:Package}\\n"


def parse_os_release(text: str) -> Dict[str, str]:
    out = {}
    for line in text.splitlines():
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip().strip('"')
    return out


def parse_dpkg_query(text: str) -> Dict[str, Dict[str, str]]:
    """{binary_package: {"version", "source"}} from dpkg-query output in DPKG_FMT."""
    out = {}
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) >= 2 and parts[0] and parts[1]:
            out[parts[0]] = {"version": parts[1], "source": (parts[2] if len(parts) > 2 and parts[2] else parts[0])}
    return out


def container_packages(container: str, packages, runner: Callable = subprocess.run,
                       which: Callable = shutil.which) -> Optional[Dict[str, Any]]:
    """Installed versions + os-release from a container on a local daemon, or None if not readable."""
    if not container or not which("docker"):
        return None
    env = _local_docker_env()
    if env is None:
        return None
    try:
        q = runner(["docker", "exec", container, "dpkg-query", "-W", "-f", DPKG_FMT, *packages],
                   capture_output=True, text=True, timeout=10, env=env)
        o = runner(["docker", "exec", container, "cat", "/etc/os-release"],
                   capture_output=True, text=True, timeout=10, env=env)
    except Exception:
        return None
    pk = parse_dpkg_query(getattr(q, "stdout", "") or "")
    osr = parse_os_release(getattr(o, "stdout", "") or "")
    if not pk or not osr:
        return None
    return {"packages": pk, "os_release": osr, "how": f"docker exec {container} dpkg-query -W"}


def verdict(cve: str, binary: str, installed: Dict[str, Any], snapshots: Dict[str, Optional[Dict[str, Any]]]
            ) -> Optional[Dict[str, Any]]:
    """Match one CVE for one installed binary package. None = no verdict (fall back to banner_only)."""
    osr = installed["os_release"]
    distro, release = osr.get("ID", ""), osr.get("VERSION_CODENAME", "")
    pkg = installed["packages"].get(binary)
    snap = snapshots.get(distro)
    if not pkg or not snap or not release:
        return None
    entry = ((snap.get("packages") or {}).get(pkg["source"]) or {}).get(release, {}).get(cve)
    if entry is None:
        return None  # e.g. Ubuntu CVE OVAL lists only affecting CVEs: absence is not proof of "not affected"
    st, fixed = entry["status"], entry.get("fixed_version")
    if st == "fixed":
        vulnerable = compare(pkg["version"], fixed) < 0
    elif st == "open":
        vulnerable = True
    elif st == "not_affected":
        vulnerable = False
    else:
        return None
    return {"vulnerable": vulnerable, "status": st, "fixed_version": fixed, "installed_version": pkg["version"],
            "package_name": binary, "source_package": pkg["source"], "distro": distro, "release": release,
            "source_url": entry.get("url"), "snapshot_sha256": snap["_sha256"], "snapshot_path": snap["_path"],
            "snapshot_downloaded_at": snap.get("downloaded_at"), "how": installed["how"]}


def load_snapshots() -> Dict[str, Optional[Dict[str, Any]]]:
    return {"ubuntu": distro_data.load_snapshot("ubuntu"), "debian": distro_data.load_snapshot("debian")}
