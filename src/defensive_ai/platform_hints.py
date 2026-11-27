"""Evidence-based hints about *where* a vulnerable service lives, so fix text is not a guess.

A version match only says "this software is old". How to update it depends on where it runs:
a host package (apt / apk / dnf), or a Docker container (rebuild or pull a patched image;
updating the host does nothing). We only name a platform when we have evidence for it:

* Docker publishing: a ``docker-proxy`` process whose command line names the host port
  (read from /proc, no network), or ``docker ps`` answered by a *local* Docker daemon
  (unix socket or a loopback/private ``DOCKER_HOST``; never a remote one).
* Distro: a distro tag in the service's own banner (e.g. ``OpenSSH_9.2p1 Debian-2+deb12u3``),
  or ``/etc/os-release`` for programs installed on this machine.

When there is no evidence the fix text stays generic.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urlparse

from .common import is_local_address

# Banner distro tags we can map to a package manager with confidence.
_BANNER_DISTROS = [
    (re.compile(r"\bUbuntu\b", re.I), "Ubuntu", "apt"),
    (re.compile(r"\bRaspbian\b", re.I), "Raspberry Pi OS", "apt"),
    (re.compile(r"\bDebian\b", re.I), "Debian", "apt"),
]

# Package names that are certain per manager. Anything not listed gets generic wording.
_PACKAGES = {
    "apt": {"openssh": "openssh-server", "vsftpd": "vsftpd", "sudo": "sudo"},
    "apk": {"openssh": "openssh-server", "vsftpd": "vsftpd", "sudo": "sudo"},
    "dnf": {"openssh": "openssh-server", "vsftpd": "vsftpd", "sudo": "sudo"},
}

_UPGRADE = {
    "apt": lambda p: ["apt-get", "install", "--only-upgrade", p],
    "apk": lambda p: ["apk", "upgrade", p],
    "dnf": lambda p: ["dnf", "upgrade", p],
}

GENERIC_TEXT = ("Update it with this system's package manager, or, if it runs in a container, "
                "rebuild or pull a patched image and recreate the container.")


def distro_from_banner(banner: str) -> Optional[Dict[str, str]]:
    for rx, name, manager in _BANNER_DISTROS:
        m = rx.search(banner or "")
        if m:
            return {"distro": name, "manager": manager, "evidence": f"the service's greeting mentions '{m.group(0)}'"}
    return None


def distro_from_os_release(root: str = "/") -> Optional[Dict[str, str]]:
    path = Path(root) / "etc/os-release"
    try:
        text = path.read_text(errors="replace")
    except OSError:
        return None
    kv = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            kv[k.strip()] = v.strip().strip('"').strip("'")
    ids = [kv.get("ID", "").lower()] + kv.get("ID_LIKE", "").lower().split()
    name = kv.get("PRETTY_NAME") or kv.get("NAME") or kv.get("ID", "")
    for ident, manager in (("debian", "apt"), ("ubuntu", "apt"), ("alpine", "apk"), ("fedora", "dnf"),
                           ("rhel", "dnf"), ("centos", "dnf")):
        if ident in ids:
            return {"distro": name, "manager": manager, "evidence": "/etc/os-release on this machine"}
    return None


# ---------------------------------------------------------------- Docker publishing evidence

def docker_proxy_ports(proc_root: str = "/proc") -> Dict[int, Dict[str, Any]]:
    """Host ports published by docker-proxy, read from process command lines (no network)."""
    out: Dict[int, Dict[str, Any]] = {}
    for d in Path(proc_root).glob("[0-9]*"):
        try:
            argv = (d / "cmdline").read_bytes().split(b"\0")
        except OSError:
            continue
        argv = [a.decode("utf-8", "replace") for a in argv if a]
        if not argv or not os.path.basename(argv[0]).startswith("docker-proxy"):
            continue
        opts = {}
        for i, a in enumerate(argv[:-1]):
            if a.startswith("-"):
                opts[a.lstrip("-")] = argv[i + 1]
        try:
            port = int(opts["host-port"])
        except (KeyError, ValueError):
            continue
        out[port] = {"source": "docker-proxy", "container_ip": opts.get("container-ip", ""),
                     "container_port": opts.get("container-port", "")}
    return out


def _local_docker_env(env: Optional[Dict[str, str]] = None) -> Optional[Dict[str, str]]:
    """Environment that pins the docker CLI to a *local* daemon, or None if it would go remote."""
    env = dict(os.environ if env is None else env)
    host = env.get("DOCKER_HOST", "")
    if not host:
        env["DOCKER_HOST"] = "unix:///var/run/docker.sock"  # overrides any remote docker context
        return env
    u = urlparse(host)
    if u.scheme in ("unix", "npipe"):
        return env
    if u.scheme in ("tcp", "http", "https") and u.hostname and is_local_address(u.hostname):
        return env
    return None  # ssh:// or a public address: refuse, the scanner never reaches off-site


_PORT_RX = re.compile(r"(?:(?P<ip>[0-9a-fA-F.:\[\]]+):)?(?P<host>\d+)->(?P<cport>\d+)/(?P<proto>tcp|udp)")


def docker_ps_ports(runner: Callable = subprocess.run, which: Callable = shutil.which,
                    env: Optional[Dict[str, str]] = None) -> Dict[int, Dict[str, Any]]:
    """Host ports published by containers, from `docker ps` against a local daemon (read-only)."""
    if not which("docker"):
        return {}
    denv = _local_docker_env(env)
    if denv is None:
        return {}
    try:
        proc = runner(["docker", "ps", "--no-trunc", "--format", "{{json .}}"], capture_output=True, text=True,
                      timeout=5, env=denv)
    except Exception:
        return {}
    if getattr(proc, "returncode", 1) != 0:
        return {}
    out: Dict[int, Dict[str, Any]] = {}
    for line in (proc.stdout or "").splitlines():
        try:
            c = json.loads(line)
        except ValueError:
            continue
        for m in _PORT_RX.finditer(c.get("Ports", "")):
            out.setdefault(int(m.group("host")), {
                "source": "docker ps", "container": c.get("Names", ""), "image": c.get("Image", ""),
                "container_port": m.group("cport")})
    return out


def published_ports(proc_root: str = "/proc", runner: Callable = subprocess.run,
                    which: Callable = shutil.which) -> Dict[int, Dict[str, Any]]:
    found = docker_proxy_ports(proc_root)
    for port, info in docker_ps_ports(runner, which).items():
        found[port] = {**found.get(port, {}), **info}  # docker ps adds the container name and image
    return found


# ---------------------------------------------------------------- fix plans

def fix_plan(product: str, port: Optional[int] = None, banner: str = "",
             containers: Optional[Dict[int, Dict[str, Any]]] = None,
             host_distro: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """Decide how to update `product`, from evidence only. Returns kind/evidence/text/command."""
    key = product.lower()
    c = (containers or {}).get(port) if port is not None else None
    if c:
        image = (c.get("image") or "").split("@sha256:")[0]  # the digest is in the evidence, not the prose
        if c.get("container"):
            where = f"the Docker container '{c['container']}'" + (f" (image {image})" if image else "")
        else:
            where = "a Docker container"
        who = "`docker ps` shows" if c.get("source") == "docker ps" else "A docker-proxy process shows"
        return {"kind": "container", "container": c.get("container", ""), "image": c.get("image", ""),
                "evidence": f"{who} port {port} is published from {where}",
                "text": (f"{who} port {port} is served by {where}: rebuild or pull a patched image and recreate "
                         f"the container. Updating this machine's own packages will not fix it."),
                "command": None}
    d = distro_from_banner(banner) if banner else None
    if d is None and port is None:
        d = host_distro  # locally installed program: /etc/os-release is relevant evidence
    if d and key in _PACKAGES.get(d["manager"], {}):
        pkg = _PACKAGES[d["manager"]][key]
        cmd = _UPGRADE[d["manager"]](pkg)
        return {"kind": d["manager"], "package": pkg, "evidence": d["evidence"],
                "text": f"This looks like {d['distro']} ({d['evidence']}): run `{' '.join(cmd)}`.",
                "command": cmd}
    return {"kind": "unknown", "evidence": "", "text": GENERIC_TEXT, "command": None}
