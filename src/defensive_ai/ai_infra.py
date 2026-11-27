"""Checks for AI-agent infrastructure that general host scanners ignore (evidence: config_observed).

Week 1: Ollama. Docker API on 2375 is a port rule in data/local_vulns.json (scanner.check_ports).

Ollama facts used here, from Ollama's official docs:
* "Ollama binds 127.0.0.1 port 11434 by default. Change the bind address with the `OLLAMA_HOST`
  environment variable."  https://docs.ollama.com/faq#how-can-i-expose-ollama-on-my-network
* "The local API at `http://localhost:11434` does not require authentication."
  https://docs.ollama.com/api/authentication
OLLAMA_HOST parsing mirrors Ollama's envconfig.Host(): optional scheme, host[:port], default port 11434
without a scheme; an empty host (":11434") makes Go listen on every interface.
"""
from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .common import Finding

OLLAMA_DEFAULT_PORT = 11434
OLLAMA_DOC_DEFAULT = "https://docs.ollama.com/faq#how-can-i-expose-ollama-on-my-network"
OLLAMA_DOC_AUTH = "https://docs.ollama.com/api/authentication"
_SYSTEMD_UNITS = ["etc/systemd/system/ollama.service", "lib/systemd/system/ollama.service",
                  "usr/lib/systemd/system/ollama.service"]


def parse_ollama_host(value: str) -> Tuple[str, int]:
    """Return (host, port) the way Ollama reads OLLAMA_HOST. host '' means every interface."""
    s = value.strip().strip('"').strip("'").strip()
    default_port = OLLAMA_DEFAULT_PORT
    if "://" in s:
        scheme, hostport = s.split("://", 1)
        default_port = {"http": 80, "https": 443}.get(scheme, OLLAMA_DEFAULT_PORT)
    else:
        hostport = s
    hostport = hostport.split("/", 1)[0]
    m = re.match(r"^\[(?P<h6>[^\]]*)\]:(?P<p>\d+)$|^(?P<h>[^:\[\]]*):(?P<p2>\d+)$", hostport)
    if m:
        host = m.group("h6") if m.group("h6") is not None else m.group("h")
        port = int(m.group("p") or m.group("p2"))
        if not 0 <= port <= 65535:
            port = default_port
        return host, port
    try:
        return str(ipaddress.ip_address(hostport.strip("[]"))), default_port
    except ValueError:
        return (hostport or "127.0.0.1"), default_port


def host_is_exposed(host: str) -> Optional[bool]:
    """True: reachable from other machines; False: loopback; None: a hostname we can't judge offline."""
    if host in ("", "0.0.0.0", "::"):
        return True
    if host.lower() == "localhost":
        return False
    try:
        return not ipaddress.ip_address(host).is_loopback
    except ValueError:
        return None


def _env_from_unit(text: str) -> Optional[str]:
    val = None
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("Environment="):
            continue
        for m in re.finditer(r'"?OLLAMA_HOST=([^"\s]*)"?', line[len("Environment="):]):
            val = m.group(1)  # later lines override earlier ones, like systemd
    return val


def ollama_host_settings(root: str = "/") -> List[Dict[str, str]]:
    """Every OLLAMA_HOST value we can read: systemd units/drop-ins and running ollama processes."""
    found: List[Dict[str, str]] = []
    r = Path(root)
    units = [r / u for u in _SYSTEMD_UNITS]
    units += sorted((r / "etc/systemd/system/ollama.service.d").glob("*.conf"))
    for u in units:
        try:
            v = _env_from_unit(u.read_text(errors="replace"))
        except OSError:
            continue
        if v is not None:
            found.append({"value": v, "where": "/" + str(u.relative_to(r))})
    for d in sorted(r.glob("proc/[0-9]*")):
        try:
            comm = (d / "comm").read_text().strip()
            if comm != "ollama":
                continue
            env = (d / "environ").read_bytes().split(b"\0")
        except OSError:
            continue  # other users' processes are unreadable without root: nothing claimed
        for item in env:
            if item.startswith(b"OLLAMA_HOST="):
                found.append({"value": item.split(b"=", 1)[1].decode("utf-8", "replace"),
                              "where": f"environment of running process {d.name} (ollama)"})
    return found


WHY = ("Ollama's docs say its local API \"does not require authentication\" (" + OLLAMA_DOC_AUTH + "). "
       "Anyone who can reach this port can run your models, use your CPU/GPU, and pull or delete models.")
FIX = ("Bind Ollama to this machine only: set OLLAMA_HOST=127.0.0.1:11434 (or remove the setting; 127.0.0.1:11434 "
       "is the default per " + OLLAMA_DOC_DEFAULT + ") and restart Ollama. If other machines really need it, put "
       "it behind a reverse proxy that requires a login, or firewall the port to trusted addresses.")


def check_ollama(listeners, root: str = "/") -> List[Finding]:
    settings = ollama_host_settings(root)
    ports = {OLLAMA_DEFAULT_PORT}
    exposed_settings = []
    for s in settings:
        host, port = parse_ollama_host(s["value"])
        ports.add(port)
        if host_is_exposed(host):
            exposed_settings.append(dict(s, host=host or "(every interface)", port=str(port)))
    findings: List[Finding] = []
    exposed_listeners = [l for l in listeners if l.proto == "tcp" and l.port in ports and l.exposed]
    seen = set()
    for l in exposed_listeners:
        if l.port in seen:
            continue
        seen.add(l.port)
        where = "every network connection on this machine" if l.all_interfaces else f"address {l.address}"
        port_basis = ("Ollama's default port" if l.port == OLLAMA_DEFAULT_PORT
                      else "the port named in OLLAMA_HOST")
        findings.append(Finding(
            id=f"OLLAMA-EXPOSED-{l.port}", title=f"Ollama API port {l.port} is reachable from the network",
            severity="ACTION NEEDED",
            what_we_found=(f"Something is listening on port {l.port}/tcp ({port_basis}) on {where}."
                           + (" OLLAMA_HOST is set to " + ", ".join(f"{s['value']!r} in {s['where']}" for s in exposed_settings)
                              + "." if exposed_settings else "")),
            why_it_matters=WHY, what_to_do=FIX, attack=["T1190", "T1133"],
            action={"type": "close_port", "port": l.port, "proto": "tcp"},
            details={"address": l.address, "port": l.port, "ollama_host_settings": settings,
                     "observed": f"listening socket {l.address}:{l.port}/tcp in /proc/net"},
            reference=OLLAMA_DOC_AUTH, evidence_grade="config_observed", check_id="ai:ollama-exposed"))
    if not findings and exposed_settings:
        s = exposed_settings[0]
        findings.append(Finding(
            id="OLLAMA-HOST-OPEN", title="Ollama is configured to listen on the network",
            severity="WARNING",
            what_we_found=(f"OLLAMA_HOST is {s['value']!r} in {s['where']}, which binds Ollama to {s['host']} "
                           f"port {s['port']}. Nothing is listening there right now."),
            why_it_matters=WHY + " It will be exposed the next time Ollama starts.", what_to_do=FIX,
            attack=["T1133"], details={"ollama_host_settings": settings, "observed": s["where"]},
            reference=OLLAMA_DOC_DEFAULT, evidence_grade="config_observed", check_id="ai:ollama-host-setting"))
    return findings
