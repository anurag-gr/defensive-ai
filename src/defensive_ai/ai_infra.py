"""Checks for AI-agent infrastructure that general host scanners ignore (evidence: config_observed).

Ollama, MCP HTTP/SSE (and Streamable HTTP) servers bound beyond loopback, Open WebUI with
authentication disabled, and the OpenClaw gateway. Docker API on 2375 is a port rule in
data/local_vulns.json (scanner.check_ports).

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
            action={"type": "bind_loopback", "service": "ollama", "port": l.port},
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
            attack=["T1133"], action={"type": "bind_loopback", "service": "ollama"},
            details={"ollama_host_settings": settings, "observed": s["where"]},
            reference=OLLAMA_DOC_DEFAULT, evidence_grade="config_observed", check_id="ai:ollama-host-setting"))
    return findings

# --------------------------------------------------------------------------------------
# Shared process / env helpers
# --------------------------------------------------------------------------------------

HTTP_MCP_TRANSPORTS = {"http", "sse", "streamable-http", "streamable_http"}

# Official MCP specification (HTTP transports and the local-bind security rule).
# Streamable HTTP (current): replies may be a JSON object or a request-scoped SSE stream.
# HTTP+SSE is the earlier transport from protocol version 2024-11-05 (still documented).
MCP_SPEC_STREAMABLE = "https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http"
MCP_SPEC_HTTP_SSE = "https://modelcontextprotocol.io/specification/2024-11-05/basic/transports"
MCP_SPEC_TRANSPORTS_2025 = "https://modelcontextprotocol.io/specification/2025-11-25/basic/transports"
# FastMCP (a common implementation) documents FASTMCP_HOST / FASTMCP_TRANSPORT / --host / --transport:
# https://gofastmcp.com/docs/more/settings and https://gofastmcp.com/docs/cli/running
FASTMCP_DOC_SETTINGS = "https://gofastmcp.com/docs/more/settings"

# Open WebUI official docs: WEBUI_AUTH, type bool, default True. "If set to False, authentication
# will be disabled for your Open WebUI instance."
WEBUI_AUTH_DOC = "https://docs.openwebui.com/reference/env-configuration/#webui_auth"
WEBUI_AUTH_QUICKSTART = "https://docs.openwebui.com/getting-started/quick-start/#single-user-mode-no-login"
WEBUI_DEFAULT_PORT = 8080

# OpenClaw official docs (port default 18789, bind, auth). Shipped because these exist.
OPENCLAW_DOC_EXPOSURE = "https://docs.openclaw.ai/gateway/security/network-exposure"
OPENCLAW_DOC_AUTH = "https://docs.openclaw.ai/gateway/config-gateway"
OPENCLAW_DOC_CONFIG = "https://docs.openclaw.ai/help/faq/config-basics"
OPENCLAW_DEFAULT_PORT = 18789
OPENCLAW_EXPOSED_BINDS = {"auto", "lan", "tailnet", "custom", "0.0.0.0", "::", "*"}
OPENCLAW_LOOPBACK_BINDS = {"loopback", "localhost", "127.0.0.1", "::1"}


def iter_proc(root: str = "/") -> List[Dict[str, object]]:
    """Readable processes under root: pid, comm, argv, environ, where. Skips unreadable entries."""
    found: List[Dict[str, object]] = []
    r = Path(root)
    for d in sorted(r.glob("proc/[0-9]*")):
        try:
            comm = (d / "comm").read_text(errors="replace").strip()
        except OSError:
            continue
        environ: Dict[str, str] = {}
        try:
            for item in (d / "environ").read_bytes().split(b"\0"):
                if b"=" in item:
                    k, v = item.split(b"=", 1)
                    environ[k.decode("utf-8", "replace")] = v.decode("utf-8", "replace")
        except OSError:
            pass
        argv: List[str] = []
        try:
            argv = [x.decode("utf-8", "replace") for x in (d / "cmdline").read_bytes().split(b"\0") if x]
        except OSError:
            pass
        found.append({"pid": d.name, "comm": comm, "argv": argv, "environ": environ,
                      "where": f"environment of running process {d.name} ({comm})"})
    return found


def _flag(argv: List[str], names: Tuple[str, ...]) -> Optional[str]:
    for i, a in enumerate(argv):
        for n in names:
            if a == n and i + 1 < len(argv) and not argv[i + 1].startswith("-"):
                return argv[i + 1]
            if a.startswith(n + "="):
                return a.split("=", 1)[1]
    return None


def _env_trueish_auth_disabled(value: Optional[str]) -> bool:
    """Open WebUI: WEBUI_AUTH defaults to True; any set value other than 'true' (any case) disables auth."""
    if value is None:
        return False
    return value.strip().lower() != "true"


def _loads_jsonish(text: str) -> Optional[dict]:
    """JSON, with a best-effort strip of // comments, /* */ comments and trailing commas (JSON5-ish)."""
    import json as _json
    try:
        return _json.loads(text)
    except ValueError:
        pass
    s = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    s = re.sub(r"(^|[^:])//.*?$", r"\1", s, flags=re.M)
    s = re.sub(r",(\s*[}\]])", r"\1", s)
    try:
        return _json.loads(s)
    except ValueError:
        return None


def _redact(value: str) -> str:
    if not value:
        return value
    if len(value) <= 4:
        return "(redacted)"
    return value[:2] + "…" + "(redacted)"


def _exposed_listener_on(listeners, ports) -> List:
    ports = {int(p) for p in ports if p is not None}
    return [l for l in listeners if l.proto == "tcp" and l.port in ports and l.exposed]


def _where_listener(l) -> str:
    return "every network connection on this machine" if l.all_interfaces else f"address {l.address}"


# --------------------------------------------------------------------------------------
# MCP HTTP / SSE / Streamable HTTP bound beyond loopback
# --------------------------------------------------------------------------------------

MCP_WHY = (
    "The official MCP specification for Streamable HTTP (which may reply on a request-scoped SSE stream) "
    "says: when running locally, servers SHOULD bind only to localhost (127.0.0.1) rather than all network "
    f"interfaces (0.0.0.0), and SHOULD implement proper authentication for all connections ({MCP_SPEC_STREAMABLE}). "
    "The earlier HTTP+SSE transport is defined in the 2024-11-05 specification "
    f"({MCP_SPEC_HTTP_SSE}). Anyone who can reach an unauthenticated MCP HTTP/SSE port can call tools and "
    "read resources the server exposes."
)
MCP_FIX = (
    "Bind the MCP server to this machine only: set the host to 127.0.0.1 (for FastMCP, FASTMCP_HOST=127.0.0.1 "
    "or `fastmcp run --transport http --host 127.0.0.1`) and restart it. If other machines really need it, put "
    "it behind a reverse proxy that requires a login, or firewall the port to trusted addresses."
)


def _looks_like_mcp(comm: str, argv: List[str], env: Dict[str, str]) -> bool:
    blob = " ".join([comm, *argv, *env.keys()]).lower()
    if any(k in env for k in ("FASTMCP_TRANSPORT", "FASTMCP_HOST", "FASTMCP_PORT",
                              "FASTMCP_SSE_PATH", "FASTMCP_STREAMABLE_HTTP_PATH")):
        return True
    if "fastmcp" in blob or "modelcontextprotocol" in blob:
        return True
    if re.search(r"(^|[\\/])mcp([\\/.]|$)", comm.lower() or ""):
        return True
    if argv and re.search(r"(^|[\\/])mcp([\\/.]|$)", argv[0].lower()):
        return True
    return False


def _mcp_transport(env: Dict[str, str], argv: List[str]) -> str:
    t = env.get("FASTMCP_TRANSPORT") or _flag(argv, ("--transport", "-t")) or ""
    return t.strip().lower().replace("_", "-")


def mcp_settings(root: str = "/") -> List[Dict[str, str]]:
    """HTTP/SSE/Streamable-HTTP MCP servers we can identify from process env, argv, or fastmcp.json."""
    found: List[Dict[str, str]] = []
    r = Path(root)
    for proc in iter_proc(root):
        env = proc["environ"]  # type: ignore[assignment]
        argv = proc["argv"]  # type: ignore[assignment]
        comm = str(proc["comm"])
        if not _looks_like_mcp(comm, argv, env):
            continue
        transport = _mcp_transport(env, argv)
        host = env.get("FASTMCP_HOST") or _flag(argv, ("--host",)) or ""
        port_s = env.get("FASTMCP_PORT") or _flag(argv, ("--port", "-p")) or ""
        if transport not in HTTP_MCP_TRANSPORTS and not (host or port_s):
            # stdio (the default) or an unidentified transport: not an HTTP/SSE listener
            continue
        if transport and transport not in HTTP_MCP_TRANSPORTS and transport != "stdio":
            # unknown transport string: only continue if host/port clearly indicate HTTP
            if not (host or port_s):
                continue
        if transport == "stdio":
            continue
        if not transport:
            # Host/port without an explicit transport still imply an HTTP bind for FastMCP env
            transport = "http"
        port = int(port_s) if port_s.isdigit() else 8000
        if not host:
            host = "127.0.0.1"  # FastMCP default
        found.append({"host": host, "port": str(port), "transport": transport,
                      "where": str(proc["where"]), "kind": "process"})
    for rel in ("fastmcp.json", "etc/fastmcp.json"):
        path = r / rel
        try:
            data = _loads_jsonish(path.read_text(errors="replace"))
        except OSError:
            continue
        dep = (data or {}).get("deployment") or {}
        transport = str(dep.get("transport") or "").strip().lower().replace("_", "-")
        if transport not in HTTP_MCP_TRANSPORTS:
            continue
        host = str(dep.get("host") or "127.0.0.1")
        port = int(dep.get("port") or 8000)
        found.append({"host": host, "port": str(port), "transport": transport,
                      "where": "/" + rel, "kind": "config"})
    return found


def check_mcp(listeners, root: str = "/") -> List[Finding]:
    settings = mcp_settings(root)
    exposed_settings = [s for s in settings if host_is_exposed(s["host"])]
    ports = {int(s["port"]) for s in settings} if settings else set()
    # Also consider default FastMCP port when an HTTP transport setting exists
    findings: List[Finding] = []
    exposed_listeners = _exposed_listener_on(listeners, ports)
    # Only report a listener if we identified an MCP HTTP/SSE server
    if not settings:
        return []
    seen = set()
    for l in exposed_listeners:
        if l.port in seen:
            continue
        # If every setting for this port is loopback, the listener on an exposed address is still
        # a finding: the process is listening beyond what the documented default intends.
        related = [s for s in settings if int(s["port"]) == l.port] or settings
        if not any(host_is_exposed(s["host"]) or s["host"] in ("127.0.0.1", "localhost") for s in related):
            continue
        if not (exposed_settings or any(int(s["port"]) == l.port for s in settings)):
            continue
        seen.add(l.port)
        transports = ", ".join(sorted({s["transport"] for s in related}))
        src = "; ".join(f"{s['transport']} on {s['host']}:{s['port']} in {s['where']}" for s in related)
        findings.append(Finding(
            id=f"MCP-EXPOSED-{l.port}",
            title=f"MCP HTTP/SSE server on port {l.port} is reachable from the network",
            severity="ACTION NEEDED",
            what_we_found=(f"An MCP server using the {transports} transport is listening on port {l.port}/tcp on "
                           f"{_where_listener(l)}. Identified from: {src}."),
            why_it_matters=MCP_WHY, what_to_do=MCP_FIX, attack=["T1190", "T1133"],
            action={"type": "close_port", "port": l.port, "proto": "tcp"},
            details={"address": l.address, "port": l.port, "mcp_settings": settings,
                     "observed": f"listening socket {l.address}:{l.port}/tcp in /proc/net"},
            reference=MCP_SPEC_STREAMABLE, evidence_grade="config_observed",
            check_id="ai:mcp-http-sse-exposed"))
    if not findings and exposed_settings:
        s = exposed_settings[0]
        findings.append(Finding(
            id="MCP-HOST-OPEN",
            title="MCP HTTP/SSE server is configured to listen on the network",
            severity="WARNING",
            what_we_found=(f"An MCP {s['transport']} transport is configured to bind {s['host']} port {s['port']} "
                           f"in {s['where']}. Nothing is listening there right now."),
            why_it_matters=MCP_WHY + " It will be exposed the next time the server starts.",
            what_to_do=MCP_FIX, attack=["T1133"],
            details={"mcp_settings": settings, "observed": s["where"]},
            reference=MCP_SPEC_STREAMABLE, evidence_grade="config_observed",
            check_id="ai:mcp-http-sse-setting"))
    return findings


# --------------------------------------------------------------------------------------
# Open WebUI with authentication disabled (WEBUI_AUTH=False)
# --------------------------------------------------------------------------------------

WEBUI_WHY = (
    "Open WebUI's official environment-variable documentation says WEBUI_AUTH defaults to True, and "
    f"\"If set to False, authentication will be disabled for your Open WebUI instance\" ({WEBUI_AUTH_DOC}). "
    "Anyone who can reach the UI can use it as the configured users would, including any connected models."
)
WEBUI_FIX = (
    "Turn authentication on: set WEBUI_AUTH=True (the documented default) and restart Open WebUI. "
    f"Official docs note this can only be changed on a fresh install with no existing users ({WEBUI_AUTH_DOC}). "
    "If the UI must be shared, keep authentication enabled and put it behind a reverse proxy that requires a "
    "login, or bind it to this machine only (HOST=127.0.0.1) and firewall the port."
)


def _looks_like_webui(comm: str, argv: List[str], env: Dict[str, str]) -> bool:
    if any(k in env for k in ("WEBUI_AUTH", "WEBUI_SECRET_KEY", "WEBUI_NAME", "WEBUI_URL")):
        return True
    blob = " ".join([comm, *argv]).lower()
    return "open-webui" in blob or "open_webui" in blob


def webui_settings(root: str = "/") -> List[Dict[str, str]]:
    found: List[Dict[str, str]] = []
    for proc in iter_proc(root):
        env = proc["environ"]  # type: ignore[assignment]
        argv = proc["argv"]  # type: ignore[assignment]
        comm = str(proc["comm"])
        if not _looks_like_webui(comm, argv, env):
            continue
        auth = env.get("WEBUI_AUTH")
        host = env.get("HOST") or _flag(argv, ("--host",)) or "0.0.0.0"
        port_s = env.get("PORT") or _flag(argv, ("--port",)) or str(WEBUI_DEFAULT_PORT)
        port = int(port_s) if str(port_s).isdigit() else WEBUI_DEFAULT_PORT
        found.append({"auth": auth if auth is not None else "(unset, default True)",
                      "auth_disabled": "yes" if _env_trueish_auth_disabled(auth) else "no",
                      "host": host, "port": str(port), "where": str(proc["where"])})
    return found


def check_open_webui(listeners, root: str = "/") -> List[Finding]:
    settings = [s for s in webui_settings(root) if s["auth_disabled"] == "yes"]
    if not settings:
        return []
    ports = {int(s["port"]) for s in settings}
    exposed_listeners = _exposed_listener_on(listeners, ports)
    findings: List[Finding] = []
    seen = set()
    for l in exposed_listeners:
        if l.port in seen:
            continue
        seen.add(l.port)
        src = "; ".join(f"WEBUI_AUTH={s['auth']!r} in {s['where']}" for s in settings)
        findings.append(Finding(
            id=f"WEBUI-AUTH-DISABLED-{l.port}",
            title=f"Open WebUI on port {l.port} has authentication disabled",
            severity="ACTION NEEDED",
            what_we_found=(f"Open WebUI is listening on port {l.port}/tcp on {_where_listener(l)}, and "
                           f"authentication is disabled ({src})."),
            why_it_matters=WEBUI_WHY, what_to_do=WEBUI_FIX, attack=["T1190", "T1133"],
            action={"type": "close_port", "port": l.port, "proto": "tcp"},
            details={"address": l.address, "port": l.port, "webui_settings": settings,
                     "observed": f"WEBUI_AUTH and listening socket {l.address}:{l.port}/tcp"},
            reference=WEBUI_AUTH_DOC, evidence_grade="config_observed",
            check_id="ai:open-webui-auth-disabled"))
    if not findings:
        s = settings[0]
        exposed_cfg = host_is_exposed(s["host"])
        findings.append(Finding(
            id="WEBUI-AUTH-DISABLED",
            title="Open WebUI has authentication disabled",
            severity="ACTION NEEDED" if exposed_cfg else "WARNING",
            what_we_found=(f"WEBUI_AUTH is {s['auth']!r} in {s['where']}, which disables authentication "
                           f"(official default is True). "
                           + ("It is configured to bind "
                              f"{s['host']} port {s['port']}, but nothing is listening there right now."
                              if exposed_cfg else
                              f"It appears bound to {s['host']} port {s['port']} (not reachable from other machines).")),
            why_it_matters=WEBUI_WHY, what_to_do=WEBUI_FIX, attack=["T1133"],
            details={"webui_settings": settings, "observed": s["where"]},
            reference=WEBUI_AUTH_DOC, evidence_grade="config_observed",
            check_id="ai:open-webui-auth-disabled"))
    return findings


# --------------------------------------------------------------------------------------
# OpenClaw gateway (official docs for port 18789 and auth: shipped)
# --------------------------------------------------------------------------------------

OPENCLAW_WHY_EXPOSED = (
    "OpenClaw's official docs say the gateway multiplexes WebSocket and HTTP on one port "
    f"(default 18789) and: \"never expose the Gateway unauthenticated on 0.0.0.0\" ({OPENCLAW_DOC_EXPOSURE}). "
    "The Control UI and widget documents are served on that port."
)
OPENCLAW_WHY_AUTH = (
    "OpenClaw's official docs say authentication is required by default, and "
    '`gateway.auth.mode: "none"` is an explicit no-auth mode that "Use only for trusted local loopback setups" '
    f"({OPENCLAW_DOC_AUTH}). Anyone who can reach an unauthenticated gateway can use the Control UI."
)
OPENCLAW_FIX = (
    "Bind the gateway to this machine only (`gateway.bind: \"loopback\"`, the default on ordinary hosts) and "
    "keep authentication on (`gateway.auth.mode: \"token\"` or `\"password\"` with a secret, not `\"none\"`). "
    f"See {OPENCLAW_DOC_EXPOSURE}. If other machines need it, use the documented auth and a firewall allowlist; "
    "do not publish the port unauthenticated."
)


def _openclaw_paths(root: str, extra: List[str]) -> List[Path]:
    r = Path(root)
    paths = [r / "root/.openclaw/openclaw.json", r / "etc/openclaw/openclaw.json",
             r / "etc/openclaw.json"]
    for home in sorted((r / "home").glob("*/.openclaw/openclaw.json")):
        paths.append(home)
    for p in extra:
        if p:
            paths.append(r / p.lstrip("/") if p.startswith("/") else Path(p))
    # unique, existing later
    out, seen = [], set()
    for p in paths:
        try:
            key = str(p.resolve()) if p.exists() else str(p)
        except OSError:
            key = str(p)
        if key not in seen:
            seen.add(key)
            out.append(p)
    return out


def _looks_like_openclaw(comm: str, argv: List[str], env: Dict[str, str]) -> bool:
    if any(k.startswith("OPENCLAW_") for k in env):
        return True
    blob = " ".join([comm, *argv]).lower()
    return "openclaw" in blob


def _auth_from_cfg(cfg: dict, env: Dict[str, str]) -> Dict[str, str]:
    auth = (cfg.get("gateway") or {}).get("auth") or {}
    mode = str(auth.get("mode") or "").strip().lower()
    has_token = bool(auth.get("token") or env.get("OPENCLAW_GATEWAY_TOKEN"))
    has_password = bool(auth.get("password") or env.get("OPENCLAW_GATEWAY_PASSWORD"))
    if mode == "none":
        state = "none"
    elif mode in {"token", "password", "trusted-proxy"} or has_token or has_password:
        state = "configured"
    else:
        state = "unknown"
    return {"mode": mode or "(unset)", "state": state,
            "token_set": "yes" if has_token else "no",
            "password_set": "yes" if has_password else "no"}


def openclaw_settings(root: str = "/") -> List[Dict[str, str]]:
    found: List[Dict[str, str]] = []
    env_from_proc: Dict[str, str] = {}
    extra_paths: List[str] = []
    proc_hits = []
    for proc in iter_proc(root):
        env = proc["environ"]  # type: ignore[assignment]
        argv = proc["argv"]  # type: ignore[assignment]
        comm = str(proc["comm"])
        if not _looks_like_openclaw(comm, argv, env):
            continue
        env_from_proc.update(env)
        if env.get("OPENCLAW_CONFIG_PATH"):
            extra_paths.append(env["OPENCLAW_CONFIG_PATH"])
        port_s = env.get("OPENCLAW_GATEWAY_PORT") or _flag(argv, ("--port",)) or ""
        bind = _flag(argv, ("--bind",)) or ""
        proc_hits.append({"where": str(proc["where"]), "port": port_s, "bind": bind, "argv": " ".join(argv)})
    cfg_used = False
    for path in _openclaw_paths(root, extra_paths):
        try:
            data = _loads_jsonish(path.read_text(errors="replace"))
        except OSError:
            continue
        if not isinstance(data, dict):
            continue
        gw = data.get("gateway") or {}
        bind = str(gw.get("bind") or "")
        port = gw.get("port") or env_from_proc.get("OPENCLAW_GATEWAY_PORT") or OPENCLAW_DEFAULT_PORT
        auth = _auth_from_cfg(data, env_from_proc)
        try:
            where = "/" + str(path.relative_to(Path(root)))
        except ValueError:
            where = str(path)
        found.append({"bind": bind or "(unset, default loopback on ordinary hosts)",
                      "port": str(int(port) if str(port).isdigit() else OPENCLAW_DEFAULT_PORT),
                      "auth_mode": auth["mode"], "auth_state": auth["state"],
                      "token_set": auth["token_set"], "password_set": auth["password_set"],
                      "where": where, "kind": "config"})
        cfg_used = True
    if proc_hits and not cfg_used:
        h = proc_hits[0]
        port = h["port"] or env_from_proc.get("OPENCLAW_GATEWAY_PORT") or str(OPENCLAW_DEFAULT_PORT)
        bind = h["bind"]
        auth = _auth_from_cfg({"gateway": {"auth": {}}}, env_from_proc)
        found.append({"bind": bind or "(unset)",
                      "port": str(int(port) if str(port).isdigit() else OPENCLAW_DEFAULT_PORT),
                      "auth_mode": auth["mode"], "auth_state": auth["state"],
                      "token_set": auth["token_set"], "password_set": auth["password_set"],
                      "where": h["where"], "kind": "process"})
    elif proc_hits and found:
        # merge CLI/env port/bind overrides onto the first config (CLI --port wins per official precedence)
        h = proc_hits[0]
        if h["port"]:
            found[0]["port"] = h["port"]
        if h["bind"]:
            found[0]["bind"] = h["bind"]
        if env_from_proc.get("OPENCLAW_GATEWAY_PORT") and not h["port"]:
            found[0]["port"] = env_from_proc["OPENCLAW_GATEWAY_PORT"]
    return found


def _bind_is_exposed(bind: str) -> Optional[bool]:
    b = (bind or "").strip().lower().split()[0] if bind else ""
    b = b.strip("\"'")
    if b in OPENCLAW_EXPOSED_BINDS or host_is_exposed(b) is True:
        return True
    if b in OPENCLAW_LOOPBACK_BINDS or host_is_exposed(b) is False:
        return False
    if not b or b.startswith("(unset"):
        return None
    return host_is_exposed(b)


def check_openclaw(listeners, root: str = "/") -> List[Finding]:
    settings = openclaw_settings(root)
    if not settings:
        return []
    findings: List[Finding] = []
    ports = {int(s["port"]) for s in settings}
    exposed_listeners = _exposed_listener_on(listeners, ports)
    seen = set()
    for l in exposed_listeners:
        if l.port in seen:
            continue
        seen.add(l.port)
        related = [s for s in settings if int(s["port"]) == l.port] or settings
        auth_none = any(s["auth_state"] == "none" for s in related)
        auth_ok = any(s["auth_state"] == "configured" for s in related)
        sev = "ACTION NEEDED" if (auth_none or not auth_ok) else "WARNING"
        src = "; ".join(f"bind {s['bind']}, auth mode {s['auth_mode']} in {s['where']}" for s in related)
        why = OPENCLAW_WHY_EXPOSED + ((" " + OPENCLAW_WHY_AUTH) if auth_none or not auth_ok else "")
        findings.append(Finding(
            id=f"OPENCLAW-EXPOSED-{l.port}",
            title=f"OpenClaw gateway on port {l.port} is reachable from the network",
            severity=sev,
            what_we_found=(f"The OpenClaw gateway is listening on port {l.port}/tcp on {_where_listener(l)} "
                           f"({src})."
                           + (" Authentication is disabled (gateway.auth.mode is none)." if auth_none else
                              "" if auth_ok else " No gateway auth token or password was visible in the config.")),
            why_it_matters=why, what_to_do=OPENCLAW_FIX, attack=["T1190", "T1133"],
            action={"type": "close_port", "port": l.port, "proto": "tcp"},
            details={"address": l.address, "port": l.port,
                     "openclaw_settings": settings,
                     "observed": f"listening socket {l.address}:{l.port}/tcp in /proc/net"},
            reference=OPENCLAW_DOC_EXPOSURE, evidence_grade="config_observed",
            check_id="ai:openclaw-gateway-exposed"))
    # Auth-none with no exposed listener still deserves a finding
    if not any(f.id.startswith("OPENCLAW-EXPOSED-") and "Authentication is disabled" in f.what_we_found
               for f in findings):
        none_settings = [s for s in settings if s["auth_state"] == "none"]
        if none_settings and not any(f.check_id == "ai:openclaw-gateway-exposed" and f.severity == "ACTION NEEDED"
                                     for f in findings):
            s = none_settings[0]
            bind_exp = _bind_is_exposed(s["bind"])
            findings.append(Finding(
                id="OPENCLAW-AUTH-NONE",
                title="OpenClaw gateway authentication is disabled",
                severity="ACTION NEEDED" if bind_exp else "WARNING",
                what_we_found=(f"gateway.auth.mode is {s['auth_mode']!r} in {s['where']}, which disables "
                               f"authentication. Bind is {s['bind']} port {s['port']}."),
                why_it_matters=OPENCLAW_WHY_AUTH, what_to_do=OPENCLAW_FIX, attack=["T1133"],
                details={"openclaw_settings": settings, "observed": s["where"]},
                reference=OPENCLAW_DOC_AUTH, evidence_grade="config_observed",
                check_id="ai:openclaw-auth-none"))
    if not findings:
        # configured to bind beyond loopback, nothing listening yet
        open_cfg = [s for s in settings if _bind_is_exposed(s["bind"])]
        if open_cfg:
            s = open_cfg[0]
            auth_none = s["auth_state"] == "none"
            findings.append(Finding(
                id="OPENCLAW-BIND-OPEN",
                title="OpenClaw gateway is configured to listen on the network",
                severity="ACTION NEEDED" if auth_none or s["auth_state"] != "configured" else "WARNING",
                what_we_found=(f"gateway.bind is {s['bind']!r} in {s['where']}, port {s['port']}. "
                               "Nothing is listening there right now."),
                why_it_matters=OPENCLAW_WHY_EXPOSED, what_to_do=OPENCLAW_FIX, attack=["T1133"],
                details={"openclaw_settings": settings, "observed": s["where"]},
                reference=OPENCLAW_DOC_EXPOSURE, evidence_grade="config_observed",
                check_id="ai:openclaw-bind-setting"))
    return findings



def known_ai_ports(root: str = "/") -> set:
    """Ports belonging to identified AI-infra processes/config, so check_ports does not call them 'other'."""
    ports = set()
    for s in ollama_host_settings(root):
        _h, port = parse_ollama_host(s["value"])
        ports.add(port)
    ports.add(OLLAMA_DEFAULT_PORT)
    for s in mcp_settings(root) + webui_settings(root) + openclaw_settings(root):
        try:
            ports.add(int(s["port"]))
        except (KeyError, TypeError, ValueError):
            pass
    return ports


def check_ai_infra(listeners, root: str = "/") -> List[Finding]:
    """All AI-infrastructure checks (Ollama, MCP HTTP/SSE, Open WebUI, OpenClaw)."""
    return (check_ollama(listeners, root) + check_mcp(listeners, root)
            + check_open_webui(listeners, root) + check_openclaw(listeners, root))


# Rows for the generated README checks table (plus the hardcoded Ollama rows stay in sync).
CHECKS_TABLE = [
    {"check": "Ollama exposed",
     "matches": f"listener on {OLLAMA_DEFAULT_PORT}/tcp (or the OLLAMA_HOST port) on a non-loopback address",
     "evidence": "config_observed", "severity": "ACTION NEEDED", "most": "ACTION NEEDED",
     "source": OLLAMA_DOC_AUTH},
    {"check": "Ollama configured open",
     "matches": "OLLAMA_HOST in a systemd unit/drop-in or an `ollama` process environment binds a non-loopback address, nothing listening yet",
     "evidence": "config_observed", "severity": "WARNING", "most": "WARNING",
     "source": OLLAMA_DOC_DEFAULT},
    {"check": "MCP HTTP/SSE exposed",
     "matches": "MCP server on the HTTP, SSE, or Streamable HTTP transport bound beyond loopback (FastMCP env/CLI or fastmcp.json, plus a listening socket)",
     "evidence": "config_observed", "severity": "ACTION NEEDED", "most": "ACTION NEEDED",
     "source": MCP_SPEC_STREAMABLE},
    {"check": "MCP HTTP/SSE configured open",
     "matches": "same identification, host is non-loopback, nothing listening yet",
     "evidence": "config_observed", "severity": "WARNING", "most": "WARNING",
     "source": MCP_SPEC_STREAMABLE},
    {"check": "Open WebUI auth disabled",
     "matches": "WEBUI_AUTH set to a value other than True (documented: WEBUI_AUTH=False disables authentication)",
     "evidence": "config_observed", "severity": "ACTION NEEDED (WARNING if loopback-only and not listening)",
     "most": "ACTION NEEDED (WARNING if loopback-only and not listening)",
     "source": WEBUI_AUTH_DOC},
    {"check": "OpenClaw gateway exposed",
     "matches": "OpenClaw gateway (default port 18789) listening or bound beyond loopback; ACTION NEEDED if auth is off or missing, WARNING if auth is configured",
     "evidence": "config_observed", "severity": "ACTION NEEDED / WARNING",
     "most": "ACTION NEEDED / WARNING",
     "source": OPENCLAW_DOC_EXPOSURE},
    {"check": "OpenClaw auth disabled",
     "matches": 'gateway.auth.mode is "none" in openclaw.json (official path ~/.openclaw/openclaw.json)',
     "evidence": "config_observed", "severity": "ACTION NEEDED if also bound beyond loopback, else WARNING",
     "most": "ACTION NEEDED if also bound beyond loopback, else WARNING",
     "source": OPENCLAW_DOC_AUTH},
]
