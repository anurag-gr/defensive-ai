"""AI-infra checks (Ollama, MCP HTTP/SSE, Open WebUI, OpenClaw). Container before/after under examples/before-after/."""
import os
from pathlib import Path

import pytest

from defensive_ai import ai_infra, scanner

HDR = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"


def _tcp(root, *entries):
    (root / "proc/net").mkdir(parents=True, exist_ok=True)
    lines = [f"   {i}: {a}:{p:04X} 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1{i} 1\n"
             for i, (a, p) in enumerate(entries)]
    (root / "proc/net/tcp").write_text(HDR + "".join(lines))


@pytest.mark.parametrize("value,expected", [
    ("0.0.0.0", ("0.0.0.0", 11434)), ("0.0.0.0:11434", ("0.0.0.0", 11434)), (":11434", ("", 11434)),
    ("127.0.0.1:8080", ("127.0.0.1", 8080)), ("http://0.0.0.0", ("0.0.0.0", 80)), ("[::]:11434", ("::", 11434)),
    ('"0.0.0.0:11434"', ("0.0.0.0", 11434)), ("", ("127.0.0.1", 11434)), ("10.0.0.5", ("10.0.0.5", 11434)),
])
def test_parse_ollama_host(value, expected):
    assert ai_infra.parse_ollama_host(value) == expected


def test_exposure_judgement():
    assert ai_infra.host_is_exposed("") and ai_infra.host_is_exposed("0.0.0.0") and ai_infra.host_is_exposed("::")
    assert ai_infra.host_is_exposed("192.168.1.20")
    assert not ai_infra.host_is_exposed("127.0.0.1") and not ai_infra.host_is_exposed("localhost")
    assert ai_infra.host_is_exposed("my-box.lan") is None  # hostname: no offline evidence either way


def test_exposed_listener_triggers(tmp_path):
    _tcp(tmp_path, ("00000000", 11434))
    f = ai_infra.check_ollama(scanner.read_proc_listeners(str(tmp_path / "proc")), str(tmp_path))
    assert [x.id for x in f] == ["OLLAMA-EXPOSED-11434"]
    assert f[0].evidence_grade == "config_observed" and f[0].severity == "ACTION NEEDED"
    assert "does not require authentication" in f[0].why_it_matters
    assert f[0].reference == ai_infra.OLLAMA_DOC_AUTH


def test_loopback_listener_does_not_trigger(tmp_path):
    _tcp(tmp_path, ("0100007F", 11434))
    assert ai_infra.check_ollama(scanner.read_proc_listeners(str(tmp_path / "proc")), str(tmp_path)) == []


def test_systemd_dropin_without_listener_warns(tmp_path):
    _tcp(tmp_path)
    d = tmp_path / "etc/systemd/system/ollama.service.d"
    d.mkdir(parents=True)
    (d / "override.conf").write_text('[Service]\nEnvironment="OLLAMA_HOST=0.0.0.0:11434"\n')
    f = ai_infra.check_ollama([], str(tmp_path))
    assert [x.id for x in f] == ["OLLAMA-HOST-OPEN"] and f[0].severity == "WARNING"
    assert "/etc/systemd/system/ollama.service.d/override.conf" in f[0].what_we_found


def test_process_env_custom_port(tmp_path):
    _tcp(tmp_path, ("00000000", 8080))
    p = tmp_path / "proc/77"
    p.mkdir(parents=True)
    (p / "comm").write_text("ollama\n")
    (p / "environ").write_bytes(b"PATH=/bin\0OLLAMA_HOST=0.0.0.0:8080\0")
    f = ai_infra.check_ollama(scanner.read_proc_listeners(str(tmp_path / "proc")), str(tmp_path))
    assert [x.id for x in f] == ["OLLAMA-EXPOSED-8080"]
    assert "environment of running process 77" in f[0].what_we_found


def test_full_scan_reports_ollama_once(tmp_path):
    _tcp(tmp_path, ("00000000", 11434), ("00000000", 2375))
    r = scanner.scan(root=str(tmp_path), use_vulnhunter=False, grab_banners=False)
    ids = {f.id for f in r.findings}
    assert "OLLAMA-EXPOSED-11434" in ids and "PORT-TCP-2375" in ids
    assert "PORT-OTHER" not in ids  # 11434 is not double-reported as an unknown port
    docker = next(f for f in r.findings if f.id == "PORT-TCP-2375")
    assert docker.evidence_grade == "config_observed"
    assert docker.reference == "https://docs.docker.com/engine/daemon/remote-access/"


def _proc(root, pid, comm, environ=b"", cmdline=b""):
    p = root / f"proc/{pid}"
    p.mkdir(parents=True, exist_ok=True)
    (p / "comm").write_text(comm + "\n")
    (p / "environ").write_bytes(environ if isinstance(environ, bytes) else environ.encode())
    (p / "cmdline").write_bytes(cmdline if isinstance(cmdline, bytes) else cmdline)


def test_mcp_exposed_fastmcp_env_triggers(tmp_path):
    _tcp(tmp_path, ("00000000", 8000))
    _proc(tmp_path, 11, "python3",
          environ=b"FASTMCP_TRANSPORT=sse\0FASTMCP_HOST=0.0.0.0\0FASTMCP_PORT=8000\0",
          cmdline=b"fastmcp\0run\0server.py\0--transport\0sse\0")
    f = ai_infra.check_mcp(scanner.read_proc_listeners(str(tmp_path / "proc")), str(tmp_path))
    assert [x.id for x in f] == ["MCP-EXPOSED-8000"]
    assert f[0].evidence_grade == "config_observed" and f[0].severity == "ACTION NEEDED"
    assert f[0].reference == ai_infra.MCP_SPEC_STREAMABLE
    assert "127.0.0.1" in f[0].what_to_do
    assert ai_infra.MCP_SPEC_HTTP_SSE in f[0].why_it_matters


def test_mcp_loopback_does_not_trigger(tmp_path):
    _tcp(tmp_path, ("0100007F", 8000))
    _proc(tmp_path, 11, "python3",
          environ=b"FASTMCP_TRANSPORT=http\0FASTMCP_HOST=127.0.0.1\0FASTMCP_PORT=8000\0")
    assert ai_infra.check_mcp(scanner.read_proc_listeners(str(tmp_path / "proc")), str(tmp_path)) == []


def test_mcp_stdio_does_not_trigger_even_if_host_set(tmp_path):
    _tcp(tmp_path, ("00000000", 8000))
    _proc(tmp_path, 11, "python3",
          environ=b"FASTMCP_TRANSPORT=stdio\0FASTMCP_HOST=0.0.0.0\0")
    assert ai_infra.check_mcp(scanner.read_proc_listeners(str(tmp_path / "proc")), str(tmp_path)) == []


def test_mcp_config_without_listener_warns(tmp_path):
    _tcp(tmp_path)
    (tmp_path / "fastmcp.json").write_text(
        '{"deployment": {"transport": "streamable-http", "host": "0.0.0.0", "port": 9000}}\n')
    f = ai_infra.check_mcp([], str(tmp_path))
    assert [x.id for x in f] == ["MCP-HOST-OPEN"] and f[0].severity == "WARNING"
    assert "/fastmcp.json" in f[0].what_we_found


def test_open_webui_auth_disabled_exposed_triggers(tmp_path):
    _tcp(tmp_path, ("00000000", 8080))
    _proc(tmp_path, 22, "python3",
          environ=b"WEBUI_AUTH=False\0WEBUI_SECRET_KEY=not-a-secret\0PORT=8080\0",
          cmdline=b"open-webui\0serve\0")
    f = ai_infra.check_open_webui(scanner.read_proc_listeners(str(tmp_path / "proc")), str(tmp_path))
    assert [x.id for x in f] == ["WEBUI-AUTH-DISABLED-8080"]
    assert f[0].evidence_grade == "config_observed" and f[0].severity == "ACTION NEEDED"
    assert f[0].reference == ai_infra.WEBUI_AUTH_DOC
    assert "WEBUI_AUTH=True" in f[0].what_to_do
    assert "not-a-secret" not in f[0].what_we_found  # key is present in env but we must not print it


def test_open_webui_auth_enabled_does_not_trigger(tmp_path):
    _tcp(tmp_path, ("00000000", 8080))
    _proc(tmp_path, 22, "python3", environ=b"WEBUI_AUTH=True\0PORT=8080\0")
    assert ai_infra.check_open_webui(scanner.read_proc_listeners(str(tmp_path / "proc")), str(tmp_path)) == []


def test_open_webui_auth_disabled_loopback_warns(tmp_path):
    _tcp(tmp_path, ("0100007F", 8080))
    _proc(tmp_path, 22, "python3", environ=b"WEBUI_AUTH=false\0HOST=127.0.0.1\0PORT=8080\0")
    f = ai_infra.check_open_webui(scanner.read_proc_listeners(str(tmp_path / "proc")), str(tmp_path))
    assert [x.id for x in f] == ["WEBUI-AUTH-DISABLED"] and f[0].severity == "WARNING"


def test_openclaw_auth_none_exposed_triggers(tmp_path):
    _tcp(tmp_path, ("00000000", 18789))
    cfg = tmp_path / "root/.openclaw/openclaw.json"
    cfg.parent.mkdir(parents=True)
    cfg.write_text('{"gateway": {"bind": "lan", "port": 18789, "auth": {"mode": "none"}}}\n')
    _proc(tmp_path, 33, "openclaw", cmdline=b"openclaw\0gateway\0--bind\0lan\0")
    f = ai_infra.check_openclaw(scanner.read_proc_listeners(str(tmp_path / "proc")), str(tmp_path))
    ids = [x.id for x in f]
    assert "OPENCLAW-EXPOSED-18789" in ids
    exp = next(x for x in f if x.id == "OPENCLAW-EXPOSED-18789")
    assert exp.severity == "ACTION NEEDED" and exp.evidence_grade == "config_observed"
    assert exp.reference == ai_infra.OPENCLAW_DOC_EXPOSURE
    assert "none" in exp.what_we_found.lower() or "disabled" in exp.what_we_found.lower()
    assert "loopback" in exp.what_to_do


def test_openclaw_loopback_with_token_does_not_trigger(tmp_path):
    _tcp(tmp_path, ("0100007F", 18789))
    cfg = tmp_path / "root/.openclaw/openclaw.json"
    cfg.parent.mkdir(parents=True)
    cfg.write_text('{"gateway": {"bind": "loopback", "port": 18789, "auth": {"mode": "token", "token": "super-secret-token-value"}}}\n')
    f = ai_infra.check_openclaw(scanner.read_proc_listeners(str(tmp_path / "proc")), str(tmp_path))
    assert f == []
    # even when we do report, secrets must never appear; exercised on the exposed+token case below


def test_openclaw_exposed_with_token_warns_and_redacts(tmp_path):
    _tcp(tmp_path, ("00000000", 18789))
    cfg = tmp_path / "root/.openclaw/openclaw.json"
    cfg.parent.mkdir(parents=True)
    cfg.write_text('{"gateway": {"bind": "lan", "port": 18789, "auth": {"mode": "token", "token": "super-secret-token-value"}}}\n')
    f = ai_infra.check_openclaw(scanner.read_proc_listeners(str(tmp_path / "proc")), str(tmp_path))
    assert [x.id for x in f] == ["OPENCLAW-EXPOSED-18789"] and f[0].severity == "WARNING"
    dumped = f[0].what_we_found + f[0].why_it_matters + f[0].what_to_do + str(f[0].details)
    assert "super-secret-token-value" not in dumped


def test_openclaw_auth_none_loopback_warns(tmp_path):
    _tcp(tmp_path, ("0100007F", 18789))
    cfg = tmp_path / "root/.openclaw/openclaw.json"
    cfg.parent.mkdir(parents=True)
    cfg.write_text('{"gateway": {"bind": "loopback", "auth": {"mode": "none"}}}\n')
    f = ai_infra.check_openclaw([], str(tmp_path))
    assert [x.id for x in f] == ["OPENCLAW-AUTH-NONE"] and f[0].severity == "WARNING"
    assert f[0].reference == ai_infra.OPENCLAW_DOC_AUTH


def test_full_scan_reports_new_ai_checks_once(tmp_path):
    _tcp(tmp_path, ("00000000", 8000), ("00000000", 8080), ("00000000", 18789), ("00000000", 2375))
    _proc(tmp_path, 11, "python3",
          environ=b"FASTMCP_TRANSPORT=sse\0FASTMCP_HOST=0.0.0.0\0FASTMCP_PORT=8000\0")
    _proc(tmp_path, 22, "python3", environ=b"WEBUI_AUTH=False\0PORT=8080\0")
    cfg = tmp_path / "root/.openclaw/openclaw.json"
    cfg.parent.mkdir(parents=True)
    cfg.write_text('{"gateway": {"bind": "lan", "port": 18789, "auth": {"mode": "none"}}}\n')
    r = scanner.scan(root=str(tmp_path), use_vulnhunter=False, grab_banners=False)
    ids = {f.id for f in r.findings}
    assert "MCP-EXPOSED-8000" in ids and "WEBUI-AUTH-DISABLED-8080" in ids
    assert "OPENCLAW-EXPOSED-18789" in ids and "PORT-TCP-2375" in ids
    assert "PORT-OTHER" not in ids


def test_identified_webui_with_auth_is_not_other_port(tmp_path):
    _tcp(tmp_path, ("00000000", 8080))
    _proc(tmp_path, 22, "python3", environ=b"WEBUI_AUTH=True\0PORT=8080\0")
    r = scanner.scan(root=str(tmp_path), use_vulnhunter=False, grab_banners=False)
    ids = {f.id for f in r.findings}
    assert "WEBUI-AUTH-DISABLED-8080" not in ids and "PORT-OTHER" not in ids


def test_readme_ai_checks_cite_official_docs():
    readme = (Path(__file__).resolve().parents[1] / "README.md").read_text()
    for url in (ai_infra.MCP_SPEC_STREAMABLE, ai_infra.MCP_SPEC_HTTP_SSE,
                ai_infra.WEBUI_AUTH_DOC, ai_infra.OPENCLAW_DOC_EXPOSURE, ai_infra.OPENCLAW_DOC_AUTH):
        assert url in readme, url
