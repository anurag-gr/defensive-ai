"""Ollama exposure check (config_observed). Container before/after: examples/before-after/ollama-exposed/."""
import os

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
