import socket

import pytest

from defensive_ai.agent import DefensiveAgent, simulated_signals
from defensive_ai.common import AirGapViolation, airgap_guard
from defensive_ai.playbooks import PlaybookError, condition_true, execute, load_playbooks, validate

EXPECTED = {"local-vuln-triage", "multi-vector-defense", "port-and-service-lockdown",
            "credential-and-brute-force", "airgap-health-check"}


def test_all_playbooks_load():
    pbs = load_playbooks()
    assert EXPECTED <= set(pbs)
    for pb in pbs.values():
        assert pb["goal"] and pb["steps"]


def test_unknown_tool_rejected():
    with pytest.raises(PlaybookError):
        validate({"id": "x", "name": "x", "goal": "x", "triggers": {}, "steps": [{"tool": "launch_missiles"}]})


def test_conditions():
    ctx = {"findings": [1, 2], "scan": None, "n": 3}
    assert condition_true(ctx, "findings")
    assert condition_true(ctx, "not scan")
    assert condition_true(ctx, "findings >= 2")
    assert not condition_true(ctx, "n > 5")
    assert condition_true(ctx, None)


def test_custom_playbook_dir(tmp_path, monkeypatch):
    (tmp_path / "mine.yaml").write_text(
        "id: mine\nname: Mine\ngoal: test\ntriggers: {jobs: [custom]}\nsteps:\n"
        "  - {tool: lookup_attack_pattern, args: {ids: [T1486]}}\n")
    monkeypatch.setenv("DEFENSIVE_AI_PLAYBOOKS", str(tmp_path))
    ctx = DefensiveAgent().run("custom")
    assert ctx["playbooks_run"] == ["mine"] and "T1486" in ctx["techniques"]


def test_simulate_single_agent_switches_playbooks():
    ctx = DefensiveAgent().run("simulate", signals=simulated_signals())
    assert ctx["playbooks_run"] == ["multi-vector-defense", "credential-and-brute-force"]
    assert ctx["incidents"][0]["severity"] == "CRITICAL"
    assert len(ctx["incidents"]) == 2  # no duplicate incidents across playbooks
    assert all(m["status"] in ("planned", "manual") for m in ctx["mitigations"])
    keys = [str(sorted(m["action"].items())) for m in ctx["mitigations"]]
    assert len(keys) == len(set(keys))


def test_scan_job_on_fake_root(fake_root):
    ctx = DefensiveAgent(scan_options={"root": str(fake_root), "grab_banners": False, "use_vulnhunter": False}).scan()
    assert ctx["playbooks_run"][0] == "local-vuln-triage"
    assert "port-and-service-lockdown" in ctx["playbooks_run"]
    assert any(m["action"]["type"] == "close_port" and m["action"]["port"] == 23 for m in ctx["mitigations"])
    assert "# defensive-ai report" in ctx["report_markdown"]


def test_status_job_airgap_ok():
    ctx = DefensiveAgent().status()
    assert ctx["airgap"]["overall"] == "OK"


def test_airgap_guard_blocks_internet_but_allows_loopback():
    with airgap_guard(True):
        with pytest.raises(AirGapViolation):
            socket.create_connection(("192.0.2.1", 443), timeout=0.2)
        with pytest.raises(AirGapViolation):
            socket.getaddrinfo("example.com", 443)
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        s.listen(1)
        c = socket.create_connection(s.getsockname(), timeout=1)
        c.close()
        s.close()
