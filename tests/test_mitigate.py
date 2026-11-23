import os

from defensive_ai.agent import simulated_signals
from defensive_ai.correlate import correlate
from defensive_ai.mitigate import actions_from_findings, actions_from_incidents, commands_for, run_actions


class OK:
    returncode = 0


def test_incident_actions():
    acts = actions_from_incidents(correlate(simulated_signals()))
    types = {(a["type"], a.get("ip") or a.get("user") or a.get("host")) for a in acts}
    assert ("block_ip", "198.51.100.23") in types
    assert ("block_outbound", "203.0.113.50") in types
    assert ("lock_account", "backup") in types
    assert ("isolate_host", "192.168.50.10") in types


def test_allowlist_is_respected(monkeypatch):
    monkeypatch.setenv("DEFENSIVE_AI_ALLOWLIST", "198.51.100.23")
    acts = actions_from_incidents(correlate(simulated_signals()))
    assert not any(a.get("ip") == "198.51.100.23" for a in acts)


def test_dry_run_changes_nothing():
    calls = []
    res = run_actions([{"type": "block_ip", "ip": "198.51.100.1"}], apply=False, backend="nft",
                      runner=lambda *a, **k: calls.append(a) or OK())
    assert res[0]["status"] == "planned" and calls == []
    assert res[0]["commands"] == ["nft add rule inet filter input ip saddr 198.51.100.1 drop"]


def test_apply_needs_admin():
    res = run_actions([{"type": "close_port", "port": 23, "proto": "tcp"}], apply=True, backend="ufw", is_root=False)
    assert res[0]["status"] == "needs-admin"


def test_apply_as_root_runs_commands():
    calls = []
    res = run_actions([{"type": "block_ip", "ip": "198.51.100.1"}, {"type": "lock_account", "user": "x"}],
                      apply=True, backend="ufw", is_root=True, runner=lambda c, **k: calls.append(c) or OK())
    assert [r["status"] for r in res] == ["applied", "manual"]
    assert calls == [["ufw", "insert", "1", "deny", "from", "198.51.100.1"]]


def test_harden_ssh_is_staged_not_reloaded(tmp_path):
    res = run_actions([{"type": "harden_ssh", "settings": ["PermitRootLogin no"]}], apply=True, is_root=True,
                      root=str(tmp_path), backend="ufw")
    assert res[0]["status"] == "staged"
    assert "PermitRootLogin no" in (tmp_path / "etc/ssh/sshd_config.d/90-defensive-ai.conf").read_text()


def test_fix_permissions_applies(fake_root):
    res = run_actions([{"type": "fix_permissions", "path": "/etc/shadow", "mode": "640"}], apply=True, is_root=True,
                      root=str(fake_root), backend="ufw")
    assert res[0]["status"] == "applied"
    assert oct(os.stat(fake_root / "etc/shadow").st_mode & 0o777) == "0o640"


def test_findings_merge_ssh_settings():
    f = [{"severity": "CRITICAL", "title": "a", "action": {"type": "harden_ssh", "setting": "PermitRootLogin no"}},
         {"severity": "WARNING", "title": "b", "action": {"type": "harden_ssh", "setting": "X11Forwarding no"}},
         {"severity": "OK", "title": "c", "action": {"type": "close_port", "port": 22}}]
    acts = actions_from_findings(f)
    assert len(acts) == 1 and acts[0]["settings"] == ["PermitRootLogin no", "X11Forwarding no"]


def test_every_backend_has_commands():
    for b in ("ufw", "nft", "iptables"):
        for a in ({"type": "block_ip", "ip": "1.2.3.4"}, {"type": "block_outbound", "ip": "1.2.3.4"},
                  {"type": "close_port", "port": 23}, {"type": "enable_firewall"}):
            assert commands_for(a, b)
