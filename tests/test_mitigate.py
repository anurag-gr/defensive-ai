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


def test_dry_run_includes_unified_diff_and_changes_nothing(tmp_path):
    dest = tmp_path / "etc/ssh/sshd_config.d"
    dest.mkdir(parents=True)
    original = b"# existing\nPermitRootLogin yes\n"
    (dest / "90-defensive-ai.conf").write_bytes(original)
    res = run_actions([{"type": "harden_ssh", "settings": ["PermitRootLogin no"]}],
                      apply=False, is_root=True, root=str(tmp_path), backend="ufw")
    assert res[0]["status"] == "planned"
    assert "@@" in (res[0].get("diff") or "")
    assert "PermitRootLogin no" in res[0]["diff"]
    assert (dest / "90-defensive-ai.conf").read_bytes() == original


def test_prefer_bind_loopback_for_redis(tmp_path):
    conf = tmp_path / "etc/redis/redis.conf"
    conf.parent.mkdir(parents=True)
    conf.write_text("bind 0.0.0.0\nport 6379\n")
    from defensive_ai.mitigate import actions_from_findings
    from defensive_ai.fixcycle import prefer_bind_loopback
    acts = actions_from_findings([
        {"id": "PORT-TCP-6379", "severity": "CRITICAL", "title": "Redis",
         "action": {"type": "close_port", "port": 6379, "proto": "tcp"}},
    ])
    acts = prefer_bind_loopback(acts, str(tmp_path))
    assert acts[0]["type"] == "bind_loopback" and acts[0]["service"] == "redis"
    assert acts[0]["finding_ids"] == ["PORT-TCP-6379"]
    res = run_actions(acts, apply=False, is_root=True, root=str(tmp_path), backend="ufw")
    assert res[0]["status"] == "planned"
    assert "bind 127.0.0.1" in (res[0].get("diff") or "")
    assert conf.read_text() == "bind 0.0.0.0\nport 6379\n"


def test_apply_ssh_backs_up_and_verify_clears(tmp_path):
    (tmp_path / "etc/ssh").mkdir(parents=True)
    (tmp_path / "etc/ssh/sshd_config").write_text("PermitRootLogin yes\nPasswordAuthentication yes\n")
    (tmp_path / "proc/net").mkdir(parents=True)
    report = {}
    res = run_actions(
        [{"type": "harden_ssh", "settings": ["PermitRootLogin no", "PasswordAuthentication no"],
          "finding_ids": ["SSHD-PERMITROOTLOGIN", "SSHD-PASSWORDAUTHENTICATION"]}],
        apply=True, is_root=True, root=str(tmp_path), backend="ufw", verify_report=report)
    assert res[0]["status"] == "staged"
    text = (tmp_path / "etc/ssh/sshd_config.d/90-defensive-ai.conf").read_text()
    assert "PermitRootLogin no" in text and "PasswordAuthentication no" in text
    assert report["ok"] is True and report["rolled_back"] is False
    assert "SSHD-PERMITROOTLOGIN" in report["checked"]
    assert res[0].get("backup")


def test_verify_fail_on_config_finding_rolls_back_byte_identical(tmp_path):
    """When verify says a file-backed finding is still present, rollback restores exact bytes."""
    conf = tmp_path / "etc/redis/redis.conf"
    conf.parent.mkdir(parents=True)
    original = b"bind 0.0.0.0\n# keep this comment exactly\nport 6379\n"
    conf.write_bytes(original)

    def always_present(root, ids):
        return [{"id": "REDIS-BIND-OPEN", "severity": "CRITICAL"}]

    report = {}
    res = run_actions(
        [{"type": "bind_loopback", "service": "redis", "path": "/etc/redis/redis.conf",
          "finding_ids": ["REDIS-BIND-OPEN"]}],
        apply=True, is_root=True, root=str(tmp_path), backend="ufw",
        verify_fn=always_present, verify_report=report)
    assert res[0]["status"] == "rolled-back"
    assert report["rolled_back"] is True and report["ok"] is False
    assert conf.read_bytes() == original
    # backup still has the original too
    from defensive_ai.fixcycle import latest_backup
    bdir = latest_backup(str(tmp_path))
    saved = (bdir / "00-etc__redis__redis.conf").read_bytes()
    assert saved == original


def test_rollback_removes_created_file(tmp_path):
    # no drop-in existed; apply creates it; failed verify must delete it
    (tmp_path / "etc/ssh").mkdir(parents=True)
    (tmp_path / "etc/ssh/sshd_config").write_text("PermitRootLogin yes\n")

    def always_present(root, ids):
        return [{"id": "SSHD-PERMITROOTLOGIN", "severity": "CRITICAL"}]

    dropin = tmp_path / "etc/ssh/sshd_config.d/90-defensive-ai.conf"
    report = {}
    run_actions(
        [{"type": "harden_ssh", "settings": ["PermitRootLogin no"],
          "finding_ids": ["SSHD-PERMITROOTLOGIN"]}],
        apply=True, is_root=True, root=str(tmp_path), backend="ufw",
        verify_fn=always_present, verify_report=report)
    assert report["rolled_back"] is True
    assert not dropin.exists()


def test_manual_rollback_restores_bytes(tmp_path):
    from defensive_ai.fixcycle import latest_backup, restore_backup
    conf = tmp_path / "etc/redis/redis.conf"
    conf.parent.mkdir(parents=True)
    original = b"bind 0.0.0.0\nrequirepass not-printed-in-this-test\n"
    conf.write_bytes(original)
    # successful apply (no finding ids, so verify is a no-op of must_clear)
    res = run_actions(
        [{"type": "bind_loopback", "service": "redis", "path": "/etc/redis/redis.conf"}],
        apply=True, is_root=True, root=str(tmp_path), backend="ufw")
    assert res[0]["status"] in ("staged", "applied")
    assert b"bind 127.0.0.1" in conf.read_bytes()
    info = restore_backup(latest_backup(str(tmp_path)), str(tmp_path))
    assert conf.read_bytes() == original
    assert any(r["action"] == "restored" and r["path"] == "/etc/redis/redis.conf" for r in info["restored"])


def test_ollama_dropin_diff(tmp_path):
    res = run_actions(
        [{"type": "bind_loopback", "service": "ollama", "finding_ids": ["OLLAMA-HOST-OPEN"]}],
        apply=False, is_root=True, root=str(tmp_path), backend="ufw")
    assert res[0]["status"] == "planned"
    assert "OLLAMA_HOST=127.0.0.1:11434" in (res[0].get("diff") or "")
    assert not (tmp_path / "etc/systemd/system/ollama.service.d/zz-defensive-ai.conf").exists()


def test_rewrite_redis_bind_leaves_comments():
    from defensive_ai.fixcycle import rewrite_redis_bind
    src = (
        "# bind 192.168.1.100 10.0.0.1\n"
        "# bind 127.0.0.1 ::1\n"
        "bind 0.0.0.0\n"
        "port 6379\n"
    )
    out = rewrite_redis_bind(src)
    assert "# bind 192.168.1.100 10.0.0.1\n" in out
    assert "# bind 127.0.0.1 ::1\n" in out
    assert "bind 127.0.0.1\n" in out
    assert "bind 0.0.0.0" not in out
    # only one uncommented bind
    assert [ln for ln in out.splitlines() if ln.startswith("bind ")] == ["bind 127.0.0.1"]
