import json

from defensive_ai.cli import main


def test_status(capsys):
    assert main(["--no-color", "status"]) == 0
    out = capsys.readouterr().out
    assert "Can this box run with no internet?" in out and "Internet guard" in out


def test_playbooks_list_and_show(capsys):
    assert main(["playbooks"]) == 0
    assert "multi-vector-defense" in capsys.readouterr().out
    assert main(["playbooks", "--show", "credential-and-brute-force"]) == 0
    assert "T1110" in capsys.readouterr().out
    assert main(["playbooks", "--show", "nope"]) == 2


def test_scan_fake_root_writes_reports(fake_root, tmp_path, capsys):
    md, js, sa = tmp_path / "r.md", tmp_path / "r.json", tmp_path / "r.sarif"
    rc = main(["--no-color", "scan", "--root", str(fake_root), "--no-banners", "--no-vulnhunter",
               "--report", str(md), "--json", str(js), "--sarif", str(sa)])
    out = capsys.readouterr().out
    assert rc == 0
    for phrase in ("What we found", "Why it matters", "What we're doing to protect you", "CRITICAL", "Telnet"):
        assert phrase in out
    data = json.loads(js.read_text())
    assert data["overall"] == "CRITICAL" and data["findings"]
    assert json.loads(sa.read_text())["version"] == "2.1.0"
    assert "Telnet" in md.read_text()


def test_scan_fail_on(fake_root):
    assert main(["scan", "--root", str(fake_root), "--no-banners", "--no-vulnhunter", "--fail-on", "CRITICAL"]) == 1


def test_scan_with_vulnhunter_results(fake_root, vh_results, capsys):
    main(["--no-color", "scan", "--root", str(fake_root), "--no-banners", "--vulnhunter-results", str(vh_results)])
    out = capsys.readouterr().out
    assert "vulnhunter+local" in out and "SQL injection" in out


def test_simulate(capsys):
    assert main(["--no-color", "simulate"]) == 0
    out = capsys.readouterr().out
    assert "multi-vector attack" in out and "INC-001" in out and "198.51.100.23" in out
    assert "READY (run again with --apply" in out


def test_defend_with_signals_and_auth_log(tmp_path, capsys):
    sig = tmp_path / "s.json"
    sig.write_text(json.dumps([{"type": "beacon_outbound", "src": "192.168.1.9", "target": "203.0.113.9",
                                "time": "2026-11-23T18:00:00Z"}]))
    log = tmp_path / "auth.log"
    log.write_text("\n".join(f"Nov 23 18:00:{i:02d} b sshd[1]: Failed password for root from 198.51.100.8 port 22 ssh2"
                             for i in range(10)))
    assert main(["--no-color", "defend", "--signals", str(sig), "--auth-log", str(log)]) == 0
    out = capsys.readouterr().out
    assert "198.51.100.8" in out and "203.0.113.9" in out


def test_defend_needs_input(capsys):
    assert main(["defend"]) == 2
