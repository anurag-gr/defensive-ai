"""Week 1: every finding carries an evidence grade; banner_only never exceeds WARNING; outputs show it."""
import json
from pathlib import Path

import pytest

from defensive_ai import scanner
from defensive_ai.cli import main
from defensive_ai.common import EVIDENCE_GRADES, Finding
from defensive_ai.scanner import VulnHunterConnector
from defensive_ai.toolbox import to_sarif

SCHEMA = json.loads((Path(__file__).resolve().parents[1] / "schemas/findings-v2.json").read_text())
PHRASE = "possible \u2014 version match only; your distro may have patched it"


def _banner(port, text, **kw):
    return scanner.check_banners([scanner.Listener("tcp", "127.0.0.1", port)], {port: text}.get,
                                 containers_fn=lambda: {}, **kw)


def test_every_local_finding_is_graded(fake_root):
    r = scanner.scan(root=str(fake_root), use_vulnhunter=False, grab_banners=False)
    assert r.findings
    for f in r.findings:
        assert f.evidence_grade in EVIDENCE_GRADES, f.id
        assert f.check_id


def test_config_findings_are_config_observed(fake_root):
    r = scanner.scan(root=str(fake_root), use_vulnhunter=False, grab_banners=False)
    by = {f.id: f for f in r.findings}
    for i in ("PORT-TCP-2375", "SSHD-PERMITROOTLOGIN", "FIREWALL-OFF", "PERM-/etc/shadow"):
        assert by[i].evidence_grade == "config_observed", i


def test_openssh_9_7_is_banner_only_and_capped_at_warning():
    f = {x.id: x for x in _banner(2222, "SSH-2.0-OpenSSH_9.7")}["CVE-2024-6387-2222"]
    assert f.evidence_grade == "banner_only"
    assert f.severity == "WARNING"                       # rule says CRITICAL; banner_only caps it
    assert f.details["rule_severity"] == "CRITICAL"
    assert PHRASE in f.why_it_matters.lower()
    assert f.cve == "CVE-2024-6387" and f.package_name is None and f.installed_version is None


def test_openssh_7_7_is_cve_2018_15473_warning_not_regresshion():
    got = {x.id: x for x in _banner(2223, "SSH-2.0-OpenSSH_7.7")}
    # 7.7 is also inside the NVD ranges of CVE-2023-48795 (< 9.6) and CVE-2021-41617 (6.2 to < 8.8)
    assert set(got) == {"CVE-2018-15473-2223", "CVE-2023-48795-2223", "CVE-2021-41617-2223"}
    assert "CVE-2024-6387-2223" not in got
    assert got["CVE-2018-15473-2223"].severity == "WARNING"
    assert got["CVE-2018-15473-2223"].evidence_grade == "banner_only"


@pytest.mark.parametrize("banner", ["SSH-2.0-OpenSSH_9.8", "SSH-2.0-OpenSSH_9.8p1", "SSH-2.0-OpenSSH_4.4",
                                    "SSH-2.0-OpenSSH_4.4p1"])
def test_regresshion_boundaries_not_flagged(banner):
    assert not any(x.id.startswith("CVE-2024-6387") for x in _banner(22, banner))


def test_cap_has_no_exceptions():
    f = Finding(id="X", title="t", severity="CRITICAL", what_we_found="w", why_it_matters="y", what_to_do="d",
                evidence_grade="banner_only", details={"second_signal": True})
    assert f.severity == "WARNING"


def test_grade_validation():
    with pytest.raises(ValueError):
        Finding(id="X", title="t", severity="OK", what_we_found="w", why_it_matters="y", what_to_do="d",
                evidence_grade="guess")
    with pytest.raises(ValueError):  # verified_package must come with a package version read locally
        Finding(id="X", title="t", severity="CRITICAL", what_we_found="w", why_it_matters="y", what_to_do="d",
                evidence_grade="verified_package")


def test_component_version_is_banner_only():
    class P:
        stdout, stderr = "Sudo version 1.8.31\n", ""
    f = scanner.check_components(runner=lambda *a, **k: P(), which=lambda c: c == "sudo")[0]
    assert f.evidence_grade == "banner_only" and f.severity == "WARNING"


def test_vulnhunter_findings_are_code_pattern_capped(fake_root, vh_results):
    r = scanner.scan(root=str(fake_root), grab_banners=False, connector=VulnHunterConnector(results_dir=str(vh_results)))
    vh = [f for f in r.findings if f.source == "vulnhunter"]
    assert vh and all(f.evidence_grade == "code_pattern" for f in vh)
    assert all(f.severity in ("OK", "WARNING") for f in vh)
    assert all("not verified at runtime" in f.why_it_matters for f in vh)


def test_code_pattern_cap_has_no_exceptions():
    f = Finding(id="V1", title="t", severity="CRITICAL", what_we_found="w", why_it_matters="y", what_to_do="d",
                evidence_grade="code_pattern")
    assert f.severity == "WARNING" and f.details["rule_severity"] == "CRITICAL"


def test_simulated_incidents_are_event_observed(tmp_path, capsys):
    out = tmp_path / "s.json"
    main(["--no-color", "simulate", "--json", str(out)])
    data = json.loads(out.read_text())
    assert data["incidents"] and all(i["evidence_grade"] == "event_observed" for i in data["incidents"])
    assert "Evidence:         event_observed" in capsys.readouterr().out
    jsonschema = pytest.importorskip("jsonschema")
    jsonschema.validate(data, SCHEMA)


def test_rules_hash_and_snapshot_hash_are_separate(fake_root):
    from defensive_ai.common import ruleset_sha256
    r = scanner.scan(root=str(fake_root), use_vulnhunter=False, grab_banners=False)
    for f in r.findings:
        assert f.data_snapshot_sha256 is None  # no distro snapshot used by these checks
    assert any(f.rules_sha256 == ruleset_sha256() for f in r.findings)


def test_text_json_sarif_show_grade(fake_root, tmp_path, capsys):
    out_json, out_sarif = tmp_path / "r.json", tmp_path / "r.sarif"
    main(["--no-color", "scan", "--root", str(fake_root), "--no-banners", "--no-vulnhunter",
          "--json", str(out_json), "--sarif", str(out_sarif)])
    text = capsys.readouterr().out
    assert "Evidence:         config_observed" in text
    data = json.loads(out_json.read_text())
    assert data["schema"] == "findings-v2"
    assert all(f["evidence_grade"] in EVIDENCE_GRADES for f in data["findings"])
    sarif = json.loads(out_sarif.read_text())
    assert all(r["properties"]["evidence_grade"] in EVIDENCE_GRADES for r in sarif["runs"][0]["results"])


def test_json_output_matches_findings_v2_schema(fake_root, tmp_path):
    jsonschema = pytest.importorskip("jsonschema")
    out = tmp_path / "r.json"
    main(["--no-color", "scan", "--root", str(fake_root), "--no-banners", "--no-vulnhunter", "--json", str(out)])
    jsonschema.validate(json.loads(out.read_text()), SCHEMA)


def test_schema_rejects_banner_only_above_warning():
    jsonschema = pytest.importorskip("jsonschema")
    f = _banner(2222, "SSH-2.0-OpenSSH_9.7")[0].to_dict()
    f["scan_time"] = None
    jsonschema.validate({"schema": "findings-v2", "findings": [f]}, SCHEMA)
    f["severity"] = "CRITICAL"
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate({"schema": "findings-v2", "findings": [f]}, SCHEMA)
