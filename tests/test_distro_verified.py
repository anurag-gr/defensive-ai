"""Week 2: offline distro snapshots (distro_data) and verified_package findings (verified + scanner)."""
import hashlib
import json
from pathlib import Path

import pytest

from defensive_ai import distro_data, scanner, verified
from defensive_ai.cli import main
from defensive_ai.common import ruleset_sha256

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = json.loads((ROOT / "schemas/findings-v2.json").read_text())

OVAL = b"""<?xml version="1.0"?>
<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"
                  xmlns:linux="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux">
 <definitions>
  <definition class="vulnerability" id="oval:1">
   <metadata><reference source="CVE" ref_id="CVE-2024-6387"/><advisory><cve priority="high">CVE-2024-6387</cve></advisory></metadata>
   <criteria>
    <criterion test_ref="tst:1" comment="openssh source package in jammy, has been fixed (note: '1:8.9p1-3ubuntu0.10')."/>
    <criterion test_ref="tst:2" comment="openssh source package in focal, was not affected."/>
   </criteria>
  </definition>
  <definition class="vulnerability" id="oval:2">
   <metadata><reference source="CVE" ref_id="CVE-2099-0001"/></metadata>
   <criteria><criterion test_ref="tst:3" comment="openssh source package in jammy, may need fixing."/>
             <criterion test_ref="tst:4" comment="curl source package in jammy, may need fixing."/></criteria>
  </definition>
 </definitions>
 <tests>
  <linux:dpkginfo_test id="tst:1"><linux:state state_ref="ste:1"/></linux:dpkginfo_test>
 </tests>
 <states>
  <linux:dpkginfo_state id="ste:1"><linux:evr datatype="debian_evr_string" operation="less than">1:8.9p1-3ubuntu0.10</linux:evr></linux:dpkginfo_state>
 </states>
</oval_definitions>"""


def test_parse_ubuntu_oval_statuses():
    got = distro_data.parse_ubuntu_oval(OVAL, "jammy", ["openssh"])
    assert set(got) == {"openssh"}  # curl filtered out
    assert got["openssh"]["CVE-2024-6387"]["status"] == "fixed"
    assert got["openssh"]["CVE-2024-6387"]["fixed_version"] == "1:8.9p1-3ubuntu0.10"
    assert got["openssh"]["CVE-2024-6387"]["url"] == "https://ubuntu.com/security/CVE-2024-6387"
    assert got["openssh"]["CVE-2099-0001"]["status"] == "open"
    focal = distro_data.parse_ubuntu_oval(OVAL, "focal", ["openssh"])
    assert focal["openssh"]["CVE-2024-6387"]["status"] == "not_affected"


def test_parse_debian_tracker_statuses():
    data = {"openssh": {
        "CVE-2024-6387": {"releases": {"bookworm": {"status": "resolved", "fixed_version": "1:9.2p1-2+deb12u3", "urgency": "high"},
                                       "bullseye": {"status": "resolved", "fixed_version": "0"},
                                       "buster": {"status": "resolved", "fixed_version": "0"}}},
        "CVE-2099-0002": {"releases": {"bookworm": {"status": "open"}, "trixie": {"status": "undetermined"}}},
        "TEMP-0000000-ABCDEF": {"releases": {"bookworm": {"status": "open"}}}},
        "curl": {"CVE-2099-0003": {"releases": {"bookworm": {"status": "open"}}}}}
    got = distro_data.parse_debian_tracker(data, ["bullseye", "bookworm", "trixie"], ["openssh"])
    assert set(got) == {"openssh"}
    o = got["openssh"]
    assert o["bookworm"]["CVE-2024-6387"] == {"status": "fixed", "fixed_version": "1:9.2p1-2+deb12u3", "priority": "high",
                                              "url": "https://security-tracker.debian.org/tracker/CVE-2024-6387"}
    assert o["bullseye"]["CVE-2024-6387"]["status"] == "not_affected"
    assert "buster" not in o  # release not requested
    assert o["bookworm"]["CVE-2099-0002"]["status"] == "open"
    assert "CVE-2099-0002" not in o.get("trixie", {})  # undetermined -> no verdict
    assert all(c.startswith("CVE-") for rel in o.values() for c in rel)


def _snap(distro="ubuntu", release="jammy", cve="CVE-2024-6387", **entry):
    return {distro: {"packages": {"openssh": {release: {cve: {"url": f"https://example/{cve}", **entry}}}},
                     "_sha256": "ab" * 32, "_path": f"/x/{distro}.json", "downloaded_at": "2026-11-27T14:03:58-05:00"}}


def _inst(version, distro="ubuntu", codename="jammy"):
    return {"packages": {"openssh-server": {"version": version, "source": "openssh"}},
            "os_release": {"ID": distro, "VERSION_CODENAME": codename}, "how": "docker exec c dpkg-query -W"}


def test_verdict_fixed_compares_with_debian_rules():
    s = _snap(status="fixed", fixed_version="1:8.9p1-3ubuntu0.10")
    v = verified.verdict("CVE-2024-6387", "openssh-server", _inst("1:8.9p1-3ubuntu0.1"), s)
    assert v["vulnerable"] is True and v["fixed_version"] == "1:8.9p1-3ubuntu0.10"
    assert v["snapshot_sha256"] == "ab" * 32 and v["source_url"] == "https://example/CVE-2024-6387"
    # 0.10 > 0.9 numerically (a plain string compare would get this wrong)
    assert verified.verdict("CVE-2024-6387", "openssh-server", _inst("1:8.9p1-3ubuntu0.9"), s)["vulnerable"] is True
    assert verified.verdict("CVE-2024-6387", "openssh-server", _inst("1:8.9p1-3ubuntu0.10"), s)["vulnerable"] is False
    assert verified.verdict("CVE-2024-6387", "openssh-server", _inst("1:8.9p1-3ubuntu0.13"), s)["vulnerable"] is False


def test_verdict_open_not_affected_and_no_verdict():
    assert verified.verdict("CVE-2024-6387", "openssh-server", _inst("1:1-1"), _snap(status="open"))["vulnerable"] is True
    assert verified.verdict("CVE-2024-6387", "openssh-server", _inst("1:1-1"), _snap(status="not_affected"))["vulnerable"] is False
    s = _snap(status="fixed", fixed_version="1:8.9p1-3ubuntu0.10")
    assert verified.verdict("CVE-2018-15473", "openssh-server", _inst("1:8.9p1-3"), s) is None  # CVE absent: no proof
    assert verified.verdict("CVE-2024-6387", "openssh-server", _inst("1:8.9p1-3", codename="noble"), s) is None
    assert verified.verdict("CVE-2024-6387", "openssh-server", _inst("1:8.9p1-3", distro="debian"), s) is None
    assert verified.verdict("CVE-2024-6387", "openssh-client", _inst("1:8.9p1-3"), s) is None


def test_parse_dpkg_query_and_os_release():
    pk = verified.parse_dpkg_query("openssh-server\t1:8.9p1-3ubuntu0.1\topenssh\nfoo\t1.0\t\n\n")
    assert pk == {"openssh-server": {"version": "1:8.9p1-3ubuntu0.1", "source": "openssh"},
                  "foo": {"version": "1.0", "source": "foo"}}
    assert verified.parse_os_release('ID=ubuntu\nVERSION_CODENAME=jammy\n# x=y\nNAME="Ubuntu"\n') == {
        "ID": "ubuntu", "VERSION_CODENAME": "jammy", "NAME": "Ubuntu"}


class _P:
    def __init__(self, out):
        self.stdout, self.stderr, self.returncode = out, "", 0


def test_container_packages_reads_with_docker_exec(monkeypatch):
    monkeypatch.setenv("DOCKER_HOST", "tcp://127.0.0.1:2375")
    calls = []

    def run(cmd, **kw):
        calls.append(cmd)
        return _P("openssh-server\t1:8.9p1-3ubuntu0.1\topenssh\n" if "dpkg-query" in cmd else "ID=ubuntu\nVERSION_CODENAME=jammy\n")
    got = verified.container_packages("c1", ["openssh-server"], runner=run, which=lambda _: "/usr/bin/docker")
    assert got["packages"]["openssh-server"]["version"] == "1:8.9p1-3ubuntu0.1"
    assert got["how"] == "docker exec c1 dpkg-query -W"
    assert calls[0][:4] == ["docker", "exec", "c1", "dpkg-query"] and calls[1][-1] == "/etc/os-release"


def test_container_packages_refuses_remote_daemon(monkeypatch):
    monkeypatch.setenv("DOCKER_HOST", "tcp://203.0.113.5:2375")
    assert verified.container_packages("c1", ["openssh-server"], runner=lambda *a, **k: 1 / 0,
                                       which=lambda _: "/usr/bin/docker") is None
    assert verified.container_packages("c1", ["openssh-server"], which=lambda _: None) is None


def _scan_container(installed, snapshots):
    return scanner.check_banners([scanner.Listener("tcp", "127.0.0.1", 2222)], {2222: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3"}.get,
                                 containers_fn=lambda: {2222: {"container": "dai-demo", "image": "x"}},
                                 container_pkgs_fn=lambda c, p: installed, snapshots_fn=lambda: snapshots)


def test_vulnerable_container_is_verified_critical():
    s = _snap(status="fixed", fixed_version="1:8.9p1-3ubuntu0.10")
    got = {f.id: f for f in _scan_container(_inst("1:8.9p1-3"), s)}
    f = got["CVE-2024-6387-2222"]
    assert f.evidence_grade == "verified_package" and f.severity == "CRITICAL"
    assert (f.package_name, f.installed_version, f.fixed_version) == ("openssh-server", "1:8.9p1-3", "1:8.9p1-3ubuntu0.10")
    assert f.data_snapshot_sha256 == "ab" * 32 and f.rules_sha256 == ruleset_sha256()
    assert f.reference == "https://example/CVE-2024-6387"
    # CVEs the snapshot has no entry for stay banner_only and capped
    assert "CVE-2021-41617-2222" not in got  # 8.9p1 is outside 6.2..<8.8
    for other in ("CVE-2023-48795-2222",):
        assert got[other].evidence_grade == "banner_only" and got[other].severity in ("OK", "WARNING")
    data = {"schema": "findings-v2", "findings": [dict(x.to_dict(), scan_time="2026-11-27T14:10:00-05:00") for x in got.values()], "incidents": []}
    jsonschema = pytest.importorskip("jsonschema")
    jsonschema.validate(json.loads(json.dumps(data, default=str)), SCHEMA)


def test_patched_container_is_ok_not_a_false_positive():
    s = _snap(status="fixed", fixed_version="1:8.9p1-3ubuntu0.10")
    f = {f.id: f for f in _scan_container(_inst("1:8.9p1-3ubuntu0.13"), s)}["CVE-2024-6387-2222"]
    assert f.evidence_grade == "verified_package" and f.severity == "OK"
    assert "not affected" in f.title and f.installed_version == "1:8.9p1-3ubuntu0.13"


def test_unreadable_container_falls_back_to_banner_only():
    f = {f.id: f for f in _scan_container(None, {})}["CVE-2024-6387-2222"]
    assert f.evidence_grade == "banner_only" and f.severity == "WARNING" and f.data_snapshot_sha256 is None


def test_bundled_ubuntu_snapshot_and_lock_agree():
    p = distro_data.BUNDLED_DIR / "ubuntu-oval.json"
    snap = json.loads(p.read_text())
    assert snap["format"] == distro_data.FORMAT and "CC BY-SA 4.0" in snap["license"]
    jammy = snap["packages"]["openssh"]["jammy"]["CVE-2024-6387"]
    assert jammy["status"] == "fixed" and jammy["fixed_version"] == "1:8.9p1-3ubuntu0.10"
    lock = json.loads(distro_data.LOCK_PATH.read_text())["snapshots"]
    assert lock["ubuntu"]["snapshot_sha256"] == hashlib.sha256(p.read_bytes()).hexdigest()
    assert lock["ubuntu"]["downloaded_at"] == snap["downloaded_at"] and lock["ubuntu"]["in_git"] is True
    assert lock["debian"]["in_git"] is False and len(lock["debian"]["snapshot_sha256"]) == 64
    assert not (distro_data.BUNDLED_DIR / "debian-tracker.json").exists()  # not redistributed


def test_update_data_writes_snapshot_and_lock_without_network_in_tests(tmp_path, monkeypatch, capsys):
    snap = {"format": distro_data.FORMAT, "distro": "debian", "downloaded_at": "2026-01-01T00:00:00-05:00",
            "license": distro_data.DEBIAN_LICENSE, "packages_filter": ["openssh"],
            "sources": [{"url": distro_data.DEBIAN_JSON_URL, "sha256": "cd" * 32, "bytes": 1}],
            "packages": {"openssh": {"bookworm": {"CVE-2024-6387": {"status": "fixed", "fixed_version": "1:9.2p1-2+deb12u3"}}}}}
    monkeypatch.setattr(distro_data, "build_snapshot", lambda d, packages=None: snap)
    lock = tmp_path / "LOCK.json"
    assert main(["update-data", "--distro", "debian", "--out", str(tmp_path), "--lock", str(lock)]) == 0
    written = tmp_path / "debian-tracker.json"
    entry = json.loads(lock.read_text())["snapshots"]["debian"]
    assert entry["snapshot_sha256"] == hashlib.sha256(written.read_bytes()).hexdigest()
    assert entry["sources"][0]["sha256"] == "cd" * 32 and entry["in_git"] is False
    loaded = distro_data.load_snapshot("debian", dirs=[tmp_path])
    assert loaded["_sha256"] == entry["snapshot_sha256"]


def test_version_only_flag_skips_package_check(monkeypatch):
    calls = []
    ls = [scanner.Listener("tcp", "127.0.0.1", 2222)]
    got = scanner.check_banners(ls, {2222: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3"}.get,
                                containers_fn=lambda: {2222: {"container": "dai-demo", "image": "x"}},
                                container_pkgs_fn=lambda c, p: calls.append(c), verify=False)
    assert calls == [] and {f.evidence_grade for f in got} == {"banner_only"}
    seen = {}
    monkeypatch.setattr(scanner, "check_banners", lambda *a, **k: seen.update(k) or [])
    monkeypatch.setattr(scanner, "read_proc_listeners", lambda _: ls)
    scanner.scan(root="/", use_vulnhunter=False, containers_fn=lambda: {}, verify_packages=False)
    assert seen["verify"] is False


def test_cli_accepts_version_only(tmp_path, fake_root):
    out = tmp_path / "r.json"
    assert main(["--no-color", "scan", "--root", str(fake_root), "--no-vulnhunter", "--version-only",
                 "--json", str(out)]) in (0, 1, 2)
    assert json.loads(out.read_text())["schema"] == "findings-v2"
