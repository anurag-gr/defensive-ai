"""Offline CISA KEV and FIRST EPSS: enrichment, licensing, update-data, no network during scan."""
import hashlib
import json
import socket
import urllib.request
from pathlib import Path

import pytest

from defensive_ai import kev_epss, scanner
from defensive_ai.cli import main
from defensive_ai.common import DATA_DIR, Finding, is_local_address
from defensive_ai.distro_data import update_lock

ROOT = Path(__file__).resolve().parents[1]
MINI_KEV = {
    "title": "test", "catalogVersion": "test.1", "dateReleased": "2026-01-02T00:00:00Z", "count": 2,
    "vulnerabilities": [
        {"cveID": "CVE-2024-6387", "dateAdded": "2024-07-01", "vendorProject": "OpenSSH",
         "product": "OpenSSH", "vulnerabilityName": "regreSSHion", "knownRansomwareCampaignUse": "Unknown",
         "shortDescription": "dropped from the extract", "notes": "no"},
        {"cveID": "CVE-2021-3156", "dateAdded": "2022-04-06", "vendorProject": "Sudo",
         "product": "Sudo", "vulnerabilityName": "sudo heap overflow", "knownRansomwareCampaignUse": "Unknown"},
    ],
}
MINI_EPSS = (
    b"#model_version:v2026.06.15,score_date:2026-11-27T12:00:25Z\n"
    b"cve,epss,percentile\n"
    b"CVE-2024-6387,0.60503,0.99363\n"
    b"CVE-1999-0001,0.04753,0.92661\n"
)


def test_epss_is_not_in_the_repository():
    assert not (DATA_DIR / "epss.json").exists()
    assert not list(ROOT.rglob("epss_scores*.csv*"))
    lock = json.loads((DATA_DIR / "LOCK.json").read_text())
    assert lock["snapshots"]["epss"]["in_git"] is False
    assert "not clearly covered by a license" in lock["snapshots"]["epss"]["license"]
    assert lock["snapshots"]["epss"]["sources"][0]["sha256"]
    assert lock["snapshots"]["kev"]["in_git"] is True
    assert "public-domain" in lock["snapshots"]["kev"]["license"] or "public domain" in lock["snapshots"]["kev"]["license"]


def test_bundled_kev_is_public_domain_extract_with_full_file_hash():
    snap = kev_epss.load_kev(dirs=[DATA_DIR])
    assert snap and snap["format"] == kev_epss.KEV_FORMAT
    assert snap["count_in_catalog"] >= 1 and "CVE-2021-3156" in snap["dates_added"]
    assert len(snap["dates_added"]) == snap["count_in_catalog"]
    # in_catalog is the official file, not a guess: a rules CVE may or may not be listed
    assert kev_epss.lookup_kev("CVE-2021-3156", snap)["in_catalog"] is True
    lock = json.loads((DATA_DIR / "LOCK.json").read_text())
    assert lock["snapshots"]["kev"]["sources"][0]["sha256"]
    assert lock["snapshots"]["kev"]["snapshot_sha256"] == hashlib.sha256((DATA_DIR / "kev.json").read_bytes()).hexdigest()
    assert lock["snapshots"]["kev"]["downloaded_at"]
    # extract must not contain long official text fields we dropped
    blob = (DATA_DIR / "kev.json").read_text()
    assert "shortDescription" not in blob and "forensicTriage" not in blob


def test_build_kev_and_epss_from_official_shaped_inputs():
    raw = json.dumps(MINI_KEV).encode()
    snap = kev_epss.build_kev_snapshot(raw, cves=["CVE-2024-6387", "CVE-2021-3156", "CVE-2023-48795"],
                                       now="2026-01-02T00:00:00-05:00")
    assert snap["sources"][0]["sha256"] == hashlib.sha256(raw).hexdigest()
    assert snap["sources"][0]["bytes"] == len(raw)
    assert set(snap["dates_added"]) == {"CVE-2024-6387", "CVE-2021-3156"}
    assert "shortDescription" not in json.dumps(snap)
    assert snap["vulnerabilities"]["CVE-2024-6387"]["vulnerabilityName"] == "regreSSHion"
    info = kev_epss.lookup_kev("CVE-2024-6387", {**snap, "_sha256": "ab" * 32})
    assert info["in_catalog"] is True and info["date_added"] == "2024-07-01"
    assert kev_epss.lookup_kev("CVE-2023-48795", {**snap, "_sha256": "ab" * 32})["in_catalog"] is False
    assert kev_epss.lookup_kev(None, snap) is None

    es = kev_epss.build_epss_snapshot(MINI_EPSS, cves=["CVE-2024-6387"], now="2026-01-02T00:00:00-05:00")
    assert es["model_version"] == "v2026.06.15" and es["score_date"].startswith("2026-11-27")
    assert es["scores"]["CVE-2024-6387"]["epss"] == 0.60503
    assert "CVE-1999-0001" not in es["scores"]  # filtered
    assert es["sources"][0]["sha256"] == hashlib.sha256(MINI_EPSS).hexdigest()
    row = kev_epss.lookup_epss("CVE-2024-6387", {**es, "_sha256": "cd" * 32})
    assert row["in_snapshot"] is True and row["score"] == 0.60503
    missing = kev_epss.lookup_epss("CVE-2023-48795", {**es, "_sha256": "cd" * 32})
    assert missing["in_snapshot"] is False and missing["score"] is None


def test_update_data_kev_and_epss_without_network(tmp_path, monkeypatch):
    def fake_fetch(url):
        if "known_exploited" in url:
            return json.dumps(MINI_KEV).encode()
        if "epss" in url:
            return MINI_EPSS
        raise AssertionError(f"unexpected fetch {url}")
    monkeypatch.setattr(kev_epss, "_fetch", fake_fetch)
    kev_dir = tmp_path / "data"
    result = kev_epss.update_kev(kev_dir, fetch=fake_fetch, now="2026-01-02T00:00:00-05:00",
                                 cves=["CVE-2024-6387"])
    lock = tmp_path / "LOCK.json"
    update_lock(kev_epss.lock_entry("kev", result["snap"], result["path"], True), lock)
    entry = json.loads(lock.read_text())["snapshots"]["kev"]
    assert entry["in_git"] is True and entry["sources"][0]["sha256"] == hashlib.sha256(json.dumps(MINI_KEV).encode()).hexdigest()

    # EPSS --out pointed at a repo-like data dir is redirected by the CLI; the library writes where it is told
    feeds = tmp_path / "feeds"
    result = kev_epss.update_epss(feeds, fetch=fake_fetch, now="2026-01-02T00:00:00-05:00",
                                  cves=["CVE-2024-6387"])
    update_lock(kev_epss.lock_entry("epss", result["snap"], result["path"], False), lock)
    assert json.loads(lock.read_text())["snapshots"]["epss"]["in_git"] is False
    assert (feeds / "epss.json").is_file()
    # CLI refuses to write EPSS into the packaged data dir
    monkeypatch.setattr(kev_epss, "user_feeds_dir", lambda: feeds / "user")
    monkeypatch.setattr(kev_epss, "_fetch", fake_fetch)
    rc = main(["update-data", "--set", "epss", "--out", str(DATA_DIR), "--lock", str(tmp_path / "LOCK2.json")])
    assert rc == 0
    assert not (DATA_DIR / "epss.json").exists()
    assert (feeds / "user" / "epss.json").is_file()


def test_enrich_findings_uses_snapshots_and_null_when_absent(tmp_path, monkeypatch):
    snap = kev_epss.build_kev_snapshot(json.dumps(MINI_KEV).encode(), cves=["CVE-2024-6387"], now="2026-01-01T00:00:00-05:00")
    kev_epss.write_snapshot(snap, tmp_path, "kev.json")
    es = kev_epss.build_epss_snapshot(MINI_EPSS, cves=["CVE-2024-6387"], now="2026-01-01T00:00:00-05:00")
    kev_epss.write_snapshot(es, tmp_path, "epss.json")
    kev_s = kev_epss.load_kev(dirs=[tmp_path])
    epss_s = kev_epss.load_epss(dirs=[tmp_path])
    monkeypatch.setattr(kev_epss, "load_kev", lambda dirs=None: kev_s)
    monkeypatch.setattr(kev_epss, "load_epss", lambda dirs=None: epss_s)
    with_cve = Finding(id="CVE-2024-6387-22", title="t", severity="WARNING", what_we_found="x",
                       why_it_matters="y", what_to_do="z", evidence_grade="banner_only", cve="CVE-2024-6387")
    no_cve = Finding(id="FIREWALL-OFF", title="t", severity="ACTION NEEDED", what_we_found="x",
                     why_it_matters="y", what_to_do="z", evidence_grade="config_observed")
    kev_epss.enrich_findings([with_cve, no_cve])
    assert with_cve.kev["in_catalog"] is True and with_cve.epss["score"] == 0.60503
    assert no_cve.kev is None and no_cve.epss is None
    # no EPSS snapshot -> epss stays null, no fetch
    monkeypatch.setattr(kev_epss, "load_epss", lambda dirs=None: None)
    other = Finding(id="CVE-2024-6387-22", title="t", severity="WARNING", what_we_found="x",
                    why_it_matters="y", what_to_do="z", evidence_grade="banner_only", cve="CVE-2024-6387")
    kev_epss.enrich_findings([other])
    assert other.epss is None and other.kev["in_catalog"] is True


def test_scan_makes_no_network_calls(tmp_path, monkeypatch):
    calls = []

    def boom(*a, **k):
        calls.append(("urlopen", a))
        raise AssertionError("scan must not use the network")

    monkeypatch.setattr(urllib.request, "urlopen", boom)
    monkeypatch.setattr(kev_epss, "_fetch", boom)

    orig = socket.socket.connect

    def connect(self, address, *a, **k):
        host = address[0] if isinstance(address, tuple) else address
        if not is_local_address(str(host)):
            calls.append(("connect", address))
            raise AssertionError(f"scan connected to {address}")
        return orig(self, address)

    monkeypatch.setattr(socket.socket, "connect", connect)
    _tcp = tmp_path / "proc/net"
    _tcp.mkdir(parents=True)
    (_tcp / "tcp").write_text(
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
    )
    scanner.scan(root=str(tmp_path), use_vulnhunter=False, grab_banners=False)
    assert calls == []
    # also the CLI path
    out = tmp_path / "r.json"
    assert main(["--no-color", "scan", "--root", str(tmp_path), "--no-vulnhunter", "--no-banners",
                 "--json", str(out)]) in (0, 1, 2)
    assert calls == []
    data = json.loads(out.read_text())
    assert data["schema"] == "findings-v2"
    for f in data["findings"]:
        # CVE findings have kev from the bundled snapshot; epss may be null if no user snapshot in this env
        if f.get("cve"):
            assert "kev" in f and "epss" in f


def test_json_schema_accepts_kev_and_epss_fields(tmp_path):
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads((ROOT / "schemas/findings-v2.json").read_text())
    f = Finding(id="CVE-2021-3156-x", title="t", severity="WARNING", what_we_found="x",
                why_it_matters="y", what_to_do="z", evidence_grade="banner_only", cve="CVE-2021-3156")
    kev_epss.enrich_findings([f])
    doc = {"schema": "findings-v2", "findings": [dict(f.to_dict(), scan_time="2026-01-01T00:00:00-05:00")]}
    jsonschema.validate(doc, schema)
    assert doc["findings"][0]["kev"]["in_catalog"] is True
