"""README numbers must come from results/*.json, and results/*.json from the raw files (Rule 3)."""
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(script, *args, cwd=ROOT):
    return subprocess.run([sys.executable, str(cwd / "scripts" / script), *args], cwd=cwd,
                          capture_output=True, text=True)


def test_results_json_match_raw_files():
    assert run("build_results.py", "--check").returncode == 0


def test_readme_blocks_match_results():
    assert run("render_readme.py", "--check").returncode == 0


def test_check_fails_when_readme_number_is_edited(tmp_path):
    for name in ("scripts", "results", "src"):
        shutil.copytree(ROOT / name, tmp_path / name)
    timing = json.loads((ROOT / "results/timing.json").read_text())
    readme = (ROOT / "README.md").read_text()
    needle = f"**{timing['peak_rss_mib']} MiB**"
    assert needle in readme
    (tmp_path / "README.md").write_text(readme.replace(needle, "**1.0 MiB**"))
    assert run("render_readme.py", "--check", cwd=tmp_path).returncode == 1


def test_rules_table_covers_every_rule():
    db = json.loads((ROOT / "src/defensive_ai/data/local_vulns.json").read_text())
    readme = (ROOT / "README.md").read_text()
    for r in db["banner_rules"] + db["component_rules"]:
        assert f"| {r['id']} |" in readme
    for r in db["port_rules"]:
        assert f"| port {r['proto']}/{r['port']} " in readme
    assert "can never be reported above **WARNING**" in readme


def test_wilson_interval_matches_known_values():
    sys.path.insert(0, str(ROOT / "scripts"))
    import build_results as br
    w = br.wilson(10, 40)
    assert (w["lo"], w["hi"]) == (0.1419, 0.4019)
    w = br.wilson(0, 10)
    assert (w["lo"], w["hi"]) == (0.0, 0.2775)
    assert br.wilson(0, 0)["p"] is None


def test_corpus_counts_and_h5_rule():
    c = json.loads((ROOT / "results/corpus.json").read_text())
    gt = json.loads((ROOT / "corpus/ground_truth.json").read_text())
    s_all, s_tr = c["label_sets"]["all_labels"], c["label_sets"]["tracker_only"]
    assert s_all["n"] == len(gt["labels"]) == len(c["pairs"])
    assert s_tr["n"] == sum(l["label_source"] == "tracker" for l in gt["labels"])
    both = s_all["H5"]["holds"] and s_tr["H5"]["holds"]
    assert c["H5"]["verdict"] == ("supported" if both else "inconclusive")
    for s in (s_all, s_tr):
        a, b = s["A_version_only"], s["B_distro_aware"]
        assert s["H5"]["holds"] == (b["FP"]["hi"] < a["FP"]["lo"] and b["FN"]["k"] <= a["FN"]["k"])
