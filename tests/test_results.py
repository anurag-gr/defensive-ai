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
