#!/usr/bin/env python3
"""Build results/*.json from the raw measurement files in results/raw/. No number is typed by hand.

  python3 scripts/build_results.py          # (re)write results/timing.json, machine.json, comparison.json
  python3 scripts/build_results.py --check  # exit 1 if a results file differs from what the raw files give

Raw files:
  results/raw/timing/      `/usr/bin/time -v defensive-ai --no-color scan` x3 with the current demo target running
                           (target.txt: image, installed package, greeting)
  results/raw/timing-alpine-target/  the same, earlier, with the comparison's Alpine target (comparison row)
  results/raw/machine_specs.txt
  results/raw/comparison/  the benchmark in COMPARISON.md (same target, earlier the same day)
"""
from __future__ import annotations

import gzip
import json
import re
import statistics
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "results" / "raw"
OUT = ROOT / "results"


def time_v(path: Path) -> dict:
    t = path.read_text()
    wall = re.search(r"Elapsed \(wall clock\) time \(h:mm:ss or m:ss\): (?:(\d+):)?(\d+):([\d.]+)", t)
    h, m, s = (int(wall.group(1) or 0), int(wall.group(2)), float(wall.group(3)))
    rss = int(re.search(r"Maximum resident set size \(kbytes\): (\d+)", t).group(1))
    cmd = re.search(r'Command being timed: "(.*)"', t).group(1)
    status = int(re.search(r"Exit status: (\d+)", t).group(1))
    return {"file": str(path.relative_to(ROOT)), "command": cmd, "wall_s": round(h * 3600 + m * 60 + s, 2),
            "max_rss_kb": rss, "exit_status": status}


def summarize(runs: list) -> dict:
    walls = [r["wall_s"] for r in runs]
    rss = max(r["max_rss_kb"] for r in runs)
    return {"n_runs": len(runs), "wall_s_min": min(walls), "wall_s_median": round(statistics.median(walls), 2),
            "wall_s_max": max(walls), "peak_rss_kb": rss, "peak_rss_mib": round(rss / 1024, 1)}


def _timing_dir(d: Path, what: str) -> dict:
    runs = [time_v(p) for p in sorted(d.glob("time_run*.txt"))]
    scan = json.loads((d / "scan_run1.json").read_text())
    target = [f for f in scan["findings"] if (f.get("details") or {}).get("port") == 2222]
    return {"what": what, "measured_at": (d / "measured_at.txt").read_text().strip(),
            "listening_tcp_sockets": int((d / "listening_tcp_sockets.txt").read_text().strip()),
            "runs": runs, **summarize(runs),
            "target_findings": [{"id": f["id"], "severity": f["severity"], "evidence_grade": f["evidence_grade"],
                                 "rule_severity": (f.get("details") or {}).get("rule_severity"),
                                 "installed_version": f.get("installed_version"), "fixed_version": f.get("fixed_version"),
                                 "data_snapshot_sha256": f.get("data_snapshot_sha256")} for f in target],
            "raw_dir": str(d.relative_to(ROOT))}


def build_timing() -> dict:
    d = RAW / "timing"
    tgt = dict(l.split(": ", 1) for l in (d / "target.txt").read_text().splitlines() if ": " in l)
    return {**_timing_dir(d, f"defensive-ai --no-color scan of the whole machine, demo target {tgt['image']} "
                             f"({tgt['installed']}) on 127.0.0.1:2222, run as user {tgt['user']}"),
            "target": tgt}


def build_machine() -> dict:
    t = (RAW / "machine_specs.txt").read_text()
    g = lambda rx: re.search(rx, t, re.M).group(1).strip()
    mem = int(re.search(r"^Mem:\s+(\d+)", t, re.M).group(1))
    return {"cpu_model": g(r"^Model name:\s+(.*)$"), "cpus": int(g(r"^CPU\(s\):\s+(\d+)")),
            "hypervisor": g(r"^Hypervisor vendor:\s+(.*)$"), "mem_total_bytes": mem,
            "mem_total_gib": round(mem / 2**30, 1), "kernel": g(r"^\$ uname -srm\n(.*)$"),
            "os": g(r'^PRETTY_NAME="(.*)"'), "python": g(r"^(Python [\d.]+)"),
            "raw_file": str((RAW / "machine_specs.txt").relative_to(ROOT))}


def build_comparison() -> dict:
    c = RAW / "comparison"
    rows = []

    def timed(tool):
        runs = [time_v(p) for p in sorted(c.glob(f"{tool}_time_run*.txt"))]
        return runs, summarize(runs)

    nm = (c / "nmap_run1.txt").read_text()
    vul = [l for l in nm.splitlines() if re.match(r"^\|_?\s+\t", l)]
    cves = {re.search(r"(CVE-\d{4}-\d+)", l).group(1) for l in vul if re.search(r"\tCVE-\d{4}-\d+\t", l)}
    runs, s = timed("nmap")
    rows.append({"tool": "nmap 7.95 + vulners", "inspects": "live service", "internet": "yes (sends the CPE to vulners.com)",
                 **s, "vulners_entries": len(vul), "unique_cves": len(cves),
                 "exploit_entries": sum("*EXPLOIT*" in l for l in vul), "found_cve_2024_6387": "CVE-2024-6387" in cves,
                 "runs": runs, "raw": "nmap_run1.txt"})

    nu = [l for l in (c / "nuclei_run1.txt").read_text().splitlines() if l.strip()]
    runs, s = timed("nuclei")
    rows.append({"tool": "nuclei 3.11.1", "inspects": "live service", "internet": "yes, to download templates", **s,
                 "results": len(nu), "results_info": sum("[info]" in l for l in nu),
                 "found_cve_2024_6387": any("CVE-2024-6387" in l for l in nu), "runs": runs, "raw": "nuclei_run1.txt"})

    tv = json.loads(gzip.decompress((c / "trivy_run1.json.gz").read_bytes()))
    tvv = [v for r in tv.get("Results", []) for v in (r.get("Vulnerabilities") or [])]
    runs, s = timed("trivy")
    rows.append({"tool": f"Trivy {tv['Trivy']['Version']}", "inspects": "container image packages",
                 "internet": "yes, to download its vuln DB", **s, "unique_vuln_ids": len({v["VulnerabilityID"] for v in tvv}),
                 "package_rows": len(tvv), "found_cve_2024_6387": any(v["VulnerabilityID"] == "CVE-2024-6387" for v in tvv),
                 "runs": runs, "raw": "trivy_run1.json.gz"})

    gr = json.loads(gzip.decompress((c / "grype_run1.json.gz").read_bytes()))
    ids = {m["vulnerability"]["id"] for m in gr["matches"]}
    runs, s = timed("grype")
    rows.append({"tool": f"Grype {gr['descriptor']['version']}", "inspects": "container image packages",
                 "internet": "yes, to download its vuln DB", **s, "unique_vuln_ids": len(ids),
                 "matches": len(gr["matches"]), "found_cve_2024_6387": "CVE-2024-6387" in ids, "runs": runs,
                 "raw": "grype_run1.json.gz"})

    ly = (c / "lynis-report_run1.dat").read_text(errors="replace")
    runs, s = timed("lynis")
    rows.append({"tool": "Lynis " + re.search(r"^lynis_version=(.*)$", ly, re.M).group(1), "inspects": "host configuration",
                 "internet": "no", **s, "warnings": len(re.findall(r"^warning\[\]=", ly, re.M)),
                 "suggestions": len(re.findall(r"^suggestion\[\]=", ly, re.M)),
                 "hardening_index": int(re.search(r"^hardening_index=(\d+)", ly, re.M).group(1)),
                 "tests_done": int(re.search(r"^lynis_tests_done=(\d+)", ly, re.M).group(1)),
                 "found_cve_2024_6387": False, "runs": runs, "raw": "lynis-report_run1.dat"})
    dai = _timing_dir(RAW / "timing-alpine-target",
                      "defensive-ai --no-color scan of the whole machine with this comparison's target, before "
                      "verified_package existed (code as of that measurement)")
    return {"target": "linuxserver/openssh-server:version-9.7_p1-r3 (OpenSSH 9.7p1, Alpine 3.20.1) on 127.0.0.1:2222",
            "defensive_ai": dai,
            "measured_on": "2026-11-27 (America/New_York), see COMPARISON.md for commands and methodology",
            "raw_dir": str(c.relative_to(ROOT)), "tools": rows}


def main() -> int:
    built = {"timing.json": build_timing(), "machine.json": build_machine(), "comparison.json": build_comparison()}
    check = "--check" in sys.argv
    bad = 0
    for name, data in built.items():
        text = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
        path = OUT / name
        if check:
            if not path.exists() or path.read_text() != text:
                print(f"MISMATCH: {path.relative_to(ROOT)} does not match its raw files", file=sys.stderr)
                bad = 1
        else:
            path.write_text(text)
            print("wrote", path.relative_to(ROOT))
    return bad


if __name__ == "__main__":
    sys.exit(main())
