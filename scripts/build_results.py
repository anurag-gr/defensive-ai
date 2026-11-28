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
from typing import Optional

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


def _timing_dir(d: Path, what: str, prefix: str = "") -> dict:
    runs = [time_v(p) for p in sorted(d.glob(f"{prefix}time_run*.txt"))]
    scan = json.loads((d / (f"{prefix}run1.json" if prefix else "scan_run1.json")).read_text())
    target = [f for f in scan["findings"] if (f.get("details") or {}).get("port") == 2222]
    ma, ls = d / "measured_at.txt", d / "listening_tcp_sockets.txt"
    return {"what": what, "measured_at": ma.read_text().strip() if ma.exists() else _kv(d / "target.txt")["started_at"],
            "listening_tcp_sockets": int(ls.read_text().strip()) if ls.exists() else None,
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


def build_comparison(c: Path = RAW / "comparison", dai: Optional[dict] = None, target: str = "", measured_on: str = "",
                     extra_rows: Optional[list] = None) -> dict:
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
                 "exploit_entries": sum("*EXPLOIT*" in l for l in vul), "found_cve_2024_6387": "CVE-2024-6387" in cves, "found_cve_2023_48795": "CVE-2023-48795" in cves,
                 "runs": runs, "raw": "nmap_run1.txt"})

    nu = [l for l in (c / "nuclei_run1.txt").read_text().splitlines() if l.strip()]
    runs, s = timed("nuclei")
    rows.append({"tool": "nuclei 3.11.1", "inspects": "live service", "internet": "yes, to download templates", **s,
                 "results": len(nu), "results_info": sum("[info]" in l for l in nu),
                 "found_cve_2024_6387": any("CVE-2024-6387" in l for l in nu), "found_cve_2023_48795": any("CVE-2023-48795" in l for l in nu), "runs": runs, "raw": "nuclei_run1.txt"})

    tv = json.loads(gzip.decompress((c / "trivy_run1.json.gz").read_bytes()))
    tvv = [v for r in tv.get("Results", []) for v in (r.get("Vulnerabilities") or [])]
    runs, s = timed("trivy")
    rows.append({"tool": f"Trivy {tv['Trivy']['Version']}", "inspects": "container image packages",
                 "internet": "yes, to download its vuln DB", **s, "unique_vuln_ids": len({v["VulnerabilityID"] for v in tvv}),
                 "package_rows": len(tvv), "found_cve_2024_6387": any(v["VulnerabilityID"] == "CVE-2024-6387" for v in tvv), "found_cve_2023_48795": any(v["VulnerabilityID"] == "CVE-2023-48795" for v in tvv),
                 "runs": runs, "raw": "trivy_run1.json.gz"})

    gr = json.loads(gzip.decompress((c / "grype_run1.json.gz").read_bytes()))
    ids = {m["vulnerability"]["id"] for m in gr["matches"]}
    runs, s = timed("grype")
    rows.append({"tool": f"Grype {gr['descriptor']['version']}", "inspects": "container image packages",
                 "internet": "yes, to download its vuln DB", **s, "unique_vuln_ids": len(ids),
                 "matches": len(gr["matches"]), "found_cve_2024_6387": "CVE-2024-6387" in ids, "found_cve_2023_48795": "CVE-2023-48795" in ids, "runs": runs,
                 "raw": "grype_run1.json.gz"})

    ly = (c / "lynis-report_run1.dat").read_text(errors="replace")
    runs, s = timed("lynis")
    rows.append({"tool": "Lynis " + re.search(r"^lynis_version=(.*)$", ly, re.M).group(1), "inspects": "host configuration",
                 "internet": "no", **s, "warnings": len(re.findall(r"^warning\[\]=", ly, re.M)),
                 "suggestions": len(re.findall(r"^suggestion\[\]=", ly, re.M)),
                 "hardening_index": int(re.search(r"^hardening_index=(\d+)", ly, re.M).group(1)),
                 "tests_done": int(re.search(r"^lynis_tests_done=(\d+)", ly, re.M).group(1)),
                 "found_cve_2024_6387": False, "found_cve_2023_48795": False, "runs": runs, "raw": "lynis-report_run1.dat"})
    return {"target": target, "defensive_ai": dai, "measured_on": measured_on,
            "raw_dir": str(c.relative_to(ROOT)), "tools": rows + (extra_rows or [])}


def build_comparison_current() -> dict:
    c = RAW / "comparison-ubuntu-target"
    tgt = _kv(c / "target.txt")
    dai = _timing_dir(c, "defensive-ai --no-color scan of the whole machine with this comparison's target",
                      prefix="defensive-ai_")
    return build_comparison(
        c, dai, target=f"{tgt['image']} ({tgt['installed']}, greeting {tgt['greeting']}) on 127.0.0.1:2222",
        measured_on=f"{tgt['started_at']} to {tgt['finished_at']} (one window, same machine)",
        extra_rows=[{"tool": "Snyk", "not_run": "not run (no account)"}])


def build_comparison_alpine_archive() -> dict:
    dai = _timing_dir(RAW / "timing-alpine-target",
                      "defensive-ai --no-color scan of the whole machine with this comparison's target, before "
                      "verified_package existed (code as of that measurement)")
    return build_comparison(
        RAW / "comparison", dai,
        target="linuxserver/openssh-server:version-9.7_p1-r3 (OpenSSH 9.7p1, Alpine 3.20.1) on 127.0.0.1:2222",
        measured_on="2026-11-27 (America/New_York), see COMPARISON.md for commands and methodology")


CORPUS_CVES = ("CVE-2024-6387", "CVE-2018-15473", "CVE-2023-48795", "CVE-2021-41617", "CVE-2025-26466")
Z95 = 1.959964


def wilson(k: int, n: int) -> dict:
    """95% Wilson score interval for k/n (PREREGISTRATION.md)."""
    if n == 0:
        return {"k": k, "n": n, "p": None, "lo": None, "hi": None}
    p = k / n
    den = 1 + Z95 ** 2 / n
    centre = (p + Z95 ** 2 / (2 * n)) / den
    half = Z95 * (p * (1 - p) / n + Z95 ** 2 / (4 * n * n)) ** 0.5 / den
    return {"k": k, "n": n, "p": round(p, 4), "lo": round(max(0.0, centre - half), 4), "hi": round(min(1.0, centre + half), 4)}


def _kv(path: Path) -> dict:
    return dict(l.split(": ", 1) for l in path.read_text().splitlines() if ": " in l)


def build_corpus() -> dict:
    d = RAW / "corpus"
    gt = json.loads((ROOT / "corpus" / "ground_truth.json").read_text())
    pairs, fallback, not_attempted, trivy_status, snap_shas = [], 0, 0, {}, {}
    for lab in gt["labels"]:
        img, cve = lab["image"], lab["cve"]
        tdir = d / img
        port = int(_kv(tdir / "target.txt")["port"])

        def hits(name):
            js = json.loads((tdir / name).read_text())
            return [f for f in js["findings"] if (f.get("details") or {}).get("port") == port and f.get("cve") == cve]
        a = hits("A_version_only.json")
        b = hits("B_distro_aware.json")
        bv = [f for f in b if f["evidence_grade"] == "verified_package"]
        if bv:
            b_call = any(f["severity"] != "OK" for f in bv)
            for f in bv:
                snap_shas.setdefault(f["details"]["distro"], set()).add(f["data_snapshot_sha256"])
        else:
            b_call = bool(b)
            if b:
                fallback += 1  # banner matched, no snapshot verdict -> banner_only result used
            else:
                not_attempted += 1  # banner out of range: no package check needed, same call as A
        tv = json.loads(gzip.decompress((tdir / "C_trivy.json.gz").read_bytes()))
        tvv = [v for r in tv.get("Results", []) for v in (r.get("Vulnerabilities") or [])
               if v["PkgName"].startswith("openssh") and (v["VulnerabilityID"] == cve or cve in (v.get("VendorIDs") or []))]
        for v in tvv:
            trivy_status[v.get("Status", "")] = trivy_status.get(v.get("Status", ""), 0) + 1
        pairs.append({"image": img, "cve": cve, "label": lab["label"], "label_source": lab["label_source"],
                      "A_version_only": bool(a), "B_distro_aware": b_call,
                      "B_grade": "verified_package" if bv else ("banner_only" if b else "none"),
                      "C_trivy": bool(tvv)})
    methods = ("A_version_only", "B_distro_aware", "C_trivy")

    def metrics(rows):
        neg = [r for r in rows if r["label"] == "not_affected"]
        pos = [r for r in rows if r["label"] == "affected"]
        return {"n": len(rows), "n_affected": len(pos), "n_not_affected": len(neg),
                **{m: {"FP": wilson(sum(r[m] for r in neg), len(neg)), "FN": wilson(sum(not r[m] for r in pos), len(pos))}
                   for m in methods}}
    sets = {"all_labels": metrics(pairs), "tracker_only": metrics([r for r in pairs if r["label_source"] == "tracker"])}

    def h5(s):
        a, b = s["A_version_only"], s["B_distro_aware"]
        fp_ok = b["FP"]["hi"] < a["FP"]["lo"]
        fn_ok = b["FN"]["k"] <= a["FN"]["k"]
        return {"fp_intervals_non_overlapping_and_B_lower": fp_ok, "B_fn_not_more_than_A": fn_ok,
                "holds": fp_ok and fn_ok}
    for s in sets.values():
        s["H5"] = h5(s)
    both = all(s["H5"]["holds"] for s in sets.values())
    pre = _kv(d / "preflight.txt")
    return {"what": "Labeled corpus scan per PREREGISTRATION.md: 10 images x 5 CVEs; A = defensive-ai scan --version-only, "
                    "B = defensive-ai scan (distro-aware), C = Trivy (reported, not in the H5 decision)",
            "preregistration_commit": "7a021f37985fcf66afd99e95cc33e7eb6d8e36ef",
            "scanned_from": pre["HEAD"], "started_at": (d / "started_at.txt").read_text().strip(),
            "finished_at": (d / "finished_at.txt").read_text().strip(),
            "rules_sha256": pre["rules_sha256"], "ubuntu_snapshot_sha256": pre["ubuntu_snapshot_sha256"],
            "debian_snapshot_sha256": pre["debian_snapshot_in_use_sha256"],
            "debian_tracker_json_sha256": pre["debian_raw_tracker_sha256"],
            "snapshot_sha256_seen_in_B_findings": {k: sorted(v) for k, v in sorted(snap_shas.items())},
            "trivy": " ".join((d / "trivy_version.txt").read_text().split()),
            "B_calls": {"verified_package": len(pairs) - fallback - not_attempted,
                        "banner_matched_no_snapshot_verdict_fell_back_to_banner_only": fallback,
                        "banner_out_of_range_no_check_needed": not_attempted, "of": len(pairs)},
            "trivy_status_breakdown": dict(sorted(trivy_status.items())),
            "label_sets": sets,
            "H5": {"verdict": "supported" if both else "inconclusive",
                   "rule": "supported only if it holds on both label sets, otherwise inconclusive (PREREGISTRATION.md addenda)",
                   "per_set": {k: v["H5"]["holds"] for k, v in sets.items()}},
            "pairs": pairs, "raw_dir": str(d.relative_to(ROOT))}


RANK = {"CRITICAL": 4, "ACTION NEEDED": 3, "WARNING": 2, "OK": 1}



def build_h5b() -> dict:
    """H5b: same methods and decision rule as H5, on the larger frozen corpus."""
    d = RAW / "h5b"
    gt = json.loads((ROOT / "corpus" / "h5b" / "ground_truth.json").read_text())
    pairs, fallback, not_attempted, trivy_status, snap_shas = [], 0, 0, {}, {}
    missing = []
    for lab in gt["labels"]:
        img, cve = lab["image"], lab["cve"]
        tdir = d / img
        if not (tdir / "target.txt").exists() or not (tdir / "A_version_only.json").exists():
            missing.append({"image": img, "cve": cve, "reason": "scan raw files missing"})
            continue
        port = int(_kv(tdir / "target.txt")["port"])

        def hits(name):
            js = json.loads((tdir / name).read_text())
            return [f for f in js["findings"] if (f.get("details") or {}).get("port") == port and f.get("cve") == cve]
        a = hits("A_version_only.json")
        b = hits("B_distro_aware.json")
        bv = [f for f in b if f["evidence_grade"] == "verified_package"]
        if bv:
            b_call = any(f["severity"] != "OK" for f in bv)
            for f in bv:
                snap_shas.setdefault(f["details"]["distro"], set()).add(f["data_snapshot_sha256"])
        else:
            b_call = bool(b)
            if b:
                fallback += 1
            else:
                not_attempted += 1
        tv = json.loads(gzip.decompress((tdir / "C_trivy.json.gz").read_bytes()))
        tvv = [v for r in tv.get("Results", []) for v in (r.get("Vulnerabilities") or [])
               if v["PkgName"].startswith("openssh") and (v["VulnerabilityID"] == cve or cve in (v.get("VendorIDs") or []))]
        for v in tvv:
            trivy_status[v.get("Status", "")] = trivy_status.get(v.get("Status", ""), 0) + 1
        pairs.append({"image": img, "cve": cve, "label": lab["label"], "label_source": lab["label_source"],
                      "A_version_only": bool(a), "B_distro_aware": b_call,
                      "B_grade": "verified_package" if bv else ("banner_only" if b else "none"),
                      "C_trivy": bool(tvv)})
    methods = ("A_version_only", "B_distro_aware", "C_trivy")

    def metrics(rows):
        neg = [r for r in rows if r["label"] == "not_affected"]
        pos = [r for r in rows if r["label"] == "affected"]
        return {"n": len(rows), "n_affected": len(pos), "n_not_affected": len(neg),
                **{m: {"FP": wilson(sum(r[m] for r in neg), len(neg)), "FN": wilson(sum(not r[m] for r in pos), len(pos))}
                   for m in methods}}
    sets = {"all_labels": metrics(pairs), "tracker_only": metrics([r for r in pairs if r["label_source"] == "tracker"])}

    def holds(s):
        a, b = s["A_version_only"], s["B_distro_aware"]
        fp_ok = b["FP"]["hi"] < a["FP"]["lo"]
        fn_ok = b["FN"]["k"] <= a["FN"]["k"]
        return {"fp_intervals_non_overlapping_and_B_lower": fp_ok, "B_fn_not_more_than_A": fn_ok,
                "holds": fp_ok and fn_ok}
    for s in sets.values():
        s["H5b"] = holds(s)
    both = all(s["H5b"]["holds"] for s in sets.values())
    pre = _kv(d / "preflight.txt")
    return {"what": "H5b labeled corpus scan per PREREGISTRATION.md: 62 official openssh-server images x 5 CVEs; "
                    "A = defensive-ai scan --version-only, B = defensive-ai scan (distro-aware), "
                    "C = Trivy (reported, not in the H5b decision)",
            "preregistration_commit": "59bc635a9a08e2d41219b5f41295c59da34359ac",
            "preregistration_committed_at": "2026-11-27T20:12:52-05:00",
            "scanned_from": pre["HEAD"], "started_at": (d / "started_at.txt").read_text().strip(),
            "finished_at": (d / "finished_at.txt").read_text().strip(),
            "rules_sha256": pre["rules_sha256"], "ubuntu_snapshot_sha256": pre["ubuntu_snapshot_sha256"],
            "debian_snapshot_sha256": pre["debian_snapshot_in_use_sha256"],
            "debian_tracker_json_sha256": pre["debian_raw_tracker_sha256"],
            "snapshot_sha256_seen_in_B_findings": {k: sorted(v) for k, v in sorted(snap_shas.items())},
            "trivy": " ".join((d / "trivy_version.txt").read_text().split()),
            "B_calls": {"verified_package": len(pairs) - fallback - not_attempted,
                        "banner_matched_no_snapshot_verdict_fell_back_to_banner_only": fallback,
                        "banner_out_of_range_no_check_needed": not_attempted, "of": len(pairs)},
            "trivy_status_breakdown": dict(sorted(trivy_status.items())),
            "label_sets": sets,
            "H5b": {"verdict": "supported" if both else "inconclusive",
                    "rule": "supported only if it holds on both label sets (all labels AND tracker-only), otherwise inconclusive (PREREGISTRATION.md H5b)",
                    "per_set": {k: v["H5b"]["holds"] for k, v in sets.items()}},
            "missing_pairs": missing,
            "pairs": pairs, "raw_dir": str(d.relative_to(ROOT))}


def build_laptop() -> dict:
    d = RAW / "laptop"
    st = _kv(d / "setup.txt")
    scan = json.loads((d / "scan.json").read_text())
    fs = sorted(scan["findings"], key=lambda f: (-RANK.get(f["severity"], 0), f["id"]))
    oll = [f for f in fs if f["id"].upper().startswith("OLLAMA") or "Ollama" in f["title"]]
    return {"what": "laptop-like setup: Ubuntu 22.04 with security-updated openssh-server plus stock Ollama (no model) "
                    "on OLLAMA_HOST=0.0.0.0, in one --network none namespace; scanned from a snapshot with "
                    "defensive-ai scan --root <snapshot> --no-banners",
            "setup_summary": (f"Ubuntu 22.04, openssh-server {st['openssh_server']}, Ollama "
                              f"`{st['ollama_image'].split('@')[1][:19]}...` with {st['ollama_models']} models, "
                              f"network `{st['network'].split()[0]}` and {st['published_ports']} published ports "
                              f"(not reachable from anywhere)"),
            "scanned_at": st["scanned_at"], "setup": st,
            "findings": [{"id": f["id"], "severity": f["severity"], "title": f["title"],
                          "evidence_grade": f["evidence_grade"]} for f in fs],
            "ollama_finding_severity": oll[0]["severity"] if oll else None,
            "raw_dir": str(d.relative_to(ROOT))}


def main() -> int:
    built = {"timing.json": build_timing(), "machine.json": build_machine(), "comparison.json": build_comparison_current(),
             "comparison_alpine_archive.json": build_comparison_alpine_archive(),
             "corpus.json": build_corpus(), "laptop.json": build_laptop()}
    if (RAW / "h5b" / "finished_at.txt").exists():
        built["h5b.json"] = build_h5b()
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
