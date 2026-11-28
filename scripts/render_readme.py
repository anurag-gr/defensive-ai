#!/usr/bin/env python3
"""Render the generated parts of README.md from results/*.json and the bundled ruleset. No hand-typed numbers.

  python3 scripts/render_readme.py          # rewrite the marked blocks in README.md
  python3 scripts/render_readme.py --check  # exit 1 if README.md differs from what the data gives (CI)

Blocks are delimited by <!-- BEGIN:name --> ... <!-- END:name --> markers.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

sys.path.insert(0, str(ROOT / "scripts"))

from build_results import wilson  # noqa: E402  (the one Wilson implementation, PREREGISTRATION.md)
from defensive_ai import ai_infra  # noqa: E402
from defensive_ai.common import BANNER_ONLY_MAX, LEVEL_RANK  # noqa: E402

RES = ROOT / "results"


def load(name):
    return json.loads((RES / name).read_text())


def rng(r):
    lo, hi = r.get("min", "0"), r["max_exclusive"]
    return f"v < {hi}" if lo in ("0", "") else f"{lo} \u2264 v < {hi}"


def capped(sev):
    return sev if LEVEL_RANK[sev] <= LEVEL_RANK[BANNER_ONLY_MAX] else BANNER_ONLY_MAX


def block_headline():
    t, m = load("timing.json"), load("machine.json")
    tf = t["target_findings"]
    target = "; ".join(f"`{f['id']}` reported as {f['severity']} ({f['evidence_grade']}"
                       + (f", rule severity {f['rule_severity']} capped" if f.get("rule_severity") else "")
                       + (f", installed {f['installed_version']}, fixed in {f['fixed_version']}"
                          if f["evidence_grade"] == "verified_package" and f.get("fixed_version") else "") + ")"
                       for f in tf) or "TBD"
    return (f"`defensive-ai --no-color scan` of the whole machine with the demo target "
            f"(`{t['target']['image'].split(' ')[0]}`) running: "
            f"**{t['wall_s_min']} s / {t['wall_s_median']} s / {t['wall_s_max']} s** (min / median / max of {t['n_runs']} "
            f"timed runs), **{t['peak_rss_mib']} MiB** peak RSS (`/usr/bin/time -v`). Measured {t['measured_at']} on "
            f"{m['cpus']} vCPU {m['cpu_model']} ({m['hypervisor']} VM), {m['mem_total_gib']} GiB RAM, {m['os']}, "
            f"{m['kernel']}, {m['python']}, with {t['listening_tcp_sockets']} listening TCP sockets on the machine. "
            f"Target result: {target}.\n"
            f"Source: [results/timing.json](results/timing.json), [results/machine.json](results/machine.json) "
            f"(raw files in `{t['raw_dir']}/`).")


def pct_points(x):
    """100 × a stored 4-decimal Wilson bound, shown to 2 decimal places (lossless: 0.2165 → 21.65)."""
    return f"{100 * x:.2f}"


def pct(w):
    return f"{w['k']}/{w['n']} ({pct_points(w['p'])}%, 95% CI {pct_points(w['lo'])}-{pct_points(w['hi'])}%)"


def comparison_table(c):
    t = c["defensive_ai"]
    rows = ["| Tool | What it inspects | Internet needed | Scan time (min-max s, runs) | Peak RSS (MiB) | On the target |",
            "|---|---|---|---|---|---|"]
    tf = t["target_findings"]
    dai = "; ".join(f"{f['id'].rsplit('-', 1)[0]} {f['severity']} ({f['evidence_grade']})" for f in tf) or "TBD"
    rows.append(f"| **defensive-ai** | live services (greetings) + host config | **no** | "
                f"{t['wall_s_min']}-{t['wall_s_max']} ({t['n_runs']}) | {t['peak_rss_mib']} | {dai} |")
    for r in c["tools"]:
        if "not_run" in r:
            rows.append(f"| {r['tool']} | - | - | - | - | {r['not_run']} |")
            continue
        if "unique_cves" in r:
            what = f"{r['unique_cves']} unique CVE IDs from {r['vulners_entries']} vulners entries"
        elif "unique_vuln_ids" in r:
            what = f"{r['unique_vuln_ids']} unique vulnerability IDs"
        elif "results" in r:
            what = f"{r['results']} results ({r['results_info']} info)"
        else:
            what = (f"0 on the target (audits the host): {r['warnings']} host warnings, "
                    f"{r['suggestions']} suggestions")
        what += "; CVE-2024-6387 " + ("listed" if r["found_cve_2024_6387"] else "not listed")
        what += ", CVE-2023-48795 " + ("listed" if r.get("found_cve_2023_48795") else "not listed")
        rows.append(f"| {r['tool']} | {r['inspects']} | {r['internet']} | {r['wall_s_min']}-{r['wall_s_max']} "
                    f"({r['n_runs']}) | {r['peak_rss_mib']} | {what} |")
    return rows


def block_comparison():
    c = load("comparison.json")
    rows = comparison_table(c)
    rows += ["", f"Target: {c['target']}. Measured {c['measured_on']}. Source: "
                 f"[results/comparison.json](results/comparison.json) (raw files in `{c['raw_dir']}/`)."]
    return "\n".join(rows)


def block_comparison_archive():
    c = load("comparison_alpine_archive.json")
    rows = comparison_table(c)
    t = c["defensive_ai"]
    rows += ["", f"Target: {c['target']}. Source: [results/comparison_alpine_archive.json]"
                 f"(results/comparison_alpine_archive.json) (raw files in `{c['raw_dir']}/`, measured {c['measured_on']}; "
                 f"defensive-ai row from `{t['raw_dir']}/`, measured {t['measured_at']}, before `verified_package` existed)."]
    return "\n".join(rows)


METHOD = {"A_version_only": "version-only (`scan --version-only`)", "B_distro_aware": "distro-aware (`scan`)",
          "C_trivy": None}


def block_corpus():
    c = load("corpus.json")
    rows = _fp_fn_table(c["label_sets"], c["trivy"])
    # Keep the H5-specific "not in the H5 decision" wording in this table.
    rows = [r.replace("(not in the decision)", "(not in the H5 decision)") for r in rows]
    bc = c["B_calls"]
    n_images, n_cves = _counts(c["pairs"])
    rows += ["", f"{len(c['pairs'])} (image, CVE) pairs from {n_images} images (Ubuntu 20.04/22.04/24.04, Debian 11/12, each "
                 f"security-updated and older openssh-server) × {n_cves} OpenSSH CVEs. Distro-aware calls: "
                 f"{bc['verified_package']} `verified_package`, {bc['banner_matched_no_snapshot_verdict_fell_back_to_banner_only']} "
                 f"fell back to `banner_only` (no snapshot verdict: Debian 11), "
                 f"{bc['banner_out_of_range_no_check_needed']} out of the version range (same call as version-only). "
                 f"Scanned {c['started_at']} to {c['finished_at']} from commit `{c['scanned_from'][:7]}`. "
                 f"Source: [results/corpus.json](results/corpus.json) (raw files in `{c['raw_dir']}/`)."]
    return "\n".join(rows)


def _counts(pairs):
    return len({p["image"] for p in pairs}), len({p["cve"] for p in pairs})


def _fn_phrase(a, b):
    if a["FN"]["k"] == b["FN"]["k"]:
        return f"with {a['FN']['k']} false negatives each"
    return f"with {a['FN']['k']} and {b['FN']['k']} false negatives"


def sensitivity(fn):
    """Sensitivity = detected/affected: Wilson 95% interval on (n - FN) of n, from the stored FN count."""
    return wilson(fn["n"] - fn["k"], fn["n"])


def block_claim():
    """Lead with what is different; state 71 -> 2 only versus naive version-only matching, Trivy next to it."""
    h5b, h5 = load("h5b.json"), load("corpus.json")
    s = h5b["label_sets"]["all_labels"]
    a, b, c = s["A_version_only"], s["B_distro_aware"], s["C_trivy"]
    n_not, n_aff = a["FP"]["n"], a["FN"]["n"]
    n_images = len({p["image"] for p in h5b["pairs"]})
    n_cves = len({p["cve"] for p in h5b["pairs"]})
    s5 = h5["label_sets"]["all_labels"]
    a5, b5 = s5["A_version_only"], s5["B_distro_aware"]
    rows = ["| Method (same corpus) | False positives on the " + f"{n_not} not-affected pairs"
            + " | Detected on the " + f"{n_aff} affected pairs (sensitivity)" + " |",
            "|---|---|---|"]
    for label, m in (("naive version-only matching (`scan --version-only`)", a),
                     ("defensive-ai distro-aware (`scan`)", b),
                     (f"Trivy (reported, not in the decision)", c)):
        rows.append(f"| {label} | {pct(m['FP'])} | {pct(sensitivity(m['FN']))} |")
    return (
        "**defensive-ai is a fully offline host-security scanner.** It never fetches data while scanning, grades the "
        "evidence behind every finding (a version-banner match is capped at WARNING), checks for exposed AI "
        "infrastructure (Ollama, Docker API, MCP HTTP/SSE, Open WebUI, OpenClaw), and fixes through playbooks that "
        "show a diff, back the file up, re-scan to verify and roll back.\n\n"
        "Distro-aware package matching is not new: Trivy does it too, and it also had "
        f"{c['FP']['k']}/{c['FP']['n']} false positives here (Trivy needs internet to download its vulnerability "
        "database; defensive-ai reads offline snapshots). On a preregistered OpenSSH corpus of "
        f"{n_not} not-affected pairs in a {s['n']}-pair corpus ({n_images} images × {n_cves} CVEs), checking the "
        f"installed package against the distro's own security data cut false positives from {a['FP']['k']}/{n_not} to "
        f"{b['FP']['k']}/{n_not} **versus naive version-only matching** ({_fn_phrase(a, b)}; the 95% intervals do not "
        f"overlap on all labels or tracker-only labels, so H5b is {h5b['H5b']['verdict']}). Sensitivity is "
        f"{pct(sensitivity(b['FN']))} on the affected pairs.\n\n"
        + "\n".join(rows) + "\n\n"
        f"The earlier {s5['n']}-pair run was inconclusive: version-only {pct(a5['FP'])} vs distro-aware "
        f"{pct(b5['FP'])}, intervals overlapped (H5: {h5['H5']['verdict']}). "
        f"Source: [results/h5b.json](results/h5b.json), [results/corpus.json](results/corpus.json)."
    )


def _methods(trivy_field):
    ver = trivy_field.split("Version: ")[1].split()[0]
    return {"A_version_only": "version-only (`scan --version-only`)",
            "B_distro_aware": "distro-aware (`scan`)",
            f"C_trivy": f"Trivy {ver} (not in the decision)"}


def _fp_fn_table(label_sets, trivy_field):
    rows = ["| Label set | Method | False positives (of not-affected) | False negatives (of affected) |",
            "|---|---|---|---|"]
    names = {"all_labels": "all labels", "tracker_only": "tracker-only labels"}
    methods = _methods(trivy_field)
    for key, s in label_sets.items():
        for m, label in methods.items():
            rows.append(f"| {names[key]} (n={s['n']}) | {label} | {pct(s[m]['FP'])} | {pct(s[m]['FN'])} |")
    return rows


def _holds_table(label_sets, key_name):
    rows = ["| Label set | B's FP interval entirely below A's? | B's FN count ≤ A's? | Holds on this set? |",
            "|---|---|---|---|"]
    names = {"all_labels": "all labels", "tracker_only": "tracker-only labels"}
    yn = lambda x: "yes" if x else "no"  # noqa: E731
    for k, s in label_sets.items():
        h = s[key_name]
        rows.append(
            f"| {names[k]} (n={s['n']}) | {yn(h['fp_intervals_non_overlapping_and_B_lower'])} "
            f"(A {pct_points(s['A_version_only']['FP']['lo'])}-{pct_points(s['A_version_only']['FP']['hi'])}%, "
            f"B {pct_points(s['B_distro_aware']['FP']['lo'])}-{pct_points(s['B_distro_aware']['FP']['hi'])}%) | "
            f"{yn(h['B_fn_not_more_than_A'])} ({s['B_distro_aware']['FN']['k']} vs {s['A_version_only']['FN']['k']}) | "
            f"{yn(h['holds'])} |"
        )
    return rows


def block_h5():
    c = load("corpus.json")
    out = _holds_table(c["label_sets"], "H5")
    out[0] = "| Label set | B's FP interval entirely below A's? | B's FN count ≤ A's? | H5 holds on this set? |"
    out += ["", f"**Outcome: H5 {c['H5']['verdict']}** (rule: {c['H5']['rule']}). Preregistration commit "
                f"`{c['preregistration_commit'][:7]}`. Source: [results/corpus.json](results/corpus.json)."]
    return "\n".join(out)


def block_h5b():
    c = load("h5b.json")
    rows = _fp_fn_table(c["label_sets"], c["trivy"])
    rows = [r.replace("(not in the decision)", "(not in the H5b decision)") for r in rows]
    bc = c["B_calls"]
    n_images, n_cves = _counts(c["pairs"])
    rows += ["", f"{len(c['pairs'])} (image, CVE) pairs from {n_images} official point-in-time openssh-server images "
                 f"(Ubuntu 20.04/22.04/24.04, Debian 11/12/13) × {n_cves} OpenSSH CVEs. Distro-aware calls: "
                 f"{bc['verified_package']} `verified_package`, {bc['banner_matched_no_snapshot_verdict_fell_back_to_banner_only']} "
                 f"fell back to `banner_only` (no snapshot verdict: Debian 11), "
                 f"{bc['banner_out_of_range_no_check_needed']} out of the version range (same call as version-only). "
                 f"Scanned {c['started_at']} to {c['finished_at']} from commit `{c['scanned_from'][:7]}`. "
                 f"Source: [results/h5b.json](results/h5b.json) (raw files in `{c['raw_dir']}/`)."]
    holds = _holds_table(c["label_sets"], "H5b")
    holds[0] = "| Label set | B's FP interval entirely below A's? | B's FN count ≤ A's? | H5b holds on this set? |"
    holds += ["", f"**Outcome: H5b {c['H5b']['verdict']}** (rule: {c['H5b']['rule']}). Preregistration commit "
                  f"`{c['preregistration_commit'][:7]}`. Source: [results/h5b.json](results/h5b.json)."]
    return "\n".join(rows + [""] + holds)


def block_hypotheses_head():
    h5, h5b = load("corpus.json"), load("h5b.json")
    return (f"[PREREGISTRATION.md](PREREGISTRATION.md) records both hypotheses before their respective scans. "
            f"H5 was preregistered in commit `{h5['preregistration_commit'][:7]}`; H5b was appended as a dated "
            f"section and preregistered in commit `{h5b['preregistration_commit'][:7]}` (the original H5 text "
            f"was left intact).")


def block_h5b_outcome():
    """Decision table + verdict only, for the Hypotheses section."""
    c = load("h5b.json")
    holds = _holds_table(c["label_sets"], "H5b")
    holds[0] = "| Label set | B's FP interval entirely below A's? | B's FN count ≤ A's? | H5b holds on this set? |"
    holds += ["", f"**Outcome: H5b {c['H5b']['verdict']}** (rule: {c['H5b']['rule']}). Preregistration commit "
                  f"`{c['preregistration_commit'][:7]}`. Source: [results/h5b.json](results/h5b.json)."]
    return "\n".join(holds)


def block_laptop():
    l = load("laptop.json")
    rows = ["| Severity | Finding | Evidence |", "|---|---|---|"]
    for f in l["findings"]:
        if f["id"] == "FIREWALL-OFF":
            continue  # container setups show no firewall by design; see Limitations
        rows.append(f"| {f['severity']} | {f['title']} | {f['evidence_grade']} |")
    rows += ["", f"Setup: {l['setup_summary']}. Scanned {l['scanned_at']}. Source: [results/laptop.json](results/laptop.json) "
                 f"(raw files in `{l['raw_dir']}/`)."]
    return "\n".join(rows)


def block_resume():
    c, l, t = load("corpus.json"), load("laptop.json"), load("timing.json")
    s = c["label_sets"]["all_labels"]
    a, b = s["A_version_only"]["FP"], s["B_distro_aware"]["FP"]
    return (f"Built an offline Linux host-defense CLI that grades the evidence behind every "
            f"finding; on a preregistered {s['n']}-pair OpenSSH corpus, checking the installed package against offline "
            f"distro security data gave {b['k']}/{b['n']} false positives versus {a['k']}/{a['n']} for version-only "
            f"matching, with {s['B_distro_aware']['FN']['k']} false negatives (95% intervals overlap; H5 "
            f"{c['H5']['verdict']}); whole-machine scan {t['wall_s_median']} s, {t['peak_rss_mib']} MiB; flags an "
            f"exposed Ollama API ({l['ollama_finding_severity']}).")


def block_rules():
    db = json.loads((ROOT / "src/defensive_ai/data/local_vulns.json").read_text())
    out = [f"Generated from [`src/defensive_ai/data/local_vulns.json`](src/defensive_ai/data/local_vulns.json) "
           f"(ruleset `{db['version']}`) and `src/defensive_ai/ai_infra.py` by `scripts/render_readme.py`.",
           "",
           f"**Evidence rule:** a `banner_only` finding can never be reported above **{BANNER_ONLY_MAX}**. The only way "
           f"above it is `verified_package`: the installed package version read locally and matched against the "
           f"distro's own security data. There are no other exceptions.",
           "",
           "| CVE / check | Matches | Evidence | Rule severity | Reported at most | Source |",
           "|---|---|---|---|---|---|"]
    for r in db["banner_rules"]:
        ranges = " or ".join(rng(x) for x in r["affected"])
        if r.get("deb_package"):
            grade = f"banner_only; verified_package when `{r['deb_package']}` is read from a Debian/Ubuntu container"
            most = f"{capped(r['severity'])} (banner_only); {r['severity']} (verified_package)"
        else:
            grade, most = "banner_only", capped(r["severity"])
        out.append(f"| {r['id']} | {r['product']} version in the service greeting: {ranges} | {grade} | "
                   f"{r['severity']} | {most} | {r.get('url', '')} |")
    for r in db["component_rules"]:
        ranges = " or ".join(rng(x) for x in r["affected"])
        out.append(f"| {r['id']} | `{' '.join(r['command'])}` reports {r['component']} version {ranges} | banner_only | "
                   f"{r['severity']} | {capped(r['severity'])} | {r.get('url', '')} |")
    for r in db["port_rules"]:
        sev = r.get("exposed_severity", r["severity"])
        out.append(f"| port {r['proto']}/{r['port']} ({r['service']}) | listening on a non-loopback address | "
                   f"config_observed | {sev} | {sev} | {r.get('url', '')} |")
    for r in ai_infra.CHECKS_TABLE:
        out.append(f"| {r['check']} | {r['matches']} | {r['evidence']} | {r['severity']} | {r['most']} | {r['source']} |")
    for r in db["sshd_rules"]:
        cond = (f"{r['key']} in {r['bad']}" + (" (or unset)" if r.get("default_bad") else "")) if "bad" in r \
            else f"{r['key']} > {r['max']} (unset counts as 6)"
        out.append(f"| sshd {r['key']} | sshd_config: {cond} | config_observed | {r['severity']} | {r['severity']} | |")
    for r in db["permission_rules"]:
        out.append(f"| permissions {r['path']} | mode wider than {r['max_mode']} | config_observed | {r['severity']} | "
                   f"{r['severity']} | |")
    lock = json.loads((ROOT / "src/defensive_ai/data/LOCK.json").read_text())
    kev, epss = lock["snapshots"]["kev"], lock["snapshots"]["epss"]
    out.append(
        f"| CISA KEV (per CVE finding) | whether the finding's CVE is in the offline KEV snapshot "
        f"(catalog {kev['catalog_version']}, {kev['count_in_catalog']} entries; bundled, CC0) | "
        f"shown on the finding, not a separate check | — | — | "
        f"[src/defensive_ai/data/kev.json](src/defensive_ai/data/kev.json), [LOCK.json](src/defensive_ai/data/LOCK.json) |"
    )
    out.append(
        f"| FIRST EPSS (per CVE finding) | EPSS score from the offline snapshot if present "
        f"(model {epss['model_version']}; **not bundled**, see Limitations) | "
        f"shown on the finding, not a separate check | — | — | "
        f"[LOCK.json](src/defensive_ai/data/LOCK.json) (`defensive-ai update-data --set epss`) |"
    )
    notes = [f"- {r['id']}: {r['range_note']}" for r in db["banner_rules"] if r.get("range_note")]
    notes.append(
        f"- MCP transports (official spec): Streamable HTTP (current; replies may be JSON or a "
        f"request-scoped SSE stream) {ai_infra.MCP_SPEC_STREAMABLE}; earlier HTTP+SSE transport "
        f"{ai_infra.MCP_SPEC_HTTP_SSE}. Local servers SHOULD bind only to localhost (127.0.0.1). "
        f"Open WebUI auth: {ai_infra.WEBUI_AUTH_DOC}. OpenClaw port and auth: "
        f"{ai_infra.OPENCLAW_DOC_EXPOSURE}, {ai_infra.OPENCLAW_DOC_AUTH}."
    )
    if notes:
        out += ["", "Range notes:"] + notes
    return "\n".join(out)


BLOCKS = {"claim": block_claim, "h5b": block_h5b, "h5b_outcome": block_h5b_outcome, "hypotheses_head": block_hypotheses_head, "corpus": block_corpus, "h5": block_h5, "headline": block_headline,
          "comparison": block_comparison, "comparison_archive": block_comparison_archive, "laptop": block_laptop,
          "rules": block_rules}
DOC_BLOCKS = {}


def render(text: str, blocks=None) -> str:
    for name, fn in (blocks or BLOCKS).items():
        pat = re.compile(rf"(<!-- BEGIN:{name} -->\n)(?:.*?\n)?(<!-- END:{name} -->)", re.S)
        if not pat.search(text):
            raise SystemExit(f"README.md has no {name} block")
        text = pat.sub(lambda m: m.group(1) + fn() + "\n" + m.group(2), text)
    return text



def current_resume_line() -> str:
    """Approved current resume sentence, with every number taken from results/*.json."""
    h5b, t = load("h5b.json"), load("timing.json")
    s = h5b["label_sets"]["all_labels"]
    a, b, c = s["A_version_only"], s["B_distro_aware"], s["C_trivy"]
    both = all(ss["H5b"]["fp_intervals_non_overlapping_and_B_lower"] for ss in h5b["label_sets"].values())
    if not both or h5b["H5b"]["verdict"] != "supported":
        raise SystemExit("RESUME_LINE claims non-overlapping 95% intervals, but results/h5b.json does not")
    if b["FN"]["k"] != 0:
        raise SystemExit("RESUME_LINE claims every affected pair was detected, but results/h5b.json does not")
    n_images = len({p["image"] for p in h5b["pairs"]})
    n_not = a["FP"]["n"]
    sens = sensitivity(b["FN"])
    return (
        f"Built a fully offline, air-gapped host-security CLI (Python, ~{t['wall_s_median']} s, "
        f"{t['peak_rss_mib']} MiB) that grades the evidence behind every finding (version-banner matches capped at "
        f"WARNING), detects exposed AI infrastructure (Ollama, MCP, Open WebUI, OpenClaw, Docker API) with "
        f"plain-language fixes, and applies playbook fixes with re-scan verification and rollback; on a "
        f"preregistered corpus of {n_images} OpenSSH package versions ({n_not} not-affected pairs in a "
        f"{s['n']}-pair corpus), checking the installed package against distro security data gave "
        f"{b['FP']['k']}/{n_not} false positives vs {a['FP']['k']}/{n_not} for naive version-only matching "
        f"(Trivy also {c['FP']['k']}/{n_not}) and detected {sens['k']}/{sens['n']} affected pairs "
        f"(Wilson 95% CI {pct_points(sens['lo'])}-{pct_points(sens['hi'])}%)."
    )


def previous_h5b_resume_line() -> str:
    """The line committed in 5abcb29 (kept as history; it led with 71 -> 2 and omitted Trivy's row)."""
    h5b, t = load("h5b.json"), load("timing.json")
    s = h5b["label_sets"]["all_labels"]
    a, b = s["A_version_only"], s["B_distro_aware"]
    n_images = len({p["image"] for p in h5b["pairs"]})
    return (
        f"Built an offline host-security CLI (Python, ~{t['wall_s_median']} s, {t['peak_rss_mib']} MiB): "
        f"on a preregistered corpus of {n_images} patched/unpatched OpenSSH package versions "
        f"({s['n']} image–CVE labels), distro-aware matching cut false positives from "
        f"{a['FP']['k']}/{a['FP']['n']} to {b['FP']['k']}/{b['FP']['n']} vs version-only matching "
        f"(non-overlapping 95% intervals) with {b['FN']['k']} false negatives; detects exposed AI "
        f"infrastructure (Ollama, MCP, Open WebUI, OpenClaw, Docker API) with plain-language fixes "
        f"and verified rollback."
    )


def earlier_h5_resume_line() -> str:
    c, t = load("corpus.json"), load("timing.json")
    s = c["label_sets"]["all_labels"]
    a, b = s["A_version_only"], s["B_distro_aware"]
    n_images = len({p["image"] for p in c["pairs"]})
    return (
        f"Built an offline host-security CLI (Python, ~{t['wall_s_median']} s, {t['peak_rss_mib']} MiB): "
        f"on a preregistered set of {n_images} patched/unpatched OpenSSH images ({s['n']} image–CVE labels), "
        f"distro-aware matching gave {b['FP']['k']}/{b['FP']['n']} false positives vs {a['FP']['k']}/{a['FP']['n']} "
        f"for version-only matching, with {b['FN']['k']} false negatives (95% intervals overlap); detects "
        f"exposed AI infrastructure (Ollama, Docker API) with plain-language fixes."
    )


def check_resume_line() -> int:
    """Verify docs/RESUME_LINE.md numbers (and the approved sentences) against results/*.json.

    The file is not auto-rendered: the wording is approved. Missing file is skipped so
    isolated README --check copies still work.
    """
    path = ROOT / "docs" / "RESUME_LINE.md"
    if not path.is_file():
        return 0
    text = path.read_text()
    bad = 0
    head, _, history = text.partition("## History")
    checks = (
        ("current line", current_resume_line(), head, "results/h5b.json and results/timing.json"),
        ("history line (H5b, led with 71 to 2)", previous_h5b_resume_line(), history, "results/h5b.json and results/timing.json"),
        ("history line (H5, inconclusive)", earlier_h5_resume_line(), history, "results/corpus.json and results/timing.json"),
    )
    for name, want, where, src in checks:
        if want not in where:
            print(f"MISMATCH: docs/RESUME_LINE.md {name} does not match {src}", file=sys.stderr)
            bad = 1
    if "## History" not in text:
        print("MISMATCH: docs/RESUME_LINE.md is missing the 'History' heading", file=sys.stderr)
        bad = 1
    return bad


def main() -> int:
    targets = {"README.md": BLOCKS, **{k: v for k, v in DOC_BLOCKS.items() if (ROOT / k).exists()}}
    bad = 0
    for rel, blocks in targets.items():
        path = ROOT / rel
        cur = path.read_text()
        new = render(cur, blocks)
        if "--check" in sys.argv:
            if new != cur:
                print(f"MISMATCH: {rel} generated blocks differ from results/*.json / ruleset. Run: make results",
                      file=sys.stderr)
                bad = 1
        else:
            path.write_text(new)
            print(f"{rel} blocks rendered")
    bad |= check_resume_line()
    return bad


if __name__ == "__main__":
    sys.exit(main())
