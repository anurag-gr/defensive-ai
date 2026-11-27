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


def block_comparison():
    c = load("comparison.json")
    t = c["defensive_ai"]
    rows = ["| Tool | What it inspects | Internet needed | Scan time (min-max s, runs) | Peak RSS (MiB) | On the demo target |",
            "|---|---|---|---|---|---|"]
    tf = t["target_findings"]
    dai = "; ".join(f"{f['id'].rsplit('-', 1)[0]} {f['severity']} ({f['evidence_grade']})" for f in tf) or "TBD"
    rows.append(f"| **defensive-ai** | live services (greetings) + host config | **no** | "
                f"{t['wall_s_min']}-{t['wall_s_max']} ({t['n_runs']}) | {t['peak_rss_mib']} | {dai} |")
    for r in c["tools"]:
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
        rows.append(f"| {r['tool']} | {r['inspects']} | {r['internet']} | {r['wall_s_min']}-{r['wall_s_max']} "
                    f"({r['n_runs']}) | {r['peak_rss_mib']} | {what} |")
    rows.append("")
    rows.append(f"Target: {c['target']}. Source: [results/comparison.json](results/comparison.json) (raw files in "
                f"`{c['raw_dir']}/`, measured {c['measured_on']}; defensive-ai row from `{t['raw_dir']}/`, measured "
                f"{t['measured_at']}, before `verified_package` existed). This target is Alpine, which defensive-ai "
                f"has no distro data for, so its result there stays `banner_only`.")
    return "\n".join(rows)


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
    out.append(f"| Ollama exposed | listener on {ai_infra.OLLAMA_DEFAULT_PORT}/tcp (or the OLLAMA_HOST port) on a "
               f"non-loopback address | config_observed | ACTION NEEDED | ACTION NEEDED | {ai_infra.OLLAMA_DOC_AUTH} |")
    out.append(f"| Ollama configured open | OLLAMA_HOST in a systemd unit/drop-in or an `ollama` process environment "
               f"binds a non-loopback address, nothing listening yet | config_observed | WARNING | WARNING | "
               f"{ai_infra.OLLAMA_DOC_DEFAULT} |")
    for r in db["sshd_rules"]:
        cond = (f"{r['key']} in {r['bad']}" + (" (or unset)" if r.get("default_bad") else "")) if "bad" in r \
            else f"{r['key']} > {r['max']} (unset counts as 6)"
        out.append(f"| sshd {r['key']} | sshd_config: {cond} | config_observed | {r['severity']} | {r['severity']} | |")
    for r in db["permission_rules"]:
        out.append(f"| permissions {r['path']} | mode wider than {r['max_mode']} | config_observed | {r['severity']} | "
                   f"{r['severity']} | |")
    notes = [f"- {r['id']}: {r['range_note']}" for r in db["banner_rules"] if r.get("range_note")]
    if notes:
        out += ["", "Range notes:"] + notes
    return "\n".join(out)


BLOCKS = {"headline": block_headline, "comparison": block_comparison, "rules": block_rules}


def render(text: str) -> str:
    for name, fn in BLOCKS.items():
        pat = re.compile(rf"(<!-- BEGIN:{name} -->\n)(?:.*?\n)?(<!-- END:{name} -->)", re.S)
        if not pat.search(text):
            raise SystemExit(f"README.md has no {name} block")
        text = pat.sub(lambda m: m.group(1) + fn() + "\n" + m.group(2), text)
    return text


def main() -> int:
    readme = ROOT / "README.md"
    cur = readme.read_text()
    new = render(cur)
    if "--check" in sys.argv:
        if new != cur:
            print("MISMATCH: README.md generated blocks differ from results/*.json / ruleset. "
                  "Run: make results", file=sys.stderr)
            return 1
        return 0
    readme.write_text(new)
    print("README.md blocks rendered")
    return 0


if __name__ == "__main__":
    sys.exit(main())
