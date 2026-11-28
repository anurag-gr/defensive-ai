"""Plain-language command line for defensive-ai."""
from __future__ import annotations

import argparse
import json
import os
import sys
import textwrap
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import __version__
from .agent import DefensiveAgent, simulated_signals
from .common import EVIDENCE_TEXT, LEVEL_MEANING, LEVEL_RANK, worst
from .playbooks import load_playbooks
from .scanner import VulnHunterConnector

COLORS = {"OK": "32", "WARNING": "33", "ACTION NEEDED": "35", "CRITICAL": "31"}
ICON = {"OK": "[ OK ]", "WARNING": "[WARN]", "ACTION NEEDED": "[ACT!]", "CRITICAL": "[CRIT]"}


class Out:
    def __init__(self, color: bool):
        self.color = color

    def badge(self, level: str) -> str:
        text = f"{ICON.get(level, '[ -- ]')} {level}"
        return f"\033[{COLORS.get(level, '0')};1m{text}\033[0m" if self.color else text

    def h(self, title: str) -> None:
        print()
        print(title)
        print("=" * len(title))

    def p(self, text: str, indent: int = 0) -> None:
        print(textwrap.fill(text, width=96, initial_indent=" " * indent, subsequent_indent=" " * (indent + 2)))


def _overall(ctx: Dict[str, Any]) -> str:
    levels = [f["severity"] for f in ctx.get("findings", [])] + [i["severity"] for i in ctx.get("incidents", [])]
    if ctx.get("airgap"):
        levels.append(ctx["airgap"]["overall"])
    return worst(levels)


def _print_banner(out: Out, ctx: Dict[str, Any], title: str) -> None:
    out.h(f"defensive-ai {__version__} - {title}")
    mode = "APPLY (changes allowed)" if ctx.get("apply") else "SAFE PREVIEW (nothing was changed)"
    print(f"Mode: {mode}   |   Internet: not used (air-gap guard on)")
    for d in ctx.get("decisions", []):
        print(f"Playbook chosen: {d['playbook']}  ({d['why']})")


def _print_findings(out: Out, findings: List[Dict[str, Any]], limit: int) -> None:
    if not findings:
        out.p("No weak spots found by the checks we can run here.")
        return
    shown = 0
    for f in findings:
        if shown >= limit:
            print(f"... and {len(findings) - shown} more (see the full report with --report).")
            break
        shown += 1
        print()
        print(f"{out.badge(f['severity'])}  {f['title']}")
        out.p("What we found:    " + f["what_we_found"], 2)
        out.p("Why it matters:   " + f["why_it_matters"], 2)
        out.p("What to do:       " + f["what_to_do"], 2)
        grade = f.get("evidence_grade")
        if grade or "evidence_grade" in f:
            note = EVIDENCE_TEXT.get(grade, "not graded")
            capped = (f.get("details") or {}).get("rule_severity")
            extra = f" [rule severity {capped}, capped at {f['severity']}: {grade} never exceeds WARNING]" if capped else ""
            out.p(f"Evidence:         {grade or 'ungraded'} - {note}{extra}", 2)
        if f.get("attack"):
            print(f"  Attack type (MITRE ATT&CK): {', '.join(f['attack'])}")
        if f.get("cve"):
            kev, epss = f.get("kev"), f.get("epss")
            if not kev:
                out.p("KEV:              no local CISA KEV snapshot", 2)
            elif kev.get("in_catalog"):
                extra = f", added {kev['date_added']}" if kev.get("date_added") else ""
                out.p(f"KEV:              in the CISA Known Exploited Vulnerabilities catalog{extra}", 2)
            else:
                out.p("KEV:              not in the CISA Known Exploited Vulnerabilities catalog", 2)
            if not epss:
                out.p("EPSS:             no local snapshot (run defensive-ai update-data --set epss); "
                      "scans never fetch", 2)
            elif epss.get("in_snapshot"):
                pct = 100 * float(epss["percentile"])
                model = f", {epss['model_version']}" if epss.get("model_version") else ""
                when = ""
                if epss.get("score_date"):
                    when = f" as of {str(epss['score_date'])[:10]}"
                out.p(f"EPSS:             {float(epss['score']):.5f} ({pct:.2f}th percentile){model}{when}", 2)
            else:
                out.p("EPSS:             no score for this CVE in the local snapshot", 2)


def _print_incidents(out: Out, incidents: List[Dict[str, Any]], kb: Dict[str, Any]) -> None:
    for inc in incidents:
        print()
        tag = "multi-vector attack" if inc["multi_vector"] else "single alert"
        print(f"{out.badge(inc['severity'])}  {inc['id']}: {tag}, danger score {inc['score']}/10")
        out.p("What we found:    " + inc["narrative"], 2)
        out.p("Evidence:         event_observed - " + EVIDENCE_TEXT["event_observed"], 2)
        names = [f"{t} {kb[t]['name']}" for t in inc["techniques"] if t in kb]
        top = max((kb[t] for t in inc["techniques"] if t in kb), key=lambda t: t["severity"], default=None)
        if top:
            out.p("Why it matters:   " + top["why_it_matters"], 2)
        if inc["tactics"]:
            out.p("Attack stages:    " + " -> ".join(inc["tactics"]), 2)
        if names:
            out.p("ATT&CK:           " + "; ".join(names), 2)
        if inc["affected_hosts"]:
            out.p("Affected:         " + ", ".join(inc["affected_hosts"]), 2)


def _print_mitigations(out: Out, ctx: Dict[str, Any]) -> None:
    mits = ctx.get("mitigations", [])
    out.h("What we're doing to protect you")
    if not mits:
        out.p("Nothing needs to change right now.")
        return
    label = {"planned": "READY (run again with --apply to do it)", "applied": "DONE",
             "staged": "STAGED (file written; reload or restart the service to take effect)",
             "needs-admin": "ACTION NEEDED: run with sudo to apply", "manual": "ACTION NEEDED: a person must do this",
             "failed": "FAILED (see commands)",
             "rolled-back": "ROLLED BACK (re-scan still saw the finding; the original file was restored)"}
    for m in mits:
        print(f"- {m['explain']}")
        print(f"    Status: {label.get(m['status'], m['status'])}")
        for c in m["commands"]:
            print(f"    $ {c}")
        if m.get("diff"):
            print("    Planned change (unified diff):")
            for line in m["diff"].splitlines() or ["(no changes)"]:
                print("    " + line)
    v = ctx.get("verify")
    if v:
        out.h("Verify (re-scan of targeted findings)")
        if v.get("rolled_back"):
            left = ", ".join(r["id"] for r in v.get("remaining") or []) or "(unspecified)"
            out.p("Re-scan still found: " + left + ". The backup was restored automatically. "
                  "The original files are byte-identical to what they were before apply.")
            if v.get("backup"):
                print(f"    Backup: {v['backup']}")
        elif v.get("ok"):
            checked = ", ".join(v.get("checked") or []) or "targeted findings"
            out.p("Re-scan: cleared (" + checked + ").")
            if v.get("pending_restart"):
                out.p("Still waiting on a service restart to clear: " + ", ".join(v["pending_restart"]) + ".")
            if v.get("backup"):
                print(f"    Backup (kept): {v['backup']}")


def _summary(out: Out, ctx: Dict[str, Any]) -> None:
    level = _overall(ctx)
    out.h("Bottom line")
    print(f"{out.badge(level)}  {LEVEL_MEANING[level]}")
    for p in ctx.get("reports_written", []):
        print(f"Report saved: {p}")


def _report_targets(args) -> Dict[str, str]:
    t = {}
    if getattr(args, "report", None):
        t["md"] = args.report
    if getattr(args, "json", None):
        t["json"] = args.json
    if getattr(args, "sarif", None):
        t["sarif"] = args.sarif
    return t


def _agent(args, **kw) -> DefensiveAgent:
    return DefensiveAgent(apply=getattr(args, "apply", False), airgap=not args.no_airgap_guard, **kw)



def _guard_host_writes(args) -> Optional[int]:
    """Refuse --apply / rollback on the live host unless in a container or flagged."""
    from .fixcycle import apply_allowed
    root = getattr(args, "root", "/")
    err = apply_allowed(root, getattr(args, "allow_host_apply", False))
    if err:
        print(err, file=sys.stderr)
        return 2
    return None


def cmd_scan(args, out: Out) -> int:
    if getattr(args, "apply", False):
        refused = _guard_host_writes(args)
        if refused is not None:
            return refused
    opts = {"root": args.root, "use_vulnhunter": not args.no_vulnhunter, "grab_banners": not args.no_banners,
            "target": args.target, "verify_packages": not args.version_only}
    if args.vulnhunter_results:
        opts["connector"] = VulnHunterConnector(results_dir=args.vulnhunter_results)
    ctx = _agent(args, scan_options=opts).scan(report_targets=_report_targets(args))
    _print_banner(out, ctx, "security check of this machine")
    scan = ctx.get("scan", {})
    print(f"Scanner used: {scan.get('engine', 'local')} - {scan.get('engine_message', '')}")
    listeners = scan.get("listeners", [])
    exposed = [l for l in listeners if not (l["address"].startswith("127.") or l["address"] == "::1")]
    print(f"Open network services: {len(exposed)} reachable from other machines, {len(listeners) - len(exposed)} local-only")
    out.h("What we found")
    _print_findings(out, ctx["findings"], args.limit)
    _print_mitigations(out, ctx)
    _summary(out, ctx)
    return _exit(ctx, args)


def _load_signals(path: str) -> List[Dict[str, Any]]:
    data = json.loads(Path(path).read_text())
    return data.get("signals", data) if isinstance(data, dict) else data


def _defend_output(out: Out, ctx: Dict[str, Any], title: str) -> None:
    from .common import attack_kb
    kb = {t["id"]: t for t in attack_kb()["techniques"]}
    _print_banner(out, ctx, title)
    print(f"Alerts received: {len(ctx.get('signals', []))}  ->  attacks identified: {len(ctx['incidents'])}")
    out.h("What we found (most dangerous first)")
    if not ctx["incidents"]:
        out.p("None of the alerts added up to an attack.")
    _print_incidents(out, ctx["incidents"], kb)
    _print_mitigations(out, ctx)
    _summary(out, ctx)


def cmd_defend(args, out: Out) -> int:
    if getattr(args, "apply", False):
        refused = _guard_host_writes(args)
        if refused is not None:
            return refused
    signals = _load_signals(args.signals) if args.signals else []
    if not signals and not args.auth_log:
        print("Nothing to analyze: give --signals FILE.json and/or --auth-log /var/log/auth.log")
        return 2
    ctx = _agent(args, scan_options={"root": args.root, "grab_banners": False}).defend(
        signals, auth_log=args.auth_log, report_targets=_report_targets(args))
    _defend_output(out, ctx, "live defense")
    return _exit(ctx, args)


def cmd_simulate(args, out: Out) -> int:
    signals = simulated_signals()
    ctx = DefensiveAgent(apply=False, airgap=not args.no_airgap_guard).run(
        "simulate", signals=signals, report_targets=_report_targets(args))
    print("SIMULATION: a made-up attack using documentation-only addresses. Nothing on this machine is touched.")
    _defend_output(out, ctx, "attack simulation")
    return 0


def cmd_playbooks(args, out: Out) -> int:
    pbs = load_playbooks()
    if args.show:
        pb = pbs.get(args.show)
        if not pb:
            print(f"No playbook called '{args.show}'. Try: defensive-ai playbooks")
            return 2
        out.h(pb["name"])
        out.p(pb["goal"].strip())
        print(f"Runs for jobs: {', '.join(pb['triggers']['jobs'])}")
        if pb["triggers"]["techniques"]:
            print(f"Also triggered by ATT&CK: {', '.join(pb['triggers']['techniques'])}")
        for i, s in enumerate(pb["steps"], 1):
            cond = f"  (only if: {s['when']})" if s.get("when") else ""
            print(f"  {i}. [{s['tool']}] {s.get('explain', '')}{cond}")
        return 0
    out.h("Playbooks the agent can follow")
    for pb in sorted(pbs.values(), key=lambda p: p["priority"]):
        print(f"- {pb['id']:<28} {pb['name']}")
        out.p(pb["goal"].strip(), 4)
    print("\nShow the steps of one: defensive-ai playbooks --show <id>")
    return 0


def cmd_status(args, out: Out) -> int:
    ctx = _agent(args, scan_options={"root": args.root}).status(report_targets=_report_targets(args))
    from .common import attack_kb, local_vulns
    out.h(f"defensive-ai {__version__} - status")
    print(f"Knowledge base: {len(attack_kb()['techniques'])} ATT&CK techniques ({attack_kb()['attack_version_reference'].split(' (')[0]})")
    print(f"Vulnerability rules: ruleset {local_vulns()['version']}")
    from .distro_data import load_snapshot
    for d in ("ubuntu", "debian"):
        sn = load_snapshot(d)
        print(f"Distro data ({d}): " + (f"{sn['_path']} (downloaded {sn.get('downloaded_at')})" if sn
                                         else "none - run `defensive-ai update-data` to enable verified package checks"))
    from . import kev_epss
    kev = kev_epss.load_kev()
    print("CISA KEV: " + (f"{kev['_path']} (catalog {kev.get('catalog_version')}, downloaded {kev.get('downloaded_at')})"
                           if kev else "none - run `defensive-ai update-data --set kev`"))
    epss = kev_epss.load_epss()
    print("FIRST EPSS: " + (f"{epss['_path']} (model {epss.get('model_version')}, score date {epss.get('score_date')}, "
                            f"downloaded {epss.get('downloaded_at')})"
                            if epss else "none - run `defensive-ai update-data --set epss` (not shipped; scans never fetch)"))
    print(f"Playbooks: {len(load_playbooks())}")
    print(f"VulnHunter: {VulnHunterConnector().describe()}")
    out.h("Can this box run with no internet?")
    for c in ctx["airgap"]["checks"]:
        print(f"{out.badge(c['status'])}  {c['check']}: {c['detail']}")
    _summary(out, ctx)
    return _exit(ctx, args)


def cmd_update_data(args, out: Out) -> int:
    """The only command that uses the network: download offline snapshots (distro security, CISA KEV, FIRST EPSS)."""
    from pathlib import Path
    from . import distro_data, kev_epss
    if getattr(args, "set", None):
        items = ["ubuntu", "debian", "kev", "epss"] if args.set == "all" else [args.set]
    else:
        items = ["ubuntu", "debian"] if args.distro == "all" else [args.distro]
    rc = 0
    repo_data = Path(distro_data.DATA_DIR).resolve()
    for item in items:
        try:
            if item in ("ubuntu", "debian"):
                out_dir = Path(args.out) if args.out else distro_data.user_data_dir()
                snap = distro_data.build_snapshot(item, packages=args.package or distro_data.DEFAULT_PACKAGES)
                path = distro_data.write_snapshot(snap, out_dir)
                if args.lock:
                    distro_data.update_lock(distro_data.lock_entry(snap, path), Path(args.lock))
                    print(f"  recorded date + sha256 in {args.lock}")
                n = sum(len(c) for rel in snap["packages"].values() for c in rel.values())
                print(f"{item}: wrote {path} ({n} package/release/CVE entries, downloaded {snap['downloaded_at']})")
            elif item == "kev":
                out_dir = Path(args.out) if args.out else kev_epss.user_feeds_dir()
                result = kev_epss.update_kev(out_dir)
                path, snap = result["path"], result["snap"]
                in_git = path.resolve().parent == repo_data
                if args.lock:
                    distro_data.update_lock(kev_epss.lock_entry("kev", snap, path, in_git), Path(args.lock))
                    print(f"  recorded date + sha256 in {args.lock}")
                print(f"kev: wrote {path} ({snap['count_in_catalog']} catalog CVEs, "
                      f"{len(snap['vulnerabilities'])} with details, downloaded {snap['downloaded_at']})")
            elif item == "epss":
                out_dir = Path(args.out) if args.out else kev_epss.user_feeds_dir()
                if Path(out_dir).resolve() == repo_data or repo_data in Path(out_dir).resolve().parents:
                    print("EPSS is not redistributed in this repo (see FIRST terms in "
                          "src/defensive_ai/kev_epss.py); writing to the user data directory instead.")
                    out_dir = kev_epss.user_feeds_dir()
                result = kev_epss.update_epss(out_dir)
                path, snap = result["path"], result["snap"]
                if args.lock:
                    distro_data.update_lock(kev_epss.lock_entry("epss", snap, path, False), Path(args.lock))
                    print(f"  recorded date + sha256 in {args.lock}")
                print(f"epss: wrote {path} ({len(snap['scores'])} scores, model {snap.get('model_version')}, "
                      f"score date {snap.get('score_date')}, downloaded {snap['downloaded_at']})")
            else:
                print(f"unknown data set {item!r}")
                rc = 1
                continue
        except Exception as e:  # network or parse error: report, keep the old snapshot
            print(f"{item}: download failed ({e}); the existing snapshot (if any) is unchanged.")
            rc = 1
            continue
        for src in snap["sources"]:
            print(f"  {src['url']}  sha256 {src['sha256']}  {src['bytes']} bytes (full official file)")
        print(f"  license: {snap['license']}")
    return rc


def _exit(ctx: Dict[str, Any], args) -> int:
    fail_on = getattr(args, "fail_on", None)
    if fail_on and LEVEL_RANK[_overall(ctx)] >= LEVEL_RANK[fail_on]:
        return 1
    return 0



def cmd_fix(args, out: Out) -> int:
    """Plan (default) or apply file-based SSH / Redis / Ollama fixes, then re-scan."""
    if getattr(args, "apply", False):
        refused = _guard_host_writes(args)
        if refused is not None:
            return refused
    opts = {"root": args.root, "use_vulnhunter": not args.no_vulnhunter, "grab_banners": not args.no_banners,
            "target": getattr(args, "target", "."), "verify_packages": not args.version_only}
    ctx = _agent(args, scan_options=opts).run("fix", report_targets=_report_targets(args))
    _print_banner(out, ctx, "file-based fixes (SSH, Redis bind, Ollama bind)")
    scan = ctx.get("scan", {})
    if scan:
        print(f"Scanner used: {scan.get('engine', 'local')} - {scan.get('engine_message', '')}")
    out.h("What we found")
    _print_findings(out, ctx.get("findings") or [], args.limit)
    _print_mitigations(out, ctx)
    _summary(out, ctx)
    return _exit(ctx, args)


def cmd_rollback(args, out: Out) -> int:
    """Restore the latest (or named) file backup written by --apply."""
    refused = _guard_host_writes(args)
    if refused is not None:
        return refused
    from .fixcycle import BackupError, latest_backup, restore_backup
    try:
        bdir = latest_backup(args.root, args.backup)
        info = restore_backup(bdir, args.root)
    except BackupError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    out.h("Rollback")
    out.p(f"Restored backup {info['backup']}.")
    for r in info["restored"]:
        print(f"- {r['path']}: {r['action']}" + (f"  sha256={r['sha256']}" if r.get("sha256") else ""))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="defensive-ai", description="Air-gapped defensive AI: find weak spots, spot attacks, explain them plainly.")
    p.add_argument("--version", action="version", version=f"defensive-ai {__version__}")
    p.add_argument("--no-color", action="store_true", help="plain text output")
    p.add_argument("--no-airgap-guard", action="store_true", help="allow internet connections during the run (not recommended)")
    sub = p.add_subparsers(dest="command", required=True)

    def reports(sp):
        sp.add_argument("--report", metavar="FILE.md", help="save a Markdown report")
        sp.add_argument("--json", metavar="FILE.json", help="save a JSON report")
        sp.add_argument("--sarif", metavar="FILE.sarif", help="save findings as SARIF 2.1.0")
        sp.add_argument("--fail-on", choices=["WARNING", "ACTION NEEDED", "CRITICAL"], help="exit 1 at or above this level")

    s = sub.add_parser("scan", help="check this machine for weak spots (read-only unless --apply)")
    s.add_argument("--root", default="/", help="filesystem root to inspect (default /)")
    s.add_argument("--target", default=".", help="source tree for VulnHunter (default .)")
    s.add_argument("--vulnhunter-results", metavar="DIR", help="import a *_VULNHUNT_RESULTS_* folder")
    s.add_argument("--no-vulnhunter", action="store_true", help="only use the built-in scanner")
    s.add_argument("--no-banners", action="store_true", help="do not read local service greetings")
    s.add_argument("--version-only", action="store_true",
                   help="match CVEs on the greeting's version string only (banner_only); skip the installed-package "
                        "check against distro data (baseline method for the corpus study)")
    s.add_argument("--limit", type=int, default=15, help="max findings to print")
    s.add_argument("--apply", action="store_true",
                   help="apply safe local fixes (needs root). Refused on the live host unless "
                        "you are inside a container or pass --allow-host-apply. File changes are "
                        "backed up first and rolled back if a re-scan still sees the finding.")
    s.add_argument("--allow-host-apply", action="store_true",
                   help="allow --apply to change this machine even when not running inside a container")
    reports(s)
    s.set_defaults(func=cmd_scan)

    d = sub.add_parser("defend", help="analyze alerts / auth logs and contain attacks")
    d.add_argument("--signals", metavar="FILE.json", help="alerts as a JSON list (see examples/signals.json)")
    d.add_argument("--auth-log", metavar="FILE", help="sshd auth log to check for password guessing")
    d.add_argument("--root", default="/")
    d.add_argument("--apply", action="store_true",
                   help="apply containment (needs root). Refused on the live host unless you are "
                        "inside a container or pass --allow-host-apply.")
    d.add_argument("--allow-host-apply", action="store_true",
                   help="allow --apply to change this machine even when not running inside a container")
    reports(d)
    d.set_defaults(func=cmd_defend)

    m = sub.add_parser("simulate", help="run a safe, made-up multi-vector attack to see the agent work")
    reports(m)
    m.set_defaults(func=cmd_simulate)

    pb = sub.add_parser("playbooks", help="list the playbooks or show one")
    pb.add_argument("--show", metavar="ID")
    pb.set_defaults(func=cmd_playbooks)

    fx = sub.add_parser("fix", help="plan or apply file-based SSH / Redis / Ollama bind fixes "
                                    "(dry-run default; unified diffs; backup + verify + rollback)")
    fx.add_argument("--root", default="/", help="filesystem root to inspect (default /)")
    fx.add_argument("--no-vulnhunter", action="store_true", help="only use the built-in scanner")
    fx.add_argument("--no-banners", action="store_true", help="do not read local service greetings")
    fx.add_argument("--version-only", action="store_true",
                    help="match CVEs on the greeting's version string only (banner_only)")
    fx.add_argument("--limit", type=int, default=15, help="max findings to print")
    fx.add_argument("--apply", action="store_true",
                    help="backup, apply, re-scan; roll back if the targeted finding remains. "
                         "Refused on the live host unless inside a container or --allow-host-apply.")
    fx.add_argument("--allow-host-apply", action="store_true",
                    help="allow --apply to change this machine even when not running inside a container")
    reports(fx)
    fx.set_defaults(func=cmd_fix)

    rb = sub.add_parser("rollback", help="restore the last backup written by fix/scan --apply")
    rb.add_argument("--root", default="/")
    rb.add_argument("--backup", metavar="DIR", help="backup directory (default: the latest under "
                    "<root>/var/lib/defensive-ai/backups/)")
    rb.add_argument("--allow-host-apply", action="store_true",
                    help="allow rollback to change this machine even when not running inside a container")
    rb.set_defaults(func=cmd_rollback)

    st = sub.add_parser("status", help="health and air-gap readiness of this box")
    st.add_argument("--root", default="/")
    reports(st)
    st.set_defaults(func=cmd_status)

    ud = sub.add_parser("update-data", help="download offline data snapshots (uses the network; scans never do)")
    ud.add_argument("--distro", choices=["ubuntu", "debian", "all"], default="all",
                    help="distro security snapshots (default: all). Ignored when --set is given.")
    ud.add_argument("--set", dest="set", choices=["ubuntu", "debian", "kev", "epss", "all"],
                    help="which snapshot to refresh: distro data, CISA KEV, FIRST EPSS, or all")
    ud.add_argument("--package", action="append", metavar="SOURCE_PKG",
                    help="source package to keep for distro snapshots (repeatable; default: openssh)")
    ud.add_argument("--out", metavar="DIR", help="output folder (distro default: ~/.local/share/defensive-ai/distro; "
                    "KEV/EPSS default: ~/.local/share/defensive-ai/feeds). EPSS is never written into the repo.")
    ud.add_argument("--lock", metavar="LOCK.json", help="also record date + sha256 in this lock file "
                    "(maintainers: src/defensive_ai/data/LOCK.json)")
    ud.set_defaults(func=cmd_update_data)
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    color = sys.stdout.isatty() and not args.no_color and not os.environ.get("NO_COLOR")
    return args.func(args, Out(color))


if __name__ == "__main__":
    sys.exit(main())
