"""The shared toolbox. Every tool the single defensive agent can use lives here.

Each tool has the signature ``tool(ctx, **args) -> dict`` where ``ctx`` is the agent's working
memory for the current job. Playbooks reference tools by name.
"""
from __future__ import annotations

import hashlib
import json
import os
import socket
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from . import __version__
from .common import (DATA_DIR, LEVEL_MEANING, LEVEL_RANK, AirGapViolation, airgap_guard, attack_kb,
                     is_local_address, local_vulns, worst)
from .correlate import correlate, signals_from_auth_log
from .mitigate import actions_from_findings, actions_from_incidents, run_actions
from .fixcycle import prefer_bind_loopback
from .scanner import VulnHunterConnector, scan


def scan_local_system(ctx: Dict[str, Any], **args) -> Dict[str, Any]:
    """Scan with VulnHunter (if configured) and the built-in offline scanner."""
    opts = ctx.get("scan_options", {})
    result = scan(root=args.get("root", opts.get("root", "/")), proc_root=opts.get("proc_root"),
                  target=args.get("target", opts.get("target", ".")),
                  use_vulnhunter=args.get("use_vulnhunter", opts.get("use_vulnhunter", True)),
                  grab_banners=args.get("grab_banners", opts.get("grab_banners", True)),
                  connector=opts.get("connector"), check_installed=opts.get("check_installed"),
                  verify_packages=opts.get("verify_packages", True),
                  **({"banner_fn": opts["banner_fn"]} if "banner_fn" in opts else {}))
    data = result.to_dict()
    only = args.get("only")
    if only:
        data["findings"] = [f for f in data["findings"] if any(f["id"].startswith(p) for p in only)]
    ctx["scan"] = data
    ctx.setdefault("findings", [])
    known = {f["id"] for f in ctx["findings"]}
    ctx["findings"] += [f for f in data["findings"] if f["id"] not in known]
    return {"engine": data["engine"], "engine_message": data["engine_message"],
            "count": len(data["findings"]), "overall": worst(f["severity"] for f in data["findings"])}


def lookup_attack_pattern(ctx: Dict[str, Any], ids: Optional[List[str]] = None, query: Optional[str] = None,
                          **_) -> Dict[str, Any]:
    """Look up techniques in the bundled offline ATT&CK knowledge base."""
    kb = attack_kb()["techniques"]
    wanted = set(ids or [])
    if not ids and not query:
        wanted |= {t for f in ctx.get("findings", []) for t in f.get("attack", [])}
        wanted |= {t for inc in ctx.get("incidents", []) for t in inc.get("techniques", [])}
    hits = []
    for t in kb:
        if t["id"] in wanted:
            hits.append(t)
        elif query and (query.lower() in t["name"].lower() or query.lower() in t["plain_language"].lower()
                        or query.upper() == t["id"]):
            hits.append(t)
    ctx.setdefault("techniques", {})
    for t in hits:
        ctx["techniques"][t["id"]] = t
    return {"count": len(hits), "ids": [t["id"] for t in hits]}


def correlate_signals(ctx: Dict[str, Any], window_minutes: float = 30.0, auth_log: Optional[str] = None,
                      types: Optional[List[str]] = None, **_) -> Dict[str, Any]:
    """Correlate many alerts (and optionally an sshd auth log) into ranked incidents."""
    signals = list(ctx.get("signals", []))
    auth_log = auth_log or ctx.get("auth_log")
    if auth_log and not ctx.get("_auth_log_ingested"):
        text = Path(auth_log).read_text(errors="replace")
        new = signals_from_auth_log(text, host=ctx.get("hostname", socket.gethostname()))
        signals += new
        ctx["signals"] = signals
        ctx["_auth_log_ingested"] = True
    if types:
        signals = [s for s in signals if s.get("type") in types]
    incidents = correlate(signals, window_minutes=window_minutes)
    ctx.setdefault("incidents", [])
    known_attackers = {a for i in ctx["incidents"] for a in i["attackers"]}
    known_types = {t for i in ctx["incidents"] for t in i["signal_types"]}
    for inc in incidents:
        covered = (set(inc["attackers"]) <= known_attackers) if inc["attackers"] else (set(inc["signal_types"]) <= known_types)
        if not (ctx["incidents"] and covered):
            ctx["incidents"].append(inc)
    ctx["incidents"].sort(key=lambda x: -x["score"])
    for k, inc in enumerate(ctx["incidents"], 1):
        inc["id"] = f"INC-{k:03d}"
    return {"incidents": len(incidents), "signals": len(signals),
            "overall": worst(i["severity"] for i in incidents)}


def run_mitigation(ctx: Dict[str, Any], source: str = "findings", actions: Optional[List[str]] = None,
                   min_severity: str = "WARNING", **_) -> Dict[str, Any]:
    """Plan (dry-run) or apply (--apply) defensive actions for findings or incidents."""
    if source == "incidents":
        planned = actions_from_incidents(ctx.get("incidents", []))
    else:
        planned = actions_from_findings(ctx.get("findings", []), LEVEL_RANK.get(min_severity, 1))
        planned = prefer_bind_loopback(planned, ctx.get("scan_options", {}).get("root", "/"))
    if actions:
        planned = [a for a in planned if a["type"] in actions]
    done = ctx.setdefault("_mitigation_keys", set())
    verify_report = {}
    results = run_actions(planned, apply=ctx.get("apply", False), backend=ctx.get("firewall_backend"),
                          runner=ctx.get("runner") or __import__("subprocess").run,
                          is_root=ctx.get("is_root"), root=ctx.get("scan_options", {}).get("root", "/"), done=done,
                          verify=ctx.get("apply", False), verify_fn=ctx.get("verify_fn"),
                          verify_report=verify_report)
    ctx.setdefault("mitigations", []).extend(results)
    if verify_report:
        ctx["verify"] = verify_report
        # Refresh findings so the report and CLI reflect the post-apply (or
        # post-rollback) tree, not the stale pre-apply scan.
        if ctx.get("apply") and (verify_report.get("ok") or verify_report.get("rolled_back")
                                 or verify_report.get("checked") or verify_report.get("pending_restart")):
            from .scanner import scan as _rescan
            root = ctx.get("scan_options", {}).get("root", "/")
            result = _rescan(root=root, use_vulnhunter=False, grab_banners=False, verify_packages=False)
            ctx["findings"] = [f.to_dict() for f in result.findings]
            if ctx.get("scan") is not None:
                ctx["scan"]["findings"] = ctx["findings"]
    counts: Dict[str, int] = {}
    for r in results:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    return {"actions": len(results), "by_status": counts}


def check_airgap_readiness(ctx: Dict[str, Any], **_) -> Dict[str, Any]:
    """Prove the box can do its job with no internet connection."""
    checks = []

    def add(name, ok, detail, level_if_bad="ACTION NEEDED"):
        checks.append({"check": name, "status": "OK" if ok else level_if_bad, "detail": detail})

    try:
        kb = attack_kb()
        add("Offline ATT&CK knowledge base", len(kb["techniques"]) > 0, f"{len(kb['techniques'])} techniques bundled")
    except Exception as exc:
        add("Offline ATT&CK knowledge base", False, str(exc), "CRITICAL")
    try:
        db = local_vulns()
        n = sum(len(db[k]) for k in ("port_rules", "banner_rules", "component_rules", "sshd_rules", "permission_rules"))
        add("Offline vulnerability rules", n > 0, f"{n} rules bundled (ruleset {db['version']})")
    except Exception as exc:
        add("Offline vulnerability rules", False, str(exc), "CRITICAL")
    digests = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()[:16] for p in sorted(DATA_DIR.glob("*.json"))}
    from .playbooks import load_playbooks
    try:
        pbs = load_playbooks()
        add("Playbooks", len(pbs) > 0, f"{len(pbs)} playbooks load and validate")
    except Exception as exc:
        add("Playbooks", False, str(exc), "CRITICAL")
    blocked = False
    with airgap_guard(True):
        try:
            socket.create_connection(("192.0.2.1", 443), timeout=0.2)
        except AirGapViolation:
            blocked = True
        except OSError:
            blocked = False
    add("Internet guard", blocked, "outbound internet connections are blocked during agent runs" if blocked
        else "guard did not block a test connection", "CRITICAL")
    try:
        with airgap_guard(True):
            scan(root=ctx.get("scan_options", {}).get("root", "/"), use_vulnhunter=False, grab_banners=False,
                 check_installed=False)
        add("Local scanner runs offline", True, "self-test completed with the internet guard on")
    except AirGapViolation as exc:
        add("Local scanner runs offline", False, str(exc), "CRITICAL")
    conn = VulnHunterConnector()
    if conn.url:
        from urllib.parse import urlparse
        host = urlparse(conn.url).hostname or ""
        add("VulnHunter bridge is on-site", is_local_address(host), f"VULNHUNTER_URL host = {host}", "WARNING")
    else:
        add("VulnHunter connection", True, conn.describe())
    proxies = [k for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy") if os.environ.get(k)]
    add("No internet proxy required", True, "proxy variables set but unused: " + ", ".join(proxies) if proxies
        else "no proxy configured or needed")
    overall = worst(c["status"] for c in checks)
    ctx["airgap"] = {"overall": overall, "checks": checks, "data_sha256": digests}
    return {"overall": overall, "checks": len(checks)}


# --------------------------------------------------------------------------------------
# Reports
# --------------------------------------------------------------------------------------

def _overall(ctx: Dict[str, Any]) -> str:
    levels = [f["severity"] for f in ctx.get("findings", [])] + [i["severity"] for i in ctx.get("incidents", [])]
    if ctx.get("airgap"):
        levels.append(ctx["airgap"]["overall"])
    return worst(levels)


def render_markdown(ctx: Dict[str, Any]) -> str:
    lines = [f"# defensive-ai report", "", f"- Generated: {ctx.get('generated_at')}",
             f"- Job: `{ctx.get('job')}`  |  Mode: {'APPLY' if ctx.get('apply') else 'dry-run (nothing changed)'}",
             f"- Overall status: **{_overall(ctx)}** - {LEVEL_MEANING[_overall(ctx)]}",
             f"- Playbooks run: {', '.join(ctx.get('playbooks_run', [])) or 'none'}", ""]
    if ctx.get("scan"):
        lines += [f"Scanner: {ctx['scan']['engine']} - {ctx['scan']['engine_message']}", ""]
    if ctx.get("incidents"):
        lines += ["## Attacks we pieced together", ""]
        for inc in ctx["incidents"]:
            lines += [f"### {inc['id']} [{inc['severity']}] score {inc['score']}/10",
                      f"- **What we found:** {inc['narrative']}",
                      f"- **ATT&CK:** {', '.join(inc['techniques'])} (stages: {' -> '.join(inc['tactics'])})",
                      f"- **Affected:** {', '.join(inc['affected_hosts']) or 'n/a'}", ""]
    if ctx.get("findings"):
        lines += ["## Weak spots on this machine", ""]
        for f in ctx["findings"]:
            lines += [f"### [{f['severity']}] {f['title']}", f"- **What we found:** {f['what_we_found']}",
                      f"- **Why it matters:** {f['why_it_matters']}", f"- **What to do:** {f['what_to_do']}",
                      f"- **Evidence:** {f.get('evidence_grade') or 'ungraded'}"
                      + (f" (rule severity {f['details']['rule_severity']}, capped)" if (f.get('details') or {}).get('rule_severity') else ""),
                      f"- **ATT&CK:** {', '.join(f['attack'])}" + (f"  |  Ref: {f['reference']}" if f.get("reference") else ""), ""]
    if ctx.get("mitigations"):
        lines += ["## What we're doing to protect you", "", "| Status | Action | Command(s) |", "|---|---|---|"]
        for m in ctx["mitigations"]:
            lines.append(f"| {m['status']} | {m['explain']} | `{' ; '.join(m['commands'])}` |")
            if m.get("diff"):
                lines += ["", "```diff", m["diff"].rstrip(), "```", ""]
        if ctx.get("verify"):
            v = ctx["verify"]
            if v.get("rolled_back"):
                lines += ["Verify failed; the backup was restored. Remaining: "
                          + ", ".join(r["id"] for r in v.get("remaining") or []) + ".", ""]
            elif v.get("ok"):
                lines += ["Re-scan: targeted findings cleared"
                          + (("; pending restart: " + ", ".join(v["pending_restart"])) if v.get("pending_restart") else "")
                          + ".", ""]
        lines.append("")
    if ctx.get("airgap"):
        lines += ["## Air-gap readiness", "", "| Status | Check | Detail |", "|---|---|---|"]
        lines += [f"| {c['status']} | {c['check']} | {c['detail']} |" for c in ctx["airgap"]["checks"]]
        lines.append("")
    return "\n".join(lines)


def to_sarif(ctx: Dict[str, Any]) -> Dict[str, Any]:
    level = {"CRITICAL": "error", "ACTION NEEDED": "error", "WARNING": "warning", "OK": "note"}
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "defensive-ai", "version": __version__,
                                          "informationUri": "https://github.com/anurag-gr/defensive-ai"}},
                      "results": [{"ruleId": f["id"], "level": level.get(f["severity"], "note"),
                                   "message": {"text": f"{f['title']}: {f['what_we_found']}"},
                                   "properties": {"attack": f["attack"], "source": f["source"],
                                                  "evidence_grade": f.get("evidence_grade"),
                                                  "check_id": f.get("check_id"), "cve": f.get("cve"),
                                                  "kev": f.get("kev"), "epss": f.get("epss"),
                                                  **({"rule_severity": f["details"]["rule_severity"]}
                                                     if (f.get("details") or {}).get("rule_severity") else {})}}
                                  for f in ctx.get("findings", [])]}]}


def _jsonable(ctx: Dict[str, Any]) -> Dict[str, Any]:
    keep = ("job", "generated_at", "apply", "playbooks_run", "decisions", "scan", "findings", "incidents",
            "mitigations", "airgap", "steps_log")
    out = {"schema": "findings-v2"}
    out.update({k: ctx[k] for k in keep if k in ctx})
    out["overall"] = _overall(ctx)
    return json.loads(json.dumps(out, default=str))


def write_report(ctx: Dict[str, Any], path: Optional[str] = None, formats: Optional[List[str]] = None, **_) -> Dict[str, Any]:
    """Write the report as Markdown / JSON / text / SARIF. Without a path, keeps it in memory."""
    ctx["report_markdown"] = render_markdown(ctx)
    written = []
    targets = dict(ctx.get("report_targets", {})) if ctx.get("_final") else {}
    if path:
        for fmt in formats or ["md"]:
            targets[fmt] = path if len(formats or ["md"]) == 1 else str(Path(path).with_suffix("." + fmt))
    for fmt, p in targets.items():
        Path(p).parent.mkdir(parents=True, exist_ok=True)
        if fmt == "json":
            Path(p).write_text(json.dumps(_jsonable(ctx), indent=2))
        elif fmt == "sarif":
            Path(p).write_text(json.dumps(to_sarif(ctx), indent=2))
        else:
            Path(p).write_text(ctx["report_markdown"])
        written.append(p)
    rw = ctx.setdefault("reports_written", [])
    rw.extend(p for p in written if p not in rw)
    return {"written": written}


TOOLS: Dict[str, Callable[..., Dict[str, Any]]] = {
    "scan_local_system": scan_local_system,
    "lookup_attack_pattern": lookup_attack_pattern,
    "correlate_signals": correlate_signals,
    "run_mitigation": run_mitigation,
    "write_report": write_report,
    "check_airgap_readiness": check_airgap_readiness,
}


def new_context(job: str, **kw) -> Dict[str, Any]:
    ctx = {"job": job, "generated_at": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
           "apply": False, "findings": [], "incidents": [], "mitigations": [], "playbooks_run": [],
           "decisions": [], "steps_log": []}
    ctx.update(kw)
    return ctx
