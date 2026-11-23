"""The single defensive agent.

One agent, one working memory (``ctx``), many playbooks, one shared toolbox. The agent never
spawns other agents or hands work to other bots: for each job it repeatedly decides which
playbook fits what it currently knows, runs it with toolbox tools, and re-decides until no
further playbook applies.
"""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from .common import airgap_guard
from .playbooks import execute, load_playbooks
from .toolbox import new_context, write_report


def _known_techniques(ctx: Dict[str, Any]) -> set:
    t = {a for f in ctx.get("findings", []) for a in f.get("attack", [])}
    t |= {a for i in ctx.get("incidents", []) for a in i.get("techniques", [])}
    return t


class DefensiveAgent:
    def __init__(self, apply: bool = False, airgap: bool = True, max_rounds: int = 6, **ctx_overrides: Any):
        self.apply = apply
        self.airgap = airgap
        self.max_rounds = max_rounds
        self.ctx_overrides = ctx_overrides
        self.playbooks = load_playbooks()

    # -- decide -------------------------------------------------------------------------
    def select_next(self, ctx: Dict[str, Any], job: str) -> Optional[Dict[str, Any]]:
        known = _known_techniques(ctx)
        done = set(ctx.get("playbooks_run", []))
        candidates = []
        for pb in self.playbooks.values():
            if pb["id"] in done or job not in pb["triggers"]["jobs"]:
                continue
            wanted = pb["triggers"]["techniques"]
            if not wanted:
                candidates.append((pb["priority"], pb, "it handles every '%s' job" % job))
                continue
            hit = sorted(t for t in known if any(t == w or t.startswith(w + ".") for w in wanted))
            if hit:
                candidates.append((pb["priority"], pb, "techniques seen: " + ", ".join(hit)))
        if not candidates:
            return None
        candidates.sort(key=lambda c: c[0])
        prio, pb, why = candidates[0]
        ctx["decisions"].append({"playbook": pb["id"], "why": why})
        return pb

    # -- act ----------------------------------------------------------------------------
    def run(self, job: str, signals: Optional[List[Dict[str, Any]]] = None, auth_log: Optional[str] = None,
            report_targets: Optional[Dict[str, str]] = None, **extra: Any) -> Dict[str, Any]:
        ctx = new_context(job, apply=self.apply, signals=list(signals or []), auth_log=auth_log,
                          report_targets=report_targets or {}, **self.ctx_overrides, **extra)
        started = time.time()
        with airgap_guard(self.airgap):
            for _ in range(self.max_rounds):
                pb = self.select_next(ctx, job)
                if pb is None:
                    break
                execute(pb, ctx)
            ctx["_final"] = True
            write_report(ctx)
        ctx["elapsed_seconds"] = round(time.time() - started, 2)
        return ctx

    def scan(self, **kw) -> Dict[str, Any]:
        return self.run("scan", **kw)

    def defend(self, signals: List[Dict[str, Any]], auth_log: Optional[str] = None, **kw) -> Dict[str, Any]:
        return self.run("defend", signals=signals, auth_log=auth_log, **kw)

    def status(self, **kw) -> Dict[str, Any]:
        return self.run("status", **kw)


def simulated_signals(now: Optional[datetime] = None) -> List[Dict[str, Any]]:
    """A realistic multi-vector attack built from documentation-only IP ranges (RFC 5737)."""
    now = now or datetime.now(timezone.utc)
    t = lambda m: (now - timedelta(minutes=m)).isoformat()  # noqa: E731
    attacker, server, c2, other = "198.51.100.23", "192.168.50.10", "203.0.113.50", "198.51.100.77"
    sig = [
        {"type": "port_scan", "src": attacker, "target": server, "time": t(25), "detail": "1,024 ports probed in 40s"},
        {"type": "ssh_failed_login", "src": attacker, "target": server, "time": t(20), "count": 312,
         "detail": "312 failed SSH logins for user 'admin'"},
        {"type": "password_spray", "src": attacker, "target": server, "time": t(16), "count": 58,
         "detail": "Password 'Winter2026!' tried for 58 accounts"},
        {"type": "login_success_after_failures", "src": attacker, "target": server, "user": "backup", "time": t(12),
         "detail": "SSH login as 'backup' succeeded after 370 failures"},
        {"type": "credential_file_access", "src": "backup", "target": server, "host": server, "time": t(10),
         "detail": "process 'python3' read /etc/shadow"},
        {"type": "beacon_outbound", "src": server, "target": c2, "time": t(8), "detail": "HTTPS check-in every 60s"},
        {"type": "large_outbound_transfer", "src": server, "target": c2, "time": t(3), "detail": "1.8 GB sent in 4 min"},
        # A second, unrelated and weaker vector so prioritisation is visible.
        {"type": "port_scan", "src": other, "target": "192.168.50.20", "time": t(5), "detail": "slow scan of 20 ports"},
    ]
    return sig
