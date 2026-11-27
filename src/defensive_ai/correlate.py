"""Multi-vector signal correlation: turn many separate alerts into a few ranked incidents."""
from __future__ import annotations

import math
import re
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional

from .common import attack_kb, is_local_address

# Signal types where the actor (src) is the attacker coming in.
INBOUND = {"port_scan", "port_scan_external", "service_probe", "ssh_failed_login", "auth_failure_burst",
           "password_spray", "credential_stuffing", "login_success_after_failures", "unusual_login",
           "exploit_attempt", "traffic_flood", "ssh_lateral", "internal_exploit_attempt"}
# Signal types where src is OUR host talking out to an attacker-controlled target.
OUTBOUND = {"beacon_outbound", "dns_tunnel", "unknown_tls_outbound", "large_outbound_transfer",
            "exfil_alt_protocol", "tool_download"}
# Signals that mean the attacker got further than knocking.
SUCCESS = {"login_success_after_failures", "credential_file_access", "large_outbound_transfer",
           "mass_file_encryption", "authorized_keys_modified", "logs_cleared", "firewall_disabled"}

SIGNAL_PLAIN = {
    "port_scan": "scanned for open doors (ports)",
    "port_scan_external": "scanned for open doors (ports) from outside",
    "ssh_failed_login": "tried to guess SSH passwords",
    "password_spray": "tried one password against many accounts",
    "credential_stuffing": "tried leaked username/password pairs",
    "login_success_after_failures": "successfully logged in after many failed guesses",
    "credential_file_access": "tried to read the stored password file",
    "beacon_outbound": "started regularly 'phoning home' to an outside server",
    "large_outbound_transfer": "sent a large amount of data out",
    "dns_tunnel": "hid messages inside DNS lookups",
    "authorized_keys_modified": "added a login key as a back door",
    "firewall_disabled": "turned off the firewall",
    "logs_cleared": "erased system logs",
    "mass_file_encryption": "started scrambling files (ransomware)",
    "traffic_flood": "flooded the network with traffic",
    "exploit_attempt": "tried to exploit a known software flaw",
    "tool_download": "downloaded tools from outside",
}


def _ts(value: Any) -> float:
    if value is None:
        return 0.0
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return 0.0
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def techniques_for_signal(signal_type: str) -> List[Dict[str, Any]]:
    return [t for t in attack_kb()["techniques"] if signal_type in t["signal_types"]]


def _label(score: float) -> str:
    if score >= 9:
        return "CRITICAL"
    if score >= 7:
        return "ACTION NEEDED"
    if score >= 4:
        return "WARNING"
    return "OK"


class _UF:
    def __init__(self, n: int):
        self.p = list(range(n))

    def find(self, x: int) -> int:
        while self.p[x] != x:
            self.p[x] = self.p[self.p[x]]
            x = self.p[x]
        return x

    def union(self, a: int, b: int) -> None:
        self.p[self.find(a)] = self.find(b)


def correlate(signals: Iterable[Dict[str, Any]], window_minutes: float = 30.0) -> List[Dict[str, Any]]:
    sigs = [dict(s) for s in signals if s.get("type")]
    for s in sigs:
        s["_t"] = _ts(s.get("time"))
    sigs.sort(key=lambda s: s["_t"])
    n = len(sigs)
    uf = _UF(n)
    window = window_minutes * 60
    by_entity: Dict[str, List[int]] = defaultdict(list)
    for i, s in enumerate(sigs):
        for ent in {s.get("src"), s.get("target")} - {None, ""}:
            for j in by_entity[ent]:
                if abs(sigs[j]["_t"] - s["_t"]) <= window or not s["_t"] or not sigs[j]["_t"]:
                    uf.union(i, j)
            by_entity[ent].append(i)

    groups: Dict[int, List[Dict[str, Any]]] = defaultdict(list)
    for i, s in enumerate(sigs):
        groups[uf.find(i)].append(s)

    order = attack_kb()["tactic_order"]
    incidents = []
    for members in groups.values():
        techniques: Dict[str, Dict[str, Any]] = {}
        for s in members:
            for t in techniques_for_signal(s["type"]):
                techniques[t["id"]] = t
        tactics = sorted({tac for t in techniques.values() for tac in t["tactics"]},
                         key=lambda x: order.index(x) if x in order else 99)
        attackers = sorted({s["src"] for s in members if s["type"] in INBOUND and s.get("src")})
        c2 = sorted({s["target"] for s in members if s["type"] in OUTBOUND and s.get("target")})
        victims = sorted({s["target"] for s in members if s["type"] in INBOUND and s.get("target")}
                         | {s["src"] for s in members if s["type"] in OUTBOUND and s.get("src")}
                         | {s.get("host") or s.get("target") for s in members
                            if s["type"] not in INBOUND | OUTBOUND and (s.get("host") or s.get("target"))})
        users = sorted({s["user"] for s in members if s.get("user") and s["type"] in SUCCESS})
        succeeded = sorted({s["type"] for s in members if s["type"] in SUCCESS})
        base = max((t["severity"] for t in techniques.values()), default=1)
        score = base + 1.0 * max(0, len(tactics) - 1) + (2.0 if succeeded else 0) + math.log2(max(1, len(victims)))
        score = round(min(10.0, score), 1)
        stages = [SIGNAL_PLAIN.get(s["type"], s["type"].replace("_", " ")) for s in members]
        dedup_stages = list(dict.fromkeys(stages))
        who = attackers[0] if attackers else (c2[0] if c2 else "an unknown source")
        narrative = f"Activity linked to {who}: " + "; then ".join(dedup_stages) + "."
        incidents.append({
            "id": "",
            "severity": _label(score), "score": score,
            "evidence_grade": "event_observed",
            "multi_vector": len({s["type"] for s in members}) > 1,
            "signal_count": len(members), "signal_types": sorted({s["type"] for s in members}),
            "techniques": sorted(techniques), "tactics": tactics,
            "furthest_stage": tactics[-1] if tactics else None,
            "attackers": attackers, "c2_destinations": c2, "affected_hosts": sorted(v for v in victims if v),
            "compromised_users": users, "success_indicators": succeeded,
            "first_seen": min(s["_t"] for s in members), "last_seen": max(s["_t"] for s in members),
            "narrative": narrative,
            "internal_attackers": [a for a in attackers if is_local_address(a)],
        })
    incidents.sort(key=lambda x: (-x["score"], -x["signal_count"]))
    for k, inc in enumerate(incidents, 1):
        inc["id"] = f"INC-{k:03d}"
    return incidents


# --------------------------------------------------------------------------------------
# auth.log ingestion (sshd)
# --------------------------------------------------------------------------------------

FAILED = re.compile(r"Failed (?:password|publickey) for (?:invalid user )?(\S+) from (\S+)")
INVALID = re.compile(r"Invalid user (\S+) from (\S+)")
ACCEPTED = re.compile(r"Accepted \S+ for (\S+) from (\S+)")
ISO_TS = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})")
SYSLOG_TS = re.compile(r"^([A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2})")


def _line_time(line: str, year: int) -> Optional[str]:
    m = ISO_TS.match(line)
    if m:
        return m.group(1)
    m = SYSLOG_TS.match(line)
    if m:
        try:
            return datetime.strptime(f"{year} {m.group(1)}", "%Y %b %d %H:%M:%S").isoformat()
        except ValueError:
            return None
    return None


def signals_from_auth_log(text: str, host: str = "this-box", threshold: int = 5,
                          spray_users: int = 5, year: Optional[int] = None) -> List[Dict[str, Any]]:
    year = year or datetime.now().year
    fails: Dict[str, List[tuple]] = defaultdict(list)
    signals: List[Dict[str, Any]] = []
    for line in text.splitlines():
        t = _line_time(line, year)
        m = FAILED.search(line) or INVALID.search(line)
        if m:
            fails[m.group(2)].append((t, m.group(1)))
            continue
        m = ACCEPTED.search(line)
        if m and len(fails.get(m.group(2), [])) >= threshold:
            signals.append({"type": "login_success_after_failures", "src": m.group(2), "target": host,
                            "user": m.group(1), "time": t,
                            "detail": f"login as {m.group(1)} after {len(fails[m.group(2)])} failures"})
    for ip, items in fails.items():
        if len(items) < threshold:
            continue
        users = {u for _, u in items}
        signals.append({"type": "password_spray" if len(users) >= spray_users else "ssh_failed_login",
                        "src": ip, "target": host, "count": len(items), "time": items[0][0],
                        "detail": f"{len(items)} failed SSH logins for {len(users)} username(s)"})
    return signals
