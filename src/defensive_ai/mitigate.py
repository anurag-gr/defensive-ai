"""Turn findings / incidents into concrete defensive actions. Dry-run by default.

Only a small allow-list of *local, reversible* actions can ever be applied automatically
(firewall blocks, closing ports, enabling the firewall, tightening file permissions, staging an
SSH hardening file, rebinding Redis/Ollama to loopback). Everything else is printed as a manual
step for a human.

File-based actions (harden_ssh, bind_loopback, fix_permissions) produce a unified diff in
dry-run. Apply copies each target aside first, writes the change, re-scans the targeted
finding, and restores the backup if the finding is still present. Manual restore:
``defensive-ai rollback``. The CLI refuses to apply on the live host unless the process is
inside a container or ``--allow-host-apply`` is given (see ``fixcycle.apply_allowed``).
"""
from __future__ import annotations

import ipaddress
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from .common import euid
from .fixcycle import (
    SSH_DROPIN,
    apply_file_change,
    create_backup,
    listener_finding,
    planned_change,
    prefer_bind_loopback,
    restore_backup,
    try_live_rebind,
    unified_diff,
    verify_finding_ids,
)

AUTO_APPLICABLE = {
    "block_ip", "block_outbound", "close_port", "enable_firewall",
    "fix_permissions", "harden_ssh", "bind_loopback",
}

EXPLAIN = {
    "block_ip": "Block all incoming traffic from {ip}.",
    "block_outbound": "Stop this network from sending anything to {ip}.",
    "close_port": "Close port {port}/{proto} to other machines.",
    "enable_firewall": "Turn on the firewall: block incoming connections by default, keep SSH open.",
    "fix_permissions": "Restrict {path} to permissions {mode}.",
    "harden_ssh": "Tighten SSH login settings: {settings}.",
    "bind_loopback": "Bind {service} to 127.0.0.1 only (this machine), so other machines cannot reach it.",
    "lock_account": "Lock the account '{user}' and end its sessions until the owner resets it.",
    "isolate_host": "Disconnect {host} from the network (keep it powered on for investigation).",
    "update_package": "Update {package} to a fixed version (package manager, offline mirror, or patched image).",
    "code_fix": "Apply the code fix VulnHunter proposed for {finding}.",
    "review_ports": "Review these open ports and close any you do not use: {ports}.",
    "review_config": "Review recent scheduled-task and configuration changes.",
}

UPDATE_EXPLAIN = {
    "container": "Rebuild or pull a patched image for the container '{container}' (it serves {package}), then recreate it.",
    "apt": "Update {package} with apt (from your offline package mirror if the box has no internet).",
    "apk": "Update {package} with apk (from your offline package mirror if the box has no internet).",
    "dnf": "Update {package} with dnf (from your offline package mirror if the box has no internet).",
    "unknown": "Update {package} to a fixed version: system package manager, or a patched image if it runs in a container.",
}


def _valid_ip(ip: str) -> bool:
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


def detect_backend(which: Callable = shutil.which) -> str:
    if which("ufw"):
        return "ufw"
    if which("nft"):
        return "nft"
    return "iptables"


def commands_for(action: Dict[str, Any], backend: str) -> List[List[str]]:
    t = action["type"]
    if t == "block_ip":
        ip = action["ip"]
        return {"ufw": [["ufw", "insert", "1", "deny", "from", ip]],
                "nft": [["nft", "add", "rule", "inet", "filter", "input", "ip" if ":" not in ip else "ip6", "saddr", ip, "drop"]],
                "iptables": [["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"]]}[backend]
    if t == "block_outbound":
        ip = action["ip"]
        return {"ufw": [["ufw", "insert", "1", "deny", "out", "to", ip]],
                "nft": [["nft", "add", "rule", "inet", "filter", "output", "ip" if ":" not in ip else "ip6", "daddr", ip, "drop"]],
                "iptables": [["iptables", "-I", "OUTPUT", "-d", ip, "-j", "DROP"]]}[backend]
    if t == "close_port":
        port, proto = str(action["port"]), action.get("proto", "tcp")
        return {"ufw": [["ufw", "deny", f"{port}/{proto}"]],
                "nft": [["nft", "add", "rule", "inet", "filter", "input", proto, "dport", port, "drop"]],
                "iptables": [["iptables", "-I", "INPUT", "-p", proto, "--dport", port, "-j", "DROP"]]}[backend]
    if t == "enable_firewall":
        return {"ufw": [["ufw", "default", "deny", "incoming"], ["ufw", "allow", "22/tcp"], ["ufw", "--force", "enable"]],
                "nft": [["nft", "add", "table", "inet", "filter"],
                        ["nft", "add", "chain", "inet", "filter", "input", "{ type filter hook input priority 0 ; policy drop ; }"],
                        ["nft", "add", "rule", "inet", "filter", "input", "ct", "state", "established,related", "accept"],
                        ["nft", "add", "rule", "inet", "filter", "input", "iif", "lo", "accept"],
                        ["nft", "add", "rule", "inet", "filter", "input", "tcp", "dport", "22", "accept"]],
                "iptables": [["iptables", "-A", "INPUT", "-i", "lo", "-j", "ACCEPT"],
                             ["iptables", "-A", "INPUT", "-m", "state", "--state", "ESTABLISHED,RELATED", "-j", "ACCEPT"],
                             ["iptables", "-A", "INPUT", "-p", "tcp", "--dport", "22", "-j", "ACCEPT"],
                             ["iptables", "-P", "INPUT", "DROP"]]}[backend]
    if t == "fix_permissions":
        return [["chmod", str(action["mode"]), action["path"]]]
    if t == "harden_ssh":
        return [["write-file", SSH_DROPIN], ["sshd", "-t"]]
    if t == "bind_loopback":
        path = action.get("path") or (
            "/etc/redis/redis.conf" if action.get("service") == "redis"
            else "/etc/systemd/system/ollama.service.d/zz-defensive-ai.conf")
        cmds = [["write-file", path]]
        if action.get("service") == "redis":
            cmds.append(["# then restart redis, or: redis-cli", "CONFIG", "SET", "bind", "127.0.0.1"])
        else:
            cmds.append(["# then restart Ollama so OLLAMA_HOST=127.0.0.1:11434 takes effect"])
        return cmds
    if t == "lock_account":
        return [["usermod", "-L", action["user"]], ["pkill", "-KILL", "-u", action["user"]]]
    if t == "isolate_host":
        return [["# on the switch/firewall: move", action["host"], "to the quarantine VLAN or unplug it"]]
    if t == "update_package":
        plan = action.get("platform") or {}
        if plan.get("command"):  # only set when a distro/package manager was backed by evidence
            return [list(plan["command"])]
        if plan.get("kind") == "container":
            name = plan.get("container") or "?"
            return [["# rebuild or pull a patched image for container", name + ",", "then recreate it (not a host update)"]]
        return [["# update", str(action.get("package", "")), "with this system's package manager,",
                 "or rebuild/pull a patched image if it runs in a container"]]
    return []


def _key(a: Dict[str, Any]) -> str:
    return "|".join(f"{k}={a[k]}" for k in sorted(a)
                    if k not in ("reason", "severity", "settings", "finding_ids"))


def actions_from_findings(findings: List[Dict[str, Any]], min_severity_rank: int = 1) -> List[Dict[str, Any]]:
    from .common import LEVEL_RANK
    out: List[Dict[str, Any]] = []
    ssh_settings: List[str] = []
    ssh_ids: List[str] = []
    for f in findings:
        a = f.get("action")
        if not a or LEVEL_RANK.get(f["severity"], 0) < min_severity_rank:
            continue
        fid = f.get("id")
        if a["type"] == "harden_ssh":
            if a.get("setting"):
                ssh_settings.append(a["setting"])
            # PORT-TCP-22 also carries type harden_ssh, but staging a drop-in does not
            # close the SSH port; only SSHD-* findings are expected to clear.
            if fid and str(fid).startswith("SSHD-"):
                ssh_ids.append(fid)
            continue
        rec = dict(a, reason=f["title"], severity=f["severity"])
        if fid:
            rec["finding_ids"] = [fid]
        out.append(rec)
    if ssh_settings:
        rec = {"type": "harden_ssh", "settings": sorted(set(ssh_settings)), "reason": "Risky SSH settings",
               "severity": "WARNING"}
        if ssh_ids:
            rec["finding_ids"] = ssh_ids
        out.append(rec)
    return out


def actions_from_incidents(incidents: List[Dict[str, Any]], allowlist: Optional[List[str]] = None) -> List[Dict[str, Any]]:
    from .common import attack_kb, at_least
    allow = set(allowlist or []) | {a.strip() for a in os.environ.get("DEFENSIVE_AI_ALLOWLIST", "").split(",") if a.strip()}
    kb = {t["id"]: t for t in attack_kb()["techniques"]}
    out: List[Dict[str, Any]] = []
    for inc in incidents:
        if not at_least(inc["severity"], "WARNING"):
            continue
        wanted = {m for tid in inc["techniques"] for m in kb.get(tid, {}).get("mitigation_actions", [])}
        reason = f"{inc['id']} ({', '.join(inc['techniques'])})"
        sev = inc["severity"]
        if "block_ip" in wanted:
            for ip in inc["attackers"]:
                if ip not in allow and _valid_ip(ip) and not ipaddress.ip_address(ip).is_loopback:
                    out.append({"type": "block_ip", "ip": ip, "reason": reason, "severity": sev})
        if wanted & {"block_outbound", "isolate_host"}:
            for ip in inc["c2_destinations"]:
                if ip not in allow and _valid_ip(ip):
                    out.append({"type": "block_outbound", "ip": ip, "reason": reason, "severity": sev})
        if "harden_ssh" in wanted:
            out.append({"type": "harden_ssh", "settings": ["MaxAuthTries 3", "PasswordAuthentication no",
                                                           "PermitRootLogin no"], "reason": reason, "severity": sev})
        if "lock_account" in wanted:
            for u in inc["compromised_users"]:
                out.append({"type": "lock_account", "user": u, "reason": reason, "severity": sev})
        if inc["success_indicators"] or "isolate_host" in wanted and sev in ("CRITICAL",):
            for h in inc["affected_hosts"]:
                if h not in allow:
                    out.append({"type": "isolate_host", "host": h, "reason": reason, "severity": sev})
    return out


def run_actions(actions: List[Dict[str, Any]], apply: bool = False, backend: Optional[str] = None,
                runner: Callable = subprocess.run, is_root: Optional[bool] = None, root: str = "/",
                done: Optional[set] = None, verify: Optional[bool] = None,
                verify_fn: Optional[Callable[..., Any]] = None,
                verify_report: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    backend = backend or detect_backend()
    is_root = (euid() == 0) if is_root is None else is_root
    done = done if done is not None else set()
    actions = prefer_bind_loopback(actions, root)
    do_verify = apply if verify is None else verify
    results = []
    file_changes = []  # (index_in_results, action, FileChange)
    for a in actions:
        k = _key(a)
        if k in done:
            continue
        done.add(k)
        fmt = {**a, "settings": ", ".join(a.get("settings", [])), "ports": ", ".join(a.get("ports", [])),
               "service": a.get("service") or a.get("path") or "the service"}
        template = EXPLAIN.get(a["type"], a["type"])
        if a["type"] == "update_package":
            template = UPDATE_EXPLAIN.get((a.get("platform") or {}).get("kind", "unknown"), template)
            fmt["container"] = (a.get("platform") or {}).get("container") or "?"
        try:
            explain = template.format(**fmt)
        except KeyError:
            explain = a["type"]
        cmds = commands_for(a, backend)
        rec = {"action": a, "explain": explain, "commands": [" ".join(c) for c in cmds], "backend": backend}
        change = planned_change(a, root)
        if change is not None:
            rec["path"] = change.path
            rec["diff"] = unified_diff(change.path, change.old, change.new)
            # fill in the write-file path now that we know it
            if a["type"] == "bind_loopback":
                rec["commands"] = [" ".join(c) for c in commands_for({**a, "path": change.path}, backend)]
        if a["type"] not in AUTO_APPLICABLE:
            rec["status"] = "manual"
        elif not apply:
            rec["status"] = "planned"
        elif not is_root:
            rec["status"] = "needs-admin"
        else:
            rec["status"] = "pending"  # filled in after the shared backup
        results.append(rec)
        if rec["status"] == "pending" and change is not None:
            file_changes.append((len(results) - 1, a, change))

    backup_dir = None
    applied_idxs = []
    if apply and is_root and file_changes:
        try:
            backup_dir = create_backup(root, [ch for _i, _a, ch in file_changes],
                                       extra={"actions": [a["type"] for _i, a, _ch in file_changes]})
        except Exception:
            for i, _a, _ch in file_changes:
                results[i]["status"] = "failed"
            file_changes = []
        else:
            for i, a, ch in file_changes:
                results[i]["backup"] = str(backup_dir)
                try:
                    if a["type"] == "fix_permissions":
                        os.chmod(Path(root) / a["path"].lstrip("/"), int(str(a["mode"]), 8))
                        results[i]["status"] = "applied"
                    else:
                        apply_file_change(ch, root)
                        live = try_live_rebind(a, root) if a["type"] == "bind_loopback" else "skipped"
                        results[i]["live_rebind"] = live
                        # SSH is deliberately not reloaded (lockout guard). bind_loopback is
                        # "applied" when the live socket was rebound, otherwise "staged".
                        if a["type"] == "harden_ssh":
                            results[i]["status"] = "staged"
                        elif live == "rebound":
                            results[i]["status"] = "applied"
                        else:
                            results[i]["status"] = "staged"
                    applied_idxs.append(i)
                except Exception:
                    results[i]["status"] = "failed"

    # Non-file auto actions (firewall, etc.) keep the previous apply path
    if apply and is_root:
        for rec in results:
            if rec["status"] != "pending":
                continue
            rec["status"] = _apply(rec["action"], commands_for(rec["action"], backend), runner, root)

    if do_verify and applied_idxs:
        ids: List[str] = []
        must_clear: List[str] = []
        pending_restart: List[str] = []
        for i in applied_idxs:
            rec = results[i]
            a = rec["action"]
            rec_ids = list(a.get("finding_ids") or [])
            ids.extend(rec_ids)
            live = rec.get("live_rebind")
            for fid in rec_ids:
                # Listener findings only have to clear when we actually rebound the process.
                # SSH / OLLAMA-HOST-OPEN / permissions clear from the file (or mode) itself.
                if listener_finding(fid) and live != "rebound":
                    pending_restart.append(fid)
                else:
                    must_clear.append(fid)
        remaining = []
        if must_clear:
            remaining = verify_finding_ids(must_clear, root, scan_fn=verify_fn)
        report = {
            "ok": not remaining,
            "backup": str(backup_dir) if backup_dir else None,
            "checked": must_clear,
            "pending_restart": pending_restart,
            "remaining": remaining,
            "rolled_back": False,
        }
        if remaining and backup_dir is not None:
            restore_backup(backup_dir, root)
            report["rolled_back"] = True
            report["ok"] = False
            for i in applied_idxs:
                results[i]["status"] = "rolled-back"
        for rec in results:
            rec["verify"] = {k: report[k] for k in ("ok", "remaining", "rolled_back", "pending_restart")
                             if k in report}
        if verify_report is not None:
            verify_report.update(report)

    return results


def _apply(a: Dict[str, Any], cmds: List[List[str]], runner: Callable, root: str) -> str:
    if a["type"] == "harden_ssh":
        # Used only if the file-change path above did not run (should not happen).
        path = Path(root) / SSH_DROPIN.lstrip("/")
        path.parent.mkdir(parents=True, exist_ok=True)
        from .fixcycle import ssh_dropin_text
        path.write_text(ssh_dropin_text(a.get("settings", [])))
        # Deliberately NOT reloading sshd: that could lock out a password-only admin.
        return "staged"
    if a["type"] == "fix_permissions":
        os.chmod(Path(root) / a["path"].lstrip("/"), int(str(a["mode"]), 8))
        return "applied"
    if a["type"] == "bind_loopback":
        change = planned_change(a, root)
        if change is None:
            return "failed"
        apply_file_change(change, root)
        return "staged"
    try:
        for c in cmds:
            proc = runner(c, capture_output=True, text=True, timeout=30)
            if getattr(proc, "returncode", 0) != 0:
                return "failed"
    except Exception:
        return "failed"
    return "applied"
