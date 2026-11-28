"""File-based playbook fixes: unified diffs, backups, re-scan verify, and rollback.

Used by ``mitigate.run_actions``. Dry-run never writes. Apply copies each target
aside first; after the write, a re-scan must clear the targeted finding or the
backup is restored automatically. ``defensive-ai rollback`` restores the latest
backup by hand.

Live-host apply is refused at the CLI unless the process is inside a container
or the caller passes ``--allow-host-apply``. See ``apply_allowed``.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import time
import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

BACKUP_REL = "var/lib/defensive-ai/backups"
SSH_DROPIN = "/etc/ssh/sshd_config.d/90-defensive-ai.conf"
OLLAMA_DROPIN = "/etc/systemd/system/ollama.service.d/zz-defensive-ai.conf"
OLLAMA_HOST_VALUE = "127.0.0.1:11434"
REDIS_BIND_VALUE = "127.0.0.1"
REDIS_CONF_CANDIDATES = (
    "/etc/redis/redis.conf",
    "/etc/redis.conf",
    "/usr/local/etc/redis/redis.conf",
    "/usr/local/etc/redis.conf",
)
HOST_APPLY_MSG = (
    "refusing to apply changes on the host. Re-run inside a container, "
    "or pass --allow-host-apply if you really intended to change this machine."
)


class BackupError(RuntimeError):
    pass


@dataclass
class FileChange:
    path: str
    old: bytes
    new: bytes
    existed: bool
    mode: Optional[int] = None  # current mode, if the file existed


def running_in_container() -> bool:
    """Best-effort check: Docker, Podman, containerd, or Kubernetes."""
    if Path("/.dockerenv").exists() or Path("/run/.containerenv").exists():
        return True
    try:
        text = Path("/proc/1/cgroup").read_text(errors="replace")
    except OSError:
        text = ""
    if any(s in text for s in ("/docker/", "/containerd/", "/kubepods", "/lxc/", "/podman/")):
        return True
    try:
        env = Path("/proc/1/environ").read_bytes()
    except OSError:
        env = b""
    if b"container=" in env:
        return True
    return False


def apply_allowed(root: str = "/", allow_host_apply: bool = False) -> Optional[str]:
    """Return an error message if a live-host write must be refused, else None.

    A write is allowed when any of these is true:
    - ``--allow-host-apply`` was given;
    - ``root`` is not the live filesystem (``/``) — the change is to a snapshot tree;
    - the process is running inside a container.
    """
    if allow_host_apply:
        return None
    if os.path.abspath(os.path.expanduser(root) or "/") != "/":
        return None
    if running_in_container():
        return None
    return HOST_APPLY_MSG


def unified_diff(path: str, old: bytes, new: bytes) -> str:
    import difflib
    old_lines = old.decode("utf-8", "replace").splitlines(True)
    new_lines = new.decode("utf-8", "replace").splitlines(True)
    # difflib omits the file headers when the sequences are identical
    return "".join(difflib.unified_diff(
        old_lines, new_lines,
        fromfile=f"{path} (current)",
        tofile=f"{path} (planned)",
    ))


def _under(root: str, path: str) -> Path:
    return Path(root) / path.lstrip("/")


def _read_bytes(path: Path) -> bytes:
    try:
        return path.read_bytes()
    except OSError:
        return b""


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_symlink(path: Path) -> bool:
    try:
        return path.is_symlink()
    except OSError:
        return False


def has_comm(root: str, names: Sequence[str]) -> bool:
    wanted = set(names)
    proc = Path(root) / "proc"
    if not proc.is_dir():
        return False
    for d in proc.iterdir():
        if not d.name.isdigit():
            continue
        try:
            if (d / "comm").read_text().strip() in wanted:
                return True
        except OSError:
            continue
    return False


def redis_conf_path(root: str = "/") -> Optional[str]:
    for p in REDIS_CONF_CANDIDATES:
        if _under(root, p).is_file():
            return p
    # A redis-server process may have been started with an explicit config path
    proc = Path(root) / "proc"
    if proc.is_dir():
        for d in proc.iterdir():
            if not d.name.isdigit():
                continue
            try:
                comm = (d / "comm").read_text().strip()
                if comm not in ("redis-server", "redis"):
                    continue
                raw = (d / "cmdline").read_bytes().split(b"\0")
            except OSError:
                continue
            argv = [a.decode("utf-8", "replace") for a in raw if a]
            for a in argv[1:]:
                if a.startswith("-"):
                    continue
                if a.endswith(".conf") or "redis.conf" in a:
                    return a if a.startswith("/") else "/" + a
    return None


def looks_like_redis(root: str = "/") -> bool:
    return redis_conf_path(root) is not None or has_comm(root, ("redis-server", "redis"))


def looks_like_ollama(root: str = "/") -> bool:
    if has_comm(root, ("ollama",)):
        return True
    from .ai_infra import ollama_host_settings
    return bool(ollama_host_settings(root))


def rewrite_redis_bind(text: str, bind: str = REDIS_BIND_VALUE) -> str:
    """Replace uncommented bind directives with a single loopback bind.

    Commented examples in redis.conf (`# bind 127.0.0.1 ::1`) are left alone.
    """
    lines = text.splitlines(True)
    out: List[str] = []
    seen = False
    nl = "\n" if (not lines or any(l.endswith("\n") for l in lines)) else ""
    for line in lines:
        stripped = line.lstrip()
        if stripped.startswith("#"):
            out.append(line)
            continue
        if stripped.lower().startswith("bind ") or stripped.lower().strip() == "bind":
            if not seen:
                out.append(f"bind {bind}{nl}")
                seen = True
            continue
        out.append(line)
    if not seen:
        if out and not out[-1].endswith("\n") and nl:
            out[-1] += "\n"
        out.append(f"bind {bind}{nl or chr(10)}")
    return "".join(out)




def _replace_ollama_env(text: str, value: str = OLLAMA_HOST_VALUE) -> str:
    """Set Environment=OLLAMA_HOST=... in a systemd unit or drop-in, preserving the rest."""
    lines = text.splitlines(True)
    out: List[str] = []
    seen = False
    env_re = re.compile(r"^(\s*Environment=)(.*)$")
    for line in lines:
        m = env_re.match(line.rstrip("\n"))
        if m:
            rest = m.group(2)
            if "OLLAMA_HOST=" in rest:
                rest = re.sub(r'OLLAMA_HOST=(?:"[^"]*"|[^\s]*)', f"OLLAMA_HOST={value}", rest, count=1)
                nl = "\n" if line.endswith("\n") else ""
                out.append(f"{m.group(1)}{rest}{nl}")
                seen = True
                continue
        out.append(line)
    if not seen:
        if out and not out[-1].endswith("\n"):
            out[-1] += "\n"
        if not any(l.strip() == "[Service]" for l in out):
            out.append("[Service]\n")
        out.append(f"Environment=OLLAMA_HOST={value}\n")
    return "".join(out)


def ssh_dropin_text(settings: Sequence[str]) -> str:
    return ("# Written by defensive-ai. Confirm key-based login works, then reload sshd.\n"
            + "\n".join(settings) + "\n")


def ollama_dropin_text(value: str = OLLAMA_HOST_VALUE) -> str:
    return ("# Written by defensive-ai. Restart Ollama after confirming local access still works.\n"
            "[Service]\n"
            f"Environment=OLLAMA_HOST={value}\n")


def planned_change(action: Dict[str, Any], root: str = "/") -> Optional[FileChange]:
    """Return the file edit this action would make, or None if it is not a file action."""
    t = action["type"]
    if t == "harden_ssh":
        path = SSH_DROPIN
        dest = _under(root, path)
        if _is_symlink(dest):
            return None
        old = _read_bytes(dest) if dest.exists() else b""
        new = ssh_dropin_text(action.get("settings") or []).encode()
        mode = dest.stat().st_mode & 0o777 if dest.exists() and not dest.is_symlink() else None
        return FileChange(path, old, new, dest.exists(), mode)
    if t == "bind_loopback":
        service = (action.get("service") or "").lower()
        if service == "redis" or (not service and action.get("port") == 6379):
            path = action.get("path") or redis_conf_path(root) or REDIS_CONF_CANDIDATES[0]
            dest = _under(root, path)
            if _is_symlink(dest):
                return None
            old = _read_bytes(dest) if dest.exists() else b""
            new = rewrite_redis_bind(old.decode("utf-8", "replace")).encode()
            mode = dest.stat().st_mode & 0o777 if dest.exists() and not dest.is_symlink() else None
            return FileChange(path, old, new, dest.exists(), mode)
        if service == "ollama" or (not service and action.get("port") == 11434):
            return _planned_ollama(root, action)
        return None
    if t == "fix_permissions":
        # Mode-only; no content change. Represented so a backup can restore the mode.
        path = action["path"]
        dest = _under(root, path)
        if not dest.exists() or _is_symlink(dest):
            return None
        data = _read_bytes(dest)
        return FileChange(path, data, data, True, dest.stat().st_mode & 0o777)
    return None


def _planned_ollama(root: str, action: Dict[str, Any]) -> FileChange:
    from .ai_infra import host_is_exposed, ollama_host_settings, parse_ollama_host
    path = action.get("path")
    if not path:
        for s in ollama_host_settings(root):
            where = s.get("where") or ""
            if where.startswith("environment of running process"):
                continue
            host, _port = parse_ollama_host(s.get("value") or "")
            if host_is_exposed(host):
                path = where
                break
        if not path:
            path = OLLAMA_DROPIN
    dest = _under(root, path)
    if dest.exists() and not _is_symlink(dest):
        old = _read_bytes(dest)
        new = _replace_ollama_env(old.decode("utf-8", "replace")).encode()
        mode = dest.stat().st_mode & 0o777
        return FileChange(path, old, new, True, mode)
    return FileChange(path, b"", ollama_dropin_text().encode(), False, None)


def prefer_bind_loopback(actions: List[Dict[str, Any]], root: str = "/") -> List[Dict[str, Any]]:
    """Prefer a config bind-to-loopback over a firewall close, when the service is present."""
    out: List[Dict[str, Any]] = []
    for a in actions:
        if a.get("type") != "close_port":
            out.append(a)
            continue
        port = int(a.get("port") or 0)
        if port == 6379 and looks_like_redis(root):
            b = dict(a)
            b["type"] = "bind_loopback"
            b["service"] = "redis"
            path = redis_conf_path(root)
            if path:
                b["path"] = path
            out.append(b)
        elif port == 11434 and looks_like_ollama(root):
            b = dict(a)
            b["type"] = "bind_loopback"
            b["service"] = "ollama"
            out.append(b)
        else:
            out.append(a)
    return out


def backup_base(root: str = "/") -> Path:
    return _under(root, BACKUP_REL)


def create_backup(root: str, changes: Sequence[FileChange], extra: Optional[Dict[str, Any]] = None) -> Path:
    """Copy each existing target aside and write a manifest. Returns the backup directory."""
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    base = backup_base(root)
    bdir = base / stamp
    # unique if the same second is reused
    n = 1
    while bdir.exists():
        n += 1
        bdir = base / f"{stamp}-{n}"
    bdir.mkdir(parents=True, exist_ok=True)
    entries = []
    for i, ch in enumerate(changes):
        src = _under(root, ch.path)
        rel = f"{i:02d}-" + ch.path.lstrip("/").replace("/", "__")
        entry: Dict[str, Any] = {"path": ch.path, "backup": None, "existed": ch.existed}
        if ch.existed:
            if _is_symlink(src):
                raise BackupError(f"refusing to back up a symlink: {ch.path}")
            data = src.read_bytes()
            (bdir / rel).write_bytes(data)
            entry["backup"] = rel
            entry["sha256"] = _sha256(data)
            entry["mode"] = format(src.stat().st_mode & 0o777, "o")
        if ch.mode is not None and "mode" not in entry:
            entry["mode"] = format(ch.mode, "o")
        entries.append(entry)
    manifest = {
        "created_at": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
        "root": os.path.abspath(root),
        "files": entries,
        **(extra or {}),
    }
    (bdir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    (base / "latest").write_text(bdir.name + "\n", encoding="utf-8")
    return bdir


def latest_backup(root: str = "/", backup: Optional[str] = None) -> Path:
    if backup:
        p = Path(backup)
        if not p.is_absolute():
            p = backup_base(root) / backup
        if not (p / "manifest.json").is_file():
            raise BackupError(f"no backup manifest at {p}")
        return p
    pointer = backup_base(root) / "latest"
    if pointer.is_file():
        name = pointer.read_text().strip()
        p = backup_base(root) / name
        if (p / "manifest.json").is_file():
            return p
    # fall back to the newest directory that has a manifest
    base = backup_base(root)
    if not base.is_dir():
        raise BackupError(f"no backups under {base}")
    found = sorted((d for d in base.iterdir() if d.is_dir() and (d / "manifest.json").is_file()),
                   key=lambda d: d.name)
    if not found:
        raise BackupError(f"no backups under {base}")
    return found[-1]


def restore_backup(bdir: Path, root: str = "/") -> Dict[str, Any]:
    """Restore a backup directory. Existing files are written back byte-for-byte;
    files that this tool created (existed=false) are removed."""
    manifest = json.loads((bdir / "manifest.json").read_text(encoding="utf-8"))
    restored = []
    for e in reversed(manifest.get("files") or []):
        dest = _under(root, e["path"])
        if not e.get("existed"):
            if dest.is_file() and not _is_symlink(dest):
                dest.unlink()
            restored.append({"path": e["path"], "action": "removed"})
            continue
        data = (bdir / e["backup"]).read_bytes()
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        if e.get("mode"):
            try:
                os.chmod(dest, int(str(e["mode"]), 8))
            except OSError:
                pass
        restored.append({"path": e["path"], "action": "restored", "sha256": _sha256(data)})
    live = restore_live_services(manifest, root)
    return {"backup": str(bdir), "manifest": manifest, "restored": restored, "live": live}


def apply_file_change(change: FileChange, root: str = "/") -> None:
    dest = _under(root, change.path)
    if _is_symlink(dest):
        raise BackupError(f"refusing to change a symlink: {change.path}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(change.new)
    if change.existed and change.mode is not None:
        try:
            os.chmod(dest, change.mode)
        except OSError:
            pass


def verify_finding_ids(finding_ids: Sequence[str], root: str = "/",
                       scan_fn: Optional[Callable[..., Any]] = None) -> List[Dict[str, Any]]:
    """Re-scan ``root`` and return targeted findings that are still present (not OK)."""
    wanted = set(finding_ids)
    if not wanted:
        return []
    if scan_fn is None:
        from .scanner import scan
        result = scan(root=root, use_vulnhunter=False, grab_banners=False, verify_packages=False)
        findings = result.findings
    else:
        findings = scan_fn(root, list(wanted))
    remaining = []
    for f in findings:
        if isinstance(f, dict):
            fid, sev = f.get("id"), f.get("severity")
        else:
            fid, sev = getattr(f, "id", None), getattr(f, "severity", None)
        if fid in wanted and sev and sev != "OK":
            remaining.append({"id": fid, "severity": sev})
    return remaining


def try_live_rebind(action: Dict[str, Any], root: str = "/") -> str:
    """Best-effort live rebind of Redis or Ollama. Only when root is / and we are
    in a container. Never touches PID 1. Returns 'rebound', 'skipped', or 'failed'."""
    if os.path.abspath(root) != "/" or not running_in_container():
        return "skipped"
    service = (action.get("service") or "").lower()
    if service == "redis":
        return _live_redis_rebind()
    if service == "ollama":
        return _live_ollama_rebind()
    return "skipped"


def _live_redis_rebind(bind: str = REDIS_BIND_VALUE) -> str:
    """Rebind a running Redis in this container. Prefer CONFIG SET; otherwise
    restart ``redis-server <conf>`` (Redis rewrites its cmdline to ``*:6379``,
    so we must not reuse /proc/pid/cmdline)."""
    if shutil.which("redis-cli"):
        try:
            proc = subprocess.run(
                ["redis-cli", "CONFIG", "SET", "bind", bind],
                capture_output=True, text=True, timeout=10)
            out = (proc.stdout or "") + (proc.stderr or "")
            if proc.returncode == 0 and "OK" in out.upper() and "ERR" not in out.upper():
                return "rebound"
        except (OSError, subprocess.TimeoutExpired):
            pass
    return _restart_redis()


def _restart_redis() -> str:
    conf = redis_conf_path("/") or "/etc/redis/redis.conf"
    exe = shutil.which("redis-server") or "/usr/bin/redis-server"
    if not Path(exe).exists() and not shutil.which("redis-server"):
        return "skipped"
    pids = _proc_pids(("redis-server", "redis"))
    if any(pid == 1 for pid, _ in pids):
        return "skipped"
    for pid, _ in pids:
        try:
            os.kill(pid, 15)
        except OSError:
            try:
                os.kill(pid, 9)
            except OSError:
                pass
    for _ in range(40):
        if not any(Path(f"/proc/{pid}").exists() for pid, _ in pids):
            break
        time.sleep(0.1)
    for pid, _ in pids:
        if Path(f"/proc/{pid}").exists():
            try:
                os.kill(pid, 9)
            except OSError:
                pass
    try:
        subprocess.Popen([exe, conf], start_new_session=True,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError:
        return "failed"
    for _ in range(40):
        if _proc_pids(("redis-server", "redis")):
            return "rebound"
        time.sleep(0.1)
    return "failed"



def _proc_pids(comms: Sequence[str]) -> List[Tuple[int, Path]]:
    out = []
    for d in Path("/proc").iterdir():
        if not d.name.isdigit():
            continue
        try:
            if (d / "comm").read_text().strip() in comms:
                out.append((int(d.name), d))
        except OSError:
            continue
    return out


def _restart_comm(comms: Sequence[str], extra_args: Optional[List[str]],
                  env_update: Optional[Dict[str, str]]) -> str:
    pids = _proc_pids(comms)
    if not pids:
        return "skipped"
    if any(pid == 1 for pid, _ in pids):
        return "skipped"
    restarted = 0
    for pid, d in pids:
        try:
            exe = os.readlink(f"/proc/{pid}/exe")
            raw = (d / "cmdline").read_bytes().split(b"\0")
            argv = [a.decode("utf-8", "replace") for a in raw if a] or [exe]
            env = {}
            for item in (d / "environ").read_bytes().split(b"\0"):
                if b"=" in item:
                    k, v = item.split(b"=", 1)
                    env[k.decode("utf-8", "replace")] = v.decode("utf-8", "replace")
            cwd = os.readlink(f"/proc/{pid}/cwd") or "/"
        except OSError:
            continue
        if env_update:
            env.update(env_update)
        if extra_args is not None:
            argv = [argv[0]] + extra_args
        try:
            os.kill(pid, 15)
        except OSError:
            try:
                os.kill(pid, 9)
            except OSError:
                continue
        # wait briefly for the port to be released
        for _ in range(20):
            if not Path(f"/proc/{pid}").exists():
                break
            time.sleep(0.1)
        try:
            subprocess.Popen(argv, cwd=cwd, env=env or None, start_new_session=True)
            restarted += 1
        except OSError:
            return "failed"
    return "rebound" if restarted else "skipped"


def _live_ollama_rebind() -> str:
    return _restart_comm(("ollama",), extra_args=None,
                         env_update={"OLLAMA_HOST": OLLAMA_HOST_VALUE})


def listener_finding(fid: str) -> bool:
    """Findings that only clear when the live socket (or process env) changes."""
    if fid.startswith("PORT-") or fid.startswith("OLLAMA-EXPOSED-"):
        return True
    return False


def _redis_bind_directive(text: str) -> Optional[str]:
    for line in text.splitlines():
        body = line.strip()
        if not body or body.startswith("#"):
            continue
        if body.lower().startswith("bind "):
            return body.split(None, 1)[1].strip()
    return None


def restore_live_services(manifest: Dict[str, Any], root: str = "/") -> List[str]:
    """After files are restored, put running Redis/Ollama back to the restored bind.

    Only when root is ``/`` and we are inside a container. Never touches PID 1.
    """
    notes: List[str] = []
    if os.path.abspath(root) != "/" or not running_in_container():
        return notes
    for e in manifest.get("files") or []:
        path = e.get("path") or ""
        dest = _under(root, path)
        if not dest.is_file():
            continue
        try:
            text = dest.read_text(errors="replace")
        except OSError:
            continue
        if path.rstrip("/").endswith("redis.conf") or path.endswith("/redis.conf"):
            bind = _redis_bind_directive(text) or "0.0.0.0"
            status = _live_redis_rebind(bind)
            if status != "rebound":
                status = _restart_redis()
            notes.append(f"redis live bind restored to {bind}: {status}")
        elif "ollama" in path and ("[Service]" in text or "OLLAMA_HOST=" in text):
            from .ai_infra import _env_from_unit
            val = _env_from_unit(text) or "0.0.0.0:11434"
            status = _restart_comm(("ollama",), extra_args=None, env_update={"OLLAMA_HOST": val})
            notes.append(f"ollama restart after rollback: {status} (OLLAMA_HOST={val})")
    return notes
