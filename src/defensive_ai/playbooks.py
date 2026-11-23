"""Load, validate and execute operational YAML playbooks."""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

from .common import PLAYBOOK_DIR

REQUIRED = ("id", "name", "goal", "triggers", "steps")


class PlaybookError(ValueError):
    pass


def _dirs() -> List[Path]:
    dirs = [PLAYBOOK_DIR]
    extra = os.environ.get("DEFENSIVE_AI_PLAYBOOKS")
    if extra:
        dirs.append(Path(extra))
    return dirs


def validate(pb: Dict[str, Any], source: str = "") -> Dict[str, Any]:
    from .toolbox import TOOLS
    for key in REQUIRED:
        if key not in pb:
            raise PlaybookError(f"{source}: missing '{key}'")
    if not isinstance(pb["steps"], list) or not pb["steps"]:
        raise PlaybookError(f"{source}: 'steps' must be a non-empty list")
    for i, step in enumerate(pb["steps"]):
        if step.get("tool") not in TOOLS:
            raise PlaybookError(f"{source}: step {i + 1} uses unknown tool '{step.get('tool')}'")
        step.setdefault("id", f"step{i + 1}")
        step.setdefault("args", {})
    pb.setdefault("priority", 50)
    pb["triggers"].setdefault("jobs", [])
    pb["triggers"].setdefault("techniques", [])
    return pb


def load_playbooks() -> Dict[str, Dict[str, Any]]:
    out: Dict[str, Dict[str, Any]] = {}
    for d in _dirs():
        for path in sorted(Path(d).glob("*.yaml")):
            with open(path, "r", encoding="utf-8") as fh:
                pb = yaml.safe_load(fh)
            pb = validate(pb, path.name)
            pb["_path"] = str(path)
            out[pb["id"]] = pb
    return out


def _lookup(ctx: Dict[str, Any], path: str) -> Any:
    cur: Any = ctx
    for part in path.split("."):
        if isinstance(cur, dict):
            cur = cur.get(part)
        elif isinstance(cur, list) and part.isdigit():
            cur = cur[int(part)] if int(part) < len(cur) else None
        else:
            return None
    return cur


def condition_true(ctx: Dict[str, Any], expr: Optional[str]) -> bool:
    """Tiny, safe condition language: 'path', 'not path', 'path >= N', 'path == value'."""
    if expr is None or expr == "":
        return True
    expr = str(expr).strip()
    if expr.startswith("not "):
        return not condition_true(ctx, expr[4:])
    m = re.match(r"^([\w.]+)\s*(>=|<=|==|!=|>|<)\s*(.+)$", expr)
    if not m:
        val = _lookup(ctx, expr)
        return bool(val)
    left = _lookup(ctx, m.group(1))
    if isinstance(left, (list, dict)):
        left = len(left)
    right: Any = m.group(3).strip().strip("'\"")
    try:
        right = float(right)
        left = float(left or 0)
    except (TypeError, ValueError):
        left = str(left)
    op = m.group(2)
    return {">=": left >= right, "<=": left <= right, "==": left == right, "!=": left != right,
            ">": left > right, "<": left < right}[op]


def _template(value: Any, ctx: Dict[str, Any]) -> Any:
    if isinstance(value, str):
        m = re.fullmatch(r"\$\{([\w.]+)\}", value)
        if m:
            return _lookup(ctx, m.group(1))
        return re.sub(r"\$\{([\w.]+)\}", lambda mm: str(_lookup(ctx, mm.group(1))), value)
    if isinstance(value, list):
        return [_template(v, ctx) for v in value]
    if isinstance(value, dict):
        return {k: _template(v, ctx) for k, v in value.items()}
    return value


def execute(pb: Dict[str, Any], ctx: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Run each step in order with the shared toolbox. Returns the step log."""
    from .toolbox import TOOLS
    log = []
    for step in pb["steps"]:
        entry = {"playbook": pb["id"], "step": step["id"], "tool": step["tool"], "explain": step.get("explain", "")}
        if not condition_true(ctx, step.get("when")):
            entry["status"] = "skipped"
            entry["why"] = f"condition not met: {step.get('when')}"
        else:
            try:
                entry["result"] = TOOLS[step["tool"]](ctx, **_template(step["args"], ctx))
                entry["status"] = "done"
            except Exception as exc:
                entry["status"] = "error"
                entry["error"] = f"{type(exc).__name__}: {exc}"
                if step.get("required", False):
                    log.append(entry)
                    ctx.setdefault("steps_log", []).append(entry)
                    break
        ctx.setdefault("steps", {})[step["id"]] = entry.get("result")
        log.append(entry)
        ctx.setdefault("steps_log", []).append(entry)
    ctx.setdefault("playbooks_run", []).append(pb["id"])
    return log
