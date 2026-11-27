"""Debian package version comparison, standard library only.

Implements the algorithm in Debian Policy 5.6.12 ("Version") as dpkg does it:
``[epoch:]upstream_version[-debian_revision]``. Epochs compare as integers; upstream and revision compare by
alternating non-digit and digit runs. In non-digit runs letters sort before non-letters, and ``~`` sorts before
everything, even the end of the string (so ``1.0~rc1 < 1.0``). Digit runs compare numerically.
Checked against ``dpkg --compare-versions`` in tests/test_debversion.py (fixture generated in debian:12).
Source: https://www.debian.org/doc/debian-policy/ch-controlfields.html#version
"""
from __future__ import annotations

from typing import Tuple


def parse(version: str) -> Tuple[int, str, str]:
    """Split into (epoch, upstream, revision). Raises ValueError on a malformed version."""
    v = version.strip()
    epoch = 0
    if ":" in v:
        e, v = v.split(":", 1)
        if not e.isdigit():
            raise ValueError(f"bad epoch in {version!r}")
        epoch = int(e)
    if "-" in v:
        upstream, revision = v.rsplit("-", 1)
    else:
        upstream, revision = v, ""
    if not upstream or not upstream[0].isdigit():
        raise ValueError(f"upstream version must start with a digit: {version!r}")
    return epoch, upstream, revision


def _order(c: str) -> int:
    if c == "~":
        return -1
    if c.isalpha():
        return ord(c)
    return ord(c) + 256


def _cmp_part(a: str, b: str) -> int:
    i = j = 0
    while i < len(a) or j < len(b):
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ac = _order(a[i]) if i < len(a) and not a[i].isdigit() else 0
            bc = _order(b[j]) if j < len(b) and not b[j].isdigit() else 0
            if ac != bc:
                return -1 if ac < bc else 1
            i += 1
            j += 1
        si = i
        while i < len(a) and a[i].isdigit():
            i += 1
        sj = j
        while j < len(b) and b[j].isdigit():
            j += 1
        na, nb = int(a[si:i] or "0"), int(b[sj:j] or "0")
        if na != nb:
            return -1 if na < nb else 1
    return 0


def compare(a: str, b: str) -> int:
    """Return -1, 0 or 1 like ``dpkg --compare-versions a lt|eq|gt b``."""
    ea, ua, ra = parse(a)
    eb, ub, rb = parse(b)
    if ea != eb:
        return -1 if ea < eb else 1
    return _cmp_part(ua, ub) or _cmp_part(ra, rb)


def lt(a: str, b: str) -> bool:
    return compare(a, b) < 0
