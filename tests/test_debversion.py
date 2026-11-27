"""defensive_ai.debversion must agree with dpkg --compare-versions.

Two checks: (1) the committed fixture, generated with dpkg 1.21.23 in debian:12 (scripts/gen_dpkg_pairs.sh), runs
everywhere; (2) if this machine has dpkg (GitHub's ubuntu-latest runner does), the same pairs are re-checked live.
"""
import shutil
import subprocess
from pathlib import Path

import pytest

from defensive_ai import debversion

FIXTURE = Path(__file__).parent / "fixtures" / "dpkg_compare_pairs.txt"


def _pairs():
    out = []
    for line in FIXTURE.read_text().splitlines():
        if line and not line.startswith("#"):
            a, b, r = line.split()
            out.append((a, b, int(r)))
    return out


def test_fixture_has_at_least_200_pairs():
    assert len(_pairs()) >= 200


def test_matches_dpkg_fixture():
    bad = [(a, b, r, debversion.compare(a, b)) for a, b, r in _pairs() if debversion.compare(a, b) != r]
    assert not bad, bad[:10]


@pytest.mark.skipif(shutil.which("dpkg") is None, reason="no dpkg on this machine")
def test_matches_live_dpkg():
    for a, b, r in _pairs()[::4]:
        lt = subprocess.run(["dpkg", "--compare-versions", a, "lt", b]).returncode == 0
        eq = subprocess.run(["dpkg", "--compare-versions", a, "eq", b]).returncode == 0
        assert (-1 if lt else 0 if eq else 1) == debversion.compare(a, b), (a, b)


def test_known_orderings():
    assert debversion.lt("1:9.2p1-2+deb12u2", "1:9.2p1-2+deb12u3")
    assert debversion.lt("1.0~rc1", "1.0")
    assert debversion.lt("9.9", "1:0.1")
    assert debversion.lt("1:8.9p1-3ubuntu0.9", "1:8.9p1-3ubuntu0.10")
    assert debversion.compare("1.0", "1.0-0") == 0
    with pytest.raises(ValueError):
        debversion.parse("abc")
