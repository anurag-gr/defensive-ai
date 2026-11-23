import re

from defensive_ai.common import attack_kb
from defensive_ai.toolbox import lookup_attack_pattern, new_context

REQUIRED = {"id", "name", "tactics", "severity", "signal_types", "plain_language", "why_it_matters",
            "detection_indicators", "detection_rules", "defensive_responses", "mitigation_actions", "url"}


def test_kb_entries_complete():
    kb = attack_kb()
    assert len(kb["techniques"]) >= 25
    for t in kb["techniques"]:
        assert REQUIRED <= set(t), t["id"]
        assert re.fullmatch(r"T\d{4}(\.\d{3})?", t["id"])
        assert t["url"].startswith("https://attack.mitre.org/techniques/T")
        assert set(t["tactics"]) <= set(kb["tactic_order"])
        assert 1 <= t["severity"] <= 10
        assert t["defensive_responses"]


def test_lookup_by_id_and_query():
    ctx = new_context("t")
    assert lookup_attack_pattern(ctx, ids=["T1110"])["ids"] == ["T1110"]
    r = lookup_attack_pattern(ctx, query="brute force")
    assert "T1110.003" in r["ids"]
    assert "T1110" in ctx["techniques"]


def test_lookup_from_context_findings():
    ctx = new_context("t", findings=[{"attack": ["T1133", "T1190"]}])
    assert set(lookup_attack_pattern(ctx)["ids"]) == {"T1133", "T1190"}
