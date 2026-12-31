"""Checks for nimbusguard/guidance.py -- recommended actions (FR-17) and lessons (FR-18)."""
from types import SimpleNamespace

from nimbusguard.detector import BASELINE_RULES
from nimbusguard.guidance import ACTIONS, RULE_TACTIC, TACTICS, guidance

ALL_TIERS = ["CRITICAL", "HIGH", "MODERATE", "LOW", "VERY LOW", "NO WARNING SIGNS"]


def test_every_rule_has_a_lesson():
    missing = [r for r in BASELINE_RULES if r not in RULE_TACTIC]
    assert missing == [], f"rules without a lesson: {missing}"
    assert all(t in TACTICS for t in RULE_TACTIC.values())


def test_every_tier_has_actions_for_both_audiences():
    for tier in ALL_TIERS:
        assert ACTIONS[tier]["public"] and ACTIONS[tier]["pro"]


def test_every_lesson_has_both_versions():
    for t in TACTICS.values():
        assert t["title"] and t["public"] and t["pro"]


def test_one_lesson_per_tactic_even_with_several_rules():
    f = lambda rid: SimpleNamespace(rule_id=rid)
    g = guidance("HIGH", [f("NG-R004"), f("NG-R005"), f("NG-R011"), f("NG-R001")])
    assert [l["tactic"] for l in g["lessons"]] == ["deceptive_links", "urgency"]
    assert g["lessons"][0]["rules"] == ["NG-R004", "NG-R005", "NG-R011"]


def test_lesson_carries_the_flagged_words_for_highlighting():
    f = SimpleNamespace(rule_id="NG-R001", matched_text="within 24 hours")
    lesson = guidance("MODERATE", [f])["lessons"][0]
    assert "{found}" in lesson["public"]
    assert lesson["found"] == ["within 24 hours"]


def test_reference_links_are_https_only():
    for t in TACTICS.values():
        for link in t.get("links", []):
            assert link["url"].startswith("https://") and link["label"]


def test_lessons_link_to_the_exact_mitre_technique():
    f = SimpleNamespace(rule_id="NG-R005", matched_text="paypa1-secure.com", mitre_id="T1566.002")
    lesson = guidance("HIGH", [f])["lessons"][0]
    assert lesson["mitre"] == [{"id": "T1566.002", "url": "https://attack.mitre.org/techniques/T1566/002/"}]


def test_nist_risk_uses_likelihood_and_impact():
    from nimbusguard.guidance import nist_risk
    assert nist_risk("NO WARNING SIGNS", [])["level"] == "Very Low"
    phish = [{"tactic": "credential_harvest"}, {"tactic": "urgency"}]
    assert nist_risk("CRITICAL", phish) == {"level": "Very High", "likelihood": "Very High", "impact": "Very High"}
    assert nist_risk("LOW", [{"tactic": "mass_mail"}])["level"] == "Low"
