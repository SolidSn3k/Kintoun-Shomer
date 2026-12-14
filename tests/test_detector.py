"""End-to-end checks: detector findings feed the scorer."""
from nimbusguard.detector import detect
from nimbusguard.scorer import score_findings

PHISH = (
    "URGENT: verify your account immediately or it will be suspended. "
    "Log in here: http://paypa1-secure.com/login"
)
NORMAL = "Hi team, lunch is at noon tomorrow in the break room."


def test_phishing_sample_is_flagged():
    rule_ids = {f.rule_id for f in detect(PHISH)}
    assert "NG-R005" in rule_ids  # lookalike domain


def test_phishing_sample_scores_high_or_worse():
    assert score_findings(detect(PHISH))["tier_status"] in {"HIGH", "CRITICAL"}


def test_normal_message_has_no_findings():
    assert detect(NORMAL) == []
