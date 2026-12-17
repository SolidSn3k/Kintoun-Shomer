"""
Regression tests for NG-R018 to NG-R021 (Entry 8 rules).
Each case checks ONE rule only: a "no match" here means that rule stays quiet;
other Nimbus Guard rules may still produce findings for the same text.
"""
import pytest

from nimbusguard import detector


def fired(text):
    return {f.rule_id for f in detector.check_text(text)}


@pytest.mark.parametrize("text, rule", [
    ("My love,\nsend me money", "NG-R018"),
    ("My love,\r\nsend me\nmoney", "NG-R018"),
    ("Delivery failed.\nClick the link to reschedule", "NG-R019"),
    ("Outstanding road tolls", "NG-R020"),
    ("E-ZPass: unpaid balance", "NG-R020"),
    ("Fraud alert: click here", "NG-R021"),
    ("Your card has been locked. Verify your identity", "NG-R021"),
    ("Account locked. We had to lock your Wells Fargo Online Banking access temporarily. To unlock your account", "NG-R021"),
    ("Unauthorized transactions on your card account, your account has been frozen", "NG-R021"),
])
def test_rule_fires(text, rule):
    assert rule in fired(text)


@pytest.mark.parametrize("text, rule", [
    ("I love you, see you at dinner", "NG-R018"),
    ("Track your package here", "NG-R019"),
    ("Your toll payment was received", "NG-R020"),
    ("Fraud alert: reply YES or NO", "NG-R021"),
    ("Your monthly bank statement is available", "NG-R021"),
    ("Your account has been frozen", "NG-R021"),
    ("Unusual sign-in. No action needed", "NG-R021"),
])
def test_rule_stays_quiet(text, rule):
    assert rule not in fired(text)


def test_subject_line_is_scanned():
    """Entry 8 fix 1: an alert that appears only in the subject is still caught."""
    rule_ids = {f.rule_id for f in detector.detect("Please review", subject="Fraud alert: click here")}
    assert "NG-R021" in rule_ids
