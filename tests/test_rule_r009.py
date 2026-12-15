"""Regression tests for NG-R009 (business email compromise / payment diversion).
"Ignore" cases only check NG-R009; other rules may still fire on the same text."""
import pytest

from nimbusguard import detector


def fired(text):
    return {f.rule_id for f in detector.check_text(text)}


@pytest.mark.parametrize("text", [
    "Please initiate a wire transfer",
    "Our banking details have changed",
    "Please use our updated payment instructions",
    "Send the payment to our new bank account",
    "Disregard the previous payment instructions",
    "Please update my direct deposit information",
    "This is an urgent wire transfer",
])
def test_ng_r009_flags(text):
    assert "NG-R009" in fired(text)


@pytest.mark.parametrize("text", [
    pytest.param("Your account number ends in 1234", marks=pytest.mark.xfail(
        reason="Known limitation: option 2 keeps standalone banking identifiers (+24 catches, +1 false alarm on tuning set)", strict=True)),
    "Your wire transfer was completed",
    pytest.param("Here is your routing number", marks=pytest.mark.xfail(
        reason="Known limitation: option 2 keeps standalone banking identifiers (+24 catches, +1 false alarm on tuning set)", strict=True)),
    "Your monthly bank statement is available",
])
def test_ng_r009_ignores(text):
    assert "NG-R009" not in fired(text)
