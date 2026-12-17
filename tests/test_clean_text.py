"""
Tests for input_parser.clean_text(): hidden characters and look-alike letters (Entry 8).
"""
import pytest

from nimbusguard import detector
from nimbusguard.input_parser import clean_text, has_mixed_script


@pytest.mark.parametrize("tricky, plain", [
    ("Pay\u200bPal", "PayPal"),             # zero-width space inside the name
    ("p\u0430yp\u0430l", "paypal"),          # Cyrillic a
    ("\u0410pple", "Apple"),                # Cyrillic capital A
    ("\uff30\uff41\uff59\uff30\uff41\uff4c", "PayPal"),   # full-width letters
    ("fr\u00adaud alert", "fraud alert"),    # soft hyphen
])
def test_clean_text_undoes_tricks(tricky, plain):
    assert clean_text(tricky) == plain


def test_clean_text_leaves_normal_text_alone():
    text = "Your monthly statement is ready. Call 1-800-555-0100."
    assert clean_text(text) == text


def test_mixed_script_word_is_spotted():
    assert has_mixed_script("p\u0430ypal")
    assert not has_mixed_script("paypal")
    assert not has_mixed_script("\u043f\u0440\u0438\u0432\u0435\u0442")   # all-Cyrillic word is not mixed


def test_hidden_characters_no_longer_hide_a_rule():
    """NG-R021 should still fire when the alert words are split with invisible characters."""
    text = "Fr\u200baud al\u200dert: cl\u0456ck here"
    assert "NG-R021" in {f.rule_id for f in detector.detect(text)}
