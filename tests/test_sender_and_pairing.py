"""
Regression tests for the Dec 21 2026 additions:
  - sender address that is itself a brand lookalike (NG-R024)
  - AMZN treated as Amazon
  - NG-R023: mass mailing paired with a link or a romance/package lure
"""
from nimbusguard import detector
from nimbusguard.detector import Severity


def ids(text):
    return {f.rule_id for f in detector.detect(text)}


def test_lookalike_sender_domain_fires():
    assert any(f.rule_id == "NG-R024" for f in detector.check_sender("support@amaz0n-help.com"))


def test_amzn_sender_domain_fires():
    assert any(f.rule_id == "NG-R024" for f in detector.check_sender('"Orders" <orders@amzn-support.net>'))


def test_amzn_display_name_spoof_fires():
    assert any(f.rule_id == "NG-R003" for f in detector.check_sender('"AMZN Billing" <billing@mailer-xyz.com>'))


def test_real_amazon_sender_quiet():
    assert not detector.check_sender('"Amazon.com" <shipment-tracking@amazon.com>')


def test_real_amzn_domain_quiet():
    assert not detector.check_sender("no-reply@amzn.com")


def test_unrelated_sender_quiet():
    assert not detector.check_sender("friend@example.com")


def test_mass_mail_plus_link_pairs():
    assert {"NG-R022", "NG-R023"} <= ids("From: a@b.com\nTo: undisclosed-recipients:;\n\nSee https://x.example/deal")


def test_mass_mail_plus_package_lure_pairs():
    text = "From: a@b.com\nDate: Mon, 21 Dec 2026\nSubject: Delivery\n\nYour package has an incorrect delivery address."
    assert {"NG-R019", "NG-R022", "NG-R023"} <= ids(text)


def test_mass_mail_alone_does_not_pair():
    found = ids("From: a@b.com\nTo: undisclosed-recipients:;\n\nHappy holidays from the team.")
    assert "NG-R022" in found and "NG-R023" not in found


def test_pairing_is_medium():
    f = [x for x in detector.detect("From: a@b.com\nDate: Mon, 21 Dec 2026\nSubject: Deal\n\nhttps://x.example") if x.rule_id == "NG-R023"]
    assert f and f[0].severity == Severity.MEDIUM


def test_sender_lookalike_is_high():
    f = detector.check_sender("support@amaz0n-help.com")[0]
    assert f.rule_id == "NG-R024" and f.severity == Severity.HIGH


def test_real_amazon_order_email_quiet():
    assert not detector.check_sender('"Amazon.com" <auto-confirm@amazon.com>')


def test_quoted_from_in_body_does_not_count_as_headers():
    body = "Thanks for the update.\n\n> From: someone@list.org\n> wrote: see https://x.example"
    assert "NG-R022" not in ids(body)
