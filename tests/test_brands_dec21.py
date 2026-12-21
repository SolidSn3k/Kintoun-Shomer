"""
Brands added Dec 21 2026 (USPS, UPS) and the short-name guard.
PayPal and Netflix were already in OFFICIAL_DOMAINS; covered here too.
"""
import pytest
from nimbusguard import detector

PASS = "Authentication-Results: mx.google.com; dkim=pass; spf=pass; dmarc=pass\n"
FAIL = "Authentication-Results: mx.google.com; dkim=none; spf=fail; dmarc=fail\n"


@pytest.mark.parametrize("sender", [
    "alerts@paypa1-secure.com", "service@paypal-help.net",
    "track@usps-redelivery.com", "info@u5ps-notice.com",
    "notice@ups-delivery.co", "billing@netf1ix-account.com",
    "security@usaa-alerts.com", "alert@navy-federal-secure.com", "verify@nfcu-online.net",
    "fraud@chase-alerts.co", "help@chase.bank-verify.com",
])
def test_lookalike_senders_flagged_high(sender):
    assert any(f.rule_id == "NG-R024" for f in detector.check_sender(sender))


@pytest.mark.parametrize("sender", [
    "service@paypal.com", "USPSInformeddelivery@email.informeddelivery.usps.com",
    "mcinfo@ups.com", "info@mailer.netflix.com",
    "USAA.customer.service@mailcenter.usaa.com", "Insurance@mem.usaa.com",
    "notice@email.navyfederal.org", "no.reply.alerts@chase.com",
])
def test_real_senders_not_flagged(sender):
    assert not detector.check_sender(sender)


@pytest.mark.parametrize("sender", [
    "team@groups.google.com", "hello@startups.io", "orders@cupsandmugs.com",
    "receipts@purchase-confirm.com",
])
def test_ups_inside_other_words_not_flagged(sender):
    assert not detector.check_sender(sender)


@pytest.mark.parametrize("sender", ["mcinfo@ups.com", "service@paypal.com", "info@mailer.netflix.com"])
def test_verified_when_authentication_passes(sender):
    assert detector.verified_senders(f"{PASS}From: {sender}\n\nhi") == [sender]


def test_spoofed_ups_fails_authentication():
    text = f"{FAIL}From: mcinfo@ups.com\nTo: me@gmail.com\n\nYour package is held."
    assert "NG-R025" in {f.rule_id for f in detector.detect(text)}


def test_display_name_spoof_navy_federal():
    assert any(f.rule_id == "NG-R003" for f in detector.check_sender('"Navy Federal Credit Union" <alerts@mail-secure.xyz>'))
