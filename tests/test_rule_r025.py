"""
NG-R025: real brand address, but authentication failed -> spoofed.
Real Amazon senders Billy checked in his inbox (Dec 21 2026):
auto-confirm@amazon.com, shipment-tracking@amazon.com, return@amazon.com
"""
from nimbusguard import detector

PASS = ("Authentication-Results: mx.google.com;\n"
        "       dkim=pass header.i=@amazon.com;\n"
        "       spf=pass smtp.mailfrom=amazon.com;\n"
        "       dmarc=pass (p=QUARANTINE) header.from=amazon.com\n")
DMARC_FAIL = ("Authentication-Results: mx.google.com;\n"
              "       dkim=none; spf=softfail smtp.mailfrom=amazon.com;\n"
              "       dmarc=fail (p=QUARANTINE) header.from=amazon.com\n")


def r025(sender, auth):
    text = f"{auth}From: {sender}\nTo: me@gmail.com\nSubject: Shipped\n\nYour order shipped."
    return [f for f in detector.detect(text) if f.rule_id == "NG-R025"]


def test_real_amazon_senders_pass():
    for s in ['"Amazon.com" <auto-confirm@amazon.com>', "shipment-tracking@amazon.com", "return@amazon.com"]:
        assert not r025(s, PASS)


def test_spoofed_amazon_fails_dmarc():
    assert r025('"Amazon.com" <auto-confirm@amazon.com>', DMARC_FAIL)


def test_no_auth_header_not_enough_evidence():
    assert not r025("auto-confirm@amazon.com", "")


def test_non_brand_sender_ignored():
    assert not r025("friend@example.com", DMARC_FAIL)
