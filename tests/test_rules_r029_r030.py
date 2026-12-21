"""
NG-R029 (sender name shows a different website, LOW) and NG-R030 (paired, MEDIUM).
"""
from nimbusguard import detector


def ids(text):
    return {f.rule_id for f in detector.detect(text)}


def test_site_in_name_mismatch_fires():
    assert detector.check_name_domain('"monkey.org" <postmaster@one-email.com>')


def test_full_address_in_name_mismatch_fires():
    assert detector.check_name_domain('"inContact@fnb.co.za" <alerts@mailer-xyz.net>')


def test_matching_site_quiet():
    assert not detector.check_name_domain('"Amazon.com" <auto-confirm@amazon.com>')
    assert not detector.check_name_domain('"inContact@fnb.co.za" <inContact@fnb.co.za>')


def test_plain_name_quiet():
    assert not detector.check_name_domain('"Jane Smith" <jane@example.com>')


def test_pairs_with_urgency():
    text = 'From: "monkey.org" <email@domain.com>\nTo: jose@monkey.org\n\nFinal warning: act now.'
    assert {"NG-R029", "NG-R030"} <= ids(text)


def test_alone_stays_low():
    text = 'From: "JR.com" <deals@jr.chtah.com>\nTo: me@x.com\n\nWeekly deals inside.'
    found = ids(text)
    assert "NG-R029" in found and "NG-R030" not in found
