"""
NG-R027 (sender name claims IT / email admin, LOW) and NG-R028 (paired, MEDIUM).
Billy, Dec 21 2026: your own company's IT is fine; IT writing from Gmail is not.
"""
from nimbusguard import detector


def ids(text):
    return {f.rule_id for f in detector.detect(text)}


def test_fake_admin_name_fires_low():
    found = [f for f in detector.check_admin_sender('"Email Administration" <logins10@amadioha.info>', "") ]
    assert found and found[0].rule_id == "NG-R027" and found[0].severity.name == "LOW"


def test_own_company_it_not_flagged():
    text = 'From: "IT Help Desk" <helpdesk@arsglobal.com>\nTo: billy@arsglobal.com\n\nPatch tonight.'
    assert "NG-R027" not in ids(text)


def test_it_from_gmail_pairs():
    text = 'From: "IT Support" <it.support.team22@gmail.com>\nTo: billy@arsglobal.com\n\nPlease reply today.'
    assert {"NG-R027", "NG-R028"} <= ids(text)


def test_admin_plus_password_ask_pairs():
    text = 'From: "Web Admin" <admin@random-host.biz>\nTo: jose@monkey.org\n\nYour password has expired, verify now.'
    assert {"NG-R026", "NG-R027", "NG-R028"} <= ids(text)


def test_admin_name_with_only_a_link_does_not_pair():
    text = 'From: "Email Service" <edismail@incident.com>\nTo: list@x.org\n\nEarthquake info: https://incident.com/eq'
    assert "NG-R028" not in ids(text)


def test_new_mailbox_phrases_in_r026():
    for t in ["Please upgrade your mailbox now", "Your incoming mails are on pending",
              "Restore: recover delayed messages below", "your Account version is outdated"]:
        assert "NG-R026" in {f.rule_id for f in detector.check_text(t)}, t
