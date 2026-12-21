"""
Regression tests for NG-R022 (mass-mailed message, header rule).
"""
from nimbusguard import detector
from nimbusguard.detector import Severity


def r022(text):
    return [f for f in detector.check_recipients(text) if f.rule_id == "NG-R022"]


CC_10 = ", ".join(f"user{i}@example.com" for i in range(10))
CC_9 = ", ".join(f"user{i}@example.com" for i in range(9))


def test_undisclosed_recipients_fires():
    assert r022("From: Shop <a@shop.com>\nTo: undisclosed-recipients:;\nSubject: hi\n\nbody")


def test_missing_to_line_fires():
    assert r022("From: Shop <a@shop.com>\nDate: Mon, 21 Dec 2026\nSubject: hi\n\nbody")


def test_ten_cc_fires():
    assert r022(f"From: a@b.com\nTo: me@x.com\nCc: {CC_10}\n\nbody")


def test_nine_cc_stays_quiet():
    assert not r022(f"From: a@b.com\nTo: me@x.com\nCc: {CC_9}\n\nbody")


def test_normal_email_stays_quiet():
    assert not r022("From: Boss <boss@work.com>\nTo: me@work.com\nSubject: Lunch\n\nNoon?")


def test_sms_without_headers_stays_quiet():
    assert not r022("Your package could not be delivered. Click here.")


def test_severity_is_low():
    assert r022("From: a@b.com\nDate: Mon, 21 Dec 2026\nSubject: hi\n\nbody")[0].severity == Severity.LOW


def test_detect_includes_r022():
    ids = {f.rule_id for f in detector.detect("From: a@b.com\nTo: Undisclosed Recipients\n\nhello")}
    assert "NG-R022" in ids


def test_body_that_starts_with_from_line_is_not_headers():
    # tuning set: alert bodies begin "From: Office of Emergency Services" with no real headers
    assert not r022("Subject: Alert\nFrom: Office of Emergency Services\n\nThis is a system test.")
