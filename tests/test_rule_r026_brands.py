"""
NG-R026 (password / mailbox harvesting, HIGH) and the brands added Dec 21 2026
for fake brand names in the sender name (NG-R003).
"""
import pytest
from nimbusguard import detector
from nimbusguard.detector import Severity


def fired(text):
    return {f.rule_id for f in detector.check_text(text)}


@pytest.mark.parametrize("text", [
    "Your Password Has Expired CLICK HERE To Verify",
    "Kindly view the document. Login with your email and password",
    "FINAL WARNING: your mailbox will be closed",
    "your mail server account has low security verification",
    "Confirm your Login credentials and four digit CID",
    "Your mailbox is full. Revalidate your mailbox now",
])
def test_r026_fires(text):
    assert "NG-R026" in fired(text)


@pytest.mark.parametrize("text", [
    "Remember to change your password every 90 days in the HR portal.",
    "The mailbox outside the office was closed for repairs.",
])
def test_r026_quiet(text):
    assert "NG-R026" not in fired(text)


def test_r026_is_high():
    f = [x for x in detector.check_text("Your password has expired") if x.rule_id == "NG-R026"][0]
    assert f.severity == Severity.HIGH


@pytest.mark.parametrize("sender", [
    '"American Express" <david234@wsu.edu>',
    '"Amex Security" <alerts@mailer-xyz.com>',
    '"Wells Fargo Online Bank" <Online-wellsfargo@bad.net>',
    '"Dropbox" <dede@joharmegantara.com>',
    '"DocuSign" <sign@random-co.net>',
    '"Bank of America" <alerts@bofa-secure.biz>',
    '"IRS Refund" <refund@tax-help.co>',
])
def test_fake_brand_in_sender_name(sender):
    assert {"NG-R003", "NG-R024"} & {f.rule_id for f in detector.check_sender(sender)}


@pytest.mark.parametrize("sender", [
    '"American Express" <AmericanExpress@welcome.aexp.com>',
    '"Wells Fargo" <alerts@notify.wellsfargo.com>',
    '"Dropbox" <no-reply@dropbox.com>',
    '"Adobe" <mail@mail.adobe.com>',
    '"Joe Irsik" <joe@example.com>',
    '"Debay Logistics" <info@example.com>',
])
def test_real_or_unrelated_senders_quiet(sender):
    assert not detector.check_sender(sender)


@pytest.mark.parametrize("text", [
    "To continue using your address confirm your ownership",
    "Your Mail De-activation Notice",
    "You have {16} undelivared messages clustered on your cloud",
    "Verify Mailbox Here",
])
def test_r026_fourth_batch(text):
    assert "NG-R026" in fired(text)
