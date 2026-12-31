"""The detector uses the reviewed brand list (data/official_domains.json), not a separate typed one."""
import json

import pytest

from nimbusguard import detector
from nimbusguard.brand_updater import trusted_domains


def sender_ids(sender):
    return {f.rule_id for f in detector.check_sender(sender)}


def test_every_reviewed_domain_is_trusted():
    known = {d for domains in detector.OFFICIAL_DOMAINS.values() for d in domains}
    reviewed = {d for domains in trusted_domains().values() for d in domains}
    assert reviewed and reviewed <= known


@pytest.mark.parametrize("domain", sorted(d for ds in trusted_domains().values() for d in ds))
def test_mail_from_a_reviewed_domain_is_quiet(domain):
    assert not sender_ids(f"service@{domain}")


@pytest.mark.parametrize("sender", [
    '"HSBC Bank" <alerts@secure-mail.example>',
    '"LinkedIn" <invite@secure-mail.example>',
    '"WhatsApp" <voice@secure-mail.example>',
    '"Google Support" <helpdesk@gmail.com>',         # anyone can open these mailboxes
    '"Microsoft Account" <security@outlook.com>',
    '"Apple ID" <appleid@icloud.com>',
])
def test_fake_brand_sender_is_flagged(sender):
    assert "NG-R003" in sender_ids(sender)


@pytest.mark.parametrize("sender", [
    '"DocuSign" <dse@docusign.net>',
    '"Facebook" <notification@facebookmail.com>',
    "friend@yahoo.co.uk",
    "friend@gmail.com",
])
def test_real_senders_missing_from_the_reviewed_list_stay_quiet(sender):
    assert not sender_ids(sender)


def test_pending_and_rejected_domains_are_never_trusted(tmp_path):
    path = tmp_path / "official_domains.json"
    path.write_text(json.dumps({"brands": {
        "Wells Fargo": {"domains": ["wellsfargo.com"], "pending": ["wf-new.example"], "rejected": ["wf-bad.example"]},
        "Nobody": {"domains": [], "pending": ["nobody.example"]}}}))
    official = detector.load_official_domains(path)
    assert official["wellsfargo"] == ["wellsfargo.com"]
    assert "nobody" not in official


def test_missing_list_is_an_error(tmp_path):
    with pytest.raises(FileNotFoundError):
        detector.load_official_domains(tmp_path / "gone.json")
