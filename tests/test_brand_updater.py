"""
Tests for nimbusguard/brand_updater.py: the safety checks on the trusted brand list.
No test goes online.
"""
import json

import pytest

from nimbusguard import brand_updater as bu


@pytest.mark.parametrize("raw, expected", [
    ("https://www.ups.com/us/en", "ups.com"),
    ("UPS.com.", "ups.com"),
    ("paypal.com", "paypal.com"),
    ("xn--80ak6aa92e.com", "xn--80ak6aa92e.com"),
])
def test_clean_domain_keeps_real_domains(raw, expected):
    assert bu.clean_domain(raw) == expected


@pytest.mark.parametrize("raw", [
    "192.168.1.1", "*.ups.com", "ups", "javascript:alert(1)", "ftp://ups.com",
    "https://user@ups.com", "https://ups.com:8443", "-bad-.com", "ups..com", None, "",
])
def test_clean_domain_rejects_junk(raw):
    assert bu.clean_domain(raw) is None


@pytest.mark.parametrize("url", [
    "http://www.wikidata.org/w/api.php",            # not HTTPS
    "https://evil.example.com/w/api.php",          # not the allowed host
    "https://www.wikidata.org.evil.com/x",         # look-alike host
])
def test_fetch_refuses_other_hosts(url):
    with pytest.raises(ValueError):
        bu.fetch_json(url)


def test_merge_is_add_only_and_new_domains_wait_for_review():
    entry = {"domains": ["ups.com"], "pending": [], "rejected": ["ups-delivery.com"]}
    new = bu.merge_found(entry, ["ups.com", "ups-delivery.com", "upsfreight.com"])
    assert new == ["upsfreight.com"]
    assert entry["domains"] == ["ups.com"]          # nothing trusted was changed
    assert entry["pending"] == ["upsfreight.com"]   # new one is not trusted yet


def test_pending_domains_are_not_trusted(tmp_path):
    path = tmp_path / "official_domains.json"
    path.write_text(json.dumps({"brands": {"UPS": {"domains": ["ups.com"], "pending": ["evil.com"]}}}))
    assert bu.trusted_domains(path) == {"UPS": ["ups.com"]}


def test_save_keeps_a_backup(tmp_path):
    path = tmp_path / "official_domains.json"
    bu.save_list({"brands": {"A": {"domains": ["a.com"]}}}, path)
    bu.save_list({"brands": {"B": {"domains": ["b.com"]}}}, path)
    assert json.loads(path.with_suffix(".json.bak").read_text())["brands"] == {"A": {"domains": ["a.com"]}}
    assert json.loads(path.read_text())["brands"] == {"B": {"domains": ["b.com"]}}


def test_build_refuses_the_test_split():
    with pytest.raises(SystemExit):
        bu.build("Sample emails/splits/Nazario_5_test.csv", 5)
