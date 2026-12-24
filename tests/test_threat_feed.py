"""Checks for the NG-R013 threat list (nimbusguard/threat_feed.py + check_threat_intel)."""
from nimbusguard.detector import check_threat_intel
from nimbusguard.threat_feed import hosts_from

KEEP = {"docs.google.com", "paypal.com"}


def test_feed_lines_become_host_names_only():
    lines = ["# comment", "https://www.evil-login.example/paypal/verify?x=1",
             "http://198.51.100.7/drop.exe", "not a url", ""]
    assert hosts_from(lines, KEEP) == {"evil-login.example"}   # IP and junk dropped, www. removed


def test_shared_hosts_are_never_listed():
    lines = ["https://docs.google.com/forms/d/abc", "https://www.paypal.com/x"]
    assert hosts_from(lines, KEEP) == set()


def test_listed_host_and_its_subdomains_are_flagged():
    bad = {"evil-login.example"}
    assert check_threat_intel("evil-login.example", bad)[0].rule_id == "NG-R013"
    assert check_threat_intel("secure.evil-login.example", bad)
    assert check_threat_intel("notevil-login.example", bad) == []   # look-alike name is not a match
    assert check_threat_intel("paypal.com", bad) == []
