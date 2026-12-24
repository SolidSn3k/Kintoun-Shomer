"""Checks for the Tranco top-sites allowlist (nimbusguard/top_sites.py + NG-R005)."""
import io
import zipfile

from nimbusguard import detector
from nimbusguard.input_parser import parse_url
from nimbusguard.top_sites import top_domains


def _zip(rows):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("top-1m.csv", "\n".join(f"{i},{d}" for i, d in enumerate(rows, 1)))
    return buf.getvalue()


def test_shared_platforms_and_junk_never_make_the_list():
    rows = ["google.com", "blogspot.com", "bit.ly", "1.2.3.4", "snapple.com", "-bad-.com"]
    assert top_domains(_zip(rows), skip={"blogspot.com", "bit.ly"}, n=10) == ["google.com", "snapple.com"]


def test_only_top_n_are_kept():
    assert top_domains(_zip(["a.com", "b.com", "c.com"]), skip=set(), n=2) == ["a.com", "b.com"]


def _r005(url):
    return any(f.rule_id == "NG-R005" for f in detector.check_url(parse_url(url)))


def test_top_site_with_a_brand_word_is_not_a_lookalike(monkeypatch):
    monkeypatch.setattr(detector, "TOP_SITES", frozenset({"groups-example.com"}))
    monkeypatch.setattr(detector, "_brand_in", lambda d: "ups")          # pretend the brand word matched
    assert not _r005("https://www.groups-example.com/forum")
    assert _r005("https://ups-groups-example.net/login")                  # not on the list -> still flagged


def test_shared_host_subdomain_is_still_flagged(monkeypatch):
    monkeypatch.setattr(detector, "TOP_SITES", frozenset({"github.io"}))   # even if it slipped onto the list
    assert _r005("https://paypal-login.github.io/verify")
