import pytest
from nimbusguard.detector import detect

@pytest.mark.xfail(strict=True, reason="Each link counts, not each domain")
def test_same_link_domain_counts_once():
    text = " ".join(f"https://tinyurl.com/link{i}" for i in range(6))
    hits = [f for f in detect(text) if f.rule_id == "NG-R011"]
    assert len(hits) == 1