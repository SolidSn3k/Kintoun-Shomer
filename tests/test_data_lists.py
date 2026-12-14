from nimbusguard import detector


def test_free_hosting_list_loads():
    # the data file must load and still be in place when the program runs
    assert len(detector.FREE_HOSTING_DOMAINS) > 0


def test_free_hosting_list_skips_comments_and_lowercases():
    domains = detector.FREE_HOSTING_DOMAINS
    assert "dropbox.com" in domains
    assert not any(d.startswith("#") for d in domains)
    assert all(d == d.lower() for d in domains)


def _check(url):
    from nimbusguard.input_parser import parse_url
    return [f.rule_id for f in detector.check_url(parse_url(url))]


def test_ng_r017_flags_free_host_and_its_subdomains():
    assert "NG-R017" in _check("https://www.dropbox.com/s/abc/invoice.pdf")
    assert "NG-R017" in _check("https://secure-login.github.io/")


def test_ng_r017_ignores_lookalike_endings_and_normal_sites():
    # "notgithub.io" only ENDS with the same letters -- it is not a github.io site
    assert "NG-R017" not in _check("https://notgithub.io/")
    assert "NG-R017" not in _check("https://www.ups.com/track")
