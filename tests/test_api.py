"""Checks for app.py -- the Flask API (Task C)."""
from app import app

PHISH = ("URGENT: verify your account immediately or it will be suspended. "
         "Log in here: http://paypa1-secure.com/login")


def client():
    app.config["TESTING"] = True
    return app.test_client()


def test_phishing_email_gets_high_or_critical():
    r = client().post("/analyze", json={"text": PHISH})
    assert r.status_code == 200
    body = r.get_json()
    assert body["tier"] in {"HIGH", "CRITICAL"}
    assert any(f["rule_id"] == "NG-R005" for f in body["findings"])   # lookalike domain


def test_not_json_is_rejected():
    r = client().post("/analyze", data="just text", content_type="text/plain")
    assert r.status_code == 400


def test_empty_text_is_rejected():
    r = client().post("/analyze", json={"text": "   "})
    assert r.status_code == 400


def test_oversized_request_is_rejected():
    r = client().post("/analyze", json={"text": "a" * 200_000})
    assert r.status_code == 413   # MAX_CONTENT_LENGTH stops it before our code runs


def test_get_is_not_allowed():
    assert client().get("/analyze").status_code == 405   # POST only


def test_home_page_loads_with_security_headers():
    r = client().get("/")
    assert r.status_code == 200
    assert b"Kintoun-Shomer" in r.data
    assert r.headers["Content-Security-Policy"] == "default-src 'self'"
    assert r.headers["X-Frame-Options"] == "DENY"
