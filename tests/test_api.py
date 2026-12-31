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


def _tiny_pdf(text):
    """Build a one-page PDF with the given text (no PDF library needed)."""
    stream = f"BT /F1 12 Tf 72 720 Td ({text}) Tj ET".encode()
    objs = [b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R "
            b"/Resources << /Font << /F1 5 0 R >> >> >>",
            b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"\nendstream",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"]
    out, offsets = b"%PDF-1.4\n", []
    for i, body in enumerate(objs, 1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % i + body + b"\nendobj\n"
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)
    out += b"".join(b"%010d 00000 n \n" % o for o in offsets)
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, xref)
    return out


def _upload(data, name):
    import io
    return client().post("/analyze-file", data={"file": (io.BytesIO(data), name)},
                         content_type="multipart/form-data")


def test_pdf_upload_is_read_and_checked():
    r = _upload(_tiny_pdf("URGENT verify your account at http://paypa1-secure.com/login"), "mail.pdf")
    assert r.status_code == 200
    assert any(f["rule_id"] == "NG-R005" for f in r.get_json()["findings"])


def test_txt_upload_works():
    r = _upload(b"Hi team, lunch is at noon tomorrow in the break room.", "note.txt")
    assert r.status_code == 200
    assert r.get_json()["findings"] == []


def test_fake_pdf_is_refused():
    assert _upload(b"MZ this is really a program", "invoice.pdf").status_code == 400


def test_wrong_file_type_is_refused():
    assert _upload(b"#!/bin/sh\necho hi", "run.sh").status_code == 400


def test_answer_includes_actions_and_lessons_for_both_audiences():
    body = client().post("/analyze", json={"text": PHISH}).get_json()
    assert body["actions"]["public"] and body["actions"]["pro"]
    assert body["lessons"], "a phishing email should come with at least one lesson"
    for lesson in body["lessons"]:
        assert lesson["public"] and lesson["pro"] and lesson["rules"]


def test_verdict_has_nist_risk():
    r = client().post("/analyze", json={"text": "URGENT: verify your password within 24 hours at http://paypa1-secure.com/login"})
    assert r.get_json()["nist"]["level"] in {"Very Low", "Low", "Moderate", "High", "Very High"}
