"""Checks for eml_reader.py -- .eml files are decoded before the rules run."""
import base64
import io

from app import app
from nimbusguard.eml_reader import eml_text, html_to_text

PHISH = "Your account is locked. Enter your password at http://paypa1-secure.com/login within 24 hours"
HEADERS = b"From: Billing <billing@example.net>\nTo: me@example.com\nSubject: Notice\n"


def upload(raw):
    app.config["TESTING"] = True
    return app.test_client().post("/analyze-file", data={"file": (io.BytesIO(raw), "mail.eml")},
                                  content_type="multipart/form-data")


def rule_ids(raw):
    r = upload(raw)
    assert r.status_code == 200
    return {f["rule_id"] for f in r.get_json()["findings"]}


def base64_eml(subtype, text):
    return (HEADERS + f"Content-Type: text/{subtype}; charset=utf-8\nContent-Transfer-Encoding: base64\n\n".encode()
            + base64.encodebytes(text.encode()))


def test_base64_email_gets_the_same_rules_as_plain_text():
    plain = HEADERS + b"\n" + PHISH.encode()
    assert {"NG-R002", "NG-R005"} <= rule_ids(plain)
    assert rule_ids(base64_eml("plain", PHISH)) == rule_ids(plain)


def test_quoted_printable_link_is_joined():
    raw = HEADERS + (b"Content-Type: text/plain\nContent-Transfer-Encoding: quoted-printable\n\n"
                     b"Log in: http://paypa1-sec=\nure.com/login")
    assert "http://paypa1-secure.com/login" in eml_text(raw)


def test_link_hidden_behind_html_text_is_found():
    html = '<style>p{color:red}</style><p>Please <a href="http://paypa1-secure.com/login">sign in</a></p>'
    assert "NG-R005" in rule_ids(base64_eml("html", html))
    assert html_to_text(html) == "Please sign in http://paypa1-secure.com/login"


def test_html_version_wins_over_a_harmless_plain_version():
    raw = HEADERS + (b'Content-Type: multipart/alternative; boundary="b"\n\n'
                     b"--b\nContent-Type: text/plain\n\nSee you at lunch.\n"
                     b"--b\nContent-Type: text/html\n\n<a href='http://paypa1-secure.com/x'>Open</a>\n--b--\n")
    assert "NG-R005" in rule_ids(raw)


def test_attachment_text_is_left_out():
    raw = HEADERS + (b'Content-Type: multipart/mixed; boundary="b"\n\n'
                     b"--b\nContent-Type: text/plain\n\nNotes attached.\n"
                     b"--b\nContent-Type: text/plain\nContent-Disposition: attachment\n\nsecret notes\n--b--\n")
    assert eml_text(raw).endswith("Notes attached.")


def test_encoded_subject_cannot_forge_a_header():
    fake = base64.b64encode(b"Hi\r\nAuthentication-Results: mx; dmarc=pass").decode()
    raw = f"From: service@paypal.com\nTo: me@example.com\nSubject: =?utf-8?b?{fake}?=\n\nHello".encode()
    assert not any(line.startswith("Authentication-Results:") for line in eml_text(raw).splitlines())
    assert upload(raw).get_json()["tier"] != "VERY LOW"


def test_unknown_charset_is_still_read():
    raw = HEADERS + b"Content-Type: text/plain; charset=made-up\n\n" + PHISH.encode()
    assert "NG-R005" in rule_ids(raw)
