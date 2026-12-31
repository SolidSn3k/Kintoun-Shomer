"""
app.py -- Kintoun-Shomer REST API (Task C)
Author: Billy Orellana

POST /analyze with JSON {"text": "..."} -> risk tier, score and findings.
POST /analyze-file with a .txt, .eml or .pdf file (form field "file") -> the same answer.

Security by design:
- JSON only on /analyze (100 KB cap); files capped at 5 MB, read in memory and never saved
- PDFs: must start with %PDF-, encrypted ones refused, at most 50 pages read, text only
- .eml files are decoded first (base64, HTML), so the rules see what the reader sees
- the email text is never logged or saved
- debug off, listens on 127.0.0.1 (this machine only) unless KS_HOST says otherwise (Docker)
"""

import io
import os

from flask import Flask, jsonify, request
from pypdf import PdfReader

from nimbusguard.detector import detect, verified_senders
from nimbusguard.guidance import guidance, nist_risk
from nimbusguard.eml_reader import eml_text
from nimbusguard.input_parser import MAX_FILE_SIZE_BYTES, MAX_TEXT_LENGTH, validate_input
from nimbusguard.ml_model import status_notice
from nimbusguard.scorer import score_findings

app = Flask(__name__)
JSON_LIMIT = 100_000                              # ~100 KB for pasted text sent as JSON
MAX_PDF_PAGES = 50
app.config["MAX_CONTENT_LENGTH"] = MAX_FILE_SIZE_BYTES + 100_000   # 5 MB file + form overhead; bigger gets 413 before our code runs


@app.errorhandler(413)
def too_large(_err):
    return jsonify(error="That request is too large."), 413


@app.after_request
def security_headers(resp):
    # browser-side protections for the web page
    resp.headers["Content-Security-Policy"] = "default-src 'self'"   # only our own files; no outside or inline scripts
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"                          # can't be framed by another site (clickjacking)
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp


@app.get("/")
def home():
    return app.send_static_file("index.html")   # the web page in static/


@app.post("/analyze")
def analyze():
    if (request.content_length or 0) > JSON_LIMIT:
        return jsonify(error="That request is too large."), 413
    data = request.get_json(silent=True)  # None if the body isn't valid JSON
    if not isinstance(data, dict) or not isinstance(data.get("text"), str):
        return jsonify(error='Send JSON like {"text": "email or URL here"}'), 400

    text = data["text"]
    check = validate_input(text)  # same checks as main.py (empty, too long)
    if not check["valid"]:
        return jsonify(error=check["error"]), 400

    return jsonify(**verdict(text))


def verdict(text: str) -> dict:
    """Run detect + score and shape the answer the page and the API share."""
    result = score_findings(detect(text), verified_senders(text))
    help_ = guidance(result["tier_status"], result["findings"])   # FR-17 actions + FR-18 lessons
    return dict(
        actions=help_["actions"],
        lessons=help_["lessons"],
        nist=nist_risk(result["tier_status"], help_["lessons"]),   # right-hand dial (SP 800-30)
        tier=result["tier_status"],
        score=result["total_score"],
        message=result.get("message"),
        notice=status_notice(),        # FR-24: set when part of the tool is switched off, else null
        findings=[{
            "rule_id": f.rule_id,
            "severity": f.severity.value,
            "description": f.description,
            "matched_text": f.matched_text,
            "explanation": f.explanation,
        } for f in result["findings"]],
    )


@app.post("/analyze-file")
def analyze_file():
    f = request.files.get("file")
    if f is None or not f.filename:
        return jsonify(error='Send a file in the form field "file".'), 400
    raw = f.read(MAX_FILE_SIZE_BYTES + 1)                 # in memory only; never written to disk
    name = f.filename.lower()
    check = validate_input("x", filename=name, file_size_bytes=len(raw))   # extension + size
    if not check["valid"]:
        return jsonify(error=check["error"]), 400

    if name.endswith(".pdf"):
        text, problem = pdf_text(raw)
        if problem:
            return jsonify(error=problem), 400
    elif name.endswith(".eml"):
        try:
            text = eml_text(raw)
        except Exception:                               # broken or hostile email: refuse, don't crash
            return jsonify(error="That email file could not be read."), 400
    else:
        text = raw.decode("utf-8", errors="replace")

    truncated = len(text) > MAX_TEXT_LENGTH
    text = text[:MAX_TEXT_LENGTH]                       # same 10,000-character limit as pasted text
    check = validate_input(text)
    if not check["valid"]:
        return jsonify(error="No readable text was found in that file."), 400
    return jsonify(**verdict(text), truncated=truncated)


def pdf_text(raw: bytes):
    """Pull the text out of a PDF. Returns (text, None) or ("", reason)."""
    if not raw.startswith(b"%PDF-"):
        return "", "That file is not a real PDF."
    try:
        reader = PdfReader(io.BytesIO(raw))
        if reader.is_encrypted:
            return "", "Password-protected PDFs can't be checked."
        parts = []
        for page in reader.pages[:MAX_PDF_PAGES]:
            parts.append(page.extract_text() or "")
            if sum(map(len, parts)) > MAX_TEXT_LENGTH:
                break
        return "\n".join(parts), None
    except Exception:                                   # broken or hostile PDF: refuse, don't crash
        return "", "That PDF could not be read."


if __name__ == "__main__":
    # 127.0.0.1 = only this computer can reach it; debug off so errors never show code to the user.
    # Inside a container 127.0.0.1 is the container itself, so the Dockerfile sets KS_HOST=0.0.0.0.
    app.run(host=os.environ.get("KS_HOST", "127.0.0.1"), port=5000, debug=False)
