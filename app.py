"""
app.py -- Kintoun-Shomer REST API (Task C)
Author: Billy Orellana

POST /analyze with JSON {"text": "..."} -> risk tier, score and findings.

Security by design:
- JSON only, request size capped (MAX_CONTENT_LENGTH)
- the email text is never logged or saved
- debug off, listens on 127.0.0.1 (this machine only)
"""

from flask import Flask, jsonify, request

from nimbusguard.detector import detect, verified_senders
from nimbusguard.input_parser import validate_input
from nimbusguard.scorer import score_findings

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 100_000  # ~100 KB; bigger requests get 413 before our code runs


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
    data = request.get_json(silent=True)  # None if the body isn't valid JSON
    if not isinstance(data, dict) or not isinstance(data.get("text"), str):
        return jsonify(error='Send JSON like {"text": "email or URL here"}'), 400

    text = data["text"]
    check = validate_input(text)  # same checks as main.py (empty, too long)
    if not check["valid"]:
        return jsonify(error=check["error"]), 400

    result = score_findings(detect(text), verified_senders(text))
    return jsonify(
        tier=result["tier_status"],
        score=result["total_score"],
        message=result.get("message"),
        findings=[{
            "rule_id": f.rule_id,
            "severity": f.severity.value,
            "description": f.description,
            "matched_text": f.matched_text,
            "explanation": f.explanation,
        } for f in result["findings"]],
    )
if __name__ == "__main__":
    # 127.0.0.1 = only this computer can reach it; debug off so errors never show code to the user
    app.run(host="127.0.0.1", port=5000, debug=False)
    
