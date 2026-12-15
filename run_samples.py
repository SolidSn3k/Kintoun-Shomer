import glob, email
from email import policy
from nimbusguard.detector import detect
from nimbusguard.scorer import score_findings

for path in sorted(glob.glob("Sample emails/*.eml")):
    with open(path, "rb") as f:
        msg = email.message_from_binary_file(f, policy=policy.default)
    body = msg.get_body(preferencelist=("plain", "html"))
    text = body.get_content() if body else ""
    findings = detect(text, from_header=str(msg["From"] or ""))
    result = score_findings(findings)
    print(result["total_score"], result["tier_status"], "|", path)
    for f in findings:
        print("    ", f.rule_id, f.severity.value, f.matched_text[:40])