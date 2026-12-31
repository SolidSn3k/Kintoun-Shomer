"""
Kintoun-Shomer command line.

Usage:
  python main.py "text of a suspicious message or a URL"
  echo "message text" | python main.py
"""
import sys

from nimbusguard.detector import detect, verified_senders
from nimbusguard.input_parser import validate_input
from nimbusguard.ml_model import status_notice
from nimbusguard.scorer import score_findings


def analyze(text: str) -> int:
    check = validate_input(text)
    if not check["valid"]:
        print(f"Input rejected: {check['error']}")
        return 2

    result = score_findings(detect(text), verified_senders(text))
    notice = status_notice()   # FR-24: set when machine learning is off
    limited = ", limited check" if notice else ""
    print(f"Risk tier: {result['tier_status']} (score {result['total_score']}{limited})")
    if notice:
        print(f"  NOTE: {notice}")
    if result.get("message"):
        print(f"  {result['message']}")
    for f in result["findings"]:
        print(f"  [{f.severity.value.upper()}] {f.rule_id}: {f.description}  ->  \"{f.matched_text}\"")
    return 0


if __name__ == "__main__":
    text = " ".join(sys.argv[1:]) if len(sys.argv) > 1 else sys.stdin.read()
    sys.exit(analyze(text))
