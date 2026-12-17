"""
runner_csv.py
Scores every email in a labeled CSV and reports how Nimbus Guard did.

Usage:
    python runner_csv.py                                        # full Nazario_5.csv
    python runner_csv.py "Sample emails/splits/Nazario_5_tune.csv"   # tune rules on this one
    python runner_csv.py "Sample emails/splits/Nazario_5_test.csv"   # final numbers only
"""
import csv
import sys

from nimbusguard.detector import detect
from nimbusguard.scorer import score_findings

csv.field_size_limit(10_000_000)  # some email bodies are bigger than the 128 KB default

path = sys.argv[1] if len(sys.argv) > 1 else "Sample emails/Nazario_5.csv"
caught = missed = false_alarms = legit_ok = 0

with open(path, newline="", encoding="utf-8") as f:
    for row in csv.DictReader(f):
        findings = detect(row["body"] or "", from_header=row["sender"] or "", subject=row.get("subject") or "")
        tier = score_findings(findings)["tier_status"]
        flagged = tier in ("MODERATE", "HIGH", "CRITICAL")
        is_phish = row["label"] == "1"
        if is_phish and flagged:
            caught += 1
        elif is_phish:
            missed += 1
        elif flagged:
            false_alarms += 1
        else:
            legit_ok += 1

phish_total = caught + missed
legit_total = false_alarms + legit_ok
print(f"File: {path}")
print("Caught:", caught, "Missed:", missed, "False alarms:", false_alarms)
if phish_total:
    print(f"Catch rate:       {caught / phish_total:.1%} of {phish_total} phishing")
if legit_total:
    print(f"False-alarm rate: {false_alarms / legit_total:.1%} of {legit_total} legitimate")
