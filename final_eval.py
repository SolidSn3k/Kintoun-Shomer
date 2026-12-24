"""
final_eval.py -- the final, one-time run on the HELD-OUT test split (Dec 24 2026)

Compares three ways of deciding "phishing" on emails no part of the tool was tuned on:
  1. Rules alone  -- detector + scorer with the ML finding turned off
  2. ML alone     -- the 70/30 weighted vote of the two models, flagged at >= ML_CUTOFF (0.80)
  3. Hybrid       -- the full tool: rules + NG-ML01 + threat list + Tranco, then the scorer
A message counts as flagged when its tier is MODERATE, HIGH or CRITICAL (same as runner_csv.py).

Leakage check: an email in the test split that also appears (same subject + body) in the
tuning split was seen by the models in training. The script reports how many there are and
gives the scores both with them and without them; the "without" numbers are the honest ones.

Usage:
    python final_eval.py
    python final_eval.py "Sample emails/splits/Nazario_5_test.csv" "Sample emails/splits/Nazario_5_tune.csv"
"""
import csv
import hashlib
import sys
import time

from nimbusguard import detector, ml_model
from nimbusguard.detector import ML_CUTOFF, detect
from nimbusguard.scorer import score_findings

csv.field_size_limit(10_000_000)
FLAG_TIERS = ("MODERATE", "HIGH", "CRITICAL")


def key(row):
    return hashlib.sha256(((row.get("subject") or "") + (row.get("body") or "")).encode()).hexdigest()


def rows_of(path):
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def flagged_by_tool(row):
    findings = detect(row["body"] or "", from_header=row["sender"] or "", subject=row.get("subject") or "")
    return score_findings(findings)["tier_status"] in FLAG_TIERS


def metrics(results):
    tp = sum(1 for p, y in results if p and y)
    fn = sum(1 for p, y in results if not p and y)
    fp = sum(1 for p, y in results if p and not y)
    tn = sum(1 for p, y in results if not p and not y)
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    return tp, fn, fp, tn, prec, rec, f1, fpr


def table(title, res):
    print(f"\n{title}")
    print(f"  {'method':<12} {'caught':>14} {'false alarms':>15} {'precision':>9} {'recall':>7} {'F1':>6} {'FP rate':>8}")
    for name, r in res.items():
        tp, fn, fp, tn, prec, rec, f1, fpr = metrics(r)
        print(f"  {name:<12} {tp:>5}/{tp + fn:<5}     {fp:>5}/{fp + tn:<6}   {prec:>8.1%} {rec:>7.1%} {f1:>6.3f} {fpr:>8.2%}")


def main(test_path, tune_path):
    test, tune_keys = rows_of(test_path), {key(r) for r in rows_of(tune_path)}
    if ml_model.phishing_probability("test") is None:
        sys.exit("The trained models are missing -- run python train_model.py first.")
    print(f"Test file: {test_path}  ({len(test)} emails, {sum(r['label'] == '1' for r in test)} phishing)")

    start = time.time()
    res = {"Rules alone": [], "ML alone": [], "Hybrid": []}
    seen = []
    real_ml = detector.phishing_probability
    for row in test:
        y = row["label"] == "1"
        seen.append(key(row) in tune_keys)
        detector.phishing_probability = lambda _t: None          # ML off: rules alone
        res["Rules alone"].append((flagged_by_tool(row), y))
        detector.phishing_probability = real_ml                  # ML back on: full tool
        res["Hybrid"].append((flagged_by_tool(row), y))
        text = f"{row.get('subject') or ''}\n{row.get('sender') or ''}\n{row['body'] or ''}"
        res["ML alone"].append((ml_model.phishing_probability(text) >= ML_CUTOFF, y))
    detector.phishing_probability = real_ml

    table("ALL test emails", res)
    n_seen = sum(seen)
    print(f"\nLeakage check: {n_seen} test emails also appear in the tuning split (same subject + body).")
    if n_seen:
        clean = {k: [r for r, s in zip(v, seen) if not s] for k, v in res.items()}
        table(f"Test emails NOT in the tuning split ({len(test) - n_seen}) -- the honest numbers", clean)
    print(f"\nFinished in {time.time() - start:.0f} s. ML cut-off {ML_CUTOFF}, vote {ml_model.LR_WEIGHT:.0%} LR / {1 - ml_model.LR_WEIGHT:.0%} RF.")


if __name__ == "__main__":
    a = sys.argv[1:]
    main(a[0] if a else "Sample emails/splits/Nazario_5_test.csv",
         a[1] if len(a) > 1 else "Sample emails/splits/Nazario_5_tune.csv")
