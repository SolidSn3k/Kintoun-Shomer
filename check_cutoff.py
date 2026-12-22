"""
check_cutoff.py -- is 0.90 the right NG-ML01 cut-off? (Entry 8 follow-up, Dec 22 2026)

Uses the TUNING split only (the test split stays untouched for the final run).

Why not just score the tuning set with models/*.joblib?
  Those models were trained on the whole tuning set, so they have already "seen the answers"
  and would look nearly perfect. Instead, 5-fold cross-validation again: every email is
  scored by a model that never saw it (same folds and settings as train_model.py).

For each vote weighting (how much say logistic regression gets vs random forest) and each
cut-off, it prints how many phishing emails NG-ML01 would catch and how many false alarms it
would raise. Pick the row with the fewest false alarms that still catches most phishing.

Usage:
    python check_cutoff.py "Sample emails/splits/Nazario_5_tune.csv"
"""
import sys

from sklearn.model_selection import StratifiedKFold, cross_val_predict

from train_model import load, models

CUTOFFS = [0.50, 0.60, 0.70, 0.80, 0.85, 0.90, 0.95]
LR_WEIGHTS = [0.5, 0.7, 1.0]   # 0.5 = equal vote (what ml_model.py does now); 1.0 = logistic regression alone


def main(path):
    X, y = load(path)
    print(f"File: {path}  ({len(y)} emails, {sum(y)} phishing)")
    folds = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)

    # out-of-fold phishing probability from each model (column 1 = phishing)
    probs = {}
    for name, pipe in models().items():
        print(f"  cross-validating {name}...")
        probs[name] = cross_val_predict(pipe, X, y, cv=folds, method="predict_proba", n_jobs=1)[:, 1]

    phish = sum(y)
    legit = len(y) - phish
    for w in LR_WEIGHTS:
        print(f"\nVote: logistic regression {w:.0%}, random forest {1 - w:.0%}")
        print(f"  {'cut-off':>7}  {'caught':>14}  {'false alarms':>16}  {'precision':>9}")
        for c in CUTOFFS:
            score = [w * a + (1 - w) * b for a, b in zip(probs["logreg"], probs["forest"])]
            tp = sum(1 for s, t in zip(score, y) if s >= c and t == 1)
            fp = sum(1 for s, t in zip(score, y) if s >= c and t == 0)
            prec = tp / (tp + fp) if tp + fp else 0
            print(f"  {c:>7.2f}  {tp:>5} ({tp / phish:6.1%})  {fp:>5} ({fp / legit:6.2%})  {prec:>9.1%}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "Sample emails/splits/Nazario_5_tune.csv")
