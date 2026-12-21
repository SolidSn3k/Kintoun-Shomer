"""
train_model.py -- the ML half of Kintoun-Shomer (Billy, Dec 21 2026)

Trains two models on the TUNING split only, side by side:
  1. TF-IDF + logistic regression  -> main model, easy to explain
     (every word gets one weight; we can list the words that push toward phishing)
  2. TF-IDF + random forest        -> comparison model
     (many yes/no trees that vote; explained with feature importance)

The held-out TEST split is never touched here. It is used once, at the end,
for the final rules vs ML vs hybrid comparison in the paper.

Scores below come from 5-fold stratified cross-validation INSIDE the tuning set:
the tuning set is cut into 5 parts, each model trains on 4 and is scored on the 5th,
five times, so every email is scored by a model that never saw it.

Usage:
    python train_model.py "Sample emails/splits/Nazario_5_tune.csv"
Writes models/logreg.joblib and models/forest.joblib (kept out of Git).
"""
import csv
import re
import hashlib
import sys
from pathlib import Path

import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import StratifiedKFold, cross_val_predict
from sklearn.pipeline import make_pipeline

csv.field_size_limit(10**7)
MODEL_DIR = Path(__file__).parent / "models"


#Dataset fingerprints: words that only tell WHICH collection an email came from, not whether
#it's phishing. Nazario's phishing was all sent to jose@monkey.org; the legitimate set is
#largely Enron mail from ~2001. Left in, the model learns "monkey = phishing, enron = safe"
#and its scores look better than they really are (first run Dec 21: F1 0.991 with these in).
FINGERPRINTS = re.compile(r"jose|monkey(?:\.org)?|enron(?:\.com)?|\b(?:19|20)\d\d\b|=\?utf-8\?|\butf\b", re.IGNORECASE)


def scrub(text):
    return FINGERPRINTS.sub(" ", text)


def load(path):
    """Read the CSV, join subject + sender + body, and drop exact duplicates (avoids leakage)."""
    texts, labels, seen = [], [], set()
    with open(path, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            text = f"{row.get('subject') or ''}\n{row.get('sender') or ''}\n{row.get('body') or ''}"
            key = hashlib.sha256(((row.get("subject") or "") + (row.get("body") or "")).encode()).hexdigest()
            if key in seen:
                continue
            seen.add(key)
            texts.append(scrub(text))
            labels.append(int(row["label"]))
    return texts, labels


def models():
    tfidf = dict(lowercase=True, ngram_range=(1, 2), min_df=2, max_features=50000, sublinear_tf=True)
    return {
        "logreg": make_pipeline(TfidfVectorizer(**tfidf),
                                LogisticRegression(max_iter=2000, class_weight="balanced")),
        "forest": make_pipeline(TfidfVectorizer(**tfidf),
                                RandomForestClassifier(n_estimators=300, class_weight="balanced",
                                                       n_jobs=-1, random_state=42)),
    }


def report(name, y, pred):
    tn, fp, fn, tp = confusion_matrix(y, pred).ravel()
    print(f"\n{name}")
    print(f"  Precision {precision_score(y, pred):.1%}   Recall {recall_score(y, pred):.1%}   "
          f"F1 {f1_score(y, pred):.3f}   False-pos. rate {fp / (fp + tn):.1%}")
    print(f"  Caught {tp}  Missed {fn}  False alarms {fp}  Correctly passed {tn}")


def top_words(pipe, n=15):
    """Logistic regression only: the words with the biggest pull toward phishing / legitimate."""
    vec, clf = pipe.steps[0][1], pipe.steps[-1][1]
    words = vec.get_feature_names_out()
    order = clf.coef_[0].argsort()
    print("  Pushes toward PHISHING:  ", ", ".join(words[i] for i in order[::-1][:n]))
    print("  Pushes toward LEGITIMATE:", ", ".join(words[i] for i in order[:n]))


def main(path):
    X, y = load(path)
    print(f"File: {path}  ({len(y)} emails after removing duplicates, {sum(y)} phishing)")
    folds = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    MODEL_DIR.mkdir(exist_ok=True)
    for name, pipe in models().items():
        pred = cross_val_predict(pipe, X, y, cv=folds, n_jobs=1)
        report(name, y, pred)
        pipe.fit(X, y)                       # final model trained on the whole tuning set
        joblib.dump(pipe, MODEL_DIR / f"{name}.joblib")
        if name == "logreg":
            top_words(pipe)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "Sample emails/splits/Nazario_5_tune.csv")
