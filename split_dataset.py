"""
split_dataset.py
Splits a labeled email CSV into a TUNING set and a HELD-OUT TEST set.

Why: rules tuned on the same emails they are scored on just memorize that data
(overfitting). Tune rules on the tuning set only; report final numbers on the
test set, which the rules never "saw" while being written.

- Stratified: phishing and legitimate emails are split separately, so both sets
  keep the same phishing/legit mix as the original.
- Reproducible: a fixed random seed gives the same split every run.

Usage:
    python split_dataset.py                      # Nazario_5.csv, 70/30, seed 42
    python split_dataset.py "Sample emails/other.csv" --test-share 0.3 --seed 42
"""
import argparse
import csv
import random
from pathlib import Path

csv.field_size_limit(10_000_000)  # some email bodies are bigger than the 128 KB default

parser = argparse.ArgumentParser(description="Stratified tuning/test split for a labeled email CSV")
parser.add_argument("source", nargs="?", default="Sample emails/Nazario_5.csv")
parser.add_argument("--test-share", type=float, default=0.30, help="fraction held out for testing (default 0.30)")
parser.add_argument("--seed", type=int, default=42, help="random seed so the split is repeatable")
args = parser.parse_args()

source = Path(args.source)
with open(source, newline="", encoding="utf-8") as f:
    reader = csv.DictReader(f)
    fields = reader.fieldnames
    rows = list(reader)

rng = random.Random(args.seed)
tune, test = [], []
for label in sorted({r["label"] for r in rows}):
    group = [r for r in rows if r["label"] == label]
    rng.shuffle(group)
    cut = round(len(group) * args.test_share)
    test.extend(group[:cut])
    tune.extend(group[cut:])

out_dir = source.parent / "splits"
out_dir.mkdir(exist_ok=True)
for name, part in (("tune", tune), ("test", test)):
    path = out_dir / f"{source.stem}_{name}.csv"
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(part)
    phish = sum(r["label"] == "1" for r in part)
    print(f"{name:5} -> {path}  ({len(part)} emails: {phish} phishing, {len(part) - phish} legitimate)")
