"""
ml_model.py -- uses the trained ML models (Task B, Entry 8)
Author: Billy Orellana

What this file does:
  - Opens the two trained models that train_model.py saved in models/
    (logreg.joblib and forest.joblib), only once, the first time they're needed.
  - phishing_probability(text) asks BOTH models how likely the email is phishing,
    combines the two answers (weighted soft voting: 70% logistic regression, 30% random forest), and returns that number (0.0 to 1.0).
  - If the model files are missing, it returns None. The tool must still work
    without ML (rules only).

Decision (Entry 8, Task A): ML joins the verdict as a finding. The detector will add
NG-ML01 (MEDIUM) when this probability is at or above the cut-off (0.80, chosen with check_cutoff.py on Dec 22).
"""

# ---------------------------------------------------------------------------
# IMPORTS
# Hint: you need Path (from pathlib) and joblib.
# ---------------------------------------------------------------------------
from pathlib import Path
import joblib
from train_model import scrub
MODELS_DIR = Path(__file__).resolve().parent.parent / "models"

LOGREG_PATH = MODELS_DIR / "logreg.joblib"
FOREST_PATH = MODELS_DIR / "forest.joblib"
LR_WEIGHT = 0.7   #logistic regression gets 70% of the vote, random forest 30% (check_cutoff.py, Dec 22)


_models = None
  
def _load_models():
  global _models
  if _models is None:
    if not (LOGREG_PATH.exists() and FOREST_PATH.exists()):
      return None
    _models = (joblib.load(LOGREG_PATH), joblib.load(FOREST_PATH))
  return _models

# ---------------------------------------------------------------------------
# LOAD THE MODELS ONCE
# Hint: keep the loaded models in a module-level variable that starts as None.
#       Load them the first time phishing_probability() runs, not on import.
#       If a model file doesn't exist, don't crash -- remember that ML is unavailable.
# ---------------------------------------------------------------------------




# ---------------------------------------------------------------------------
# PHISHING PROBABILITY
# def phishing_probability(text: str) -> float | None:
# Hint: each model is a pipeline, so it takes raw text: model.predict_proba([text])[0][1]
#       Average the two models' answers. Return None if the models aren't available.
# Think about: train_model.py scrubs dataset fingerprints (scrub) before training.
#       Should the same cleanup happen here so new emails look like the training data?
# ---------------------------------------------------------------------------

# FR-24: a missing part is a tool problem, not a sign that the message is safe, so the user is told.
ML_OFF_NOTICE = ("Machine learning is off because the trained models are missing. Only the rules were used, "
                 "so a phishing message could be missed.")


def status_notice():
  """Return ML_OFF_NOTICE when the trained models are missing, otherwise None."""
  return ML_OFF_NOTICE if _load_models() is None else None


def phishing_probability(text):
  models = _load_models()
  if models is None:
    return None
  clean = scrub(text)
  lr, rf = (m.predict_proba([clean])[0][1] for m in models)
  return LR_WEIGHT * lr + (1 - LR_WEIGHT) * rf
