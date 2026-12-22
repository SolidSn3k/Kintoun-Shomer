"""Checks for ml_model.py -- the ML phishing score."""
from nimbusguard import ml_model
from nimbusguard.detector import detect
import pytest

#models/ is gitignored, so GitHub CI has no trained models -- skip the tests that need them there
needs_models = pytest.mark.skipif(
    not (ml_model.LOGREG_PATH.exists() and ml_model.FOREST_PATH.exists()),
    reason="trained models not on this machine (models/ is gitignored)")


@needs_models
def test_ml_finding_fires_on_phishing_text():
    rule_ids = {f.rule_id for f in detect("Your account is locked. Verify your password here.")}
    assert "NG-ML01" in rule_ids


@needs_models
def test_score_is_between_0_and_1():
    score = ml_model.phishing_probability("Your account is locked. Verify your password here.")
    assert 0.0 <= score <= 1.0


def test_missing_models_returns_none(tmp_path, monkeypatch):
    monkeypatch.setattr(ml_model, "LOGREG_PATH", tmp_path / "nope.joblib")
    monkeypatch.setattr(ml_model, "_models", None)
    assert ml_model.phishing_probability("anything") is None
