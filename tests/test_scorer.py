"""Tests for scorer.py: severity weights and the tier ladder."""
import pytest

from nimbusguard.detector import Finding, Severity
from nimbusguard.scorer import FindingValidationError, score_findings


def make(severity):
    return Finding(
        rule_id="TEST",
        severity=severity,
        description="test finding",
        matched_text="x",
        confidence=1.0,
        mitre_id="T1566",
        explanation="test",
    )


def test_no_findings_says_no_warning_signs():
    result = score_findings([])
    assert result["total_score"] == 0
    assert result["tier_status"] == "NO WARNING SIGNS"
    assert "could not be verified" in result["message"]


@pytest.mark.parametrize(
    "severities, score, tier",
    [
        ([Severity.LOW], 1, "LOW"),
        ([Severity.MEDIUM], 5, "MODERATE"),
        ([Severity.HIGH], 10, "HIGH"),
        ([Severity.HIGH, Severity.MEDIUM, Severity.MEDIUM], 20, "CRITICAL"),
        ([Severity.CRITICAL, Severity.LOW], 16, "HIGH"),
    ],
)
def test_weights_add_up_to_the_right_tier(severities, score, tier):
    result = score_findings([make(s) for s in severities])
    assert result["total_score"] == score
    assert result["tier_status"] == tier


def test_finding_missing_a_field_is_rejected():
    bad = make(Severity.LOW)
    bad.explanation = None
    with pytest.raises(FindingValidationError):
        score_findings([bad])


def test_unknown_severity_is_rejected():
    with pytest.raises(FindingValidationError):
        score_findings([make("extreme")])
