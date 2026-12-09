## takes the findings from detector.py and decides how bad they are
"""
scorer.py
Risk scoring for Nimbus Guard.
detector.py finds things. scorer.py decides how bad they are.

Built from pseudocode (Nov 30, 2026).
"""

from .detector import Finding, Severity   ##the real finding object and severity levels from detector.py
##--------------------------------------------------
## for the severity weights use:
## low, medium, high equating to 1, 5, 10
##--------------------------------------------------
SEVERITY_WEIGHTS = {
    Severity.LOW:        1,
    Severity.MEDIUM:     5,
    Severity.HIGH:       10,
    Severity.CRITICAL:   15,
}


##--------------------------------------------------
## define the tier cutoffs: moderate starts at 5, high 10, and critical is 20
##--------------------------------------------------
# MODERATE_CUTOFF = ...
# HIGH_CUTOFF = ...
# CRITICAL_CUTOFF = ...

MODERATE_CUTOFF = 5
HIGH_CUTOFF     = 10
CRITICAL_CUTOFF = 20
  
class FindingValidationError(ValueError):
    """Raised when a finding is missing a field or has a bad severity."""


def score_findings(findings: list) -> dict:
    """
    Take the list of Finding objects from detector.detect()
    and return the score, the tier, and the findings.
    """
   ###Findings return as zero when no flags are found##
    if not findings:  
        return  {"total_score": 0,
                 "tier_status": "Unable to determine",
                 "findings":[]
                }
   #begin total score at zero
    total_score = 0
#linke critical cutoff to find criticalities startin with critical then move down below#
   
#check each finding and add them to find their weights##
    for finding in findings:
        for field in("rule_id","severity","matched_text","explanation"):
            if getattr(finding, field, None) is None:
                raise FindingValidationError(f"Finding is missing {field}")

        if finding.severity not in SEVERITY_WEIGHTS:
            raise FindingValidationError(f"Unknown severity: {finding.severity}")

        total_score += SEVERITY_WEIGHTS[finding.severity]


    if total_score >= CRITICAL_CUTOFF:
        tier = "CRITICAL" 
    elif total_score >= HIGH_CUTOFF:
        tier = "HIGH"
    elif total_score >= MODERATE_CUTOFF:
        tier = "MODERATE"
    else:
        tier = "LOW"

    return{"total_score": total_score, "tier_status": tier, "findings": findings}
