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
## low, medium, high, & critical equating to 1, 5, 10, 15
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

MODERATE_CUTOFF = 5
HIGH_CUTOFF     = 10
CRITICAL_CUTOFF = 20
###------------------------------------------------
### this is used when any of the findings in detector are missing one of its parts (rule_id, severity, matched_text and explanation)

### or does not match with any of the 4 severity levels
###--------------------------------------------------------------
class FindingValidationError(ValueError):
    """Raised when a finding is missing a field or has a bad severity."""
###--------------------------------------------------------------
###findings are gathered and then scored or tallied then given one of the 4 tiers if no finding is found
###then function below handles when findings are not found,
###--------------------------------------------------------------
def score_findings(findings: list[Finding], verified_senders: list = None) -> dict:
    """
    Take the list of Finding objects from detector.detect()
    and return the score, the tier, and the findings.

    verified_senders: optional list from detector.verified_senders() -- addresses
    from a brand's real domain that passed SPF/DKIM/DMARC (Billy, Dec 21 2026)
    """
   ###no flags AND a known legitimate sender -> risk is very low (Billy, Dec 21 2026)##
    if not findings and verified_senders:
        return  {"total_score": 0,
                 "tier_status": "VERY LOW",
                 "message": "Risk is very low. The following addresses are known as legitimate: "
                            + ", ".join(verified_senders),
                 "findings": []
                }
   ###Findings return as zero when no flags are found##
   ###Billy, Dec 21 2026: say plainly that nothing was found but the sender couldn't be confirmed##
    if not findings:  
        return  {"total_score": 0,
                 "tier_status": "NO WARNING SIGNS",
                 "message": "No warning signs found, but the sender could not be verified.",
                 "findings":[]
                }
   #begin total score at zero
    total_score = 0
#check each finding and add them to find their weights##
    for finding in findings:
        for field in("rule_id","severity","matched_text","explanation"):
            if getattr(finding, field, None) is None:
                raise FindingValidationError(f"Finding is missing {field}")

        if finding.severity not in SEVERITY_WEIGHTS:
            raise FindingValidationError(f"Unknown severity: {finding.severity}")

        total_score += SEVERITY_WEIGHTS[finding.severity]
    ##tier ladder compares the total scores against the cutoffs established above###
    if total_score >= CRITICAL_CUTOFF:
        tier = "CRITICAL" 
    elif total_score >= HIGH_CUTOFF:
        tier = "HIGH"
    elif total_score >= MODERATE_CUTOFF:
        tier = "MODERATE"
    else:
        tier = "LOW"

    return{"total_score": total_score, "tier_status": tier, "findings": findings}
