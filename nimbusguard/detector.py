## takes information from the parser
"""
detector.py
Rule-based detection engine for Nimbus Guard.
It reports the findings only.
Risk scoring lives in scorer.py.
"""


##dataclass gives a clean labeled record for findings
##no extra setup code needed, just define the fields
from dataclasses import dataclass
##enum will lock the severity to exactly four options so no rule can
##accidentally use typos like hihg instead of high
from enum import Enum
import re   ##regular expressions for matching rule patterns

# ---------------------------------------------------------------------------
# SEVERITY LEVELS
# Four levels map to my research: supporting, high-value, very high-value
# The scorer will convert these words into point values later
# ---------------------------------------------------------------------------

class Severity(Enum):
    LOW         = "low"     #supporting indicator - not proof alone
    MEDIUM      = "medium"
    HIGH        = "high"
    CRITICAL    = "critical"

@dataclass
class Finding:
    rule_id: str
    severity: Severity
    description: str
    matched_text: str
    confidence: float
    mitre_id: str
    explanation: str
# ---------------------------------------------------------------------------
# baseline rule set
# baseline _ rules equals curly braces
# ---------------------------------------------------------------------------

BASELINE_RULES = {
        "NG-R001": {
            "description": "Urgency or time pressure language",
            "severity":    Severity.LOW,
            "patterns":    [r"\bact now\b",
                            r"\bimmediately\b",
                            r"\bfinal warning\b",
                            r"\bwithin 24 hours\b",
                            r"\bif you do not respond\b",
                            r"\bverify your account within 24 hours\b",
                            r"\brespond now or face consequences\b",
                            r"\byou have only 2 hours to reset your password\b",
                            r"\byour subscription will expire tonight\b",
                            r"\byou are under investigation\b",
                            r"\bpaid on or before\b",
                            r"\blate penalty\b",
                            r"\bno point will be charged\b",
                            r"\badded for each day\b",],
            "confidence":  0.5,
            "mitre_id":    "T1566",
            "explanation": "This message contains urgent language commonly used in phishing."
        },
        ##Protected Health Information (PHI), Personally Identifiable Information (PII)
        "NG-R002": {
            "description": "Sensitive information request",
            "severity":    Severity.HIGH,
            "patterns":    [r"\benter your password\b",
                            r"\bconfirm your password\b",
                            r"\bverify your account number\b",
                            r"\bconfirm your card number\b",
                            r"\bprovide your social security\b",
                            r"\bsend verification code\b",
                            r"\bverify with your date of birth\b",
                            r"\blist names of your close relatives\b",
                            r"\bplease reply with the security code\b",
                            r"\banswers to your security questions\b",
                            r"\bconfirm your unique identifier\b",
                            r"\bverify with your unique identifier\b",
                            r"\bprovide your unique identifier\b",],
            "confidence":  0.75,
            "mitre_id":    "T1566.002",
            "explanation": "The message is asking for sensitive information like PHI, PII, or other personal identifiers."
        },
        #needs email headers inputed 
        "NG-R003": {
            "description": "Impersonation found in email headers where the dispay name and email address is mismatched",
            "severity":    Severity.HIGH,
            "patterns":    [r"\bsecure \b",],
            "confidence":  0.5,
            "mitre_id":    "T1566",
            "explanation": "the email address found in the headers does not match what is shown in the display name"
        },
        #need to include pattern
        "NG-R004": {
            "description": "this is the misleading URL ",
            "severity":    Severity.HIGH,
            "patterns":    [r""],
            "confidence":  0.85,
            "mitre_id":    "T1566.002",
            "explanation": "the link posted directs you to a different location which is commonly used by scammers"
        },#stub here 
        "NG-R005": {
            "description": "lookalike domain names otherwise known as typosquatting immitating trusted brands",
            "severity":    Severity.HIGH,
            "patterns":    [],
            "confidence":  0.85,
            "mitre_id":    "T1566.002",
            "explanation": "Scammers use methods like Paypa1.com, g00gle, PayPal-secure to immitate trusted brands"
        },
        "NG-R006": {
            "description": "Unexpected attachment found in email received",
            "severity":    Severity.MEDIUM,
            "patterns":    [r"\bsee attached invoice\b",
                            r"\bcheck the reciept attachment\b",
                            r"\bview evidence in the attachement\b",
                            r"\bto see more details\b",
                            r"\bvie wthe citation\b",],
            "confidence":  0.0,
            "mitre_id":    "T1566.001",
            "explanation": ""
        },
        "NG-R007": {
            "description": "",
            "severity":    Severity.LOW,
            "patterns":    [r""],
            "confidence":  0.0,
            "mitre_id":    "",
            "explanation": ""
        },
        "NG-R008": {
            "description": "",
            "severity":    Severity.LOW,
            "patterns":    [r""],
            "confidence":  0.0,
            "mitre_id":    "",
            "explanation": ""
        },
        "NG-R009": {
            "description": "",
            "severity":    Severity.LOW,
            "patterns":    [r""],
            "confidence":  0.0,
            "mitre_id":    "",
            "explanation": ""
        },
        "NG-R010": {
            "description": "",
            "severity":    Severity.LOW,
            "patterns":    [r""],
            "confidence":  0.0,
            "mitre_id":    "",
            "explanation": ""
        },
        "NG-R011": {
            "description": "",
            "severity":    Severity.LOW,
            "patterns":    [r""],
            "confidence":  0.0,
            "mitre_id":    "",
            "explanation": ""
        },
        "NG-R012": {   #url rule -- checked by check_url(), not by text patterns
            "description": "Raw IP address used as destination",
            "severity":    Severity.MEDIUM,
            "patterns":    [],
            "confidence":  0.7,
            "mitre_id":    "T1566.002",
            "explanation": "Legitimate sites use domain names, not raw IP addresses."
        },
        "NG-R013": {
            "description": "",
            "severity":    Severity.LOW,
            "patterns":    [r""],
            "confidence":  0.0,
            "mitre_id":    "",
            "explanation": ""
        },
        "NG-R014": {
            "description": "",
            "severity":    Severity.LOW,
            "patterns":    [r""],
            "confidence":  0.0,
            "mitre_id":    "",
            "explanation": ""
        },
        "NG-R015": {
            "description": "",
            "severity":    Severity.LOW,
            "patterns":    [r""],
            "confidence":  0.0,
            "mitre_id":    "",
            "explanation": ""
        },
}
#-----------------------------------------------------------------------
# DETECTION FUNCTIONS
# ------------------------------------------------------------------------

def check_text(text: str) -> list:
    """
    Run every baseline rule against the text and report what matched.
    Detection only -- scoring happens in scorer.py.

    Args:
        text: normalized text from input_parser

    Returns:
        A list of Finding objects (empty if nothing matched)
    """
    findings = []
    for rule_id, rule in BASELINE_RULES.items():
        for pattern in rule["patterns"]:
            #skip placeholder rules -- an empty pattern would match every message
            if not pattern:
                continue
            match = re.search(pattern, text, re.IGNORECASE)
            if match:
                findings.append(Finding(
                    rule_id=rule_id,
                    severity=rule["severity"],
                    description=rule["description"],
                    matched_text=match.group(0),
                    confidence=rule["confidence"],
                    mitre_id=rule["mitre_id"],
                    explanation=rule["explanation"],
                ))
                break   #one finding per rule is enough
    return findings

def check_url(parsed_url: dict) -> list:
    """
    Takes the parsed URL dictionary from input_parser.parse_url().
    Checks for URL-specific red flags and returns a list of Findings.
    Does NOT connect to the URL -- static analysis only (FR-19).

    Args:
        parsed_url: dictionary returned by input_parser.parse_url()

    Returns:
        A list of Finding objects (empty if nothing matched)
    """
    findings = []

    #Raw IP address used instead of a domain name
    if parsed_url.get("has_ip_address"):
        rule = BASELINE_RULES["NG-R012"]
        findings.append(Finding(
            rule_id="NG-R012",
            severity=rule["severity"],
            description=rule["description"],
            matched_text=parsed_url.get("domain", ""),
            confidence=rule["confidence"],
            mitre_id=rule["mitre_id"],
            explanation=rule["explanation"],
        ))

    return findings

## TODO: more url rules that use the parsed url dictionary
## TODO: confidence check that triggers update alert
## TODO: optional definitions file loader
