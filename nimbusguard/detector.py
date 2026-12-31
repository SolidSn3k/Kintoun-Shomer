## takes information from the parser
"""
detector.py
Rule-based detection engine for Nimbus Guard.
It reports the findings only.
Risk scoring lives in scorer.py.

Rule sources (see report, Chapter: Research):
    CISA, NIST TN 2276 (Phish Scale), FBI/IC3, FTC, MITRE ATT&CK T1566, OWASP
"""


##dataclass gives a clean labeled record for findings
##no extra setup code needed, just define the fields
from dataclasses import dataclass
##enum will lock the severity to exactly four options so no rule can
##accidentally use typos like hihg instead of high
from enum import Enum
import json   ##reads the optional definitions file -- data, never code, so loading it can't run anything
import re   ##regular expressions for matching rule patterns
from pathlib import Path   ##handles file paths safely on Windows and Linux
from urllib.parse import urlparse   ##splits URLs into parts WITHOUT connecting to them (FR-19)

from .input_parser import parse_url, clean_text   ##reuse the parser so URLs are broken down the same way everywhere
from .ml_model import phishing_probability ##ML score (Task B); None if models are missing
DATA_DIR = Path(__file__).parent / "data"

def load_list(name):
    path = DATA_DIR / name
    lines = path.read_text(encoding="utf-8").splitlines()
    return frozenset(
        line.strip().lower()
        for line in lines
        if line.strip() and not line.startswith("#")
    )

FREE_HOSTING_DOMAINS = load_list("free_hosting_domains.txt")
#NG-R013 local threat list, refreshed by `python -m nimbusguard.threat_feed` (OpenPhish + URLhaus host names).
#Missing file = empty list, so the tool still works before the first download.
KNOWN_BAD_DOMAINS = load_list("known_bad_domains.txt") if (DATA_DIR / "known_bad_domains.txt").exists() else frozenset()
#Tranco top sites (python -m nimbusguard.top_sites): NG-R005 skips its brand-word check for these. Missing = empty.
TOP_SITES = load_list("top_sites.txt") if (DATA_DIR / "top_sites.txt").exists() else frozenset()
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
# RULE TYPES
# Not every rule can be a regex. Each rule says WHERE its evidence comes
# from so the right check function runs it:
#   text      -> regex patterns on the message body      (check_text)
#   url       -> structure of a parsed URL               (check_url)
#   header    -> the email From: line                    (check_sender)
#                the email To:/Cc: lines                 (check_recipients)
#   composite -> built from other findings               (check_composites)
#   intel     -> a local threat-intel list, time-limited (check_threat_intel)
#
# RULE LIFECYCLE (from my research):
#   proposed -> experimental -> validated -> production -> deprecated -> retired
# Rules start as "experimental" until they are tested against a dataset.
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# baseline rule set
# baseline _ rules equals curly braces
# ---------------------------------------------------------------------------

BASELINE_RULES = {
        #Source: CISA, NIST Phish Scale (time pressure), FTC
        "NG-R001": {
            "description": "Urgency or time pressure language",
            "severity":    Severity.LOW,
            "rule_type":   "text",
            "status":      "experimental",
            "patterns":    [r"\bact now\b",
                            r"\bimmediately\b",
                            r"\bfinal warning\b",
                            r"\bwithin \d+ hours?\b",
                            r"\bif you do not respond\b",
                            r"\bverify your account within \b",
                            r"\brespond now or face consequences\b",
                            r"\byou have only \d+ hours? to reset your password\b",
                            r"\byour subscription will expire\b",
                            r"\byou are under investigation\b",
                            r"\bpaid on or before\b",
                            r"\blate penalty\b",
                            r"\bno points will be charged\b",
                            r"\badded for each day\b",
                            r"\bPayment overdue pay the amount of \$?[\d,.]+ immediately\b",
                            r"\baccount will be (suspended|deleted|closed|terminated|eliminated|locked|removed) unless\b",
                            #phrase 9: billing failure used as pressure (also its own rule, NG-R016)
                            r"\b(payment method|card|payment) (has |was |has been )?(expired|failed|been declined|declined)\b",
                            r"\bfailed to (renew|process|charge)\b",
                            #phrase 10: threat to delete the user's data
                            r"\b(photos|videos|files|data|documents|emails|account)\b.{0,30}\bwill be (permanently )?(deleted|erased|removed|lost)\b",
                            #remaining phrases from the planned list
                            r"\bsent to collections\b",
                            r"\baccount (is |has been )?(on hold|suspended|locked|closed|disabled)\b",
                            r"\b(final notice|last warning)\b",
                            r"\b(legal action|reported to (the )?authorities)\b",
                            r"\burgent(ly)?\b",
                            r"\b(running out of time|before you lose (your )?(chance|access))\b",],
            "confidence":  0.5,
            "mitre_id":    "T1566",
            "explanation": "This message contains urgent language commonly used in phishing."
        },
        ##Protected Health Information (PHI), Personally Identifiable Information (PII)
        #Source: CISA, NIST Phish Scale, FBI/IC3
        "NG-R002": {
            "description": "Sensitive information request",
            "severity":    Severity.HIGH,
            "rule_type":   "text",
            "status":      "experimental",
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
        #needs email headers -- checked by check_sender(), not by text patterns
        #a text pattern here would fire on any message containing the word, so patterns stay empty
        #Source: CISA, NIST Phish Scale, FBI/IC3
        "NG-R003": {
            "description": "Impersonation found in email headers where the display name and email address are mismatched",
            "severity":    Severity.HIGH,
            "rule_type":   "header",
            "status":      "experimental",
            "patterns":    [],
            "confidence":  0.7,
            "mitre_id":    "T1566",
            "explanation": "The email address found in the headers does not match what is shown in the display name."
        },
        #url rule -- checked by check_url()
        #Source: CISA, NIST Phish Scale (hidden destination), FBI/IC3, OWASP
        "NG-R004": {
            "description": "Misleading URL that hides its real destination",
            "severity":    Severity.HIGH,
            "rule_type":   "url",
            "status":      "experimental",
            "patterns":    [],
            "confidence":  0.85,
            "mitre_id":    "T1566.002",
            "explanation": "The link posted directs you to a different location than it appears to, which is commonly used by scammers."
        },
        #url rule -- checked by check_url()
        #Source: NIST Phish Scale, FBI/IC3, MITRE
        "NG-R005": {
            "description": "Lookalike domain names, otherwise known as typosquatting, imitating trusted brands",
            "severity":    Severity.HIGH,
            "rule_type":   "url",
            "status":      "experimental",
            "patterns":    [],
            "confidence":  0.85,
            "mitre_id":    "T1566.002",
            "explanation": "Scammers use domains like Paypa1.com, g00gle, or PayPal-secure to imitate trusted brands."
        },
        #Source: CISA, NIST Phish Scale, MITRE T1566.001
        "NG-R006": {
            "description": "Unexpected attachment found in email received",
            "severity":    Severity.MEDIUM,
            "rule_type":   "text",
            "status":      "experimental",
            "patterns":    [r"\bsee attached invoice\b",
                            r"\bcheck the receipt attachment\b",
                            r"\bview evidence in the attachment\b",
                            r"\bto see more details\b",
                            r"\bview the citation\b",
                            #macro prompts are how many malicious Office attachments run their code
                            r"\benable (macros|content|editing)\b",],
            "confidence":  0.5,
            "mitre_id":    "T1566.001",
            "explanation": "The message pushes you to open an attachment you weren't expecting, a common way to deliver malware."
        },
        #FTC: no legitimate business or agency demands payment in gift cards
        #T1657 = Financial Theft, the attacker's goal behind the phishing
        "NG-R007": {
            "description": "Gift card payment demand",
            "severity":    Severity.CRITICAL,
            "rule_type":   "text",
            "status":      "experimental",
            "patterns":    [r"\b(buy|purchase|pay with|pay in) (\w+ )?gift ?cards?\b",
                            r"\b(itunes|google play|steam|apple|amazon|target) (gift )?cards?\b",
                            r"\bscratch (off )?the back\b",],
            "confidence":  0.85,
            "mitre_id":    "T1657",
            "explanation": "Demands for payment in gift cards are almost always scams. Gift cards are fast to cash out and hard to trace."
        },
        #FTC: anyone who demands crypto payment is a scammer
        "NG-R008": {
            "description": "Cryptocurrency payment demand",
            "severity":    Severity.HIGH,
            "rule_type":   "text",
            "status":      "experimental",
            #a bare word like "bitcoin" could appear in a news article, so these require a payment action
            "patterns":    [r"\b(pay|send|deposit|transfer)\b.{0,30}\b(bitcoin|btc|ethereum|eth|usdt|tether|crypto(currency)?)\b",
                            r"\bbitcoin atm\b",
                            r"\b(wallet address|scan the qr code to pay)\b",],
            "confidence":  0.75,
            "mitre_id":    "T1657",
            "explanation": "Scammers demand cryptocurrency because payments can't be reversed and are hard to trace."
        },
        # FTC + FBI IC3 (Business Email Compromise)
        # Source: https://www.fbi.gov/how-we-can-help-you/scams-and-safety/common-frauds-and-scams/business-email-compromise
        # MITRE: https://attack.mitre.org/techniques/T1657/
        "NG-R009": {
            "description": "Wire transfer or changed payment instructions",
            "severity":    Severity.HIGH,
            "rule_type":   "text",
            "status":      "experimental",
            "patterns":    [r"\b(?:send|initiate|authorize|process|complete|arrange) (?:a |the |an )?(?:urgent |immediate )?wire transfer\b",
                            r"\bwire (?:the |these |your )?(?:money|funds|payment|balance|amount)\b",
                            r"\b(?:new|updated|changed|revised|amended) (?:bank|banking|wire|payment|remittance) (?:details|instructions|information)\b",
                            r"\b(?:change|update|replace|revise) (?:our |my |the )?(?:bank|banking|payment|wire) (?:details|instructions|information)\b",
                            r"\b(?:send|redirect|transfer|remit|deposit) (?:the |your |all )?(?:payment|payments|funds|money) to (?:a |the |our |my )?(?:new|different|updated) (?:bank )?account\b",
                            r"\b(?:swift|iban|routing|account) (?:number|code)\b",
                            r"\b(?:bank|banking|payment|wire) (?:details|instructions|information) (?:have |has )?(?:been )?(?:changed|updated|revised)\b",
                            r"\b(?:disregard|ignore|replace) (?:the |our |my )?(?:previous|prior|old) (?:payment|banking|wire|remittance) instructions\b",
                            r"\b(?:urgent|immediate|confidential|time-sensitive) (?:wire transfer|bank transfer|funds transfer)\b",
                            r"\b(?:future|outstanding|remaining) payments? (?:must |should )?(?:be )?(?:sent|directed|transferred|remitted) to (?:a |the |our )?(?:new|different) (?:bank )?account\b",
                            r"\b(?:new|updated|revised) beneficiary (?:details|information|account|instructions)\b",
                            r"\b(?:change|update|redirect) (?:my |the |our )?direct deposit (?:details|information|account|instructions)\b",],
            "confidence":  0.7,
            "mitre_id":    "T1657",
            "explanation": "This message contains banking information, wire transfer requests or changes to payment instructions. These indicators are commonly associated with business email compromise and financial fraud. Independently verify payment requests before transferring funds."
        },
        #composite rule -- checked by check_composites()
        #fires only when an impersonated brand/authority appears AND a sensitive-action rule also fired,
        #because naming a brand alone is normal but brand + "send gift cards" is a scam
        #Source: FBI/IC3, FTC, MITRE
        "NG-R010": {
            "description": "Impersonation combined with a sensitive action request",
            "severity":    Severity.CRITICAL,
            "rule_type":   "composite",
            "status":      "experimental",
            #these patterns find the impersonated name; check_text() skips them because rule_type isn't "text"
            "patterns":    [r"\b(irs|social security administration|fbi|medicare)\b",
                            r"\b(paypal|microsoft|apple id|apple support|amazon|netflix|bank of america|wells fargo|chase bank|chase account|USAA|navy fed)\b",
                            r"\b(it|help) ?desk\b",],
            "requires_any": ["NG-R002", "NG-R007", "NG-R008", "NG-R009"],   #the "sensitive action" half
            "confidence":  0.85,
            "mitre_id":    "T1656",
            "explanation": "The message claims to be a trusted organization and asks for money or sensitive information."
        },
        #url rule -- checked by check_url()
        #Source: CISA, OWASP
        "NG-R011": {
            "description": "Shortened or obfuscated URL",
            "severity":    Severity.LOW,
            "rule_type":   "url",
            "status":      "experimental",
            "patterns":    [],
            "confidence":  0.4,
            "mitre_id":    "T1566.002",
            "explanation": "Shortened links hide the real destination. Legitimate senders sometimes use them, so this is a supporting indicator only."
        },
        #url rule -- checked by check_url(), not by text patterns
        #Source: OWASP, FBI/IC3
        "NG-R012": {
            "description": "Raw IP address used as destination",
            "severity":    Severity.MEDIUM,
            "rule_type":   "url",
            "status":      "experimental",
            "patterns":    [],
            "confidence":  0.7,
            "mitre_id":    "T1566.002",
            "explanation": "Legitimate sites use domain names, not raw IP addresses."
        },
        #intel rule -- checked by check_threat_intel() against a LOCAL list only (FR-19: no lookups)
        #"proposed" because there is no threat-intel data source yet
        "NG-R013": {
            "description": "Domain matches a known threat intelligence indicator",
            "severity":    Severity.HIGH,
            "rule_type":   "intel",
            "status":      "proposed",
            "patterns":    [],
            "confidence":  0.9,
            "mitre_id":    "T1566",
            "explanation": "This domain appears on a list of known phishing or scam sites."
        },
        #MITRE T1566.004 (spearphishing voice / callback phishing), FBI/IC3
        "NG-R014": {
            "description": "Instruction to call a phone number (callback phishing)",
            "severity":    Severity.MEDIUM,
            "rule_type":   "text",
            "status":      "experimental",
            "patterns":    [r"\bcall\b[^\n]{0,40}\(?\b\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}\b",   #"call" followed by a US phone number on the SAME line ([^\n] stops it reaching into footers/signatures)
                            r"\bto cancel,? (please )?call\b",
                            r"\bcall (our|the) (billing|support|fraud|refund) (team|department|line)\b",],
            "confidence":  0.55,
            "mitre_id":    "T1566.004",
            "explanation": "Callback scams get you to phone the attacker, who then talks you into paying or installing software."
        },
        #composite rule -- checked by check_composites()
        #NIST Phish Scale: more cues in one message = more likely phishing, even if each cue is weak
        "NG-R015": {
            "description": "Multiple independent phishing indicators",
            "severity":    Severity.CRITICAL,
            "rule_type":   "composite",
            "status":      "experimental",
            "patterns":    [],
            "confidence":  0.8,
            "mitre_id":    "T1566",
            "explanation": "Several separate warning signs appear in the same message, which strongly suggests phishing."
        },
        #billing-failure lure: claims a payment failed so you "fix" it by entering card details
        #Source: FTC (fake subscription/renewal notices), CISA
        "NG-R016": {
            "description": "Fake billing or payment failure notice",
            "severity":    Severity.MEDIUM,
            "rule_type":   "text",
            "status":      "experimental",
            "patterns":    [r"\b(payment method|card|payment) (has |was |has been )?(expired|failed|been declined|declined)\b",
                            r"\bfailed to (renew|process|charge)\b",
                            r"\bupdate your (payment|billing|card) (information|details|method)\b",],
            "confidence":  0.6,
            "mitre_id":    "T1566",
            "explanation": "The message claims a payment failed or expired and pushes you to update your card details, a common subscription scam."
        },

        # ===================================================================
        # RULE TEMPLATES (added Dec 11 from dev log Entry 8) -- BLANK ON PURPOSE
        # Status "proposed": patterns, severity, confidence and wording still to be
        # decided together. Empty patterns mean these rules can never fire yet,
        # so the baseline (207 / 1,565 caught, 12 false alarms) is unchanged.
        # ===================================================================

        # Entry 8 fix 3: Free hosting or file-storage links
        # Source: https://attack.mitre.org/techniques/T1566/002/
        "NG-R017": {
            "description": "Link to a free hosting or file-storage site",
            "severity":    Severity.LOW,
            "rule_type":   "url",
            "status":      "experimental",
            "patterns":    [],                  # URL rule -- uses FREE_HOSTING_DOMAINS
            "confidence":  0.0,                 # TODO: calibrate after testing
            "mitre_id":    "T1566.002",
            "explanation": "This message contains a link to a free hosting or file-sharing service. Scammers may use these legitimate services to host fraudulent websites or malicious documents."
        },

        # Entry 8 fix 4: Romance / dating / affair lures
        # Source: https://consumer.ftc.gov/articles/what-know-about-romance-scams
        # Phrases use \s+ between words so a line wrap inside a phrase ("send me\nmoney") still matches
        "NG-R018": {
            "description": "Romance, dating or affair lure",
            "severity":    Severity.MEDIUM,
            "rule_type":   "text",
            "status":      "experimental",
            "patterns":    [r"\b(?:my\s+love|darling|sweetheart|i\s+love\s+you)\b.{0,80}\b(?:send\s+me\s+money|wire\s+me\s+money|buy\s+me\s+(?:a\s+)?gift\s+cards?)\b",
                            r"\b(?:send\s+me\s+money|pay\s+for\s+my\s+(?:flight|ticket))\b.{0,60}\b(?:to\s+visit\s+you|to\s+meet\s+you|so\s+we\s+can\s+be\s+together)\b",
                            r"\b(?:discreet\s+affair|secret\s+date|dating\s+profile)\b.{0,60}\b(?:click\s+here|follow\s+this\s+link|verify\s+your\s+identity)\b",],
            "confidence":  0.0,                 # TODO: calibrate after testing
            "mitre_id":    "T1566",
            "explanation": "This message combines romantic or dating-related language with requests for money, personal information or suspicious link interaction. Scammers may exploit emotional trust to commit financial fraud."
        },

        # Entry 8 SMS support: Fake package delivery texts (smishing)
        # Source: https://www.uspis.gov/news/scam-article/smishing-package-tracking-text-scams
        "NG-R019": {
            "description": "Fake package delivery notice",
            "severity":    Severity.LOW,
            "rule_type":   "text",
            "status":      "experimental",
            "patterns":    [r"\b(?:package|parcel|shipment)\b.{0,80}\b(?:incorrect|incomplete|invalid|missing) (?:delivery |shipping )?address\b",
                            r"\b(?:package|parcel|shipment)\b.{0,80}\b(?:confirm|update|verify|correct) your (?:delivery |shipping )?address\b",
                            r"\bpay (?:a |the |your )?(?:small )?(?:re-?delivery|rescheduling) fee\b",
                            r"\b(?:failed delivery|delivery failed|missed delivery|delivery attempt failed|undeliverable)\b.{0,80}\b(?:click (?:here|the link) to reschedule|track your (?:package|parcel) here)\b",],
            "confidence":  0.0,                 # TODO: calibrate after testing
            "mitre_id":    "T1566",
            "explanation": "This message claims there is a problem with a package delivery and may request an address correction, rescheduling or additional payment. Scammers commonly impersonate delivery services to collect personal or financial information."
        },
        # Entry 8 SMS support: Unpaid toll notices (smishing)
        # Source: https://www.ic3.gov/PSA/2024/PSA240412
        "NG-R020": {
            "description": "Unpaid toll notice",
            "severity":    Severity.MEDIUM,
            "rule_type":   "text",
            "status":      "experimental",
            "patterns":    [r"\b(?:unpaid|outstanding|overdue|delinquent|past[- ]due) (?:road |highway |expressway |turnpike )?tolls?\b",
                            r"\btoll (?:violation|(?:payment|balance|invoice|charges?|fees?) (?:overdue|required|due|outstanding))\b",
                            r"\b(?:settle|pay|resolve) your (?:vehicle['’]s )?tolls?(?: balance| payment| invoice| charges?| fees?)?\b",
                            r"\b(?:e-?zpass|txtag|sunpass|fastrak|i-?pass|tolltag|e-?pass)[: -]+(?:payment overdue|outstanding balance|unpaid balance)\b",],
            "confidence":  0.0,                 # TODO: calibrate after testing
            "mitre_id":    "T1566",
            "explanation": "This message claims you have unpaid tolls or a toll violation. Scammers may impersonate transportation authorities to pressure you into making a payment or providing financial information."
        },

        # Entry 8 SMS support: Fake bank or card fraud alerts (smishing)
        # Source: https://consumer.ftc.gov/articles/how-recognize-and-report-spam-text-messages
        # MITRE: https://attack.mitre.org/techniques/T1566/
        # Updated following tuning-set analysis of missed banking alerts
        "NG-R021": {
            "description": "Fake bank or card fraud alert",
            "severity":    Severity.MEDIUM,
            "rule_type":   "text",
            "status":      "experimental",
            "patterns":    [
                            # Account restrictions or suspicious activity followed by an action
                            r"\b(?:(?:account|card|online banking)(?: access)? "
                            r"(?:is |was |has been )?(?:temporarily )?"
                            r"(?:locked|blocked|suspended|frozen|limited|restricted)"
                            r"|fraud alert"
                            r"|(?:unusual|suspicious) (?:activity|sign[- ]in|log[- ]?in|transactions?|charges?)"
                            r"|unauthori[sz]ed (?:transactions?|purchases?|charges?))"
                            r"\b.{0,200}?\b"
                            r"(?:click here"
                            r"|(?:click|tap|follow) (?:this|the) link"
                            r"|(?:sign|log) in"
                            r"|unlock your account"
                            r"|(?:verify|confirm|update) your (?:identity|information|details|pin|password|card number)"
                            r"|restore (?:your )?access"
                            r"|verification required)\b",

                            # Unauthorized transactions followed by account restrictions
                            r"\bunauthori[sz]ed transactions?\b.{0,80}?\b"
                            r"(?:card|account) (?:is |was |has been )?"
                            r"(?:temporarily )?(?:frozen|blocked|locked)\b",
                           ],
            "confidence":  0.75,                # tuning set: 22 phishing hits, 0 legit (27 with subject line); confirm on test set
            "mitre_id":    "T1566",
            "explanation": "This message claims there is suspicious financial activity, an unauthorized transaction or a restriction on your account. Scammers may impersonate financial institutions to obtain your credentials or financial information. Verify the alert through your bank's official app or a trusted phone number."
        },

        #composite rule -- checked by check_composites()
        #Billy, Dec 21 2026: mass mailing alone is LOW, but it counts more when it pairs with
        #a link, a romance lure (NG-R018) or a fake package notice (NG-R019)
        "NG-R023": {
            "description": "Mass-mailed message paired with a scam lure or link",
            "severity":    Severity.MEDIUM,
            "rule_type":   "composite",
            "status":      "experimental",
            "patterns":    [],
            "requires_any": ["NG-R018", "NG-R019"],   #the lure half; any link in the message also counts
            "confidence":  0.0,                 # TODO: calibrate after testing
            "mitre_id":    "T1566",
            "explanation": "This message was blasted to a large or hidden list AND contains a link or a common scam lure. That combination is typical of phishing campaigns."
        },

        #header rule -- checked by check_sender()
        #Billy, Dec 21 2026: the sender's OWN address is a brand lookalike (amaz0n-help.com, amzn-support.net)
        #HIGH on its own -- real brands send from their real domain (e.g. auto-confirm@amazon.com)
        "NG-R024": {
            "description": "Sender address imitates a known brand",
            "severity":    Severity.HIGH,
            "rule_type":   "header",
            "status":      "experimental",
            "patterns":    [],
            "confidence":  0.0,                 # TODO: calibrate after testing
            "mitre_id":    "T1566",
            "explanation": "The sender pretends to be a known brand but isn't from its real address."
        },

        #header rule -- checked by check_authentication()
        #Billy, Dec 21 2026: a matching domain is NOT proof on its own -- scammers spoof real addresses.
        #Real brand mail (auto-confirm@, shipment-tracking@, return@amazon.com) is trusted only when
        #the receiving server's Authentication-Results show SPF/DKIM/DMARC passing (Gmail's blue check is built on this)
        #Amazon asks for spoofed mail to be reported to stop-spoofing@amazon.com / reportascam@amazon.com
        "NG-R025": {
            "description": "Brand sender failed email authentication (likely spoofed)",
            "severity":    Severity.HIGH,
            "rule_type":   "header",
            "status":      "experimental",
            "patterns":    [],
            "confidence":  0.0,                 # TODO: calibrate after testing
            "mitre_id":    "T1566",
            "explanation": "This message claims to come from a known brand's real address, but it failed the email authentication checks (SPF, DKIM or DMARC) that real messages from that brand pass. The sender address is likely spoofed."
        },

        # Credential / mailbox harvesting -- Billy, Dec 21 2026: HIGH
        # Tuning set: ~80 missed phishing emails used these lines; 0 legitimate emails did
        # Source: CISA "Avoiding Social Engineering and Phishing Attacks"; MITRE T1566 / T1598
        "NG-R026": {
            "description": "Password or mailbox credential harvesting",
            "severity":    Severity.HIGH,
            "rule_type":   "text",
            "status":      "experimental",
            "patterns":    [r"\bpassword\s+(?:has\s+|will\s+)?expir(?:ed|es|e|ing)\b",
                            r"\b(?:log\s*-?\s*in|sign\s*-?\s*in)\s+with\s+your\s+e-?mail(?:\s+address)?\s+and\s+password\b",
                            r"\bverify\s+your\s+(?:password|mailbox|e-?mail\s+account)\b",
                            r"\bconfirm\s+your\s+log\s*-?\s*in\s+(?:credentials|details)\b",
                            r"\b(?:mailbox|e-?mail\s+account)\s+(?:will\s+be|has\s+been|is)\s+(?:closed|deactivated|suspended|blocked|disabled|terminated)\b",
                            r"\bmailbox\s+(?:is\s+)?(?:full|over\s*quota|has\s+exceeded)\b",
                            r"\blow\s+security\s+verification\b",
                            r"\bre-?validate\s+your\s+(?:mailbox|e-?mail|account)\b",
                            # fake email-admin lines (Billy, Dec 21 2026 -- 2nd missed batch, ~60 emails, 0 legitimate)
                            r"\bupdate\s+(?:your\s+)?e-?mail\s+password\b",
                            r"\bupgrade\s+(?:your\s+)?mail\s*box\b",
                            r"\bincoming\s+(?:e-?)?mails?\s+(?:are\s+|is\s+)?(?:on\s+|in\s+)?pending\b",
                            r"\b(?:delete|deactivate|terminate)\s+your\s+(?:e-?mail|mailbox)(?:\s+account)?\b",
                            r"\b(?:closure\s+of\s+your\s+e-?mail|e-?mail\s+deactivation)\b",
                            r"\brecover\s+(?:your\s+)?(?:delayed|pending|rejected)\s+(?:e-?)?(?:mails?|messages)\b",
                            r"\baccount\s+version\s+is\s+outdated\b",
                            # 3rd missed batch (Dec 21 2026): more wordings of the same mailbox scam
                            r"\b(?:e-?mail(?:box)?|outlook|mailbox)\s+password\s+(?:will\s+)?(?:soon\s+)?expire",
                            r"\b(?:re-?)?validate\s+(?:your\s+)?(?:e-?mail|mailbox)(?:\s+(?:account|password))?\b",
                            r"\bverify\s+your\s+e-?mail\b",
                            r"\b(?:exceeded|over)\s+(?:its|your|the)\s+(?:storage|mailbox|quota)\s*(?:limit|quota|size)?\b",
                            r"\b(?:your\s+)?e-?mail\s+will\s+be\s+(?:blocked|suspended|deactivated|closed)\b",
                            r"\bmessages?\s+(?:couldn['’]?t|could\s+not|were\s+not)\s+be\s+delivered\s+due\s+to\b",
                            r"\bmessages?\s+(?:will\s+be\s+|are\s+)?(?:placed\s+)?on\s+hold\b.{0,60}\b(?:validate|verify|upgrade)\b",
                            # 4th missed batch (Dec 21 2026)
                            r"\bconfirm\s+(?:your\s+)?ownership\b",
                            r"\bde-?activation\s+(?:request|notice)\b",
                            r"\bundeliv(?:ered|erable|ared)\s+(?:e-?)?(?:mails?|messages)\b",
                            r"\bverify\s+(?:your\s+)?mailbox\b",
                            r"\b(?:release|approve)\s+(?:your\s+)?(?:pending|undeliver\w*|held)\s+(?:e-?)?(?:mails?|messages)\b",],
            "confidence":  0.0,                 # TODO: calibrate after testing
            "mitre_id":    "T1598.003",
            "explanation": "This message tries to get your email password, for example by claiming it expired or your mailbox will be closed. Real email providers do not ask you to log in through a link to keep your mailbox."
        },

        #header rule -- checked by check_admin_sender()
        #Billy, Dec 21 2026: IT really does email people, so LOW on its own.
        #It is NOT flagged when the sender's domain matches the recipient's own domain (your company's IT).
        "NG-R027": {
            "description": "Sender name claims to be IT or an email administrator",
            "severity":    Severity.LOW,
            "rule_type":   "header",
            "status":      "experimental",
            "patterns":    [r"\b(?:e-?mail|mail|web|server|system|it|account)\s*-?\s*(?:admin|administrator|administration|adminstrator|team|support|verification|notification|update|security)\b",
                            r"\bhelp\s*-?\s*desk\b",
                            r"\bmailer[\s-]*daemon\b",],
            "confidence":  0.0,                 # TODO: calibrate after testing
            "mitre_id":    "T1656",
            "explanation": "The sender calls itself IT, a help desk or an email administrator, but it is not from your own organization's domain."
        },
        #composite rule -- checked by check_composites()
        #Billy, Dec 21 2026: the fake-IT name climbs when it pairs with a password/sensitive ask,
        #or when it comes from a free webmail address -- "unless you work for Gmail, it's likely not IT"
        #(a plain link was tried first: 14 legit EDIS alert emails tripped it on the tuning set)
        "NG-R028": {
            "description": "Fake IT/admin sender paired with a link or credential request",
            "severity":    Severity.MEDIUM,
            "rule_type":   "composite",
            "status":      "experimental",
            "patterns":    [],
            "requires_any": ["NG-R001", "NG-R002", "NG-R026"],   #urgency or credential half; a free-webmail sender also counts
            "confidence":  0.0,                 # TODO: calibrate after testing
            "mitre_id":    "T1656",
            "explanation": "A sender posing as IT or an email administrator is asking for your login, or is writing from a free personal email account. Real IT departments write from your organization's own domain."
        },

        #header rule -- checked by check_name_domain()
        #Billy, Dec 21 2026: the sender NAME is a website ("monkey.org") but the address is from
        #somewhere else. LOW on its own -- some real newsletters do this (15 in the tuning set)
        "NG-R029": {
            "description": "Sender name shows a different website than the sending address",
            "severity":    Severity.LOW,
            "rule_type":   "header",
            "status":      "experimental",
            "patterns":    [],
            "confidence":  0.0,                 # TODO: calibrate after testing
            "mitre_id":    "T1656",
            "explanation": "The sender's name shows one website, but the email actually came from a different domain. Scammers often put your own organization's domain in the name to look official."
        },
        #composite rule -- checked by check_composites()
        #Billy, Dec 21 2026: climbs to MEDIUM with urgency or a password/sensitive ask
        "NG-R030": {
            "description": "Website-name mismatch paired with urgency or a credential request",
            "severity":    Severity.MEDIUM,
            "rule_type":   "composite",
            "status":      "experimental",
            "patterns":    [],
            "requires_any": ["NG-R001", "NG-R002", "NG-R026"],
            "confidence":  0.0,                 # TODO: calibrate after testing
            "mitre_id":    "T1656",
            "explanation": "The sender's name shows a different website than the real sending address, and the message pressures you or asks for your login. That combination is typical of phishing."
        },
        #ML finding -- Billy's Task A decision, Dec 22 2026: weighted vote (70% LR / 30% RF) at or above ML_CUTOFF
        "NG-ML01": {
            "description": "Language matches known phishing emails (ML model)",
            "severity":    Severity.MEDIUM,
            "rule_type":   "ml",
            "status":      "experimental",
            "patterns":    [],
            "confidence":  0.0,                 # TODO: calibrate after testing
            "mitre_id":    "T1566",
            "explanation": "The wording of this message closely matches phishing emails the model was trained on."
        },

        # Mass-mailed message (header rule) -- Billy's design, Dec 21 2026:
        #   fires on "undisclosed recipients", a missing To: line (sent BCC), or 10+ CC addresses
        #   BCC itself is invisible to the receiver, so a hidden/missing To: line is how BCC shows up
        #   LOW on its own -- normal newsletters do this too; it should rise when it pairs
        #   with other scam signs (romance NG-R018, package NG-R019, links) -- pairing is the next step
        # checked by check_recipients(), not by text patterns
        "NG-R022": {
            "description": "Mass-mailed message sent to a large or hidden recipient list",
            "severity":    Severity.LOW,
            "rule_type":   "header",
            "status":      "experimental",
            "patterns":    [],
            "confidence":  0.0,                 # TODO: calibrate after testing
            "mitre_id":    "T1566",
            "explanation": "This message was sent to a large or hidden list of recipients (BCC, undisclosed recipients, or a long CC list). Scammers commonly blast the same message to many people at once."
        },
}

# ---------------------------------------------------------------------------
# REFERENCE LISTS FOR URL AND HEADER RULES
# Kept small on purpose -- add more as research expands.
# ---------------------------------------------------------------------------

#The reviewed brand list (data/official_domains.json, kept by `python -m nimbusguard.brand_updater`)
#is the main source of real brand domains. Most names there turn into the detector's keyword by
#dropping spaces ("Wells Fargo" -> wellsfargo); these two need a shorter keyword.
BRAND_KEYWORDS = {"JPMorgan Chase": "chase", "Navy Federal Credit Union": "navyfederal"}

#Real company domains that are not on the reviewed list yet. Without them, genuine mail
#(DocuSign sends from docusign.net) would be flagged as fake. To retire a line here,
#add the domain to the reviewed list first.
EXTRA_DOMAINS = {
    "microsoft":       ["office.com"],
    "amazon":          ["amzn.com", "amzn.to"],
    "google":          ["googlegroups.com", "googlecode.com", "google-analytics.com", "googleusercontent.com"],
    "americanexpress": ["aexp.com"],
    "bankofamerica":   ["bofa.com"],
    "dropbox":         ["dropboxmail.com"],
    "docusign":        ["docusign.net"],
    "facebook":        ["facebookmail.com"],    #Facebook's notification emails
    #Yahoo's own country mailboxes; two real ones in the tuning set were flagged without these
    "yahoo":           ["yahoo.co.uk", "yahoo.com.br", "yahoo.ca", "yahoo.fr", "yahoo.de", "yahoo.es", "yahoo.it",
                        "yahoo.co.in", "yahoo.in", "yahoo.com.au", "yahoo.com.mx", "yahoo.co.jp"],
    #whole brands the reviewed list doesn't have
    "usps":            ["usps.com"],
    "citibank":        ["citi.com", "citibank.com"],
    "irs":             ["irs.gov"],
}


def load_official_domains(path: Path = DATA_DIR / "official_domains.json") -> dict:
    """
    Brand keyword -> real domains that brand owns. A domain that mentions the brand
    but isn't one of these is a lookalike (NG-R005) or a spoofed sender (NG-R003).
    Uses approved domains only: "pending" and "rejected" ones are never trusted.
    A missing or broken file stops the program, because running without the list
    would quietly miss fake brands.
    """
    official = {}
    for name, entry in json.loads(path.read_text(encoding="utf-8"))["brands"].items():
        if entry.get("domains"):
            keyword = BRAND_KEYWORDS.get(name) or re.sub(r"[^a-z0-9]", "", name.lower())
            official[keyword] = list(entry["domains"])
    for keyword, domains in EXTRA_DOMAINS.items():
        known = official.setdefault(keyword, [])
        known.extend(d for d in domains if d not in known)
    return official


OFFICIAL_DOMAINS = load_official_domains()

#some brand names hide inside normal words ("ups" in groups, "chase" in purchase),
#so these must be their own word: ups-delivery.com yes, groups.google.com no
WORD_ONLY_BRANDS = {"ups", "usps", "usaa", "chase", "dhl", "ebay", "irs"}

#common link shorteners (NG-R011). They hide where the link really goes.
URL_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "cutt.ly", "rebrand.ly", "2shr.ink", "alias.live"}

#characters scammers swap to fake a brand name (NG-R005). Undoing the swap reveals the brand.
LOOKALIKE_SWAPS = {"0": "o", "1": "l", "3": "e", "5": "s", "rn": "m", "vv": "w"}

#free personal email providers -- real company IT doesn't write from these (NG-R028)
FREE_WEBMAIL_DOMAINS = {"gmail.com", "googlemail.com", "yahoo.com", "ymail.com", "outlook.com", "hotmail.com",
                        "live.com", "msn.com", "aol.com", "mail.com", "gmx.com", "gmx.net", "icloud.com",
                        "me.com", "protonmail.com", "proton.me", "yandex.com", "zoho.com"}

#short names scammers use in place of the full brand (Billy, Dec 21 2026: "AMZN")
BRAND_ALIASES = {"amzn": "amazon", "nfcu": "navyfederal", "amex": "americanexpress"}

MULTI_INDICATOR_THRESHOLD = 3     #NG-R015 fires at 3+ different rules (NIST multi-cue escalation)
LOW_CONFIDENCE_THRESHOLD = 0.5    #FR-16: below this, the evidence is too weak to judge
ML_CUTOFF = 0.80    #NG-ML01 fires at or above this -- check_cutoff.py (Dec 22): 70/30 vote, 74% caught, 0 false alarms on tuning set

#NG-R017 free hosting domains are loaded at the top of this file from data/free_hosting_domains.txt

#finds http(s) links inside pasted email/SMS text so they get URL checks too
URL_IN_TEXT = re.compile(r"https?://[^\s<>\"')]+", re.IGNORECASE)

#-----------------------------------------------------------------------
# DETECTION FUNCTIONS
# ------------------------------------------------------------------------

def _make_finding(rule_id: str, matched_text: str, rules: dict = None) -> Finding:
    """Build a Finding from a rule so every check fills in the fields the same way."""
    rule = (rules or BASELINE_RULES)[rule_id]
    return Finding(
        rule_id=rule_id,
        severity=rule["severity"],
        description=rule["description"],
        matched_text=matched_text,
        confidence=rule["confidence"],
        mitre_id=rule["mitre_id"],
        explanation=rule["explanation"],
    )


def check_text(text: str, rules: dict = None) -> list:
    """
    Run every text rule against the message and report what matched.
    Detection only -- scoring happens in scorer.py.

    Args:
        text:  normalized text from input_parser
        rules: optional rule set from load_definitions(); defaults to BASELINE_RULES

    Returns:
        A list of Finding objects (empty if nothing matched)
    """
    rules = rules or BASELINE_RULES
    findings = []
    for rule_id, rule in rules.items():
        #only text rules use regex on the body; other types have their own check function
        if rule.get("rule_type", "text") != "text":
            continue
        for pattern in rule["patterns"]:
            #skip placeholder rules -- an empty pattern would match every message
            if not pattern:
                continue
            match = re.search(pattern, text, re.IGNORECASE | re.DOTALL)   #DOTALL: patterns can span line breaks
            if match:
                findings.append(_make_finding(rule_id, match.group(0), rules))
                break   #one finding per rule is enough
    return findings


def _brand_in(name: str) -> str:
    """Return the brand a domain or display name refers to, after undoing lookalike swaps."""
    cleaned = name.lower()
    for fake, real in LOOKALIKE_SWAPS.items():
        cleaned = cleaned.replace(fake, real)
    for short, brand in BRAND_ALIASES.items():
        cleaned = cleaned.replace(short, brand)
    words = set(re.split(r"[^a-z0-9]+", cleaned))
    compact = re.sub(r"[^a-z0-9]", "", cleaned)   #"Navy Federal" / navy-federal -> navyfederal
    for brand in OFFICIAL_DOMAINS:
        if brand in WORD_ONLY_BRANDS:
            if brand in words:
                return brand
        elif brand in compact:
            return brand
    return ""


def _is_official(domain: str, brand: str) -> bool:
    """True if domain is the brand's real domain or one of its subdomains (e.g. www.paypal.com)."""
    return any(domain == d or domain.endswith("." + d) for d in OFFICIAL_DOMAINS.get(brand, []))


def _is_top_site(domain: str) -> bool:
    """True if the domain or a parent of it is a Tranco top site (shared platforms are never on that list)."""
    if _on_free_host(domain):
        return False
    labels = domain.lower().removeprefix("www.").split(".")
    return any(".".join(labels[i:]) in TOP_SITES for i in range(len(labels) - 1))


def _on_free_host(domain: str) -> bool:
    """True if the domain IS a free hosting domain or a subdomain of one
    (evil.github.io matches github.io). A plain endswith() would wrongly match
    notgithub.io, so the dot in front is required."""
    return any(domain == host or domain.endswith("." + host) for host in FREE_HOSTING_DOMAINS)


def check_url(parsed_url: dict, rules: dict = None) -> list:
    """
    Takes the parsed URL dictionary from input_parser.parse_url().
    Checks for URL-specific red flags and returns a list of Findings.
    Does NOT connect to the URL -- static analysis only (FR-19).

    Args:
        parsed_url: dictionary returned by input_parser.parse_url()
        rules:      optional rule set; defaults to BASELINE_RULES

    Returns:
        A list of Finding objects (empty if nothing matched)
    """
    rules = rules or BASELINE_RULES
    findings = []
    domain = parsed_url.get("domain", "").lower()
    netloc = urlparse(parsed_url.get("original_url", "")).netloc   #the part between :// and the first /

    #NG-R004: misleading URL
    #"https://paypal.com@evil.com" -- everything before @ is ignored by browsers,
    #so the link LOOKS like PayPal but goes to evil.com (OWASP: embedded credentials)
    if "@" in netloc:
        findings.append(_make_finding("NG-R004", netloc, rules))
    ## TODO: compare link text vs. real href when HTML emails are supported

    #NG-R005: lookalike domain -- mentions a brand (even disguised) but isn't the brand's real domain
    brand = _brand_in(domain)
    if brand and not _is_official(domain, brand) and not _is_top_site(domain):
        findings.append(_make_finding("NG-R005", domain, rules))
    elif "xn--" in domain:
        #punycode lets attackers use letters from other alphabets that look identical to English ones
        findings.append(_make_finding("NG-R005", domain, rules))

    #NG-R011: shortened link hides the destination
    if domain in URL_SHORTENERS:
        findings.append(_make_finding("NG-R011", domain, rules))

    #NG-R012: Raw IP address used instead of a domain name
    if parsed_url.get("has_ip_address"):
        findings.append(_make_finding("NG-R012", domain, rules))

    #NG-R017: link to a free hosting / file-sharing site (list in data/free_hosting_domains.txt)
    if _on_free_host(domain):
        findings.append(_make_finding("NG-R017", domain, rules))

    return findings


def check_sender(from_header: str, rules: dict = None) -> list:
    """
    NG-R003: compare the display name with the real address in a From: line.
    Example of a mismatch:  "PayPal Support" <alerts@paypa1-secure.ru>

    Args:
        from_header: the text after "From:" in an email

    Returns:
        A list with one Finding if the sender is mismatched, otherwise empty
    """
    rules = rules or BASELINE_RULES
    findings = []
    #split  "Display Name" <user@domain>  into its two parts
    match = re.match(r'\s*"?([^"<]*?)"?\s*<([^>]+)>', from_header or "")
    if match:
        display_name, address = match.group(1).strip(), match.group(2).strip().lower()
    else:
        bare = re.search(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", from_header or "")   #plain  user@domain  with no display name
        if not bare:
            return []
        display_name, address = "", bare.group(0).lower()
    sender_domain = address.rsplit("@", 1)[-1]

    #mismatch if the name claims a brand but the address isn't from that brand's domain
    brand = _brand_in(display_name) if display_name else ""
    if brand and not _is_official(sender_domain, brand):
        findings.append(_make_finding("NG-R003", from_header.strip(), rules))

    #sender's own domain is a lookalike (amaz0n-help.com, amzn-support.net) -- Billy, Dec 21 2026
    domain_brand = _brand_in(sender_domain)
    if domain_brand and not _is_official(sender_domain, domain_brand) and "NG-R024" in rules:
        findings.append(_make_finding("NG-R024", address, rules))
    return findings


LONG_CC_THRESHOLD = 10     #NG-R022 fires at 10+ CC addresses (team threads usually CC fewer)


def check_recipients(text: str, rules: dict = None) -> list:
    """
    NG-R022: was this email blasted to a big or hidden list?
    Fires on any of:
      - To: says "undisclosed recipients"
      - no To: line at all (the message was sent BCC)
      - 10 or more addresses on the Cc: line

    Only runs when the text looks like an email (it has a From: line),
    so a plain SMS or pasted paragraph never trips it.

    Args:
        text: the raw message, headers included

    Returns:
        A list with one Finding if the message was mass-mailed, otherwise empty
    """
    rules = rules or BASELINE_RULES
    if "NG-R022" not in rules:
        return []
    #only look at a real header block at the TOP of the message (up to the first blank line).
    #A "From:" inside a quoted or forwarded reply in the body is not this email's header.
    #Tuning set: body-only emails with quoted "From:" lines were firing as "no To: line".
    #Subject alone doesn't prove a header block (detect() adds it), so a real header is required too.
    header_block = re.split(r"\r?\n[ \t]*\r?\n", (text or "").lstrip(), maxsplit=1)[0]
    if text and text.lstrip().lower().startswith("subject:"):
        header_block = text.lstrip()   #detect() puts the Subject first; headers may follow it
        header_block = re.split(r"\r?\n[ \t]*\r?\n", header_block, maxsplit=1)[0]
    header_names = {m.lower() for m in re.findall(r"^([A-Za-z-]+):", header_block, re.MULTILINE)}
    if "from" not in header_names or len(header_names & {"to", "cc", "date", "received", "message-id", "reply-to"}) == 0:
        return []

    to_line = re.search(r"^To:[ \t]*(.*)$", header_block, re.MULTILINE | re.IGNORECASE)
    cc_line = re.search(r"^Cc:[ \t]*(.*)$", header_block, re.MULTILINE | re.IGNORECASE)

    if to_line and re.search(r"undisclosed[\s-]*recipients?", to_line.group(1), re.IGNORECASE):
        return [_make_finding("NG-R022", "To: " + to_line.group(1).strip(), rules)]
    if not to_line or not to_line.group(1).strip():
        return [_make_finding("NG-R022", "no To: line (sent BCC)", rules)]
    if cc_line:
        cc_count = len(re.findall(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", cc_line.group(1)))
        if cc_count >= LONG_CC_THRESHOLD:
            return [_make_finding("NG-R022", f"{cc_count} addresses on Cc:", rules)]
    return []


def check_authentication(text: str, from_header: str = None, rules: dict = None) -> list:
    """
    NG-R025: the From: address is a brand's REAL domain (e.g. amazon.com),
    but the Authentication-Results header shows the message failed DMARC,
    or failed both SPF and DKIM. That means the address was spoofed.

    No Authentication-Results header (a pasted body) -> no finding:
    not enough evidence either way.
    """
    rules = rules or BASELINE_RULES
    if "NG-R025" not in rules or not from_header:
        return []
    addr = re.search(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)", from_header)
    if not addr:
        return []
    domain = addr.group(1).lower()
    brand = _brand_in(domain)
    if not brand or not _is_official(domain, brand):
        return []   #not a real brand domain -- NG-R024 / NG-R003 handle lookalikes

    #header can wrap onto indented lines, so read it up to the next header line
    auth = re.search(r"^Authentication-Results:(.*(?:\n[ \t].*)*)", text or "", re.MULTILINE | re.IGNORECASE)
    if not auth:
        return []
    results = auth.group(1).lower()

    def result(check):
        m = re.search(check + r"\s*=\s*(\w+)", results)
        return m.group(1) if m else None

    dmarc, spf, dkim = result("dmarc"), result("spf"), result("dkim")
    failed = {"fail", "softfail", "none", "permerror"}
    if dmarc == "fail" or (spf in failed and dkim in failed):
        return [_make_finding("NG-R025", f"{addr.group(0)} (spf={spf}, dkim={dkim}, dmarc={dmarc})", rules)]
    return []


def verified_senders(text: str, from_header: str = None) -> list:
    """
    Billy, Dec 21 2026: list the sender addresses that are KNOWN LEGITIMATE.
    An address counts only when BOTH are true:
      1. it is from a brand's real domain (OFFICIAL_DOMAINS, e.g. auto-confirm@amazon.com)
      2. the Authentication-Results header shows DMARC pass, or SPF and DKIM both pass
    A matching domain alone is not proof -- scammers spoof real addresses.
    This is not a finding; scorer.py uses it to say "risk is very low".
    """
    if from_header is None:
        header = re.search(r"^From:\s*(.+)$", text or "", re.MULTILINE)
        from_header = header.group(1) if header else None
    addr = re.search(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)", from_header or "")
    if not addr:
        return []
    domain = addr.group(1).lower()
    brand = _brand_in(domain)
    if not brand or not _is_official(domain, brand):
        return []
    auth = re.search(r"^Authentication-Results:(.*(?:\n[ \t].*)*)", text or "", re.MULTILINE | re.IGNORECASE)
    if not auth:
        return []   #can't confirm without the authentication results
    results = auth.group(1).lower()
    passed = lambda check: re.search(check + r"\s*=\s*pass\b", results) is not None
    if passed("dmarc") or (passed("spf") and passed("dkim")):
        return [addr.group(0).lower()]
    return []


def check_admin_sender(from_header: str, text: str = "", rules: dict = None) -> list:
    """
    NG-R027: the sender NAME claims to be IT / help desk / email admin.
    Not flagged when the sender's domain is the recipient's own domain
    (found on the To: line), because that's your company's real IT.
    """
    rules = rules or BASELINE_RULES
    rule = rules.get("NG-R027")
    if not rule or not from_header:
        return []
    match = re.match(r'\s*"?([^"<]*?)"?\s*<([^>]+)>', from_header)
    if not match:
        return []
    name, address = match.group(1).strip(), match.group(2).strip().lower()
    if not any(re.search(p, name, re.IGNORECASE) for p in rule["patterns"]):
        return []
    sender_domain = address.rsplit("@", 1)[-1]
    to_line = re.search(r"^To:[ \t]*(.*)$", text or "", re.MULTILINE | re.IGNORECASE)
    if to_line:
        for dom in re.findall(r"@([\w-]+(?:\.[\w-]+)+)", to_line.group(1).lower()):
            if sender_domain == dom or sender_domain.endswith("." + dom) or dom.endswith("." + sender_domain):
                return []   #same organization -- your own IT
    return [_make_finding("NG-R027", from_header.strip(), rules)]


NAME_DOMAIN = re.compile(r"\b((?:[a-z0-9-]+\.)+(?:com|org|net|edu|gov|info|biz|io|co|us|[a-z]{2}))\b", re.IGNORECASE)


def check_name_domain(from_header: str, rules: dict = None) -> list:
    """
    NG-R029: the display name contains a website ("monkey.org") that is not
    the domain the email was actually sent from.
    Example:  "monkey.org" <postmaster@one-email.com>
    """
    rules = rules or BASELINE_RULES
    if "NG-R029" not in rules or not from_header:
        return []
    match = re.match(r'\s*"?([^"<]*?)"?\s*<([^>]+)>', from_header)
    if not match:
        return []
    name, address = match.group(1).lower(), match.group(2).strip().lower()
    if "@" in name:
        name = name.split("@", 1)[1]   #a full address in the name: compare its domain
    sender_domain = address.rsplit("@", 1)[-1]
    for site in NAME_DOMAIN.findall(name):
        if not (sender_domain == site or sender_domain.endswith("." + site) or site.endswith("." + sender_domain)):
            return [_make_finding("NG-R029", from_header.strip(), rules)]
    return []


def check_threat_intel(domain: str, blocklist: set = None, rules: dict = None) -> list:
    """
    NG-R013: look up a domain in a LOCAL blocklist (data/known_bad_domains.txt by default).
    Never queries an online service, so it stays within FR-19.
    A subdomain of a listed host matches too (login.bad.example is caught by bad.example).
    """
    blocklist = KNOWN_BAD_DOMAINS if blocklist is None else blocklist
    d = domain.lower().removeprefix("www.")
    labels = d.split(".")
    parents = {".".join(labels[i:]) for i in range(len(labels) - 1)}   #bad.example, login.bad.example, ...
    if d and parents & set(blocklist):
        return [_make_finding("NG-R013", domain, rules)]
    return []


def check_composites(text: str, findings: list, rules: dict = None) -> list:
    """
    Rules built from OTHER findings, so they must run last.
      NG-R010: impersonated name + a sensitive-action rule
      NG-R015: several independent rules fired (NIST multi-cue escalation)
      NG-R023: mass-mailed (NG-R022) + a link or a romance/package lure
    """
    rules = rules or BASELINE_RULES
    fired = {f.rule_id for f in findings}
    extra = []

    r010 = rules.get("NG-R010")
    if r010 and fired & set(r010.get("requires_any", [])):
        for pattern in r010["patterns"]:
            match = re.search(pattern, text, re.IGNORECASE | re.DOTALL)   #DOTALL: patterns can span line breaks
            if match:
                extra.append(_make_finding("NG-R010", match.group(0), rules))
                break

    r023 = rules.get("NG-R023")
    if r023 and "NG-R022" in fired:
        lure = sorted(fired & set(r023.get("requires_any", [])))
        has_link = bool(URL_IN_TEXT.search(text or ""))
        if lure or has_link:
            extra.append(_make_finding("NG-R023", "NG-R022 + " + (", ".join(lure) if lure else "link"), rules))

    r028 = rules.get("NG-R028")
    if r028 and "NG-R027" in fired:
        ask = sorted(fired & set(r028.get("requires_any", [])))
        admin = next(f for f in findings if f.rule_id == "NG-R027")
        webmail = re.search(r"@([\w.-]+)", admin.matched_text or "")
        on_webmail = bool(webmail) and webmail.group(1).lower().rstrip(">") in FREE_WEBMAIL_DOMAINS
        if ask or on_webmail:
            extra.append(_make_finding("NG-R028", "NG-R027 + " + (", ".join(ask) if ask else "free webmail sender"), rules))

    r030 = rules.get("NG-R030")
    if r030 and "NG-R029" in fired:
        ask = sorted(fired & set(r030.get("requires_any", [])))
        if ask:
            extra.append(_make_finding("NG-R030", "NG-R029 + " + ", ".join(ask), rules))

    if "NG-R015" in rules and len(fired) >= MULTI_INDICATOR_THRESHOLD:
        extra.append(_make_finding("NG-R015", ", ".join(sorted(fired)), rules))

    return extra


# ---------------------------------------------------------------------------
# CONFIDENCE CHECK (FR-16)
# ---------------------------------------------------------------------------

def check_evidence(findings: list) -> dict:
    """
    FR-16: decide whether there's enough evidence to give a verdict.
    If nothing fired, or only weak indicators fired, the tool asks the
    user for more information instead of guessing.

    Returns:
        {"sufficient": bool, "message": str or None}
    """
    if not findings:
        return {"sufficient": False,
                "message": "No warning signs found. If you're still unsure, add the full message, "
                           "the sender's address, or any links it contains."}
    if max(f.confidence for f in findings) < LOW_CONFIDENCE_THRESHOLD:
        return {"sufficient": False,
                "message": "Only weak warning signs were found. Add more of the message (headers, links) "
                           "for a better result. This could also be a newer scam our rules don't cover yet."}
    return {"sufficient": True, "message": None}


# ---------------------------------------------------------------------------
# OPTIONAL DEFINITIONS FILE LOADER
# ---------------------------------------------------------------------------

def load_definitions(path: str = None) -> dict:
    """
    Load new or updated rules from a JSON file and merge them over BASELINE_RULES.
    Same rule ID = replaces the baseline rule; new ID = added.
    A missing or broken file returns the baseline unchanged, so the tool keeps
    working (FR-24: a definitions failure is not a threat verdict).

    JSON format (one entry per rule):
        {"NG-R016": {"description": "...", "severity": "high", "rule_type": "text",
                     "status": "experimental", "patterns": ["..."], "confidence": 0.7,
                     "mitre_id": "T1566", "explanation": "..."}}
    """
    rules = dict(BASELINE_RULES)   #copy so the built-in rules are never changed
    if not path or not Path(path).is_file():
        return rules
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return rules

    for rule_id, raw in data.items():
        try:
            patterns = [p for p in raw.get("patterns", []) if p]
            for p in patterns:
                re.compile(p)   #reject a rule with a broken regex before it can crash detection
            rules[rule_id] = {
                "description": str(raw.get("description", "")),
                "severity":    Severity(str(raw.get("severity", "low")).lower()),
                "rule_type":   str(raw.get("rule_type", "text")),
                "status":      str(raw.get("status", "proposed")),
                "patterns":    patterns,
                "confidence":  min(max(float(raw.get("confidence", 0.5)), 0.0), 1.0),   #keep within 0-1
                "mitre_id":    str(raw.get("mitre_id", "")),
                "explanation": str(raw.get("explanation", "")),
            }
        except (AttributeError, TypeError, ValueError, re.error):
            continue   #skip only the bad rule, keep the rest
    return rules


# ---------------------------------------------------------------------------
# MAIN ENTRY POINT
# ---------------------------------------------------------------------------
def check_ml(text: str, rules: dict = None) -> list:
    """NG-ML01: add one finding when the ML phishing score is at or above ML_CUTOFF."""
    rules = rules or BASELINE_RULES
    if "NG-ML01" not in rules:
        return []
    score = phishing_probability(text)
    if score is None or score < ML_CUTOFF:   #None = models missing, rules only
        return []
    return [_make_finding("NG-ML01", f"ML score {score:.2f}", rules)]

def detect(text: str = "", from_header: str = None, subject: str = None, rules: dict = None, blocklist: set = None) -> list:
    """
    Run every rule type in the right order and return all findings.
    Composite rules go last because they depend on the others.

    Args:
        text:        message body or a single URL
        from_header: optional From: line; if missing, it's pulled from the text when present
        subject:     optional Subject line; scanned together with the body
        rules:       optional rule set from load_definitions()
        blocklist:   optional local threat-intel domains for NG-R013
    """
    rules = rules or BASELINE_RULES
    if subject:
        text = f"Subject: {subject}\n{text}"   # Entry 8 fix 1: subject is scanned with the body, so each rule fires once
    findings = check_text(clean_text(text), rules)   # text rules see the cleaned-up text; URL checks below see the raw text

    #TODO (Entry 8 fix 2): count each link DOMAIN once, not each link (one domain repeated 3x scored 51)
    #check every link in the message, not just a pasted URL on its own
    for url in set(URL_IN_TEXT.findall(text)):
        parsed = parse_url(url)
        findings.extend(check_url(parsed, rules))
        findings.extend(check_threat_intel(parsed["domain"], blocklist, rules))

    if from_header is None:
        header = re.search(r"^From:\s*(.+)$", text, re.MULTILINE)
        from_header = header.group(1) if header else None
    if from_header:
        findings.extend(check_sender(from_header, rules))
        findings.extend(check_authentication(text, from_header, rules))
        findings.extend(check_admin_sender(from_header, text, rules))
        findings.extend(check_name_domain(from_header, rules))
    findings.extend(check_recipients(text, rules))
    findings.extend(check_ml(text, rules))
    findings.extend(check_composites(text, findings, rules))
    return findings
