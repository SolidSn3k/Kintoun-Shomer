"""
input_parser.py
Safe input and parsing module for Nimbus Guard

Responsibilities included:
-Input validation and sanitization
- Detection of input types including (URLs, Email, SMS, File)
- Normalization of text for downstream analysis
- Never executing or navigating to submitted URLs (FR-19)
"""
## standard library imports - NO installation needed, these are with Python##
from enum import Enum ##creates fixed sets of named constants
from urllib.parse import urlparse #Breaks URLS into parts without connecting to them.
import unicodedata  ##standard library: Unicode clean-up for hidden and look-alike characters

#-------------------------------------------------------------------------##
# Input Type definitions
#-------------------------------------------------------------------------##

class InputType(Enum):
    """Defines all valid input types Nimbus Guard can Analyze"""
    URL             =   "url"               ## web addresses
    EMAIL           =   "email"             ## pasted email body text
    SMS             =   "sms"               ## short text message ~160 or less
    EML_FILE        =   "eml_file"          #uploaded .eml files
    PDF_FILE        =   "pdf_file"          # uploaded pdf files
    TXT_FILE        =   "txt_file"          # uploaded TXT files
    UNKNOWN         =   "unknown"           # could not be determined by the tool

#-------------------------------------------------------------------------##
# Constants - limits and rules for input validation 
#-------------------------------------------------------------------------##
MAX_TEXT_LENGTH = 10_000 #Max amount of characters allowed for pasted text 
MAX_FILE_SIZE_MB = 5 # max size file can be in megabytes
MAX_FILE_SIZE_BYTES = MAX_FILE_SIZE_MB * 1024 * 1024 # Coverted to bytes for comparison

ALLOWED_FILE_EXTENSION ={".eml",".pdf",".txt"}  ### only the following files are allowed

ALLOWED_URL_SCHEMES = {"http","https"}   ### URLs must start with only these.


#-------------------------------------------------------------------------##
# Input detection 
#-------------------------------------------------------------------------##

def detect_input_type(text: str, filename: str = None) -> InputType:
    """
    determine what kind of input was included in the submission.
    check the file name first (if a file was uploaded), then inspect the text. 
    
    Args:
        text:   the raw input string submitted by the user
        filename: Optional filename if the user uploaded a file

    Returns:
        An InputType enum value
    """
    #If file uploaded, check the extension first
    if filename:
        ext = "." +filename.strip().lower().rsplit(".", 1)[-1] 
        if ext == ".eml":
            return InputType.EML_FILE
        if ext == ".pdf":
            return InputType.PDF_FILE
        if ext == ".txt":
            return InputType.TXT_FILE

    #no file - inspect the text input
    stripped = text.strip()

    #check if it looks like a URL (starts with http:// or https://)
    if stripped.startswith("http://") or stripped.startswith("https://"):
        return InputType.URL




    #short text with no newlines is most likely a sms 
    if len(stripped) <=160 and "\n" not in stripped:
        return InputType.SMS




    # longer text with email headers is most likely an email 
    if any(header in stripped for header in ["From:","To:", "Subject:", "Date:"]):
        return InputType.EMAIL



    # When determination isn't possible - flag as unknown for the caller to handle 
    return InputType.UNKNOWN


# ---------------------------------------------------------------------------
# INPUT VALIDATION
# ---------------------------------------------------------------------------
def validate_input(text: str,filename: str= None, file_size_bytes: int = 0) -> dict:
    """
    Checks if the input is safe to process before it is touched. 
    Returns a dictionary with 'valid' (bool) and 'error' (str or None).

    Args:
    text:               the raw input is a user submission
    filename:           an optional file name if the user uploads a file 
    file_size_bytes:    shows the file size in bytes, (0 if no file is present)

    Returns:
    {"valid": True, "error": None} if input passes all the checks
    {"valid": False, "error": "reason"} if the input fails its checks
    """

    #reject completely empty input
    if not text or not text.strip():
        return {"valid": False, "error": "Input cannot be empty."}
    #Reject input that exceeds the maximum text length
    if len(text) > MAX_TEXT_LENGTH:
        return {"valid": False, "error": "Input length too long."}

    #If file is uploaded, check the allowed extensions
    if filename:
        ext = "." + filename.strip().lower().rsplit(".",1)[-1]
        if ext not in ALLOWED_FILE_EXTENSION:
            return {"valid": False, "error": f"File type '{ext}' not supported. Use only allowed file types. Allowed: .eml, .pdf, .txt"}

    ###when a file is uploaded, check the size limit.
    if file_size_bytes > MAX_FILE_SIZE_BYTES:
        return {"valid":False, "error": f"File size too large. Please ensure file is not larger than {MAX_FILE_SIZE_MB}MB."}

    ## Input passes all checks then...
    return {"valid": True, "error": None}

# ---------------------------------------------------------------------------
# URL PARSING
# ---------------------------------------------------------------------------

def parse_url(url: str) -> dict:
    """
    Break a URL into its parts for static analysis
    NEVER connecting to the URL -- inspections only (FR-19)

    Args:
        url: a web address string starting with http:// or https://

    Returns:
        a dictionary containing the URL's individual components
    """
    #Use Python's built-in URL parser to split the URL into components
    parsed = urlparse(url)

    #extract the domain without 'www.' prefix to look cleaner for analysis
    #hostname drops any port (e.g. :8080) so IP addresses with ports are still detected
    domain = (parsed.hostname or "").removeprefix("www.")

    #check that the scheme is on the allowed list (http or https only)
    scheme_is_safe = parsed.scheme in ALLOWED_URL_SCHEMES

    #Build and return a dictionary of all URL parts
    return {
         "original_url":  url,                  # The full URL as submitted
        "scheme":        parsed.scheme,         # http or https
        "domain":        domain,                # e.g. paypal-secure.ru this is testing phishing sites
        "path":          parsed.path,           # e.g. /login/verify
        "query_params":  parsed.query,          # e.g. token=abc123
        "fragment":      parsed.fragment,       # e.g. #section (after the #)
        "scheme_is_safe": scheme_is_safe,       # False if not http/https this will flag if it is not either of those (ex:ftp:// or  javascript://)
        "has_ip_address": domain.replace(".", "").isdigit(),  # True if domain is a raw IP Legitimate sites use domain names, not IP addresses.
        "subdomain_count": domain.count("."),   # High count = suspicious login.verify.account.paypal.re includes many dots indicating a red flag
    }


# ---------------------------------------------------------------------------
# TEXT CLEAN-UP (Entry 8): hidden characters and look-alike letters
# Scammers split brand names with invisible characters ("Pay\u200bPal") or swap in
# letters from other alphabets that look the same (Cyrillic "а" in "pаypal") so text
# rules don't match. clean_text() undoes both BEFORE the text rules run.
# URL checks still get the raw text, so look-alike domains are still caught there.
# ---------------------------------------------------------------------------

#zero-width and invisible formatting characters that never show on screen
INVISIBLE_CHARS = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff\u00ad\u180e\u200e\u200f\u202a\u202b\u202c\u202d\u202e"), None)

#common look-alike letters from other alphabets -> the Latin letter they imitate
HOMOGLYPHS = str.maketrans({
    # Cyrillic
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s",
    "ԁ": "d", "ӏ": "l", "һ": "h", "ԛ": "q", "ԝ": "w",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C",
    "Т": "T", "Х": "X", "І": "I", "Ј": "J", "Ѕ": "S",
    # Greek
    "α": "a", "ο": "o", "ρ": "p", "ν": "v", "ι": "i", "κ": "k", "τ": "t", "υ": "u",
    "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N",
    "Ο": "O", "Ρ": "P", "Τ": "T", "Υ": "Y", "Χ": "X",
})


def clean_text(text: str) -> str:
    """
    Undo common tricks that hide words from text rules:
      1. NFKC normalization: fancy/full-width letters become plain ones ("ＰａｙＰａｌ" -> "PayPal")
      2. remove invisible zero-width and direction characters
      3. swap look-alike Cyrillic/Greek letters for the Latin letters they imitate
    Only for matching text rules: never shown to the user and never used for URL checks.
    """
    if not text:
        return text
    text = unicodedata.normalize("NFKC", text)
    text = text.translate(INVISIBLE_CHARS)
    return text.translate(HOMOGLYPHS)


def has_mixed_script(word: str) -> bool:
    """True if one word mixes Latin letters with Cyrillic or Greek ones (a sign of a look-alike trick)."""
    scripts = set()
    for ch in word:
        if ch.isalpha():
            name = unicodedata.name(ch, "")
            scripts.add("CYRILLIC" if name.startswith("CYRILLIC") else "GREEK" if name.startswith("GREEK")
                        else "LATIN" if name.startswith("LATIN") else "OTHER")
    return "LATIN" in scripts and bool(scripts & {"CYRILLIC", "GREEK"})
