"""
input_parser.py
Safe Input and parsing module for Nimbus gaurd

Responsibilities Included"
-Input validation and sanitization
- Detection of input types including (URLs, Email, SMS, File)
- Normalization of text  for downstream analysis
- Never executing or navigating to submitted URLs (FR-19)
"""
## standard library imports - NO installation needed, these are with Python##
import re ##finds patterns in the test(Regular expressions)
from enum import Enum ##creats fixed sets fo named constants
from urllib.parse import urlparse #Breaks URLS into parts without connecting to them.

#-------------------------------------------------------------------------##
# Input Type definitions
#-------------------------------------------------------------------------##

class InputType(Enum):
    """Defines all valid input types Nimbus Guard can Analyze"""
    URL             =   "url"               ## web addressses
    EMAIL           =   "email"             ## pasted email body text
    SMS             =   "sms"               ## short text message ~160 or less
    EML_FILE        =   "eml_file"          #uploaded .eml files
    PDF_FILE        =   "pdf_file"          # uploaded pdf files
    TXT_FILE        =   "txt_file"          # uploaded PT files
    UNKNOWN         =   "unknown"           # could not be determined with the tool 

#-------------------------------------------------------------------------##
# Constatns - limites and rules for input validation 
#-------------------------------------------------------------------------##
MAX_TEXT_LENGTH = 10_000 #Max amount of characters allowed for pasted text 
MAX_FILE_SIZE_MB = 5 # max size file can be in megabytes
MAX_FILE_SIZE_BYTES = MAX_FILE_SIZE_MB * 1024 * 1024 # Coverted to bytes for comparison

ALLOWED_FILE_EXTENSION ={".eml",".pdf",".txt"}  ### only the following files are allowed

ALLOWED_URL_SCHEMES = {"http","https"}   ### URLs much start with only these.


#-------------------------------------------------------------------------##
# Input detection 
#-------------------------------------------------------------------------##

def detect_input_type(text: str, filename: str = None) -> InputType:
    """
    determine what kind o finput was included in the submission.
    chek the file name first (if  afile was uploaded), then inspect the text. 
    
    Args:
        text:   the raw input string submitted by the user
        filename:Optional filename if th euser uploae a file

    Returns:
        An InputType enum value
    """
    #IF file uploaded, Check the extension first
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

    #check if it looks like a URL ( and starts witht http:// or https://)
    if stripped.startswith("http://") or stripped.startswith("https://"):
        return InputType.URL




    #short tedt with no newlines is most likely a sms 
    if len(stripped) <=160 and "\n" not in stripped:
        return InputType.SMS




    # longer text with email headers is most likely an email 
    if any(header in stripped for header in ["From:","To:", "Subject:", "Date:"]):
        return InputType.EMAIL



    # When Determination isnt possible -then flag as unknown for the caller to hangle 
    return InputType.UNKNOWN


# ---------------------------------------------------------------------------
# INPUT VALIDATION
# ---------------------------------------------------------------------------
def validate_input(text: str,filename: str= None, file_size_bytes: int = 0) -> dict:
    """"
    Checks if the input is safe to process before it is touched. 
    Returns a dictionary with 'valid' (bool) and 'error' (str or None).

    Args:
    texts:              this raw input is a user submission
    filename:           This has an optional file name if the user uploads a file 
    file_size_bytes:    shows the file size in bytes, (0 if no file is present)

    Returns:
    {"valid": True, "error": None} if input passes all the checks
    {"valid": False, "error": "reason"} if the input fails its checks
    """

    #reject when completely emput input
    if not text or not text.strip():
        return {"valid": False, "error": f"Input cannot be empty."}
    #Reject input that exceeds the maximum text length
    if len(text) > MAX_TEXT_LENGTH:
        return {"valid": False, "error": f"Input lenth too long."}

    #If file is uploaded, check the allowed extensions
    if filename:
        ext = "." + filename.strip().lower().rsplit(".",1)[-1]
        if ext not in ALLOWED_FILE_EXTENSION:
            return {"valid": False, "error": f"File type '{ext}' not supported. Use only allowed file types. Allowed: eml, .pdf, .txt"}

    ###when file uploaded check sizing limit.
    if file_size_bytes > MAX_FILE_SIZE_BYTES:
        return {"valid":False, "error": f"File size too large. Please ensure file is not larger than {MAX_FILE_SIZE_MB}MB."}

    ## Input passes all checks then...
    return {"valid": True, "error": None}

# ---------------------------------------------------------------------------
# URL PARSING
# ---------------------------------------------------------------------------

def parse_url(url: str) -> dict:
    """
    Break a URL into it part for static analysis
    NEVER connecting to the URL -- inspections only (FR-19)

    Args:
        url: a web address string starting with http:// or https://

    Reurns:
        a dictionary containing the URL's individual components
    """
    #Use of Pythons built in url parser to split the URL in to components
    parsed = urlparse(url)

    #extraction of the domanin without 'www.' prefix to look cleaner for analysis
    #hostname drops any port (e.g. :8080) so IP addresses with ports are still detected
    domain = (parsed.hostname or "").removeprefix("www.")

    #chek the scheme if one on the allowed list is present(http or https only)
    scheme_is_safe = parsed.scheme in ALLOWED_URL_SCHEMES

    #Build and then return to a diction a of all URL parts
    return {
         "original_url":  url,                  # The full URL as submitted
        "scheme":        parsed.scheme,         # http or https
        "domain":        domain,                # e.g. paypal-secure.ru this is testing phising sites
        "path":          parsed.path,           # e.g. /login/verify
        "query_params":  parsed.query,          # e.g. token=abc123
        "fragment":      parsed.fragment,       # e.g. #section (after the #)
        "scheme_is_safe": scheme_is_safe,       # False if not http/https this will flag if it is not either of those (ex:ftp:// or  javascript://)
        "has_ip_address": domain.replace(".", "").isdigit(),  # True if domain is a raw IP Legitimate sites only use domainames not IPaddresses.
        "subdomain_count": domain.count("."),   # High count = suspicious login.verify.account.paypal.re includes many dots indicating a red flag
    }
