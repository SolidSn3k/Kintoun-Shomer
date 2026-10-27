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