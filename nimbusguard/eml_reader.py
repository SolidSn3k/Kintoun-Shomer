"""
nimbusguard/eml_reader.py -- turn a saved .eml file into the text a person would read

Why: an .eml file is the raw email. Its body is often encoded (base64 or quoted-printable)
or written in HTML, so rules run on the raw file can miss everything the reader sees.

eml_text(raw) returns the headers the detector uses, a blank line, then the decoded body.

Secure-by-design choices:
- standard library only; links are read as text and NEVER opened (FR-19)
- attachments are skipped, scripts and styles are dropped
- each header is squeezed onto one line, so an encoded line break inside a Subject or
  sender name can't forge another header (for example a fake Authentication-Results: pass)
"""
import re
from email import message_from_bytes, policy
from html.parser import HTMLParser

#the only headers the detector looks at. Skipping the rest (long Received: chains) leaves
#more of the 10,000-character limit for the message itself.
KEPT_HEADERS = ("From", "To", "Cc", "Reply-To", "Subject", "Date", "Message-ID", "Authentication-Results")

BLOCK_TAGS = {"p", "div", "br", "tr", "li", "table", "h1", "h2", "h3", "h4", "h5", "h6"}
SKIPPED_TAGS = {"script", "style", "title"}


class _HtmlText(HTMLParser):
    """Collect the words of an HTML email, with each link's real address after its text."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts = []
        self.skipping = None   #name of the script/style tag we are inside, if any
        self.href = None

    def handle_starttag(self, tag, attrs):
        if tag in SKIPPED_TAGS:
            self.skipping = tag
        elif tag == "a":
            self.href = (dict(attrs).get("href") or "").strip()
        elif tag in BLOCK_TAGS:
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag == self.skipping:
            self.skipping = None
        elif tag == "a" and self.href:
            if self.href.lower().startswith(("http://", "https://")):
                self.parts.append(f" {self.href} ")
            self.href = None
        elif tag in BLOCK_TAGS:
            self.parts.append("\n")

    def handle_data(self, data):
        if not self.skipping:
            self.parts.append(re.sub(r"\s+", " ", data))


def html_to_text(html: str) -> str:
    parser = _HtmlText()
    parser.feed(html)
    parser.close()
    if parser.href:                    #an <a> that was never closed still counts
        parser.handle_endtag("a")
    text = re.sub(r"[ \t]+", " ", "".join(parser.parts))
    return re.sub(r" ?\n[ \n]*", "\n", text).strip()


def _part_text(part) -> str:
    """Decode one text part (base64, quoted-printable, any charset)."""
    try:
        text = part.get_content()
    except (LookupError, ValueError):  #unknown or wrong charset name: read what we can
        text = (part.get_payload(decode=True) or b"").decode("utf-8", errors="replace")
    return html_to_text(text) if part.get_content_type() == "text/html" else text.strip()


def _body(part) -> str:
    """The readable text of a message part, attachments left out."""
    if part.get_content_disposition() == "attachment":
        return ""
    if part.is_multipart():
        texts = [t for t in map(_body, part.get_payload()) if t]
        if part.get_content_type() == "multipart/alternative":
            return texts[-1] if texts else ""   #same message in several formats; mail apps show the last one
        return "\n\n".join(texts)
    if part.get_content_type() in ("text/plain", "text/html"):
        return _part_text(part)
    return ""


def eml_text(raw: bytes) -> str:
    """Return "Header: value" lines, a blank line, then the decoded body."""
    msg = message_from_bytes(raw, policy=policy.default)
    lines = []
    for name in KEPT_HEADERS:
        value = msg.get(name)          #the first one: the newest, added by the receiving mail server
        if value is not None:
            lines.append(f"{name}: " + " ".join(str(value).split()))
    return ("\n".join(lines) + "\n\n" + _body(msg)).strip()
