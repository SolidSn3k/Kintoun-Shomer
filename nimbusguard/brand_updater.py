"""
nimbusguard/brand_updater.py
Keeps the trusted brand -> official domain list (data/official_domains.json) up to date
for the sender/brand mismatch rule.

Two jobs:
  build   Count which commonly impersonated brands show up most in the PHISHING emails of
          the tuning set (never the held-out test set) and start the list from them.
  update  Look each listed brand up again and ADD any new official domain. Meant to run
          about every 2 weeks; it does nothing if the list is newer than that.

The scan itself never goes online: it only reads the saved list.

Secure-by-design choices (see the dev log):
  - One fixed source: HTTPS to www.wikidata.org only (official website, property P856).
    Certificate checks stay on, every request has a timeout and a size cap, and only JSON
    is parsed. Nothing from the web is ever run or passed to a shell.
  - Every domain is checked against a strict pattern before it is kept (no IPs, no
    wildcards, no paths, no ports, sane length).
  - Add-only: an update never removes or changes a domain already on the list.
  - Nothing new is trusted automatically. A public source can be edited by anyone, so a
    newly found domain goes to "pending" until a person approves it with --approve.
    Otherwise a poisoned entry could put a scammer's domain on the trusted list.
  - The file is written to a temporary file first and then swapped in, with a backup of
    the previous version, so a crash can never leave a half-written list.

Usage (from the project folder):
  python -m nimbusguard.brand_updater build --top 25
  python -m nimbusguard.brand_updater update            # only if the list is 14+ days old
  python -m nimbusguard.brand_updater update --force
  python -m nimbusguard.brand_updater review            # list pending domains
  python -m nimbusguard.brand_updater approve "UPS" ups.com
"""
import argparse
import csv
import datetime as dt
import json
import os
import re
import shutil
import ssl
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from collections import Counter
from pathlib import Path

DATA_FILE = Path(__file__).parent / "data" / "official_domains.json"
UPDATE_EVERY_DAYS = 14
ALLOWED_HOST = "www.wikidata.org"
MAX_RESPONSE_BYTES = 2_000_000          # a Wikidata entity is well under this
TIMEOUT_SECONDS = 20
USER_AGENT = "Kintoun-Shomer/1.0 (student research project; https://github.com/SolidSn3k/Kintoun-Shomer)"

# A plain registrable host name: labels of letters, digits and hyphens (punycode allowed),
# at least one dot, a letter-only top-level domain. No IPs, wildcards, ports or paths.
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)(?:(?!-)[a-z0-9-]{1,63}(?<!-)\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$")

# Brands that phishing reports (Check Point Brand Phishing Report, APWG Phishing Activity
# Trends) list again and again. "build" decides which of these matter in our own data.
SEED_BRANDS = {
    "Microsoft": ["microsoft", "outlook", "office 365", "office365", "hotmail", "onedrive", "sharepoint"],
    "Apple": ["apple", "icloud", "itunes", "apple id"],
    "Amazon": ["amazon"],
    "PayPal": ["paypal"],
    "Google": ["google", "gmail"],
    "Netflix": ["netflix"],
    "Facebook": ["facebook"],
    "Instagram": ["instagram"],
    "WhatsApp": ["whatsapp"],
    "LinkedIn": ["linkedin"],
    "eBay": ["ebay"],
    "Yahoo": ["yahoo"],
    "AOL": ["aol"],
    "Adobe": ["adobe"],
    "Dropbox": ["dropbox"],
    "DocuSign": ["docusign"],
    "Zoom": ["zoom meeting", "zoom.us"],
    "DHL": ["dhl"],
    "UPS": ["ups", "united parcel"],
    "FedEx": ["fedex"],
    "United States Postal Service": ["usps", "postal service"],
    "Wells Fargo": ["wells fargo"],
    "Bank of America": ["bank of america", "bankofamerica"],
    "JPMorgan Chase": ["chase bank", "jpmorgan", "chase online"],
    "Citibank": ["citibank", "citi bank"],
    "Capital One": ["capital one"],
    "Navy Federal Credit Union": ["navy federal"],
    "USAA": ["usaa"],
    "American Express": ["american express", "amex"],
    "Discover Financial": ["discover card"],
    "HSBC": ["hsbc"],
    "Barclays": ["barclays"],
    "Lloyds Bank": ["lloyds"],
    "NatWest": ["natwest"],
    "Halifax": ["halifax"],
    "Washington Mutual": ["washington mutual", "wamu"],
    "Internal Revenue Service": ["irs", "internal revenue"],
    "Social Security Administration": ["social security administration"],
    "Walmart": ["walmart"],
    "Costco": ["costco"],
    "Best Buy": ["best buy", "geek squad"],
    "Coinbase": ["coinbase"],
    "Binance": ["binance"],
    "Venmo": ["venmo"],
    "Zelle": ["zelle"],
    "Cash App": ["cash app", "cashapp"],
    "Spotify": ["spotify"],
    "Steam": ["steam"],
    "Roblox": ["roblox"],
    "Verizon": ["verizon"],
    "AT&T": ["at&t", "att.net"],
    "T-Mobile": ["t-mobile", "tmobile"],
    "Comcast": ["comcast", "xfinity"],
    "Norton": ["norton"],
    "McAfee": ["mcafee"],
}

# Brands whose Wikidata entry is easy to mix up with something else: search this text instead.
WIKIDATA_QUERY = {
    "Apple": "Apple Inc.",
    "Amazon": "Amazon (company)",
    "Steam": "Steam (service)",
    "Zoom": "Zoom Video Communications",
    "Halifax": "Halifax (bank)",
}


# ---------------------------------------------------------------------------
# SAFE FETCHING
# ---------------------------------------------------------------------------

def clean_domain(value: str):
    """Return a normalized domain if it passes every check, otherwise None."""
    if not isinstance(value, str):
        return None
    host = value.strip().lower().rstrip(".")
    if "://" in host:                                    # a full URL: keep only its host
        parsed = urllib.parse.urlparse(host)
        if parsed.scheme not in ("http", "https") or parsed.username or parsed.port:
            return None
        host = (parsed.hostname or "").rstrip(".")
    host = host.removeprefix("www.")
    return host if DOMAIN_RE.match(host) else None


def fetch_json(url: str) -> dict:
    """GET a JSON document from the one allowed host, with TLS checks, a timeout and a size cap."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or parsed.hostname != ALLOWED_HOST:
        raise ValueError(f"refusing to fetch from {parsed.scheme}://{parsed.hostname}")
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    context = ssl.create_default_context()               # certificate and host-name checks on
    with urllib.request.urlopen(req, timeout=TIMEOUT_SECONDS, context=context) as r:
        if urllib.parse.urlparse(r.geturl()).hostname != ALLOWED_HOST:
            raise ValueError("redirected away from the allowed host")
        body = r.read(MAX_RESPONSE_BYTES + 1)
    if len(body) > MAX_RESPONSE_BYTES:
        raise ValueError("response too large")
    return json.loads(body.decode("utf-8"))


def lookup_domains(brand: str) -> list:
    """Official-website domains for a brand from Wikidata (first matching item that has any)."""
    query = WIKIDATA_QUERY.get(brand, brand)
    search = fetch_json(f"https://{ALLOWED_HOST}/w/api.php?" + urllib.parse.urlencode(
        {"action": "wbsearchentities", "search": query, "language": "en", "type": "item",
         "limit": 5, "format": "json"}))
    for hit in search.get("search", [])[:5]:
        qid = str(hit.get("id", ""))
        if not re.fullmatch(r"Q\d{1,12}", qid):          # only well-formed item ids go into a URL
            continue
        entity = fetch_json(f"https://{ALLOWED_HOST}/wiki/Special:EntityData/{qid}.json")["entities"][qid]
        sites = [c.get("mainsnak", {}).get("datavalue", {}).get("value")
                 for c in entity.get("claims", {}).get("P856", [])]
        domains = sorted({d for d in (clean_domain(s) for s in sites) if d})
        if domains:
            return domains
    return []


# ---------------------------------------------------------------------------
# THE SAVED LIST
# ---------------------------------------------------------------------------

def load_list(path: Path = DATA_FILE) -> dict:
    if not path.exists():
        return {"updated": None, "brands": {}}
    data = json.loads(path.read_text(encoding="utf-8"))
    data.setdefault("brands", {})
    return data


def save_list(data: dict, path: Path = DATA_FILE) -> None:
    """Write to a temporary file, keep a backup of the old list, then swap the new one in."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".official_domains.", suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, sort_keys=True)
        f.flush()
        os.fsync(f.fileno())
    if path.exists():
        shutil.copy2(path, path.with_suffix(".json.bak"))
    os.replace(tmp, path)


def merge_found(entry: dict, found: list) -> list:
    """Add-only: new domains go to 'pending'; nothing on the list is removed or changed."""
    known = set(entry.get("domains", [])) | set(entry.get("pending", [])) | set(entry.get("rejected", []))
    new = sorted(d for d in found if d not in known)
    if new:
        entry["pending"] = sorted(set(entry.get("pending", [])) | set(new))
    return new


def trusted_domains(path: Path = DATA_FILE) -> dict:
    """What the detector should use: approved domains only, never pending ones."""
    return {b: e.get("domains", []) for b, e in load_list(path)["brands"].items() if e.get("domains")}


# ---------------------------------------------------------------------------
# COMMANDS
# ---------------------------------------------------------------------------

def count_brands(csv_path: str) -> Counter:
    """How many PHISHING emails in the file name each seed brand (subject or body)."""
    csv.field_size_limit(10_000_000)
    patterns = {b: re.compile(r"\b(?:" + "|".join(re.escape(w) for w in words) + r")\b", re.IGNORECASE)
                for b, words in SEED_BRANDS.items()}
    counts = Counter()
    with open(csv_path, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if str(row.get("label", "")).strip() not in ("1", "phishing"):
                continue
            text = f"{row.get('subject') or ''}\n{row.get('body') or ''}"
            counts.update(b for b, p in patterns.items() if p.search(text))
    return counts


def build(csv_path: str, top: int) -> None:
    if "test" in Path(csv_path).name.lower():
        sys.exit("Refusing to build from a test split: use the tuning split.")
    counts = count_brands(csv_path)
    data = load_list()
    for brand, n in counts.most_common(top):
        if n == 0:
            continue
        entry = data["brands"].setdefault(brand, {"domains": [], "pending": [], "rejected": []})
        entry["keywords"] = SEED_BRANDS[brand]
        entry["emails_naming_it"] = n
        print(f"  {n:5}  {brand}")
    data["built_from"] = csv_path
    save_list(data)
    print(f"Saved {len(data['brands'])} brands. Next: update --force, then review.")


def update(force: bool) -> None:
    data = load_list()
    last = data.get("updated")
    if last and not force:
        age = (dt.date.today() - dt.date.fromisoformat(last)).days
        if age < UPDATE_EVERY_DAYS:
            print(f"List is {age} days old; next update after {UPDATE_EVERY_DAYS} days. Use --force to run now.")
            return
    added = failed = 0
    for brand, entry in sorted(data["brands"].items()):
        try:
            new = merge_found(entry, lookup_domains(brand))
        except Exception as e:                           # no internet, rate limit, bad data: skip this brand
            print(f"  ! {brand}: lookup failed ({type(e).__name__}); kept as is")
            failed += 1
            continue
        if new:
            print(f"  {brand}: {len(new)} new, waiting for review: {', '.join(new)}")
            added += len(new)
        time.sleep(0.5)                                  # be polite to Wikidata
    if failed < len(data["brands"]):                     # only stamp the date if the update really ran
        data["updated"] = dt.date.today().isoformat()
    data["source"] = "Wikidata, property P856 (official website)"
    save_list(data)
    print(f"Done: {added} new domains waiting for review, {failed} lookups failed.")


def review() -> None:
    for brand, entry in sorted(load_list()["brands"].items()):
        if entry.get("pending"):
            print(f"{brand}: pending {', '.join(entry['pending'])}  (trusted: {', '.join(entry.get('domains', [])) or 'none'})")


def decide(brand: str, domains: list, approve: bool) -> None:
    data = load_list()
    entry = data["brands"].get(brand)
    if entry is None:
        sys.exit(f"No brand named {brand!r} on the list.")
    for raw in domains:
        d = clean_domain(raw)
        if not d:
            print(f"  skipped {raw!r}: not a valid domain")
            continue
        entry["pending"] = [p for p in entry.get("pending", []) if p != d]
        target = "domains" if approve else "rejected"
        entry[target] = sorted(set(entry.get(target, [])) | {d})
        print(f"  {brand}: {d} -> {target}")
    save_list(data)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Maintain the trusted brand -> official domain list")
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help="start the list from the brands seen in the tuning set")
    b.add_argument("source", nargs="?", default="Sample emails/splits/Nazario_5_tune.csv")
    b.add_argument("--top", type=int, default=25)
    u = sub.add_parser("update", help="look for new official domains (every 2 weeks)")
    u.add_argument("--force", action="store_true")
    sub.add_parser("review", help="show domains waiting for approval")
    for name in ("approve", "reject"):
        p = sub.add_parser(name, help=f"{name} pending domains for a brand")
        p.add_argument("brand")
        p.add_argument("domains", nargs="+")
    a = ap.parse_args(argv)
    if a.cmd == "build":
        build(a.source, a.top)
    elif a.cmd == "update":
        update(a.force)
    elif a.cmd == "review":
        review()
    else:
        decide(a.brand, a.domains, a.cmd == "approve")


if __name__ == "__main__":
    main()
