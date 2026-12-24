"""
nimbusguard/top_sites.py -- Tranco top-sites allowlist to cut false alarms (Dec 24 2026)

Downloads the Tranco research ranking of popular websites and keeps the top 10,000 to
data/top_sites.txt. The look-alike rule (NG-R005) skips a link whose domain is on this list:
a very popular, long-established site that happens to contain a brand word
(groups.google.com contains "ups", snapple.com contains "apple") is not a fake brand site.

Only NG-R005's brand-word check uses it. Short links (NG-R011), raw IPs (NG-R012),
free hosting (NG-R017), punycode, the threat list (NG-R013) and every text rule still fire.

Secure-by-design choices:
  - Shared platforms where ANYONE can publish (blogspot.com, wordpress.com, herokuapp.com,
    free hosts, link shorteners ...) are never put on the list, so "paypal-login.blogspot.com"
    is still flagged even though blogspot.com is popular.
  - HTTPS to tranco-list.eu only, certificate checks on, timeout and size cap; the ZIP is read
    in memory and only the first 10,000 rows are used; every domain is checked against a
    strict pattern. Written to a temporary file and swapped in.
  - The Tranco list ID is saved in the file header so the paper can cite the exact list used
    (Le Pochat et al., "Tranco: A Research-Oriented Top Sites Ranking", NDSS 2019).

Usage (from the project folder, about once a month):
  python -m nimbusguard.top_sites
"""
import csv
import io
import os
import ssl
import sys
import tempfile
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from nimbusguard.brand_updater import DOMAIN_RE

DATA_DIR = Path(__file__).parent / "data"
OUT_FILE = DATA_DIR / "top_sites.txt"
LIST_URL = "https://tranco-list.eu/top-1m.csv.zip"
ID_URL = "https://tranco-list.eu/top-1m-id"
TOP_N = 10_000
MAX_BYTES = 50_000_000
TIMEOUT_SECONDS = 60
USER_AGENT = "Kintoun-Shomer/1.0 (student research project)"

# platforms where anyone can make a subdomain or page -- never trusted as a whole
SHARED_PLATFORMS = {
    "blogspot.com", "blogger.com", "wordpress.com", "wix.com", "wixsite.com", "weebly.com",
    "squarespace.com", "square.site", "godaddysites.com", "herokuapp.com", "appspot.com",
    "azurewebsites.net", "cloudfront.net", "amazonaws.com", "windows.net", "googleusercontent.com",
    "firebaseapp.com", "web.app", "github.io", "githubusercontent.com", "gitlab.io", "netlify.app",
    "vercel.app", "pages.dev", "workers.dev", "glitch.me", "000webhostapp.com", "ngrok.io",
    "ngrok-free.app", "duckdns.org", "no-ip.com", "sharepoint.com", "myshopify.com", "tumblr.com",
    "medium.com", "notion.site", "canva.site", "forms.gle", "typeform.com", "jotform.com",
    "linktr.ee", "carrd.co", "webflow.io", "ipfs.io", "r2.dev", "surge.sh", "replit.app",
}


def never_trust() -> set:
    skip = set(SHARED_PLATFORMS)
    for line in (DATA_DIR / "free_hosting_domains.txt").read_text(encoding="utf-8").splitlines():
        if line.strip() and not line.startswith("#"):
            skip.add(line.strip().lower())
    from nimbusguard.detector import URL_SHORTENERS
    return skip | {s.lower() for s in URL_SHORTENERS}


def fetch(url: str) -> bytes:
    if not url.startswith("https://tranco-list.eu/"):
        raise ValueError(f"refusing to fetch {url}")
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=TIMEOUT_SECONDS, context=ssl.create_default_context()) as r:
        data = r.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError(f"{url} is larger than {MAX_BYTES} bytes")
    return data


def top_domains(zip_bytes: bytes, skip: set, n: int = TOP_N) -> list:
    """Read 'rank,domain' rows from the ZIP and return the first n safe domains."""
    kept = []
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as z:
        name = z.namelist()[0]
        with z.open(name) as f:
            for row in csv.reader(io.TextIOWrapper(f, encoding="utf-8")):
                if len(row) < 2:
                    continue
                d = row[1].strip().lower()
                if DOMAIN_RE.match(d) and not any(d == s or d.endswith("." + s) for s in skip):
                    kept.append(d)
                if len(kept) >= n:
                    break
    return kept


def main() -> int:
    try:
        list_id = fetch(ID_URL).decode("ascii", errors="replace").strip()[:20]
    except Exception:
        list_id = "unknown"
    try:
        domains = top_domains(fetch(LIST_URL), never_trust())
    except Exception as e:
        print(f"Download failed ({e}); the existing list was left as it is.")
        return 1
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    header = [f"# Tranco top {len(domains)} sites (list ID {list_id}, downloaded {stamp}) -- https://tranco-list.eu/list/{list_id}",
              "# Used only to skip NG-R005's brand-word check. Shared platforms and free hosts are never listed."]
    DATA_DIR.mkdir(exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=DATA_DIR, prefix=".top_sites_", suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write("\n".join(header + domains) + "\n")
    os.replace(tmp, OUT_FILE)
    print(f"Saved {len(domains)} top sites (Tranco list {list_id}) to {OUT_FILE}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
