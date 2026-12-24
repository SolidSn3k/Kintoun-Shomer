"""
nimbusguard/threat_feed.py -- local list of known phishing / malware hosts for NG-R013
(URL analysis, Dec 24 2026)

Downloads a free public phishing feed and saves only the HOST NAMES to
data/known_bad_domains.txt. The detector reads that file; a scan never goes online.

Source (no API key needed):
  - OpenPhish community feed   https://openphish.com/feed.txt
  (URLhaus was tried too, but on Dec 24 2026 its no-key download answered "410 Gone":
   abuse.ch now gives its exports only with a free account key. It can be added back here.)

Secure-by-design choices:
  - The listed URLs are NEVER visited. They are only read as text and split into parts.
  - HTTPS to one fixed host only, certificate checks on, timeout and size cap.
  - Every host is checked against a strict pattern (no IPs, ports, paths or wildcards).
  - Shared hosts are skipped: a phishing page on docs.google.com or a free host must not
    put all of Google on the bad list. Free-hosting and trusted brand domains are left out
    (NG-R017 and the brand rules cover those).
  - Written to a temporary file and swapped in, with a backup of the previous list.

Usage (from the project folder, about once a day or before a test run):
  python -m nimbusguard.threat_feed
"""
import json
import os
import shutil
import ssl
import sys
import tempfile
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from nimbusguard.brand_updater import DOMAIN_RE

DATA_DIR = Path(__file__).parent / "data"
OUT_FILE = DATA_DIR / "known_bad_domains.txt"
FEEDS = {
    "openphish": "https://openphish.com/feed.txt",
}
ALLOWED_HOSTS = {"openphish.com"}
MAX_BYTES = 10_000_000
TIMEOUT_SECONDS = 30
USER_AGENT = "Kintoun-Shomer/1.0 (student research project)"


def safe_hosts() -> set:
    """Hosts that must never be blocked as a whole: free hosting + approved brand domains."""
    keep = set()
    for line in (DATA_DIR / "free_hosting_domains.txt").read_text(encoding="utf-8").splitlines():
        if line.strip() and not line.startswith("#"):
            keep.add(line.strip().lower())
    brands = json.loads((DATA_DIR / "official_domains.json").read_text(encoding="utf-8"))["brands"]
    for entry in brands.values():
        keep.update(d.lower() for d in entry.get("domains", []))
    return keep


def is_shared(host: str, keep: set) -> bool:
    return any(host == k or host.endswith("." + k) for k in keep)


def fetch_lines(url: str) -> list:
    if urlparse(url).hostname not in ALLOWED_HOSTS or not url.startswith("https://"):
        raise ValueError(f"refusing to fetch {url}")
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=TIMEOUT_SECONDS, context=ssl.create_default_context()) as r:
        data = r.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError(f"{url} is larger than {MAX_BYTES} bytes")
    return data.decode("utf-8", errors="replace").splitlines()


def hosts_from(lines: list, keep: set) -> set:
    found = set()
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        host = (urlparse(line).hostname or "").lower().removeprefix("www.")
        if DOMAIN_RE.match(host) and not is_shared(host, keep):
            found.add(host)
    return found


def save(hosts: set, counts: dict) -> None:
    DATA_DIR.mkdir(exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    header = [f"# Known phishing / malware hosts for NG-R013 -- updated {stamp}",
              "# Sources: " + ", ".join(f"{k} ({v})" for k, v in counts.items()),
              "# Host names only. Never visit these."]
    fd, tmp = tempfile.mkstemp(dir=DATA_DIR, prefix=".known_bad_", suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write("\n".join(header + sorted(hosts)) + "\n")
    if OUT_FILE.exists():
        shutil.copy2(OUT_FILE, OUT_FILE.with_suffix(".txt.bak"))
    os.replace(tmp, OUT_FILE)


def main() -> int:
    keep = safe_hosts()
    all_hosts, counts = set(), {}
    for name, url in FEEDS.items():
        try:
            hosts = hosts_from(fetch_lines(url), keep)
        except Exception as e:                       # one feed down shouldn't stop the other
            print(f"  {name}: skipped ({e})")
            continue
        counts[name] = len(hosts)
        all_hosts |= hosts
        print(f"  {name}: {len(hosts)} hosts")
    if not all_hosts:
        print("No hosts downloaded; the existing list was left as it is.")
        return 1
    save(all_hosts, counts)
    print(f"Saved {len(all_hosts)} hosts to {OUT_FILE}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
