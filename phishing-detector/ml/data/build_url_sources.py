"""Build a second URL dataset from PhishTank (phishing) and Tranco (legitimate).

train.py adds it to final_dataset.csv. It stays a separate file so each source can be tested on its own.
Sources, terms and known weaknesses are in docs/DATA_SOURCES.md.

Run from the repo root:  python phishing-detector/ml/data/build_url_sources.py

PhishTank publishes only the current list, so a rebuild gives different URLs. The SHA-256 and row counts of
each build are saved next to the CSV. The data itself is not committed (*.csv is in .gitignore).
"""
from __future__ import annotations

import csv
import gzip
import hashlib
import io
import json
import random
import sys
import urllib.request
import zipfile
from collections import Counter
from datetime import date
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(DATA_DIR.parent))
from preprocess import SHARED_HOSTING, registered_domain  # noqa: E402

OUT = DATA_DIR / "url_sources_dataset.csv"
MANIFEST = DATA_DIR / "url_sources_manifest.json"
PHISHTANK_URL = "https://data.phishtank.com/data/online-valid.csv.gz"
TRANCO_ID = "P5W4J"
TRANCO_URL = f"https://tranco-list.eu/download/{TRANCO_ID}/1000000"
# PhishTank asks clients to identify themselves; a blank agent is limited more.
USER_AGENT = "phishtank/ai-phishing-detector"
# A few link shorteners and hosts make up a large share of PhishTank. The cap stops them dominating.
MAX_PER_SITE = 20
SEED = 42


def split_of(url: str) -> str:
    """'test' for about one website in five. The same website always lands on the same side."""
    digest = hashlib.sha256(registered_domain(url).encode()).digest()
    return "test" if digest[0] % 5 == 0 else "train"


def cap_per_site(urls: list[str], limit: int = MAX_PER_SITE) -> list[str]:
    kept, seen = [], Counter()
    for url in urls:
        site = registered_domain(url)
        if seen[site] < limit:
            seen[site] += 1
            kept.append(url)
    return kept


def read_phishtank(data: bytes) -> list[str]:
    rows = csv.DictReader(io.StringIO(gzip.decompress(data).decode("utf-8")))
    return sorted({r["url"].strip() for r in rows if r["verified"] == "yes" and r["url"].strip()})


def read_tranco(data: bytes) -> list[str]:
    if data[:2] == b"PK":
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            data = zf.read(zf.namelist()[0])
    return [row[1].strip().lower() for row in csv.reader(io.StringIO(data.decode("utf-8"))) if len(row) > 1]


def _download(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=180) as response:
        return response.read()


def main() -> None:
    raw_phish, raw_tranco = _download(PHISHTANK_URL), _download(TRANCO_URL)
    rng = random.Random(SEED)

    phishing = read_phishtank(raw_phish)
    rng.shuffle(phishing)
    phishing = cap_per_site(phishing)

    bad_sites = {registered_domain(u) for u in phishing}
    # One site per name, and never a site that is also reported for phishing or that hosts strangers' pages.
    sites = sorted({registered_domain(n) for n in read_tranco(raw_tranco)} - bad_sites - SHARED_HOSTING - {""})
    legitimate = [f"https://{s}/" for s in rng.sample(sites, min(len(phishing), len(sites)))]

    rows = [(u, 1, "phishtank", split_of(u)) for u in phishing] + \
           [(u, 0, "tranco", split_of(u)) for u in legitimate]
    with OUT.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["url", "label", "source", "split"])
        writer.writerows(rows)

    counts = Counter((r[2], r[3]) for r in rows)
    MANIFEST.write_text(json.dumps({
        "built": date.today().isoformat(),
        "phishtank_sha256": hashlib.sha256(raw_phish).hexdigest(),
        "tranco_list": TRANCO_ID,
        "tranco_sha256": hashlib.sha256(raw_tranco).hexdigest(),
        "max_per_site": MAX_PER_SITE,
        "rows": {f"{source}_{split}": n for (source, split), n in sorted(counts.items())},
    }, indent=2) + "\n")
    print(f"Saved {len(rows):,} URLs to {OUT.name}: {dict(counts)}")


if __name__ == "__main__":
    main()
