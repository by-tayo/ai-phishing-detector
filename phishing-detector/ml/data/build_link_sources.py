"""Collect ordinary, legitimate links with paths from two curated link lists on GitHub.

Tranco only gives home pages, so a model trained on it alone can learn that any long link is phishing. These
links are normal deep links: articles, documentation, course pages, and pages on shared hosts such as github.io.

Sources (credited in docs/DATA_SOURCES.md): EbookFoundation/free-programming-books (CC BY 4.0) and
public-apis/public-apis (MIT). Both lean towards technology and education, which is a known bias. The commits
are pinned, so a rebuild gives the same links.

Run from the repo root:  python phishing-detector/ml/data/build_link_sources.py
"""
from __future__ import annotations

import csv
import io
import random
import re
import sys
import tarfile
import urllib.request
from collections import Counter
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(DATA_DIR))
from build_url_sources import SEED, cap_per_site, split_of  # noqa: E402

OUT = DATA_DIR / "link_sources_dataset.csv"
SOURCES = {
    "EbookFoundation/free-programming-books": "00cc906a168d17f2de2e3dd2549081d9df1a4351",
    "public-apis/public-apis": "3a41692979ac7ae6ea283265f237d3e13df79bff",
}
# This repository leaves its README, which holds the list, out of its archives.
LEFT_OUT = {"public-apis/public-apis": "README.md"}
MARKDOWN_LINK = re.compile(r"\]\((https?://[^\s)]+)")


def links_in(markdown: str) -> set[str]:
    return set(MARKDOWN_LINK.findall(markdown))


def read_archive(data: bytes) -> set[str]:
    """Links from every .md file, read in memory. Nothing is unpacked to disk. Dot folders are skipped."""
    links = set()
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        for member in tar:
            parts = member.name.split("/")[1:]
            if member.isfile() and member.name.endswith(".md") and not any(p.startswith(".") for p in parts):
                links |= links_in(tar.extractfile(member).read().decode("utf-8", errors="ignore"))
    return links


def _download(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=180) as response:
        return response.read()


def main() -> None:
    links = set()
    for repo, commit in SOURCES.items():
        links |= read_archive(_download(f"https://codeload.github.com/{repo}/tar.gz/{commit}"))
        if repo in LEFT_OUT:
            raw = _download(f"https://raw.githubusercontent.com/{repo}/{commit}/{LEFT_OUT[repo]}")
            links |= links_in(raw.decode("utf-8", errors="ignore"))
    urls = sorted(links)
    random.Random(SEED).shuffle(urls)
    rows = [(u, 0, "links", split_of(u)) for u in cap_per_site(urls)]
    with OUT.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["url", "label", "source", "split"])
        writer.writerows(rows)
    print(f"Saved {len(rows):,} links to {OUT.name}: {dict(Counter(r[3] for r in rows))}")


if __name__ == "__main__":
    main()
