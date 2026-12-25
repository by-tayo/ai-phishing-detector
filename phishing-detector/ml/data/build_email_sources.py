"""Build an email dataset whose phishing half is actual phishing and scam mail.

Source: Champa, Rabbi and Zibran, "Phishing Email Curated Datasets", Zenodo, 10.5281/zenodo.8339691 (CC BY 4.0).
In most of its files label 1 means *spam*, not phishing, so only two files are used for the phishing class
(Nazario, Nigerian_Fraud) and the spam rows are dropped. Details are in docs/DATA_SOURCES.md.

Run from the repo root:  python phishing-detector/ml/data/build_email_sources.py
"""
from __future__ import annotations

import csv
import hashlib
import io
import re
import sys
import urllib.request
from collections import Counter
from pathlib import Path

OUT = Path(__file__).resolve().parent / "email_sources_dataset.csv"
RECORD = "https://zenodo.org/records/8339691/files/{}.csv?download=1"

# file: (label to keep, label in our dataset, MD5 published by Zenodo)
FILES = {
    "Nazario": (1, 1, "4022d055bb7cf8602f30f768f652e91e"),
    "Nigerian_Fraud": (1, 1, "65fd47ae7cb4ae762e4be42b11905d63"),
    "CEAS_08": (0, 0, "1f0d59191eec892a709995d48cd8decb"),
    "Enron": (0, 0, "10489e0fdcc8af6fe62135c689367d40"),
    "Ling": (0, 0, "eac6399dc0c7ae455aebb64423dadc8b"),
    "SpamAssasin": (0, 0, "d921e0b2333bfaa058bd38193e6b3fbd"),
}


def fingerprint(text: str) -> str:
    """The first 200 letters. Copies of one campaign that differ only in names further down, numbers or spacing match."""
    return re.sub(r"[^a-z]", "", text.lower())[:200]


def split_of(text: str) -> str:
    digest = hashlib.sha256(fingerprint(text).encode()).digest()
    return "test" if digest[0] % 5 == 0 else "train"


def select(rows, keep: int, label: int, source: str, seen: set[str]) -> list[tuple]:
    kept = []
    for row in rows:
        text = (row["body"] or "").strip()
        key = fingerprint(text)
        if row["label"].strip() != str(keep) or len(key) < 20 or key in seen:
            continue
        seen.add(key)
        kept.append((text, label, source, split_of(text)))
    return kept


def _download(name: str, md5: str) -> str:
    with urllib.request.urlopen(RECORD.format(name), timeout=300) as response:
        data = response.read()
    if hashlib.md5(data).hexdigest() != md5:
        sys.exit(f"{name}.csv does not match the checksum published by Zenodo; refusing to use it.")
    return data.decode("utf-8", errors="replace")


def main() -> None:
    csv.field_size_limit(10**9)
    rows, seen = [], set()
    for name, (keep, label, md5) in FILES.items():
        text = _download(name, md5)
        rows += select(csv.DictReader(io.StringIO(text, newline="")), keep, label, name, seen)
    with OUT.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["text", "label", "source", "split"])
        writer.writerows(rows)
    print(f"Saved {len(rows):,} emails to {OUT.name}")
    for (source, split), n in sorted(Counter((r[2], r[3]) for r in rows).items()):
        print(f"  {source:<15} {split:<5} {n:,}")


if __name__ == "__main__":
    main()
