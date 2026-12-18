from __future__ import annotations

import csv
import io
import os
import sys
import urllib.request
import zipfile
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from preprocess import SHARED_HOSTING, SHARED_HOSTS, registered_domain

DATA_DIR = Path(__file__).resolve().parent
LISTS = [
    ("https://tranco-list.eu/top-1m.csv.zip", "https://tranco-list.eu/top-1m-id",
     10_000, DATA_DIR / "top_domains.txt", False),
    ("https://tranco-list.eu/top-1m-incl-subdomains.csv.zip",
     "https://tranco-list.eu/top-1m-id?subdomains=true",
     100_000, DATA_DIR / "top_hosts.txt", True),
]

# The default downloads the newest Tranco list. To rebuild from a specific list
# (for reproducible results), set TRANCO_HOSTS_ID / TRANCO_DOMAINS_ID to a list ID.
ID_ENV = {"top_hosts.txt": "TRANCO_HOSTS_ID", "top_domains.txt": "TRANCO_DOMAINS_ID"}


def _download(url: str, timeout: int = 180) -> bytes:
    with urllib.request.urlopen(url, timeout=timeout) as resp:
        return resp.read()


def _read_rows(data: bytes):
    """Rows of (rank, name) from a Tranco download, which is a zip or a plain CSV."""
    if data[:2] == b"PK":
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            yield from csv.reader(io.TextIOWrapper(zf.open(zf.namelist()[0]), encoding="utf-8"))
    else:
        yield from csv.reader(io.StringIO(data.decode("utf-8")))


def build(zip_url: str, id_url: str, top_n: int, out: Path, keep_hosts: bool) -> None:
    pinned_id = os.environ.get(ID_ENV[out.name])
    if pinned_id:
        data, list_id = _download(f"https://tranco-list.eu/download/{pinned_id}/1000000"), pinned_id
    else:
        data = _download(zip_url)
        try:
            list_id = _download(id_url, 30).decode().strip()
        except OSError:
            list_id = "unknown"

    kept, seen, skipped = [], set(), 0
    for _rank, name in _read_rows(data):
        if len(kept) >= top_n:
            break
        name = name.strip().lower()
        if name.startswith("www."):
            name = name[4:]
        reg = registered_domain(name)
        shared = any(name == h or name.endswith("." + h) for h in SHARED_HOSTS)
        if not reg or reg in SHARED_HOSTING or shared:
            skipped += 1
            continue
        entry = name if keep_hosts else reg
        if entry not in seen:
            seen.add(entry)
            kept.append(entry)

    kind = "host names" if keep_hosts else "domains"
    header = [
        f"# Top {len(kept):,} {kind} from the Tranco list, ID {list_id}",
        f"# https://tranco-list.eu/list/{list_id}  (downloaded {date.today().isoformat()})",
        f"# {skipped} free-hosting/file-sharing entries removed (see preprocess.SHARED_HOSTING)",
    ]
    out.write_text("\n".join(header + kept) + "\n")
    print(f"Saved {len(kept):,} {kind} to {out} (Tranco list {list_id}, {skipped} removed)")


def main() -> None:
    only = sys.argv[1] if len(sys.argv) > 1 else None  # "hosts" or "domains" rebuilds just that list
    for args in LISTS:
        if only is None or only in args[3].name:
            build(*args)


if __name__ == "__main__":
    main()
