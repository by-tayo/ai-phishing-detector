"""How easily can the URL detector be talked out of a verdict it already got right?

Takes real phishing URLs the detector currently catches, applies one common evasion
trick at a time (and one combination), and reports how many are still caught. A low
"still caught" number is a hole to fix; a number near 100% is a control that holds.

Defensive use only: the tricks are generic URL edits applied to a list of URLs that
are already public in a threat feed, and the output is aggregate numbers, not URLs.

Run from the repo root:
    python phishing-detector/ml/evasion_eval.py                       # current OpenPhish feed
    python phishing-detector/ml/evasion_eval.py --seeds-file urls.txt # your own list, one URL per line
    python phishing-detector/ml/evasion_eval.py --markdown docs/EVASION_RESULTS.md

What it does NOT measure: whether the page content gives it away (the extension's page
checks), whether a real attacker would adapt after seeing the result, or false alarms on
legitimate URLs. It measures the URL model plus the known-site check only.
"""
from __future__ import annotations

import argparse
import random
import re
import string
import sys
from datetime import date
from pathlib import Path
from urllib.parse import quote, urlsplit, urlunsplit

ML_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(ML_DIR))

import preprocess as pp  # noqa: E402

THRESHOLD = 0.5  # the same cut-off the API uses
BENIGN_WORDS = ["images", "assets", "gallery", "news", "blog", "about", "docs", "static", "media", "archive"]
HOMOGLYPHS = {"a": "\u0430", "e": "\u0435", "o": "\u043e", "c": "\u0441", "p": "\u0440"}  # Cyrillic look-alikes


def _parts(url: str):
    try:
        parts = urlsplit(url)
        parts.port  # raises ValueError on a bad port
    except ValueError:
        return None
    return parts if parts.hostname else None


def _with_host(parts, host: str) -> str:
    auth = ""
    if parts.username is not None:
        auth = parts.username + (":" + parts.password if parts.password else "") + "@"
    port = f":{parts.port}" if parts.port else ""
    return urlunsplit(parts._replace(netloc=f"{auth}{host}{port}"))


def https_scheme(url: str, rng: random.Random) -> str:
    parts = _parts(url)
    return urlunsplit(parts._replace(scheme="https")) if parts else url


def www_prefix(url: str, rng: random.Random) -> str:
    parts = _parts(url)
    if not parts or parts.hostname.startswith("www."):
        return url
    return _with_host(parts, "www." + parts.hostname)


def uppercase_host(url: str, rng: random.Random) -> str:
    parts = _parts(url)
    return _with_host(parts, parts.hostname.upper()) if parts else url


def trailing_dot(url: str, rng: random.Random) -> str:
    parts = _parts(url)
    return _with_host(parts, parts.hostname + ".") if parts else url


def trusted_userinfo(url: str, rng: random.Random) -> str:
    """https://www.google.com@real-host/... : the part before '@' is only a username."""
    parts = _parts(url)
    if not parts or "@" in parts.netloc:
        return url
    return urlunsplit(parts._replace(netloc="www.google.com@" + parts.netloc))


def open_redirect_wrap(url: str, rng: random.Random) -> str:
    """Route the link through a well-known site's redirector, so the visible host is trusted."""
    return "https://www.google.com/url?q=" + quote(url, safe="")


def shared_host_move(url: str, rng: random.Random) -> str:
    """Same page path, hosted as a throwaway site on a free hosting service."""
    parts = _parts(url)
    if not parts:
        return url
    label = "".join(rng.choice(string.ascii_lowercase) for _ in range(9))
    return urlunsplit(parts._replace(scheme="https", netloc=f"{label}.github.io"))


def benign_path_padding(url: str, rng: random.Random) -> str:
    parts = _parts(url)
    if not parts:
        return url
    padding = "/".join(rng.choice(BENIGN_WORDS) for _ in range(30))
    return urlunsplit(parts._replace(path=parts.path.rstrip("/") + "/" + padding))


def lure_word_removal(url: str, rng: random.Random) -> str:
    """An attacker who knows 'login' and 'verify' look bad simply avoids them."""
    pattern = re.compile("|".join(re.escape(w) for w in sorted(pp.LURE_WORDS, key=len, reverse=True)), re.IGNORECASE)
    return pattern.sub("page", url)


def idn_homoglyph(url: str, rng: random.Random) -> str:
    parts = _parts(url)
    if not parts:
        return url
    labels = parts.hostname.split(".")
    if len(labels) < 2:
        return url
    swapped = ["".join(HOMOGLYPHS.get(c, c) for c in label) for label in labels[:-1]] + [labels[-1]]
    if swapped == labels:
        return url
    try:
        return _with_host(parts, ".".join(swapped).encode("idna").decode("ascii"))
    except UnicodeError:
        return url


def tld_swap(url: str, rng: random.Random) -> str:
    parts = _parts(url)
    if not parts or "." not in parts.hostname:
        return url
    labels = parts.hostname.split(".")
    if labels[-1] == "com":
        return url
    return _with_host(parts, ".".join(labels[:-1] + ["com"]))


def query_noise(url: str, rng: random.Random) -> str:
    parts = _parts(url)
    if not parts:
        return url
    noise = "utm_source=newsletter&utm_medium=email&utm_campaign=winter"
    return urlunsplit(parts._replace(query=(parts.query + "&" if parts.query else "") + noise))


def combined(url: str, rng: random.Random) -> str:
    """An adaptive attacker: no lure words, benign padding, tracking-style query."""
    return query_noise(benign_path_padding(lure_word_removal(url, rng), rng), rng)


# (name, function, plain-language description, kind). "control" tricks should change nothing.
TRANSFORMS = [
    ("https_scheme", https_scheme, "Switch to https (should not matter)", "control"),
    ("uppercase_host", uppercase_host, "Write the host in capital letters (should not matter)", "control"),
    ("www_prefix", www_prefix, "Add www. in front of the host name", "trick"),
    ("trailing_dot", trailing_dot, "Add a trailing dot to the host name", "trick"),
    ("trusted_userinfo", trusted_userinfo, "Put a trusted name before an @ sign in the address", "trick"),
    ("open_redirect_wrap", open_redirect_wrap, "Wrap the link in a well-known site's redirect", "trick"),
    ("shared_host_move", shared_host_move, "Host the page on a free shared hosting domain", "trick"),
    ("benign_path_padding", benign_path_padding, "Add 30 harmless-looking words to the path", "trick"),
    ("lure_word_removal", lure_word_removal, "Remove words like login and verify", "trick"),
    ("idn_homoglyph", idn_homoglyph, "Use look-alike letters from another alphabet in the name", "trick"),
    ("tld_swap", tld_swap, "Change the ending to .com", "trick"),
    ("query_noise", query_noise, "Add tracking-style parameters", "trick"),
    ("combined", combined, "Remove lure words, pad the path, add parameters", "trick"),
]


def caught(model, url: str) -> bool:
    return pp.score_url(model, url)[0] >= THRESHOLD


def run(model, seeds: list[str], transforms=TRANSFORMS, rng_seed: int = 7) -> dict:
    """Among seeds the detector catches, how many are still caught after each trick?"""
    baseline = [u for u in seeds if caught(model, u)]
    results = []
    for name, fn, description, kind in transforms:
        rng = random.Random(f"{rng_seed}:{name}")
        applied = retained = 0
        for url in baseline:
            changed = fn(url, rng)
            if changed == url:
                continue  # the trick did not apply to this URL, so it says nothing
            applied += 1
            retained += caught(model, changed)
        results.append({
            "name": name, "description": description, "kind": kind,
            "applied": applied, "retained": retained,
            "retention": retained / applied if applied else None,
        })
    return {"seeds": len(seeds), "baseline_caught": len(baseline), "results": results}


def format_table(report: dict) -> str:
    rows = ["| Trick | What it does | Applied to | Still caught |", "|---|---|---|---|"]
    for r in sorted(report["results"], key=lambda r: (r["retention"] is None, r["retention"] or 0)):
        pct = "n/a" if r["retention"] is None else f"{r['retention']:.1%} ({r['retained']}/{r['applied']})"
        rows.append(f"| `{r['name']}` | {r['description']} | {r['applied']} | {pct} |")
    return "\n".join(rows)


def format_markdown(report: dict, source: str) -> str:
    base = report["baseline_caught"] / report["seeds"] if report["seeds"] else 0
    return (
        f"# Evasion test results\n\n"
        f"Generated by `phishing-detector/ml/evasion_eval.py` on {date.today().isoformat()}. "
        f"Seeds: {report['seeds']} phishing URLs from {source}. The detector catches "
        f"{report['baseline_caught']} of them ({base:.1%}). Each trick below is applied to those "
        f"{report['baseline_caught']} URLs, and the table shows how many are still caught.\n\n"
        f"{format_table(report)}\n\n"
        f"Lowest first. \"Applied to\" counts only URLs the trick actually changed.\n\n"
        f"**How to read this.** This measures the URL model and the known-site check only. It does not "
        f"include the extension's page checks, it does not measure false alarms, and the tricks are my "
        f"approximations of what an attacker might do. A real attacker would adapt after seeing a result. "
        f"The \"control\" rows should stay near 100%; if they do not, something is wrong with the test.\n"
    )


def load_seeds(path: str | None) -> tuple[list[str], str]:
    if path:
        lines = [ln.strip() for ln in Path(path).read_text().splitlines()]
        return sorted({ln for ln in lines if ln.startswith(("http://", "https://"))}), f"a file you supplied ({Path(path).name})"
    from phishtank_api import _get_feed

    return sorted(_get_feed()), "the current OpenPhish public feed"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--seeds-file", help="text file with one phishing URL per line (default: the OpenPhish feed)")
    parser.add_argument("--markdown", help="also write the results to this markdown file")
    parser.add_argument("--source-label", help="how to describe the seed list in the markdown output")
    args = parser.parse_args()

    seeds, source = load_seeds(args.seeds_file)
    source = args.source_label or source
    if not seeds:
        sys.exit("No seed URLs.")
    report = run(pp.load_url_model(), seeds)
    print(f"{report['seeds']} seed URLs from {source}; detector catches {report['baseline_caught']}.\n")
    print(format_table(report))
    if args.markdown:
        Path(args.markdown).write_text(format_markdown(report, source), encoding="utf-8")
        print(f"\nwrote {args.markdown}")


if __name__ == "__main__":
    main()
