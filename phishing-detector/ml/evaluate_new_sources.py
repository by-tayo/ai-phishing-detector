"""Score the current models on the new test data: missed phishing and false alarms, with sample sizes.

Needs data/url_sources_dataset.csv and data/email_sources_dataset.csv (see data/build_url_sources.py and
data/build_email_sources.py). The rewritten emails are committed, so that part always runs.

Run from the repo root:  python phishing-detector/ml/evaluate_new_sources.py
"""
from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

ML_DIR = Path(__file__).resolve().parent
if str(ML_DIR) not in sys.path:
    sys.path.insert(0, str(ML_DIR))

try:  # reuse the modules the API already loaded, when run from the test suite
    from ml import evaluate_modern_email as modern
    from ml import preprocess as pp
except ImportError:
    import evaluate_modern_email as modern  # noqa: E402
    import preprocess as pp  # noqa: E402

DATA = ML_DIR / "data"
REWRITTEN = DATA / "rewritten_email_eval.jsonl"


def load_rewritten() -> list[dict]:
    return [json.loads(line) for line in REWRITTEN.read_text(encoding="utf-8").splitlines() if line.strip()]


def _test_rows(path: Path) -> list[dict]:
    csv.field_size_limit(10**9)
    with path.open(newline="", encoding="utf-8") as f:
        return [r for r in csv.DictReader(f) if r["split"] == "test"]


def _by_source(rows: list[dict], flags: list[bool]) -> None:
    for source in sorted({(r["label"], r["source"]) for r in rows}):
        hit = [f for r, f in zip(rows, flags) if (r["label"], r["source"]) == source]
        flagged = sum(hit)
        if source[0] == "1":
            print(f"  {source[1]:<15} missed {len(hit) - flagged:,} of {len(hit):,} ({1 - flagged / len(hit):.1%})")
        else:
            print(f"  {source[1]:<15} false alarms {flagged:,} of {len(hit):,} ({flagged / len(hit):.1%})")


def urls() -> None:
    rows = _test_rows(DATA / "url_sources_dataset.csv")
    model = pp.load_url_model()
    p = model.predict_proba([r["url"] for r in rows])[:, list(model.classes_).index(1)]
    print("URL model with the known-site check, new sources (test split):")
    _by_source(rows, [bool(x >= 0.5) and not pp.known_domain(r["url"]) for r, x in zip(rows, p)])


def emails() -> None:
    rows = _test_rows(DATA / "email_sources_dataset.csv")
    pe = modern.pe
    model, vectorizer = pe._email_model, pe._email_vectorizer
    p = model.predict_proba(vectorizer.transform([r["text"] for r in rows]))[:, list(model.classes_).index(1)]
    print("\nEmail text model alone, new sources (test split):")
    _by_source(rows, [bool(x >= 0.5) for x in p])


def handwritten() -> None:
    for name, rows in (("Hand-written modern emails", modern.load()), ("The same emails, rewritten", load_rewritten())):
        report = modern.evaluate(rows)
        print(f"\n{name}:")
        for part in ("text_only", "combined"):
            r = report[part]
            print(f"  {part:<10} missed {r['phishing'] - r['caught']} of {r['phishing']}, "
                  f"false alarms {r['false_alarms']} of {r['legit']}")


def main() -> None:
    for step, path in ((urls, "url_sources_dataset.csv"), (emails, "email_sources_dataset.csv")):
        if (DATA / path).exists():
            step()
        else:
            print(f"Skipped: data/{path} has not been built.")
    handwritten()


if __name__ == "__main__":
    main()
