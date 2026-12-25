"""Check the email model on modern legitimate and phishing email.

The email model was trained mostly on old spam and old legitimate mail (see
docs/DATA_SOURCES.md), so it may have learned the era or spam, not phishing. This runs it
on a small hand-written set of present-day emails (receipts, newsletters,
2FA codes, bank alerts that legitimately say "verify", and current phishing
styles). It is a smoke test for era bias, not a benchmark: the set is small and
written for this project with help from Claude, an AI model.

Run from the repo root:  python phishing-detector/ml/evaluate_modern_email.py
"""
from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

ML_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(ML_DIR))

try:  # reuse the module the API already loaded, when run from the test suite
    from ml import predict_email as pe
    from ml.email_heuristics import analyze_email
except ImportError:
    import predict_email as pe  # noqa: E402
    from email_heuristics import analyze_email  # noqa: E402

DATA = ML_DIR / "data" / "modern_email_eval.jsonl"


def load() -> list[dict]:
    return [json.loads(line) for line in DATA.read_text(encoding="utf-8").splitlines() if line.strip()]


def evaluate(rows: list[dict]) -> dict:
    results = []
    for row in rows:
        body = analyze_email(row["text"])["body"] or row["text"]
        text_score = pe._phishing_probability(pe._email_model, pe._email_vectorizer, body)
        combined = pe.predict_email(row["text"])
        results.append({**row, "text_score": text_score, "combined": combined["confidence"],
                        "text_flag": text_score >= 0.5, "combined_flag": combined["is_phishing"]})

    def rates(flag: str) -> dict:
        legit = [r for r in results if r["label"] == 0]
        phish = [r for r in results if r["label"] == 1]
        return {"false_alarms": sum(r[flag] for r in legit), "legit": len(legit),
                "caught": sum(r[flag] for r in phish), "phishing": len(phish)}

    return {"results": results, "text_only": rates("text_flag"), "combined": rates("combined_flag")}


def main() -> None:
    report = evaluate(load())
    for name in ("text_only", "combined"):
        r = report[name]
        print(f"{name:<10} false alarms {r['false_alarms']}/{r['legit']} legitimate "
              f"({r['false_alarms'] / r['legit']:.0%})   caught {r['caught']}/{r['phishing']} phishing "
              f"({r['caught'] / r['phishing']:.0%})")
    wrong = Counter(r["kind"] for r in report["results"] if r["label"] == 0 and r["combined_flag"])
    if wrong:
        print("\nLegitimate email flagged by the combined verdict, by kind:", dict(wrong))
    print("\nLegitimate email the text model flagged (score):")
    for r in sorted(report["results"], key=lambda r: -r["text_score"]):
        if r["label"] == 0 and r["text_flag"]:
            print(f"  {r['text_score']:.2f}  [{r['kind']}] {r['text'].splitlines()[1][:70]}")
    print("\nPhishing the text model missed (score):")
    for r in report["results"]:
        if r["label"] == 1 and not r["text_flag"]:
            print(f"  {r['text_score']:.2f}  [{r['kind']}] {r['text'].splitlines()[1][:70]}")


if __name__ == "__main__":
    main()
