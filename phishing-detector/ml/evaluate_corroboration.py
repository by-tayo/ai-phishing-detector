"""What would it cost to require a second signal before the extension says "Likely phishing"?

Background: a newsletter's unsubscribe link (a long tracking query with a random token) can get a URL
model score of 85 or more, and the popup then says "Likely phishing" with no reason. One option is to
keep the URL model's flag but call it "Suspicious" (score capped at 69) unless something specific backs
it up: a reason from the URL checks (`preprocess.explain`) or a page signal.

This script measures only the URL half of that, on the same held-out split `train.py` uses (URLs
from websites the saved model never saw in training). It counts, among URLs the
model scores at "dangerous" level (70 or more, not a known site), how many have no URL reason and so
would be shown as "suspicious" instead, split by true label. Nobody is un-flagged: both levels warn.

Run from the repo root, after building the three data files `train.py` needs:

    python phishing-detector/ml/evaluate_corroboration.py
"""
from __future__ import annotations

import sys
from pathlib import Path

import numpy as np

ML_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(ML_DIR))

import train  # noqa: E402
from preprocess import explain, load_url_model  # noqa: E402

DANGEROUS = 70  # same as extension/src/scoring.js THRESHOLDS.dangerous
SUSPICIOUS = 35


def main() -> None:
    df = train.load_data()
    test = df[df["split"] == "test"]
    pipe = load_url_model()
    urls, truth, known = test["url"].to_numpy(), test["label"].to_numpy(), test["known"].to_numpy()
    proba = pipe.predict_proba(urls)[:, list(pipe.classes_).index(1)]
    score = np.round(proba * 100).astype(int)
    has_reason = np.array([bool(explain(u)) for u in urls])
    print(f"{len(urls):,} held-out URLs ({int(truth.sum())} phishing, {int((truth == 0).sum())} legitimate)\n")

    for name, cutoff in (("flagged at 'suspicious' or worse (score >= 35)", SUSPICIOUS), ("flagged 'dangerous' (score >= 70)", DANGEROUS)):
        hit = (score >= cutoff) & ~known
        print(f"{name}: phishing {int((hit & (truth == 1)).sum())}, legitimate {int((hit & (truth == 0)).sum())}")

    danger = (score >= DANGEROUS) & ~known
    for label, text in ((1, "phishing"), (0, "legitimate")):
        group = danger & (truth == label)
        total = int(group.sum())
        alone = int((group & ~has_reason).sum())
        share = f" ({alone / total:.0%})" if total else ""
        print(f"\n{text} URLs shown 'dangerous': {total}")
        print(f"  of those, with no URL reason (would become 'suspicious'): {alone}{share}")
        print(f"  with at least one URL reason (stay 'dangerous'): {total - alone}")
    print("\nPage signals are not part of this test: a real page with a password form or a cross-site post would")
    print("also keep 'dangerous'. So these counts are the most the rule could demote.")


if __name__ == "__main__":
    main()
