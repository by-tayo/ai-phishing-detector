"""What would it cost to require a second signal before the extension says "Likely phishing"?

Background: a newsletter's unsubscribe link (a long tracking query with a random token) can get a URL
model score of 85 or more, and the popup then says "Likely phishing" with no reason. One option is to
keep the URL model's flag but call it "Suspicious" (score capped at 69) unless something specific backs
it up: a reason from the URL checks (`preprocess.explain`) or a page signal.

This script measures only the URL half of that, on the same held-out split `train.py` uses (2,120 URLs
from websites never seen in training). It refits the chosen model on the training split first, because
the saved model was fit on all the data and would have seen the test URLs. It counts, among URLs the
model scores at "dangerous" level (70 or more, not a known site), how many have no URL reason and so
would be shown as "suspicious" instead, split by true label. Nobody is un-flagged: both levels warn.

Run from the repo root, after `ml/data/build_dataset.py` has written final_dataset.csv:

    python phishing-detector/ml/evaluate_corroboration.py
"""
from __future__ import annotations

import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.model_selection import GroupShuffleSplit

ML_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(ML_DIR))

import train  # noqa: E402
from preprocess import explain, known_domain, registered_domain  # noqa: E402

DANGEROUS = 70  # same as extension/src/scoring.js THRESHOLDS.dangerous
SUSPICIOUS = 35


def main() -> None:
    if not train.DATA.exists():
        sys.exit(f"Missing {train.DATA}. Run ml/data/build_dataset.py first.")
    df = pd.read_csv(train.DATA).dropna(subset=["url", "label"])
    df["group"] = df["url"].map(registered_domain)
    X, y, groups = df["url"].to_numpy(), df["label"].astype(int).to_numpy(), df["group"].to_numpy()
    train_idx, test_idx = next(GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=train.SEED).split(X, y, groups))

    pipe = train.build_pipeline(train.CANDIDATES["logistic_regression"]())
    pipe.fit(X[train_idx], y[train_idx])
    urls, truth = X[test_idx], y[test_idx]
    proba = pipe.predict_proba(urls)[:, list(pipe.classes_).index(1)]
    score = np.round(proba * 100).astype(int)
    known = np.array([known_domain(u) for u in urls])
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
