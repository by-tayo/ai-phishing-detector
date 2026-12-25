"""How much of today's phishing does the URL model catch?

This scores the current OpenPhish feed, which is never used for training. The
PhishTank part of the training data can hold other pages of the same websites, so
the result is a little kinder than a test on websites the model never saw. It measures recall only: the feed has
no legitimate URLs, and it reflects what OpenPhish happens to detect.

Run from the repo root:  python phishing-detector/ml/evaluate_live_feed.py
"""
from __future__ import annotations

import sys
from collections import Counter
from pathlib import Path

ML_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(ML_DIR))

import preprocess as pp  # noqa: E402
from phishtank_api import _get_feed  # noqa: E402


def main() -> None:
    urls = sorted(_get_feed())
    if not urls:
        sys.exit("The OpenPhish feed is empty.")
    model = pp.load_url_model()
    probabilities = model.predict_proba(urls)[:, list(model.classes_).index(1)]

    missed, trusted = [], 0
    for url, p in zip(urls, probabilities):
        if pp.known_domain(url):
            trusted += 1
            missed.append(url)
        elif p < 0.5:
            missed.append(url)

    caught = len(urls) - len(missed)
    print(f"{len(urls)} URLs in the current OpenPhish feed")
    print(f"caught {caught} ({caught / len(urls):.1%}), missed {len(missed)} ({len(missed) / len(urls):.1%}); "
          f"{trusted} of the misses were trusted by the known-site list")
    domains = Counter(pp.registered_domain(u) for u in missed)
    print("most-missed domains:", dict(domains.most_common(8)))
    print("examples of misses:")
    for url in missed[:10]:
        print("  ", url[:110])


if __name__ == "__main__":
    main()
