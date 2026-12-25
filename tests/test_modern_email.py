"""Guards against regressions on modern email (see ml/evaluate_modern_email.py).

The set is small and hand-written, so the thresholds are deliberately loose:
they catch a broken model or weights, not small fluctuations.
"""
import pytest

from ml.evaluate_modern_email import evaluate, load


@pytest.fixture(scope="module")
def report():
    return evaluate(load())


def test_combined_verdict_rarely_flags_modern_legitimate_email(report):
    r = report["combined"]
    assert r["false_alarms"] <= 2, f"{r['false_alarms']}/{r['legit']} legitimate emails flagged"


def test_combined_verdict_catches_most_modern_phishing_with_links(report):
    r = report["combined"]
    assert r["caught"] >= 10, f"only {r['caught']}/{r['phishing']} phishing emails caught"


def test_text_model_alone_is_not_trusted_on_modern_email(report):
    """Documents why the text model has the smallest vote: alone it does worse than the combined verdict.

    Until the 2026-12-25 retraining it flagged 24 of the 38 legitimate emails; now it flags 8 and misses 8 of the
    18 phishing ones. If this starts failing, revisit TEXT_WEIGHT in predict_email.py, on a larger set than this.
    """
    alone, combined = report["text_only"], report["combined"]
    assert alone["false_alarms"] > combined["false_alarms"]
    assert alone["caught"] < combined["caught"]
