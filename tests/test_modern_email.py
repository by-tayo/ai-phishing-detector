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
    """Documents the finding: the text model alone raises many false alarms on modern mail.

    If this starts failing, the text model has improved: revisit TEXT_WEIGHT in predict_email.py.
    """
    r = report["text_only"]
    assert r["false_alarms"] / r["legit"] > 0.3
