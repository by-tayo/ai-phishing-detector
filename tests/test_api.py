import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = ROOT / "phishing-detector" / "backend"
sys.path.insert(0, str(BACKEND_DIR))

import pytest
from fastapi.testclient import TestClient
from main import app

client = TestClient(app)


def test_root_endpoint():
    response = client.get("/")
    assert response.status_code == 200
    assert response.json()["status"] == "Phishing Detector API is running"


def test_predict_url_endpoint_returns_result():
    response = client.post(
        "/predict",
        json={"text": "https://www.paypal.com/signin"},
    )
    assert response.status_code == 200
    payload = response.json()
    assert "input" in payload
    assert "is_phishing" in payload
    assert "confidence" in payload
    assert "reasons" in payload


def test_predict_rejects_too_long_url():
    response = client.post(
        "/predict",
        json={"text": "https://example.com/" + ("a" * 3000)},
    )
    assert response.status_code == 422


def test_email_predict_rejects_too_large_payload():
    long_text = "a" * 60000
    response = client.post(
        "/predict/email",
        json={"raw_email": long_text},
    )
    assert response.status_code == 422


def test_rate_limit_returns_429_with_retry_after():
    import main

    for _ in range(main.MAX_REQUESTS_PER_WINDOW):
        assert client.get("/").status_code == 200

    blocked = client.get("/")
    assert blocked.status_code == 429
    assert int(blocked.headers["retry-after"]) >= 1


def test_cors_rejects_unlisted_origin():
    response = client.get("/", headers={"Origin": "https://evil.example"})

    assert "access-control-allow-origin" not in response.headers


def test_cors_allows_configured_origin():
    response = client.get("/", headers={"Origin": "http://localhost:8050"})

    assert response.headers["access-control-allow-origin"] == "http://localhost:8050"


# Hard cases from ml/train.py (docs.python.org is a documented known miss).
SAFE_URLS = [
    "https://github.com/by-tayo/ai-phishing-detector",
    "https://www.amazon.com/gp/your-account/order-history",
    "https://www.paypal.com/signin",
    "https://accounts.google.com",
    "https://www.utsa.edu/",
]
PHISHING_URLS = [
    "https://www.paypa1-secure-login.com",
    "https://www.chase-verify-account.com",
    "http://apple.com.aieuv.cn/mim/verify/index.html",
    "http://192.168.1.1/login",
    "https://secure-update-billing.xyz/netflix/login.php",
]


@pytest.mark.parametrize("url", SAFE_URLS)
def test_known_safe_urls_are_not_flagged(url):
    payload = client.post("/predict", json={"text": url}).json()

    assert payload["is_phishing"] is False


@pytest.mark.parametrize("url", PHISHING_URLS)
def test_known_phishing_patterns_are_flagged_with_reasons(url):
    payload = client.post("/predict", json={"text": url}).json()

    assert payload["is_phishing"] is True
    assert payload["reasons"]


def test_known_site_check_does_not_trust_lookalike_subdomain():
    payload = client.post("/predict", json={"text": "http://paypal.com.evil-host.cn/signin"}).json()

    assert payload["is_phishing"] is True


def test_email_endpoint_flags_obvious_phishing():
    raw = (
        "From: PayPal Support <security@paypa1-verify.com>\n"
        "Reply-To: help@another-domain.net\n"
        "Subject: Urgent: Verify your account\n\n"
        "Dear Customer, your account has been suspended due to unusual activity. "
        "Please verify your account immediately: http://192.168.1.1/login"
    )
    payload = client.post("/predict/email", json={"raw_email": raw}).json()

    assert payload["is_phishing"] is True
    assert payload["links"][0]["url"] == "http://192.168.1.1/login"


def test_transformer_endpoint_reports_503_when_unavailable(monkeypatch):
    import main

    def unavailable(text):
        raise ImportError("No module named 'torch'")

    monkeypatch.setattr(main, "predict_phishing_transformer", unavailable)
    response = client.post("/predict/transformer", json={"text": "https://example.com"})

    assert response.status_code == 503


def test_popular_subdomain_hosts_are_trusted_by_exact_host_only():
    from ml.preprocess import known_domain

    assert known_domain("https://docs.python.org/3/library/email.html")
    # Trust is for the listed host, not every subdomain of its domain.
    assert not known_domain("https://totally-made-up-host-1234.python.org/login")
    assert not known_domain("https://docs.python.org.evil-host.cn/login")


def test_check_live_with_a_malformed_url_is_not_a_server_error(monkeypatch):
    from ml import phishtank_api

    monkeypatch.setitem(phishtank_api._cache, "urls", set())
    monkeypatch.setitem(phishtank_api._cache, "fetched_at", phishtank_api.time.time())
    response = client.post("/check-live", json={"text": "http://[abc"})
    assert response.status_code == 200
    assert response.json()["in_database"] is False
