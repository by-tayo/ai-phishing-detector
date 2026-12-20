import sys

import pytest
import requests

import conftest  # noqa: F401  (puts the project on sys.path)

DASH_DIR = str(conftest.PROJECT_DIR / "ml" / "my_dash_app_frontend")
if DASH_DIR not in sys.path:
    sys.path.insert(0, DASH_DIR)

import explain_client as ec  # noqa: E402


class FakeResponse:
    def __init__(self, status_code=200, body=None, bad_json=False):
        self.status_code = status_code
        self._body = body
        self._bad_json = bad_json

    def json(self):
        if self._bad_json:
            raise ValueError("not json")
        return self._body


def fake_post(response=None, error=None, seen=None):
    def post(url, json=None, timeout=None):
        if seen is not None:
            seen.update(url=url, json=json, timeout=timeout)
        if error:
            raise error
        return response

    return post


GOOD = {"explanation": {"summary": "Looks like a fake bank email.", "points": ["Link goes elsewhere"], "source": "llm"}}


def test_success_returns_summary_points_and_source_note():
    result = ec.request_explanation("http://api", "mail", post=fake_post(FakeResponse(200, GOOD)))
    assert result["status"] == "ok"
    assert result["summary"] == "Looks like a fake bank email."
    assert result["points"] == ["Link goes elsewhere"]
    assert result["source"] == "llm"
    assert "AI model" in result["source_note"]


def test_fallback_source_gets_its_own_note():
    body = {"explanation": {"summary": "s", "points": ["p"], "source": "fallback"}}
    result = ec.request_explanation("http://api", "mail", post=fake_post(FakeResponse(200, body)))
    assert result["source"] == "fallback"
    assert "detector's own checks" in result["source_note"]


def test_unknown_source_is_treated_as_fallback():
    body = {"explanation": {"summary": "s", "points": [], "source": "trust-me"}}
    result = ec.request_explanation("http://api", "mail", post=fake_post(FakeResponse(200, body)))
    assert result["source"] == "fallback"


def test_posts_only_the_email_to_the_explain_route_with_a_timeout():
    seen = {}
    ec.request_explanation("http://api:8000", "the email", post=fake_post(FakeResponse(200, GOOD), seen=seen))
    assert seen["url"] == "http://api:8000/explain/email"
    assert seen["json"] == {"raw_email": "the email"}
    assert seen["timeout"] == ec.TIMEOUT_SECONDS


@pytest.mark.parametrize(
    "code,status",
    [(404, "off"), (429, "busy"), (503, "not_configured"), (500, "unavailable"), (422, "unavailable")],
)
def test_error_codes_map_to_friendly_statuses(code, status):
    result = ec.request_explanation("http://api", "mail", post=fake_post(FakeResponse(code, {"detail": "secret server text"})))
    assert result["status"] == status
    assert "secret server text" not in result["message"]
    assert "explanation" not in result


def test_network_errors_do_not_raise():
    for error in (requests.ConnectionError("boom"), requests.Timeout("slow")):
        result = ec.request_explanation("http://api", "mail", post=fake_post(error=error))
        assert result["status"] == "unavailable"


@pytest.mark.parametrize(
    "response",
    [
        FakeResponse(200, bad_json=True),
        FakeResponse(200, {}),
        FakeResponse(200, {"explanation": {"summary": "s"}}),
        FakeResponse(200, {"explanation": None}),
    ],
)
def test_malformed_success_bodies_are_unavailable(response):
    result = ec.request_explanation("http://api", "mail", post=fake_post(response))
    assert result["status"] == "unavailable"


def test_works_against_the_real_route_when_explanations_are_off(monkeypatch):
    """End to end with the real API app: with EXPLAIN_ENABLED unset the route answers 404, which maps to 'off'."""
    from fastapi.testclient import TestClient

    import main

    monkeypatch.delenv("EXPLAIN_ENABLED", raising=False)
    client = TestClient(main.app)

    def post(url, json=None, timeout=None):
        response = client.post("/explain/email", json=json)
        return FakeResponse(response.status_code, response.json())

    result = ec.request_explanation("http://testserver", "Subject: hi\n\nhello", post=post)
    assert result["status"] == "off"
