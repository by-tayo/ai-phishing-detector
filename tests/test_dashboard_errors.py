"""An API error must never be shown as a "Safe" verdict on the dashboard."""
import sys
from types import SimpleNamespace

import pytest

import conftest

DASH_DIR = str(conftest.PROJECT_DIR / "ml" / "my_dash_app_frontend")
if DASH_DIR not in sys.path:
    sys.path.insert(0, DASH_DIR)

from api_errors import error_message  # noqa: E402


def test_a_normal_reply_has_no_error_message():
    assert error_message(200) is None


@pytest.mark.parametrize("status", [400, 404, 422, 429, 500, 503])
def test_every_error_says_it_was_not_checked(status):
    assert "not a safe result" in error_message(status)


@pytest.mark.parametrize("status", [422, 429, 500])
def test_the_dashboard_never_shows_safe_for_an_error(monkeypatch, status):
    pytest.importorskip("dash")  # not installed in CI, which only has the API's requirements
    pytest.importorskip("dash_bootstrap_components")
    import app

    reply = SimpleNamespace(status_code=status, json=lambda: {"detail": "error"})
    monkeypatch.setattr(app, "requests", SimpleNamespace(post=lambda *a, **k: reply))
    for card in (app.check_url(1, "http://x.example", "predict"), app.check_email(1, "hello")):
        assert "not a safe result" in str(card)
        assert "✅" not in str(card)
