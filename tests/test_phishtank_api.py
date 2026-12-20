import requests

from ml import phishtank_api


class FakeResponse:
    def __init__(self, text):
        self.text = text

    def raise_for_status(self):
        pass


def _reset_cache(monkeypatch, urls=None, fetched_at=0.0):
    monkeypatch.setitem(phishtank_api._cache, "urls", urls)
    monkeypatch.setitem(phishtank_api._cache, "fetched_at", fetched_at)


def test_feed_match_ignores_fragment_and_trailing_slash(monkeypatch):
    _reset_cache(monkeypatch)
    monkeypatch.setattr(phishtank_api.requests, "get", lambda *a, **k: FakeResponse("http://evil.example/login/\n"))

    result = phishtank_api.check_url_live("http://evil.example/login#top")

    assert result["in_database"] is True
    assert result["checked"] is True


def test_fresh_cache_is_not_refetched(monkeypatch):
    calls = []
    _reset_cache(monkeypatch, urls={"http://evil.example"}, fetched_at=phishtank_api.time.time())
    monkeypatch.setattr(phishtank_api.requests, "get", lambda *a, **k: calls.append(1))

    assert phishtank_api.check_url_live("http://evil.example")["in_database"] is True
    assert calls == []


def test_stale_cache_is_served_when_refresh_fails(monkeypatch):
    _reset_cache(monkeypatch, urls={"http://evil.example"}, fetched_at=0.0)

    def boom(*a, **k):
        raise requests.ConnectionError("secret internal detail")

    monkeypatch.setattr(phishtank_api.requests, "get", boom)

    result = phishtank_api.check_url_live("http://evil.example")

    assert result["in_database"] is True
    assert result["checked"] is True


def test_failure_without_cache_reports_generic_error(monkeypatch):
    _reset_cache(monkeypatch)

    def boom(*a, **k):
        raise requests.ConnectionError("secret internal detail")

    monkeypatch.setattr(phishtank_api.requests, "get", boom)

    result = phishtank_api.check_url_live("http://evil.example")

    assert result["checked"] is False
    assert "secret" not in result["error"]


def test_a_malformed_feed_line_does_not_break_the_refresh(monkeypatch):
    _reset_cache(monkeypatch)
    monkeypatch.setattr(phishtank_api.requests, "get", lambda *a, **k: FakeResponse("http://[broken\nhttp://evil.example/login\n"))

    assert phishtank_api.check_url_live("http://evil.example/login")["in_database"] is True


def test_a_malformed_url_is_answered_not_raised(monkeypatch):
    _reset_cache(monkeypatch, urls={"http://evil.example"}, fetched_at=phishtank_api.time.time())

    result = phishtank_api.check_url_live("http://[abc")

    assert result["checked"] is True
    assert result["in_database"] is False
