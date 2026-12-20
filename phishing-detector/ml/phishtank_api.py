import threading
import time
from urllib.parse import urlsplit, urlunsplit

import requests

OPENPHISH_FEED_URL = "https://openphish.com/feed.txt"
CACHE_TTL_SECONDS = 600

_cache = {"urls": None, "fetched_at": 0.0}
_refresh_lock = threading.Lock()


def _normalize_url(url: str) -> str:
    """Strip fragments and trailing slashes so equivalent URLs compare equal.

    A string urlsplit cannot parse (such as 'http://[abc') is compared as typed, so one odd line in the
    feed cannot break the refresh and one odd request cannot cause a server error.
    """
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return url.strip()
    path = parts.path.rstrip("/")
    return urlunsplit((parts.scheme, parts.netloc, path, parts.query, ""))


def _is_fresh(now: float) -> bool:
    return _cache["urls"] is not None and (now - _cache["fetched_at"]) < CACHE_TTL_SECONDS


def _get_feed() -> set:
    """Fetch the OpenPhish feed, cached for CACHE_TTL_SECONDS to avoid hammering it.

    The lock makes concurrent requests share one refresh. If a refresh fails
    but an older copy exists, the older copy is served rather than an error.
    """
    if _is_fresh(time.time()):
        return _cache["urls"]

    with _refresh_lock:
        now = time.time()
        if _is_fresh(now):
            return _cache["urls"]

        try:
            response = requests.get(OPENPHISH_FEED_URL, timeout=10)
            response.raise_for_status()
        except requests.RequestException:
            if _cache["urls"] is not None:
                return _cache["urls"]
            raise

        urls = {_normalize_url(line) for line in response.text.splitlines() if line.strip()}
        _cache["urls"] = urls
        _cache["fetched_at"] = now
        return urls


def check_url_live(url: str):
    try:
        phishing_urls = _get_feed()
        in_database = _normalize_url(url) in phishing_urls

        return {
            "url": url,
            "in_database": in_database,
            "verified": in_database,
            "checked": True,
            "source": "OpenPhish",
        }
    except requests.RequestException:
        return {
            "url": url,
            "in_database": False,
            "verified": False,
            "checked": False,
            "source": "OpenPhish",
            "error": "Live feed unavailable",
        }


if __name__ == "__main__":
    result = check_url_live("http://suspicious-login.com")
    print(result)