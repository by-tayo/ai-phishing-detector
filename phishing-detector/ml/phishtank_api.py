import time
from urllib.parse import urlsplit, urlunsplit

import requests

OPENPHISH_FEED_URL = "https://openphish.com/feed.txt"
CACHE_TTL_SECONDS = 600

_cache = {"urls": None, "fetched_at": 0.0}


def _normalize_url(url: str) -> str:
    """Strip fragments and trailing slashes so equivalent URLs compare equal."""
    parts = urlsplit(url.strip())
    path = parts.path.rstrip("/")
    return urlunsplit((parts.scheme, parts.netloc, path, parts.query, ""))


def _get_feed() -> set:
    """Fetch the OpenPhish feed, cached for CACHE_TTL_SECONDS to avoid hammering it."""
    now = time.time()
    if _cache["urls"] is not None and (now - _cache["fetched_at"]) < CACHE_TTL_SECONDS:
        return _cache["urls"]

    response = requests.get(OPENPHISH_FEED_URL, timeout=10)
    response.raise_for_status()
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
    except requests.RequestException as e:
        return {
            "url": url,
            "in_database": False,
            "verified": False,
            "checked": False,
            "source": "OpenPhish",
            "error": str(e),
        }


if __name__ == "__main__":
    result = check_url_live("http://suspicious-login.com")
    print(result)