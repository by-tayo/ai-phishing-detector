from collections import deque
from time import monotonic


class SlidingWindowLimiter:
    """Per-key sliding window limiter that forgets idle keys so memory stays bounded."""

    def __init__(self, max_requests: int, window_seconds: float, max_tracked_keys: int = 10_000, clock=monotonic):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.max_tracked_keys = max_tracked_keys
        self._clock = clock
        self._buckets: dict[str, deque] = {}

    def _expire(self, bucket: deque, now: float) -> None:
        while bucket and now - bucket[0] > self.window_seconds:
            bucket.popleft()

    def _sweep(self, now: float) -> None:
        for key in list(self._buckets):
            bucket = self._buckets[key]
            self._expire(bucket, now)
            if not bucket:
                del self._buckets[key]

    def retry_after(self, key: str) -> int:
        bucket = self._buckets.get(key)
        if not bucket:
            return 0
        return max(1, int(self.window_seconds - (self._clock() - bucket[0])) + 1)

    def allow(self, key: str) -> bool:
        now = self._clock()
        if len(self._buckets) >= self.max_tracked_keys and key not in self._buckets:
            self._sweep(now)

        bucket = self._buckets.setdefault(key, deque())
        self._expire(bucket, now)
        if len(bucket) >= self.max_requests:
            return False
        bucket.append(now)
        return True


def client_ip(headers, peer_host: str | None, trusted_proxy_count: int) -> str:
    """Return the caller's IP.

    X-Forwarded-For is client-controlled except for the entries our own proxies
    appended, so only the Nth-from-last entry is trusted (N = number of proxies
    in front of the app). With no trusted proxies the header is ignored.
    """
    if trusted_proxy_count > 0:
        forwarded = [p.strip() for p in headers.get("x-forwarded-for", "").split(",") if p.strip()]
        if len(forwarded) >= trusted_proxy_count:
            return forwarded[-trusted_proxy_count]
    return peer_host or "unknown"
