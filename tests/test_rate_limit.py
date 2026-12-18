from rate_limit import SlidingWindowLimiter, client_ip


class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def test_limiter_blocks_after_max_requests_then_recovers():
    clock = FakeClock()
    limiter = SlidingWindowLimiter(max_requests=3, window_seconds=60, clock=clock)

    assert [limiter.allow("1.1.1.1") for _ in range(4)] == [True, True, True, False]

    clock.now += 61
    assert limiter.allow("1.1.1.1") is True


def test_limiter_tracks_keys_independently():
    limiter = SlidingWindowLimiter(max_requests=1, window_seconds=60, clock=FakeClock())

    assert limiter.allow("a") is True
    assert limiter.allow("a") is False
    assert limiter.allow("b") is True


def test_limiter_evicts_idle_keys_so_memory_stays_bounded():
    clock = FakeClock()
    limiter = SlidingWindowLimiter(max_requests=5, window_seconds=60, max_tracked_keys=100, clock=clock)

    for i in range(100):
        limiter.allow(f"ip-{i}")
    assert len(limiter._buckets) == 100

    clock.now += 61
    limiter.allow("new-ip")
    assert len(limiter._buckets) == 1


def test_retry_after_is_within_window():
    clock = FakeClock()
    limiter = SlidingWindowLimiter(max_requests=1, window_seconds=60, clock=clock)
    limiter.allow("a")
    clock.now += 10

    assert 1 <= limiter.retry_after("a") <= 60
    assert limiter.retry_after("unknown") == 0


def test_client_ip_ignores_forwarded_header_without_trusted_proxy():
    headers = {"x-forwarded-for": "6.6.6.6"}
    assert client_ip(headers, "10.0.0.1", trusted_proxy_count=0) == "10.0.0.1"


def test_client_ip_uses_entry_added_by_trusted_proxy_not_client_supplied_one():
    # The client spoofs 6.6.6.6; our single proxy appended the real peer, 203.0.113.9.
    headers = {"x-forwarded-for": "6.6.6.6, 203.0.113.9"}
    assert client_ip(headers, "10.0.0.1", trusted_proxy_count=1) == "203.0.113.9"


def test_client_ip_falls_back_to_peer_when_header_is_short_or_missing():
    assert client_ip({}, "10.0.0.1", trusted_proxy_count=1) == "10.0.0.1"
    assert client_ip({"x-forwarded-for": "1.2.3.4"}, "10.0.0.1", trusted_proxy_count=2) == "10.0.0.1"
    assert client_ip({}, None, trusted_proxy_count=0) == "unknown"
