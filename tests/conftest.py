import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PROJECT_DIR = ROOT / "phishing-detector"
BACKEND_DIR = PROJECT_DIR / "backend"

for path in (BACKEND_DIR, PROJECT_DIR):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))


@pytest.fixture(autouse=True)
def reset_rate_limiter():
    """Every TestClient request shares one client IP, so clear the quota between tests."""
    import main

    main.limiter._buckets.clear()
    main.explain_limiter._buckets.clear()
    yield
