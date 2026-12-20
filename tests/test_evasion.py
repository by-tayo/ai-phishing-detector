import random
import sys
from urllib.parse import parse_qs, unquote, urlsplit

import pytest

import conftest  # noqa: F401  (puts the project on sys.path)

ML_DIR = str(conftest.PROJECT_DIR / "ml")
if ML_DIR not in sys.path:
    sys.path.insert(0, ML_DIR)

import evasion_eval as ev  # noqa: E402
import preprocess as pp  # noqa: E402

SEEDS = [
    "http://paypa1-secure-login.com/verify/account",
    "https://secure-update-billing.xyz/netflix/login.php",
    "http://apple.com.aieuv.cn/mim/verify/index.html",
    "http://192.168.1.1/login",
    "https://chase-verify-account.com/",
]
BY_NAME = {name: fn for name, fn, _, _ in ev.TRANSFORMS}


def rng():
    return random.Random("test")


@pytest.mark.parametrize("name", list(BY_NAME))
def test_every_trick_is_deterministic_and_returns_a_url(name):
    for url in SEEDS:
        first, second = BY_NAME[name](url, rng()), BY_NAME[name](url, rng())
        assert first == second
        assert first.startswith(("http://", "https://"))
        assert urlsplit(first).hostname


def test_controls_do_not_change_the_meaning_of_the_url():
    assert BY_NAME["https_scheme"]("http://a.example/p?q=1", rng()) == "https://a.example/p?q=1"
    assert urlsplit(BY_NAME["uppercase_host"]("http://a.example/Path", rng())).hostname == "a.example"
    assert BY_NAME["uppercase_host"]("http://a.example/Path", rng()).endswith("/Path")


def test_tricks_do_what_they_say():
    url = "http://login-verify-bank.example/secure/login?id=7"
    assert urlsplit(BY_NAME["shared_host_move"](url, rng())).hostname.endswith(".github.io")
    assert urlsplit(BY_NAME["shared_host_move"](url, rng())).path == "/secure/login"
    wrapped = BY_NAME["open_redirect_wrap"](url, rng())
    assert urlsplit(wrapped).hostname == "www.google.com" and parse_qs(urlsplit(wrapped).query)["q"] == [url]
    assert unquote(wrapped).endswith(url)
    assert urlsplit(BY_NAME["trusted_userinfo"](url, rng())).hostname == "login-verify-bank.example"
    assert BY_NAME["trailing_dot"](url, rng()).startswith("http://login-verify-bank.example./")
    assert BY_NAME["www_prefix"](url, rng()).startswith("http://www.login-verify-bank.example/")
    assert BY_NAME["www_prefix"]("http://www.a.example/", rng()) == "http://www.a.example/"
    assert BY_NAME["tld_swap"](url, rng()).startswith("http://login-verify-bank.com/")
    assert BY_NAME["tld_swap"]("http://a.com/", rng()) == "http://a.com/"
    assert len(BY_NAME["benign_path_padding"](url, rng())) > len(url) + 150
    stripped = BY_NAME["lure_word_removal"](url, rng())
    assert "login" not in stripped.lower() and "verify" not in stripped.lower()
    assert BY_NAME["query_noise"](url, rng()).endswith("utm_campaign=winter") and "id=7&" in BY_NAME["query_noise"](url, rng())


def test_homoglyph_trick_produces_an_ascii_punycode_host():
    out = BY_NAME["idn_homoglyph"]("http://paypal-secure.example.com/", rng())
    assert out.isascii() and "xn--" in out


def test_tricks_leave_unparseable_input_alone():
    for name in BY_NAME:
        if name in ("open_redirect_wrap", "lure_word_removal", "combined"):
            continue
        assert BY_NAME[name]("not a url", rng()) == "not a url"
        assert BY_NAME[name]("http://a.example:notaport/", rng()) == "http://a.example:notaport/"


def test_run_only_counts_urls_the_detector_catches_and_the_trick_changed():
    model = pp.load_url_model()
    report = ev.run(model, SEEDS + ["https://www.utsa.edu/"])
    assert report["seeds"] == 6
    assert 0 < report["baseline_caught"] < 6  # the legitimate site is not a seed it catches
    for row in report["results"]:
        assert 0 <= row["retained"] <= row["applied"] <= report["baseline_caught"]
        assert row["retention"] is None or 0 <= row["retention"] <= 1


def test_run_is_repeatable():
    model = pp.load_url_model()
    assert ev.run(model, SEEDS) == ev.run(model, SEEDS)


def test_markdown_contains_numbers_but_no_seed_urls():
    model = pp.load_url_model()
    report = ev.run(model, SEEDS)
    text = ev.format_markdown(report, "a test list")
    assert "Evasion test results" in text and "a test list" in text and "`shared_host_move`" in text
    assert all(seed not in text for seed in SEEDS)


def test_seed_file_loader_keeps_only_urls(tmp_path):
    path = tmp_path / "seeds.txt"
    path.write_text("http://a.example/\n\n# comment\nnot a url\nhttps://b.example/\nhttp://a.example/\n")
    urls, label = ev.load_seeds(str(path))
    assert urls == ["http://a.example/", "https://b.example/"] and "seeds.txt" in label
