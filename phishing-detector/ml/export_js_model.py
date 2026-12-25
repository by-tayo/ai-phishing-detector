"""Export the URL model and its supporting data for the browser extension.

Writes extension/model/*.json, extension/test/fixtures/parity.json and
extension/test/fixtures/site_key.json. The fixtures hold Python's own answers
for a few thousand URLs, so the JavaScript port can be tested against the real
model rather than trusted.

Run from the repo root:  python phishing-detector/ml/export_js_model.py
"""
from __future__ import annotations

import ipaddress
import json
import random
import sys
from pathlib import Path

import tldextract

ML_DIR = Path(__file__).resolve().parent
REPO_DIR = ML_DIR.parent.parent
sys.path.insert(0, str(ML_DIR))

import preprocess as pp  # noqa: E402
from email_heuristics import BRAND_DOMAINS  # noqa: E402
from train import HARD_CASES  # noqa: E402

EXT_DIR = REPO_DIR / "extension"
MODEL_DIR = EXT_DIR / "model"
FIXTURE_DIR = EXT_DIR / "test" / "fixtures"
SEED = 42


def _round(values) -> list[float]:
    return [float(f"{v:.9g}") for v in values]


def export_model(pipe) -> dict:
    features = pipe.named_steps["features"]
    tfidf = dict(features.transformer_list)["chars"].named_steps["tfidf"]
    scaler = dict(features.transformer_list)["lexical"].named_steps["scale"]
    clf = pipe.named_steps["model"]

    assert tfidf.analyzer == "char_wb" and tfidf.ngram_range == (2, 5)
    assert tfidf.sublinear_tf and tfidf.use_idf and tfidf.norm == "l2" and tfidf.lowercase
    assert tfidf.strip_accents is None
    assert list(clf.classes_) == [0, 1], "expected classes [0, 1]"
    assert clf.coef_.shape[0] == 1, "expected a binary logistic regression"

    vocab_by_index = [None] * len(tfidf.vocabulary_)
    for term, idx in tfidf.vocabulary_.items():
        vocab_by_index[idx] = term
    assert all(t is not None for t in vocab_by_index)

    n_tfidf = len(vocab_by_index)
    n_lex = len(scaler.scale_)
    assert clf.coef_.shape[1] == n_tfidf + n_lex
    assert n_lex == len(pp.FEATURE_NAMES)

    return {
        "ngram_range": list(tfidf.ngram_range),
        "vocab": vocab_by_index,
        "idf": _round(tfidf.idf_),
        "lexical_scale": _round(scaler.scale_),
        "coef": _round(clf.coef_[0]),
        "intercept": float(clf.intercept_[0]),
        "feature_names": pp.FEATURE_NAMES,
        "brands": pp.BRANDS,
        "lure_words": pp.LURE_WORDS,
        "risky_tlds": sorted(pp.RISKY_TLDS),
        "shared_hosting": sorted(pp.SHARED_HOSTING),
        "shared_hosts": sorted(pp.SHARED_HOSTS),
        "lookalike_map": {k: v for k, v in {"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a"}.items()},
        "known_domain_reason": pp.KNOWN_DOMAIN_REASON,
        "brand_domains": BRAND_DOMAINS,
    }


def export_psl() -> list[str]:
    """Public Suffix List rules (ICANN section) exactly as tldextract uses them."""
    extractor = pp._EXTRACT._get_tld_extractor()
    rules = getattr(extractor, "tlds_excl_private", None)
    if rules is None:
        rules = extractor.tlds(include_psl_private_domains=False)
    return sorted(rules)


def export_psl_private() -> list[str]:
    """Rules from the PSL's private section (github.io, blogspot.com, ...).

    psl.json leaves these out on purpose: the model's features were trained with the
    ICANN-only split. The extension only uses them to tell sites on shared hosting apart.
    """
    extractor = pp._EXTRACT._get_tld_extractor()
    full = getattr(extractor, "tlds_incl_private", None)
    if full is None:
        full = extractor.tlds(include_psl_private_domains=True)
    icann = getattr(extractor, "tlds_excl_private", None)
    if icann is None:
        icann = extractor.tlds(include_psl_private_domains=False)
    return sorted(set(full) - set(icann))


_SITE_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True)


def site_key(url: str) -> str:
    """Like pp.registered_domain, but 'evil.blogspot.com' -> 'evil.blogspot.com' (not 'blogspot.com')."""
    host = (pp._parts(url).hostname or "").lower()
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    ext = _SITE_EXTRACT(host)
    return ".".join(p for p in (ext.domain, ext.suffix) if p) or host


SITE_KEY_CASES = [
    "https://evil-one.blogspot.com/a", "https://other.blogspot.com/", "https://blogspot.com/", "https://www.blogspot.com/",
    "https://me.github.io/", "https://you.github.io/x", "https://github.io/", "https://a.b.github.io/",
    "https://app.vercel.app/", "https://app2.vercel.app/", "https://x.netlify.app/", "https://x.pages.dev/",
    "https://x.myshopify.com/", "https://x.herokuapp.com/", "https://x.web.app/", "https://x.firebaseapp.com/",
    "https://bucket.s3.amazonaws.com/", "https://a.s3.us-east-1.amazonaws.com/", "https://x.azurewebsites.net/",
    "https://x.workers.dev/", "https://x.wordpress.com/", "https://x.weebly.com/", "https://x.000webhostapp.com/",
    "https://www.example.com/", "https://a.b.example.co.uk/", "https://www.bbc.co.uk/", "https://city.kobe.jp/",
    "https://foo.kobe.jp/", "https://www.ck/", "https://a.b.ck/", "http://192.168.1.1/login", "http://[::1]/x",
    "http://localhost/", "https://example.com./", "http://user:pw@x.github.io/", "http://x.github.io:8080/a",
    "http://paypal.com@evil.github.io/login", "http://xn--pple-43d.com/", "", "http://", "ftp://x.github.io/",
]


def build_site_key_fixture(rng: random.Random) -> list[dict]:
    urls = list(SITE_KEY_CASES)
    rules = export_psl_private()
    plain = [r for r in rules if not r.startswith(("*.", "!"))]
    wild = [r[2:] for r in rules if r.startswith("*.")]
    for rule in rng.sample(plain, min(300, len(plain))):
        urls.append(f"https://{rng.choice(['a', 'my-site', 'x1'])}.{rule}/{rng.choice(['', 'login'])}")
    for rule in rng.sample(wild, min(100, len(wild))):
        urls.append(f"https://one.two.{rule}/")
    for host in rng.sample(read_list(pp.TOP_HOSTS_PATH), 300):
        urls.append("https://" + host + "/")
    return [{"url": u, "site_key": site_key(u)} for u in urls]


def read_list(path: Path) -> list[str]:
    return [ln.strip() for ln in path.read_text().splitlines() if ln.strip() and not ln.startswith("#")]


EDGE_CASES = [
    "", "   ", "http://", "https://www.paypal.com/signin", "HTTPS://WWW.PAYPAL.COM/SIGNIN",
    "paypal.com", "www.paypal.com/", "http://192.168.1.1/login", "http://192.168.1.1:8080/a?b=1&c=2",
    "http://[::1]/x", "http://[2001:db8::1]:8443/x", "http://[::1", "http://user:pw@evil.example/",
    "http://paypal.com@evil.example/login", "http://evil.example@paypal.com/", "http://a@b@c.example/",
    "http://xn--pple-43d.com/", "http://аррӏе.com/", "http://münchen.de/straße", "http://example.com:99999/",
    "http://example.com:abc/", "http://example.com:/", "http://example.com./", "http://example..com/",
    "http://apple.com.aieuv.cn/mim/verify/index.html", "http://paypa1-secure-login.com/",
    "https://secure-update-billing.xyz/netflix/login.php", "http://login.paypal.com.evil.co.uk/x",
    "http://a.b.c.d.e.f.example.com/", "http://www2.example.com/", "http://www.www.example.com/",
    "http://example.com//double//slash", "http://example.com/a//b", "http://example.com/?q=http://evil.example",
    "http://example.com/redirect?url=https%3a%2f%2fevil.example", "http://example.com/%2f%2fwww.evil.example",
    "http://example.com/path with spaces", "http://exa\tmple.com/\n", "\thttp://example.com/",
    "http://example.com/" + "a" * 500, "http://" + "a" * 70 + ".example.com/", "http://x.blogspot.com/post",
    "http://foo.github.io/", "http://bit.ly/abc", "http://sites.google.com/view/x", "http://docs.google.com/d/1",
    "http://www.ck/", "http://city.kobe.jp/", "http://foo.kobe.jp/", "http://a.b.co.uk/", "http://localhost/",
    "http://localhost:3000/login", "ftp://files.example.com/x", "mailto:someone@example.com", "javascript:alert(1)",
    "http://example.com/login-verify-secure-account-update", "http://1.2.3.4.example.com/",
    "http://0x7f.0.0.1/", "http://3232235777/", "http://paypal.tk/", "http://chase-login.top/",
    "https://evil.example\\@paypal.com/login", "https:\\\\evil.example\\login", "http://example.com/a\\b",
    "https://lnkd.in/abc", "https://script.google.com/macros/s/x/exec", "http://amaz0n-support.xyz/", "http://app1e.com/", "http://faceb00k.com.evil.cn/login",
]


def build_fixture(pipe, rng: random.Random) -> list[dict]:
    hosts = read_list(pp.TOP_HOSTS_PATH)
    urls = [u for u, _ in HARD_CASES] + EDGE_CASES

    suffixes = ["", "/", "/login", "/signin?next=/account", "/a/b/c.html", "/verify?id=123&token=abc",
                "/wp-admin/index.php", "/?q=http://x.example", "/path//x", "/a.php?x=1"]
    schemes = ["http://", "https://", "https://www.", ""]
    for host in rng.sample(hosts, min(1500, len(hosts))):
        urls.append(rng.choice(schemes) + host + rng.choice(suffixes))

    # Mangled variants, to exercise the lookalike, lure-word and TLD features.
    risky = ["xyz", "top", "tk", "icu", "click"]
    brands = pp.BRANDS
    for _ in range(600):
        brand = rng.choice(brands)
        form = rng.randrange(4)
        if form == 0:
            u = f"http://{brand}-{rng.choice(pp.LURE_WORDS)}.{rng.choice(risky)}/{rng.choice(pp.LURE_WORDS)}"
        elif form == 1:
            u = f"https://{brand}.com.{rng.choice(['evil', 'host', 'cdn'])}{rng.randrange(99)}.{rng.choice(risky)}/login"
        elif form == 2:
            u = f"http://{brand.translate(str.maketrans('aeilost', '4311057'))}-{rng.choice(pp.LURE_WORDS)}.com/"
        else:
            u = f"http://{rng.randrange(256)}.{rng.randrange(256)}.{rng.randrange(256)}.{rng.randrange(256)}/{brand}/login.php"
        urls.append(u)

    urls = list(dict.fromkeys(urls))
    probs = pipe.predict_proba(urls)[:, list(pipe.classes_).index(1)]
    out = []
    for url, prob in zip(urls, probs):
        known = pp.known_domain(url)
        out.append({
            "url": url,
            "normalized": pp.normalize(url),
            "registered_domain": pp.registered_domain(url),
            "features": _round(pp.lexical_features(url)),
            "probability": float(prob),
            "known": known,
            "score": 0.0 if known else float(prob),
            "reasons": [pp.KNOWN_DOMAIN_REASON] if known else pp.explain(url),
        })
    return out


def write_json(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {path.relative_to(REPO_DIR)} ({path.stat().st_size / 1024:.0f} KB)")


def main() -> None:
    pipe = pp.load_url_model()
    write_json(MODEL_DIR / "model.json", export_model(pipe))
    write_json(MODEL_DIR / "psl.json", export_psl())
    write_json(MODEL_DIR / "psl_private.json", export_psl_private())
    write_json(MODEL_DIR / "known_sites.json", {
        "domains": read_list(pp.TOP_DOMAINS_PATH),
        "hosts": read_list(pp.TOP_HOSTS_PATH),
    })
    write_json(FIXTURE_DIR / "parity.json", build_fixture(pipe, random.Random(SEED)))
    write_json(FIXTURE_DIR / "site_key.json", build_site_key_fixture(random.Random(SEED)))


if __name__ == "__main__":
    main()
