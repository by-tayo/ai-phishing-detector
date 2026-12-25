"""The dataset builders' selection rules and the committed rewritten test set. No downloads."""
import gzip
import io
import re
import tarfile

import pytest

from ml.data import build_email_sources as emails
from ml.data import build_link_sources as links
from ml.data import build_url_sources as urls
from ml.evaluate_modern_email import evaluate, load
from ml.evaluate_new_sources import load_rewritten

LINK = re.compile(r"https?://\S+")


def _links(text):
    return sorted(u.rstrip(".") for u in LINK.findall(text))


def test_a_website_is_never_split_between_train_and_test():
    sides = {urls.split_of(u) for u in ("https://shop.example.com/a", "http://example.com", "https://example.com/b?c=1")}
    assert len(sides) == 1


def test_one_website_cannot_dominate():
    many = [f"https://short-links.com/{i}" for i in range(50)] + ["https://other-site.com/"]
    kept = urls.cap_per_site(many, limit=20)
    assert len(kept) == 21 and "https://other-site.com/" in kept


def test_only_verified_phishtank_urls_are_used():
    data = gzip.compress(b"phish_id,url,verified\n1,http://a.example/,yes\n2,http://b.example/,no\n")
    assert urls.read_phishtank(data) == ["http://a.example/"]


def test_links_are_read_from_markdown_files_only():
    files = {"list/README.md": b"[a](https://a.example/page) and [b](http://b.example/x?y=1)",
             "list/.github/NOTES.md": b"[c](https://c.example/)", "list/run.py": b"[d](https://d.example/)"}
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    assert links.read_archive(buffer.getvalue()) == {"https://a.example/page", "http://b.example/x?y=1"}


def test_spam_rows_and_near_copies_are_dropped():
    body = "Hello team, the quarterly report is attached for your review"
    rows = [{"body": body, "label": "0"}, {"body": body.upper() + " 42", "label": "0"},
            {"body": "Cheap watches, buy now and save a lot of money today", "label": "1"}]
    kept = emails.select(rows, keep=0, label=0, source="CEAS_08", seen=set())
    assert [(r[0], r[1]) for r in kept] == [(body, 0)]


def test_rewrites_change_the_wording_but_not_the_sender_links_or_label():
    originals = load()
    rewritten = load_rewritten()
    assert {r["source"] for r in rewritten} == set(range(len(originals)))
    for row in rewritten:
        source = originals[row["source"]]
        assert row["label"] == source["label"]
        assert row["text"].splitlines()[0] == source["text"].splitlines()[0]
        assert _links(row["text"]) == _links(source["text"])
        assert row["text"] != source["text"]


@pytest.fixture(scope="module")
def rewritten_report():
    return evaluate(load_rewritten())["combined"]


def test_rewording_does_not_break_the_combined_verdict(rewritten_report):
    """Loose limits: they catch a broken model or weights, not small changes."""
    assert rewritten_report["caught"] >= 20
    assert rewritten_report["false_alarms"] <= 2
