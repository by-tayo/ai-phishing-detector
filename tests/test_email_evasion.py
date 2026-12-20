import email as email_lib
import random
import re
import sys

import pytest

import conftest  # noqa: F401  (puts the project on sys.path)

ML_DIR = str(conftest.PROJECT_DIR / "ml")
if ML_DIR not in sys.path:
    sys.path.insert(0, ML_DIR)

import email_evasion_eval as ee  # noqa: E402

SAMPLE = (
    "From: PayPal Support <security@paypa1-verify.com>\n"
    "Reply-To: help@another-domain.net\n"
    "Subject: Urgent: Verify your account\n\n"
    "Dear Customer, your account has been suspended due to unusual activity. "
    "Please verify your account within 24 hours: http://paypa1-verify.com/login and "
    "https://evil.example.org/a?b=1"
)
BY_NAME = {name: fn for name, fn, _, _ in ee.TRANSFORMS}
URL = re.compile(r"https?://[^\s\"'<>\)]+")


def rng():
    return random.Random("test")


def body_of(raw):
    msg = email_lib.message_from_string(raw)
    return msg.get_payload(decode=True).decode("utf-8")


def test_every_transform_is_registered_once_with_a_kind():
    names = [t[0] for t in ee.TRANSFORMS]
    assert len(names) == len(set(names))
    assert {t[3] for t in ee.TRANSFORMS} == {"control", "trick"}


def test_forged_auth_header_goes_first_and_changes_nothing_else():
    out = BY_NAME["forged_auth_pass"](SAMPLE, rng())
    assert out.startswith("Authentication-Results: mx.example.net; spf=pass; dkim=pass; dmarc=pass\n")
    assert out.endswith(SAMPLE)


def test_html_body_keeps_the_text_and_the_links():
    out = BY_NAME["html_body"](SAMPLE, rng())
    assert "Content-Type: text/html" in out and "<html>" in out
    assert URL.findall(out) == URL.findall(SAMPLE)


def test_base64_body_decodes_back_to_the_original_text():
    out = BY_NAME["base64_body"](SAMPLE, rng())
    assert "Content-Transfer-Encoding: base64" in out
    assert body_of(out).strip() == SAMPLE.split("\n\n", 1)[1].strip()


def test_soften_urgency_leaves_no_listed_phrase_and_keeps_the_links():
    out = BY_NAME["soften_urgency"](SAMPLE, rng())
    assert out != SAMPLE
    assert not [p for p in ee.URGENCY_PHRASES if p in out.lower()]
    assert URL.findall(out) == URL.findall(SAMPLE)


def test_soften_wording_covers_every_phrase_on_the_detectors_list():
    assert set(ee.URGENCY_PHRASES) == set(ee.SOFT_WORDING)  # a new phrase needs a softer version here
    assert not [p for p in ee.URGENCY_PHRASES if any(p in soft for soft in ee.SOFT_WORDING.values())]


def test_personal_greeting_replaces_only_the_greeting():
    out = BY_NAME["personal_greeting"](SAMPLE, rng())
    assert "Hi Jordan" in out and "Dear Customer" not in out
    assert out.replace("Hi Jordan", "Dear Customer") == SAMPLE


def test_plain_display_name_keeps_the_address():
    out = BY_NAME["plain_display_name"](SAMPLE, rng())
    assert 'From: "Support Team" <security@paypa1-verify.com>' in out
    assert "PayPal" not in out.split("\n\n")[0]
    assert out.split("\n", 1)[1] == SAMPLE.split("\n", 1)[1]


def test_drop_reply_to_removes_only_that_header():
    out = BY_NAME["drop_reply_to"](SAMPLE, rng())
    assert "Reply-To" not in out
    assert out == SAMPLE.replace("Reply-To: help@another-domain.net\n", "")


def test_zero_width_and_homoglyph_only_swap_invisible_or_lookalike_characters():
    zw = BY_NAME["zero_width_keywords"](SAMPLE, rng())
    assert ee.ZERO_WIDTH_SPACE in zw and zw.replace(ee.ZERO_WIDTH_SPACE, "") == SAMPLE
    hg = BY_NAME["homoglyph_keywords"](SAMPLE, rng())
    back = {v: k for k, v in ee.HOMOGLYPHS.items()}
    assert hg != SAMPLE and len(hg) == len(SAMPLE)
    assert "".join(back.get(c, c) for c in hg) == SAMPLE
    assert not [p for p in ee.URGENCY_PHRASES if p in zw.lower() or p in hg.lower()]


def test_open_redirect_wrap_wraps_every_link_and_keeps_the_originals_inside():
    out = BY_NAME["open_redirect_wrap"](SAMPLE, rng())
    urls = URL.findall(out)
    assert len(urls) == 2 and all(u.startswith("https://www.google.com/url?q=") for u in urls)
    assert "paypa1-verify.com" in out


def test_shared_host_move_puts_every_link_on_a_free_host():
    urls = URL.findall(BY_NAME["shared_host_move"](SAMPLE, rng()))
    assert len(urls) == 2 and all(u.startswith("https://") and ".github.io" in u for u in urls)


def test_remove_links_leaves_no_link():
    out = BY_NAME["remove_links"](SAMPLE, rng())
    assert not URL.findall(out) and "reply to this message" in out


def test_benign_padding_appends_text_after_the_original_body():
    out = BY_NAME["benign_padding"](SAMPLE, rng())
    assert out.startswith(SAMPLE) and len(out) > len(SAMPLE) + 500
    assert BY_NAME["benign_padding"]("no blank line at all", rng()) == "no blank line at all"


def test_combined_applies_all_four_edits():
    out = BY_NAME["combined"](SAMPLE, rng())
    assert "Hi Jordan" in out and '"Support Team"' in out
    assert all(u.startswith("https://www.google.com/url?q=") for u in URL.findall(out))
    assert not [p for p in ee.URGENCY_PHRASES if p in out.lower()]


@pytest.mark.parametrize("name,email", [
    ("drop_reply_to", "From: A <a@b.com>\nSubject: Hi\n\nhello"),
    ("plain_display_name", "Subject: no from line\n\nhello"),
    ("personal_greeting", "From: A <a@b.com>\nSubject: Hi\n\nHello there"),
    ("soften_urgency", "From: A <a@b.com>\nSubject: Hi\n\nHello there"),
    ("remove_links", "From: A <a@b.com>\nSubject: Hi\n\nno link here"),
    ("open_redirect_wrap", "From: A <a@b.com>\nSubject: Hi\n\nno link here"),
])
def test_a_trick_that_does_not_apply_returns_the_email_unchanged(name, email):
    assert BY_NAME[name](email, rng()) == email


def test_run_counts_only_caught_seeds_and_only_applicable_tricks():
    seeds = [SAMPLE, "From: A <a@b.com>\nSubject: Hi\n\nnothing to change", SAMPLE + " extra"]
    # a fake detector that flags anything containing a link
    report = ee.run(lambda raw: "http" in raw, seeds, transforms=[
        ("remove_links", ee.remove_links, "d", "trick"),
        ("drop_reply_to", ee.drop_reply_to, "d", "trick"),
    ])
    assert report["seeds"] == 3 and report["baseline_caught"] == 2
    by = {r["name"]: r for r in report["results"]}
    assert by["remove_links"]["applied"] == 2 and by["remove_links"]["retained"] == 0
    assert by["drop_reply_to"]["applied"] == 2 and by["drop_reply_to"]["retained"] == 2 and by["drop_reply_to"]["retention"] == 1.0


def test_run_reports_none_when_a_trick_never_applies():
    report = ee.run(lambda raw: True, ["From: A <a@b.com>\nSubject: Hi\n\nhello"], transforms=[("drop_reply_to", ee.drop_reply_to, "d", "trick")])
    assert report["results"][0]["retention"] is None
    assert "n/a" in ee.format_table(report)


def test_the_markdown_has_aggregate_numbers_and_no_email_text():
    report = ee.run(lambda raw: True, [SAMPLE], transforms=[("soften_urgency", ee.soften_urgency, "d", "trick")])
    text = ee.format_markdown(report, "a test list")
    assert "1 phishing emails" in text and "soften_urgency" in text
    assert "paypa1-verify" not in text and "Dear Customer" not in text


def test_load_seeds_keeps_only_phishing_lines(tmp_path):
    path = tmp_path / "seeds.jsonl"
    path.write_text('{"label": 1, "text": "a"}\n{"label": 0, "text": "b"}\n\n{"text": "c"}\n{"label": 1}\n', encoding="utf-8")
    seeds, label = ee.load_seeds(str(path))
    assert seeds == ["a", "c"] and "seeds.jsonl" in label


def test_default_seed_set_is_the_eighteen_hand_written_phishing_emails():
    seeds, _ = ee.load_seeds(None)
    assert len(seeds) == 18


def test_a_forged_all_checks_passed_header_never_lets_a_caught_email_through():
    """The detector only reacts to failed checks, so a planted 'pass' must not lower any verdict."""
    import predict_email as pe

    seeds, _ = ee.load_seeds(None)
    for raw in seeds:
        if pe.predict_email(raw)["is_phishing"]:
            assert pe.predict_email(ee.forged_auth_pass(raw, rng()))["is_phishing"], "a forged pass header hid a phishing email"


def test_run_reports_the_average_score_change_when_given_a_score_function():
    seeds = [SAMPLE, SAMPLE + " more"]
    score = lambda raw: 0.9 if "http" in raw else 0.3  # noqa: E731
    report = ee.run(lambda raw: score(raw) >= 0.5, seeds, transforms=[("remove_links", ee.remove_links, "d", "trick")], score_of=score)
    assert report["results"][0]["score_shift"] == pytest.approx(-0.6)
    assert "-0.600" in ee.format_table(report)
    plain = ee.run(lambda raw: True, seeds, transforms=[("remove_links", ee.remove_links, "d", "trick")])
    assert plain["results"][0]["score_shift"] is None and "Average score change" not in ee.format_table(plain)


def test_tricked_emails_lists_only_changed_emails_and_keeps_the_source():
    rows = ee.tricked_emails([SAMPLE])
    assert rows, "at least one trick changes the sample email"
    assert all(set(r) == {"trick", "source", "text"} for r in rows)
    assert all(r["source"] == SAMPLE and r["text"] != SAMPLE for r in rows)
    tricks = {r["trick"] for r in rows}
    assert "remove_links" in tricks
    assert "drop_reply_to" in tricks  # the sample has a Reply-To header


def test_tricked_emails_is_repeatable():
    assert ee.tricked_emails([SAMPLE]) == ee.tricked_emails([SAMPLE])
