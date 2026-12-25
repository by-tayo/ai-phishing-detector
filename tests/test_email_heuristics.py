import pytest

from ml.email_heuristics import analyze_email, extract_urls, find_mismatched_links

PHISHING_EMAIL = (
    "From: PayPal Support <security@paypa1-verify.com>\n"
    "Reply-To: help@another-domain.net\n"
    "Subject: Urgent: Verify your account\n\n"
    "Dear Customer, your account has been suspended due to unusual activity. "
    "Please verify your account immediately: http://192.168.1.1/login"
)

LEGIT_EMAIL = (
    "From: Alice <alice@example.com>\n"
    "Subject: Lunch tomorrow\n\n"
    "Hi Bob, are we still on for lunch tomorrow at noon?"
)


def test_phishing_email_triggers_every_expected_signal():
    result = analyze_email(PHISHING_EMAIL)
    reasons = " | ".join(result["reasons"])

    assert "Reply-To domain" in reasons
    assert "not an official Paypal domain" in reasons
    assert "Urgent/pressure language" in reasons
    assert "Generic greeting" in reasons
    assert "IP address" in reasons
    assert result["score"] == 1.0
    assert result["from_address"] == "security@paypa1-verify.com"
    assert result["urls"] == ["http://192.168.1.1/login"]


def test_legitimate_email_has_no_flags():
    result = analyze_email(LEGIT_EMAIL)

    assert result["reasons"] == []
    assert result["score"] == 0.0


def test_real_brand_domain_is_not_flagged_as_impersonation():
    result = analyze_email("From: PayPal <service@paypal.com>\nSubject: Receipt\n\nThanks for your payment.")

    assert not any("official" in r for r in result["reasons"])


def test_subdomain_spoof_of_brand_is_flagged():
    result = analyze_email("From: PayPal <service@paypal.com.evil.cn>\nSubject: Hi\n\nHello")

    assert any("official" in r for r in result["reasons"])


def test_mismatched_link_text_is_detected():
    html = '<a href="http://evil.example/x">http://www.paypal.com/login</a>'

    assert find_mismatched_links(html) == [
        {"visible_text": "http://www.paypal.com/login", "actual_url": "http://evil.example/x"}
    ]


def test_link_to_same_site_or_its_subdomain_is_not_a_mismatch():
    html = '<a href="https://click.paypal.com/x">https://www.paypal.com/login</a>'

    assert find_mismatched_links(html) == []


def test_lookalike_suffix_host_is_still_a_mismatch():
    html = '<a href="http://paypal.com.evil.cn/x">http://paypal.com/login</a>'

    assert len(find_mismatched_links(html)) == 1


def test_extract_urls_deduplicates_and_keeps_order():
    text = "see http://a.example/x and http://b.example and http://a.example/x"

    assert extract_urls(text) == ["http://a.example/x", "http://b.example"]


@pytest.mark.parametrize("raw", [
    "",
    "\x00\x01\x02 not an email",
    "From:\nReply-To:\nSubject:\n\n",
    "From: =?utf-8?b?/////w==?= <a@b.c>\n\nbody",
    "Content-Type: multipart/mixed; boundary=\"x\"\n\n--x\nContent-Type: text/plain; charset=bogus-charset\n\nhi\n--x--",
    "From: a@b.c\n" + "X-Header: " + "A" * 100_000 + "\n\nbody",
    '<a href="' + "/" * 5000 + '">http://x.example</a>',
    "<a href=\"http://\">http://</a>",
])
def test_malformed_input_never_raises(raw):
    result = analyze_email(raw)

    assert 0.0 <= result["score"] <= 1.0
    assert isinstance(result["reasons"], list)


def _email(auth_headers: str, sender: str = "From: Bank <alerts@bank.example>\n") -> str:
    return auth_headers + sender + "Subject: Hello\n\nHi, this is a normal message.\n"


def test_all_authentication_passes_add_nothing():
    raw = _email("Authentication-Results: mx.example; spf=pass smtp.mailfrom=bank.example; dkim=pass header.d=bank.example; dmarc=pass header.from=bank.example\n")
    result = analyze_email(raw)

    assert result["authentication"] == {"spf": "pass", "dkim": "pass", "dmarc": "pass"}
    assert result["reasons"] == []
    assert result["score"] == 0.0


def test_failed_dmarc_spf_and_dkim_are_flagged():
    raw = _email("Authentication-Results: mx.example; spf=fail smtp.mailfrom=bank.example; dkim=fail header.d=bank.example; dmarc=fail (p=reject) header.from=bank.example\n")
    result = analyze_email(raw)
    reasons = " | ".join(result["reasons"])

    assert "DMARC check failed" in reasons
    assert "SPF check failed" in reasons
    assert "DKIM signature failed" in reasons
    assert result["score"] == pytest.approx(0.7)


def test_spf_softfail_counts_less_than_fail():
    soft = analyze_email(_email("Authentication-Results: mx.example; spf=softfail\n"))
    hard = analyze_email(_email("Authentication-Results: mx.example; spf=fail\n"))

    assert 0 < soft["score"] < hard["score"]


def test_one_failed_dkim_signature_is_ignored_when_another_passes():
    raw = _email("Authentication-Results: mx.example; dkim=fail header.d=lists.example; dkim=pass header.d=bank.example\n")

    assert "dkim" in analyze_email(raw)["authentication"]
    assert analyze_email(raw)["authentication"]["dkim"] == "pass"
    assert analyze_email(raw)["score"] == 0.0


def test_only_the_topmost_authentication_results_header_is_trusted():
    # The receiving server's header is on top; a sender planted a forged "pass" below it.
    raw = _email(
        "Authentication-Results: mx.receiver.example; dmarc=fail header.from=bank.example\n"
        "Authentication-Results: attacker.example; dmarc=pass header.from=bank.example\n"
    )
    result = analyze_email(raw)

    assert result["authentication"]["dmarc"] == "fail"
    assert any("DMARC check failed" in r for r in result["reasons"])


def test_a_planted_pass_below_a_clean_header_cannot_hide_anything_and_passes_never_lower_the_score():
    failing = analyze_email(_email("Authentication-Results: mx.example; spf=fail\n"))
    forged = analyze_email(_email("Authentication-Results: mx.example; spf=fail\nAuthentication-Results: x.example; spf=pass\n"))

    assert forged["score"] == failing["score"]


def test_missing_authentication_results_adds_nothing():
    result = analyze_email(LEGIT_EMAIL)

    assert result["authentication"] == {}
    assert result["score"] == 0.0


def test_received_spf_is_used_only_when_authentication_results_has_no_spf():
    only_received = analyze_email(_email("Received-SPF: fail (google.com: domain of x@bank.example does not designate 1.2.3.4)\n"))
    both = analyze_email(_email("Authentication-Results: mx.example; spf=pass\nReceived-SPF: fail (forged)\n"))

    assert only_received["authentication"]["spf"] == "fail"
    assert both["authentication"]["spf"] == "pass"


@pytest.mark.parametrize("header", [
    "Authentication-Results:\n",
    "Authentication-Results: ;;;;\n",
    "Authentication-Results: mx; spf=\n",
    "Authentication-Results: mx; =pass; dkim==fail; dmarc=\n",
    "Authentication-Results: " + "spf=pass; " * 5000 + "\n",
    "Authentication-Results: mx; spf=pass (" + "(" * 2000 + "\n",
    "Received-SPF:\n",
])
def test_malformed_authentication_headers_never_raise(header):
    result = analyze_email(_email(header))

    assert isinstance(result["authentication"], dict)
    assert 0.0 <= result["score"] <= 1.0


# --- Regression tests for the quadratic-time regexes (threat model PS-06) -------------------

import random
import re
import time

from ml.email_heuristics import _find_anchors, _strip_html_tags

_OLD_ANCHOR = re.compile(r'<a\s[^>]*href=["\']([^"\']+)["\'][^>]*>(.*?)</a>', re.IGNORECASE | re.DOTALL)
_OLD_STRIP = re.compile(r"<[^>]+>")

_PIECES = [
    "<a href=\"http://a.com\">", "<a href='http://b.com/x'>", "<A HREF=\"http://c.com\" class=\"k\">", "<a name=\"n\">",
    "<a\thref=\"http://t.com\">", "</a>", "</A>", "<b>", "</b>", "<br/>", "<<", ">", "<>", "<", "text", " http://v.com/p ",
    "\n", "<a href=http://unquoted.com>", "<ab href=\"http://x.com\">", "<!-- c -->", "&amp;", "<a href=\"\">",
    "<a href=\"http://g.com/?x>y\">", "</a >", "<</a>", "<a href=\"u\" href=\"v\">", "<a ",
]


def _random_html(rng: random.Random) -> str:
    return "".join(rng.choice(_PIECES) for _ in range(rng.randint(0, 14)))


def test_find_anchors_matches_the_old_regex_on_random_html():
    rng = random.Random(1234)
    for _ in range(4000):
        html = _random_html(rng)
        assert _find_anchors(html) == _OLD_ANCHOR.findall(html), html


def test_strip_html_tags_matches_the_old_regex_on_random_html():
    rng = random.Random(5678)
    for _ in range(4000):
        html = _random_html(rng)
        assert _strip_html_tags(html) == _OLD_STRIP.sub(" ", html), html


def test_strip_html_tags_handles_empty_and_none():
    assert _strip_html_tags("") == ""
    assert _strip_html_tags(None) == ""


def test_nested_and_unclosed_anchors():
    nested = '<a href="http://outer.com">go <a href="http://inner.com">here</a> now</a>'
    assert [h for h, _ in _find_anchors(nested)] == ["http://outer.com"]
    assert _find_anchors('<a href="http://x.com">never closed') == []


@pytest.mark.parametrize(
    "payload",
    [
        "<a " * 16_666,
        '<a href="x">' * 4_166,
        "<" * 50_000,
        "<a href=\"x\">" + "y" * 49_000,
        ("<a href=\"http://p.com\">http://" + "q" * 40 + "<") * 1_000,
    ],
    ids=["repeated-anchor-open", "repeated-anchor-with-href", "many-less-than", "long-unclosed-anchor", "unterminated-tags"],
)
def test_crafted_50kb_email_bodies_are_parsed_quickly(payload):
    # The old regexes took 0.8 to 1.9 seconds on these inputs; a single pass takes milliseconds.
    started = time.perf_counter()
    find_mismatched_links(payload)
    _strip_html_tags(payload)
    assert time.perf_counter() - started < 0.25


def test_email_with_thousands_of_links_is_capped_and_fast():
    from ml.email_heuristics import MAX_LINKS_SCORED
    from ml.predict_email import predict_email

    body = " ".join(f"http://a{i}.com/" for i in range(5000))
    raw = "From: a@b.com\nSubject: hi\n\n" + body[:49_000]

    started = time.perf_counter()
    result = predict_email(raw)
    elapsed = time.perf_counter() - started

    assert len(result["links"]) == MAX_LINKS_SCORED
    assert any("Unusually many distinct links" in reason for reason in result["reasons"])
    assert elapsed < 2.0  # scoring all ~2,800 links took about 3.8 seconds


def test_normal_email_has_no_link_cap_warning():
    from ml.predict_email import predict_email

    result = predict_email("From: a@b.com\nSubject: hi\n\nSee http://example.com/a and http://example.org/b")
    assert len(result["links"]) == 2
    assert not any("Unusually many" in reason for reason in result["reasons"])


@pytest.mark.parametrize("name", ["First Service Team", "Purchase Desk", "Pineapple Records", "Snapple Fans"])
def test_short_brand_names_inside_other_words_are_not_impersonation(name):
    result = analyze_email(f"From: {name} <hello@desk.example>\nSubject: Hi\n\nHello.")
    assert not any("Sender name mentions" in reason for reason in result["reasons"])


@pytest.mark.parametrize("name", ["IRS Refunds", "Chase Bank", "Apple Support", "PayPal-Support", "PayPalSupport", "GoogleSecurity"])
def test_brand_names_in_a_sender_name_are_still_flagged_when_the_domain_is_unrelated(name):
    result = analyze_email(f"From: {name} <hello@desk.example>\nSubject: Hi\n\nHello.")
    assert any("Sender name mentions" in reason for reason in result["reasons"])


# ---------- tricks found in the 2026-12-25 review ----------


def _reasons(headers, body="hello"):
    return " | ".join(analyze_email(f"{headers}\nSubject: x\n\n{body}")["reasons"])


def test_blank_lines_above_the_headers_do_not_hide_the_sender():
    assert analyze_email("\n\n" + PHISHING_EMAIL) == analyze_email(PHISHING_EMAIL)


def test_encoded_sender_name_is_decoded_before_the_brand_check():
    assert "Paypal" in _reasons("From: =?UTF-8?B?UGF5UGFs?= <a@evil.example>")
    assert _reasons("From: =?no-such-charset?B?UGF5?= <a@evil.example>") == ""


@pytest.mark.parametrize("href", [
    "&#104;ttps://evil.example/a", "https&colon;//evil.example/a", "https:/evil.example/a",
])
def test_disguised_links_are_found(href):
    result = analyze_email(f'From: a <a@b.example>\nSubject: x\n\n<a href="{href}">go</a>')
    assert result["urls"] == ["https://evil.example/a"]


def test_entity_decoding_keeps_ordinary_query_strings():
    result = analyze_email("From: a <a@b.example>\nSubject: x\n\nhttps://example.com/?a=1&copy=2")
    assert result["urls"] == ["https://example.com/?a=1&copy=2"]


def test_backslash_does_not_hide_a_mismatched_link():
    html = '<a href="https://evil.example\\@paypal.com/login">https://paypal.com/login</a>'
    assert len(find_mismatched_links(html)) == 1


def test_real_company_senders_are_not_called_impostors():
    assert _reasons("From: Facebook <security@facebookmail.com>") == ""
    assert _reasons("From: Amazon.co.uk <a@amazon.co.uk>\nReply-To: b@marketplace.amazon.co.uk") == ""


def test_reply_to_on_another_shared_hosting_site_is_still_a_mismatch():
    assert "Reply-To domain" in _reasons("From: a <a@one.github.io>\nReply-To: b@two.github.io")
