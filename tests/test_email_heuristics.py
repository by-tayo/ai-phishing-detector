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
