"""Plain messages for API replies that are not a verdict.

An error reply has no "is_phishing" value. Reading it as a result would show a green "Safe" card for
something that was never checked, so the dashboard asks here first. Kept free of Dash so it can be
tested without a browser.
"""

NOT_CHECKED = "This was not checked, so it is not a safe result."

REASONS = {
    422: "The text is too long or not valid (limits: 2,048 characters for a URL, 50,000 for an email).",
    429: "Too many checks in a short time. Please wait a minute and try again.",
}


def error_message(status_code):
    """None when the API answered normally, otherwise what to tell the person."""
    if status_code == 200:
        return None
    reason = REASONS.get(status_code, f"The API returned an error ({status_code}).")
    return f"{reason} {NOT_CHECKED}"
