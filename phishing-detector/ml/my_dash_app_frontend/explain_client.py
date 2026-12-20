"""Calls the API's optional /explain/email route for the dashboard.

Kept free of Dash so it can be tested without a browser. Nothing here decides whether an email is
phishing: the verdict always comes from /predict/email. This only fetches the plain-language
explanation, and only when the person clicks the button.
"""

import requests

TIMEOUT_SECONDS = 20  # a little longer than the API's own 10-second model timeout

# What the person sees for each outcome. Nothing from the server's error text is shown as-is.
MESSAGES = {
    "off": "Explanations are turned off on this server. The reasons above come from the detector's own checks.",
    "busy": "Too many explanation requests. Please wait a minute and try again.",
    "not_configured": "Explanations are turned on but not set up on this server.",
    "unavailable": "Could not get an explanation right now. The reasons above still apply.",
}

SOURCE_LABELS = {
    "llm": "Written by an AI model. Check it against the reasons above; it cannot change the verdict.",
    "fallback": "The AI model's answer was not used, so this is built from the detector's own checks.",
}


def request_explanation(api_url, raw_email, post=requests.post):
    """Return {"status": ..., "message": ..., and on success "summary", "points", "source", "source_note"}."""
    try:
        response = post(f"{api_url}/explain/email", json={"raw_email": raw_email}, timeout=TIMEOUT_SECONDS)
    except requests.RequestException:
        return {"status": "unavailable", "message": MESSAGES["unavailable"]}

    code = response.status_code
    if code == 404:
        return {"status": "off", "message": MESSAGES["off"]}
    if code == 429:
        return {"status": "busy", "message": MESSAGES["busy"]}
    if code == 503:
        return {"status": "not_configured", "message": MESSAGES["not_configured"]}
    if code != 200:
        return {"status": "unavailable", "message": MESSAGES["unavailable"]}

    try:
        explanation = response.json()["explanation"]
        summary = str(explanation["summary"])
        points = [str(p) for p in explanation["points"]]
        source = explanation["source"] if explanation["source"] in SOURCE_LABELS else "fallback"
    except (ValueError, KeyError, TypeError):
        return {"status": "unavailable", "message": MESSAGES["unavailable"]}

    return {
        "status": "ok",
        "summary": summary,
        "points": points,
        "source": source,
        "source_note": SOURCE_LABELS[source],
    }
