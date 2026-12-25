"""How easily can the email detector be talked out of a verdict it already got right?

Takes phishing emails the detector currently catches, applies one common evasion trick
at a time (and one combination), and reports how many are still caught. A low "still
caught" number is a hole to fix; a number near 100% is a control that holds.

This is the email version of evasion_eval.py. It measures the combined email verdict
(link scoring, header checks and the text model), the same one the API returns.

Defensive use only: the tricks are generic edits applied to hand-written emails, and
the output is aggregate numbers, not emails.

Run from the repo root:
    python phishing-detector/ml/email_evasion_eval.py                          # the hand-written phishing emails in ml/data
    python phishing-detector/ml/email_evasion_eval.py --seeds-file mine.jsonl  # your own, one JSON object per line
    python phishing-detector/ml/email_evasion_eval.py --markdown docs/EMAIL_EVASION_RESULTS.md

A seeds file holds one JSON object per line with a "text" field (the raw email). If a line
has a "label" field, only label 1 (phishing) lines are used.

Read the numbers with the sample size in mind. With about a dozen caught emails, one email
is worth roughly 8 percentage points, so treat a row as a pointer to look closer, not a rate.

What it does NOT measure: false alarms on legitimate email, whether a person would still be
fooled, or whether a real attacker would adapt after seeing the result.
"""
from __future__ import annotations

import argparse
import base64
import json
import random
import re
import sys
from datetime import date
from pathlib import Path

ML_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(ML_DIR))

import evasion_eval as url_tricks  # noqa: E402  (the URL tricks are reused on the links inside each email)

try:
    from ml.email_heuristics import GENERIC_GREETINGS, URGENCY_PHRASES, URL_PATTERN
except ImportError:
    from email_heuristics import GENERIC_GREETINGS, URGENCY_PHRASES, URL_PATTERN

DEFAULT_SEEDS = ML_DIR / "data" / "modern_email_eval.jsonl"

# Everyday wording that means the same thing but is not on the detector's urgency list.
SOFT_WORDING = {
    "verify your account": "review your account details",
    "confirm your password": "re-enter your sign-in details",
    "confirm your account": "check your account details",
    "account has been suspended": "account has been placed on hold",
    "account will be suspended": "account will be placed on hold",
    "account is suspended": "account is on hold",
    "unusual activity": "something unexpected",
    "unauthorized access": "an unexpected sign-in",
    "click immediately": "please open this soon",
    "act now": "please respond today",
    "urgent action required": "your attention is needed",
    "immediate action": "prompt attention",
    "within 24 hours": "by tomorrow",
    "your account will be closed": "your account will be deactivated",
    "update your billing": "refresh your payment info",
    "security alert": "account notice",
    "suspicious login": "new sign-in",
    "limited time": "short window",
    "avoid suspension": "keep things running",
    "verify your identity": "confirm who you are",
}
ZERO_WIDTH_SPACE = "\u200b"
HOMOGLYPHS = {"a": "\u0430", "e": "\u0435", "o": "\u043e"}  # Cyrillic look-alikes
FILLER = (
    "Thanks for reading. Our community garden meets on the first Saturday of every month, and "
    "volunteers are always welcome to bring a friend. This month we are planting tomatoes and "
    "herbs, and there will be coffee and baked goods afterwards. If you would like to help with "
    "the spring cleanup, please let the organizers know. We also keep a shared calendar for the "
    "library book sale, the school fundraiser and the neighborhood walking group, all of which "
    "are open to everyone. Parking is available on the side street, and the hall is accessible "
    "from the main entrance. We look forward to seeing you there and hearing about what you "
    "have been growing at home this season."
)

_PHRASES_LONGEST_FIRST = sorted(URGENCY_PHRASES, key=len, reverse=True)
_URGENCY_RE = re.compile("|".join(re.escape(p) for p in _PHRASES_LONGEST_FIRST), re.IGNORECASE)
_GREETING_RE = re.compile("|".join(re.escape(g) for g in GENERIC_GREETINGS), re.IGNORECASE)
_FROM_RE = re.compile(r"^(From:[ \t]*)(?:\"?[^<\n\"]*\"?[ \t]*)(<[^>\n]+>)", re.IGNORECASE | re.MULTILINE)
_REPLY_TO_RE = re.compile(r"^Reply-To:[^\n]*\n", re.IGNORECASE | re.MULTILINE)


def _split(raw: str) -> tuple[str, str]:
    """Headers and body, split at the first blank line (the format the test emails use)."""
    for sep in ("\r\n\r\n", "\n\n"):
        head, found, body = raw.partition(sep)
        if found:
            return head, body
    return raw, ""


def _join(head: str, body: str) -> str:
    return f"{head}\n\n{body}"


# Each trick takes the raw email and a random generator and returns the edited email.
# A trick that does not apply to an email returns it unchanged, and is then not counted.

def forged_auth_pass(raw: str, rng: random.Random) -> str:
    """A sender plants 'all checks passed' headers. The detector only reacts to failures."""
    return "Authentication-Results: mx.example.net; spf=pass; dkim=pass; dmarc=pass\n" + raw


def html_body(raw: str, rng: random.Random) -> str:
    """The same text sent as an HTML message."""
    head, body = _split(raw)
    html = "<html><body><p>" + body.replace("\n", "<br>\n") + "</p></body></html>"
    return _join(head + "\nMIME-Version: 1.0\nContent-Type: text/html; charset=utf-8", html)


def base64_body(raw: str, rng: random.Random) -> str:
    """The same text, transfer-encoded the way many real mail clients do."""
    head, body = _split(raw)
    encoded = base64.encodebytes(body.encode("utf-8")).decode("ascii")
    return _join(head + "\nMIME-Version: 1.0\nContent-Type: text/plain; charset=utf-8\nContent-Transfer-Encoding: base64", encoded)


def soften_urgency(raw: str, rng: random.Random) -> str:
    """Say the same thing in words that are not on the urgency list."""
    return _URGENCY_RE.sub(lambda m: SOFT_WORDING[m.group(0).lower()], raw)


def personal_greeting(raw: str, rng: random.Random) -> str:
    return _GREETING_RE.sub("Hi Jordan", raw)


def plain_display_name(raw: str, rng: random.Random) -> str:
    """Keep the sending address but drop the brand from the display name."""
    return _FROM_RE.sub(r'\1"Support Team" \2', raw, count=1)


def drop_reply_to(raw: str, rng: random.Random) -> str:
    return _REPLY_TO_RE.sub("", raw, count=1)


def _mangle_phrase(phrase: str, fn) -> str:
    return " ".join(fn(word) for word in phrase.split(" "))


def zero_width_keywords(raw: str, rng: random.Random) -> str:
    """Hide an invisible character inside each urgency word. A person reads it the same."""
    return _URGENCY_RE.sub(lambda m: _mangle_phrase(m.group(0), lambda w: w[:1] + ZERO_WIDTH_SPACE + w[1:]), raw)


def homoglyph_keywords(raw: str, rng: random.Random) -> str:
    """Use look-alike letters from another alphabet inside each urgency word."""
    return _URGENCY_RE.sub(lambda m: "".join(HOMOGLYPHS.get(c, c) for c in m.group(0)), raw)


def open_redirect_wrap(raw: str, rng: random.Random) -> str:
    return URL_PATTERN.sub(lambda m: url_tricks.open_redirect_wrap(m.group(0), rng), raw)


def shared_host_move(raw: str, rng: random.Random) -> str:
    return URL_PATTERN.sub(lambda m: url_tricks.shared_host_move(m.group(0), rng), raw)


def remove_links(raw: str, rng: random.Random) -> str:
    """No link at all: the attacker asks the reader to reply instead."""
    return URL_PATTERN.sub("(reply to this message and we will send the link)", raw)


def benign_padding(raw: str, rng: random.Random) -> str:
    """Add a long, ordinary paragraph to dilute the text model."""
    head, body = _split(raw)
    return _join(head, body.rstrip() + "\n\n" + FILLER) if body else raw


def combined(raw: str, rng: random.Random) -> str:
    """An adaptive attacker: soft wording, a personal greeting, a plain sender name and a trusted redirect."""
    return open_redirect_wrap(plain_display_name(personal_greeting(soften_urgency(raw, rng), rng), rng), rng)


# (name, function, plain-language description, kind). "control" tricks should change nothing.
TRANSFORMS = [
    ("forged_auth_pass", forged_auth_pass, "Add fake 'SPF, DKIM and DMARC passed' headers (should not matter)", "control"),
    ("html_body", html_body, "Send the same text as an HTML message (should not matter)", "control"),
    ("base64_body", base64_body, "Encode the body in base64 (should not matter)", "control"),
    ("soften_urgency", soften_urgency, "Replace listed urgency phrases with everyday wording", "trick"),
    ("personal_greeting", personal_greeting, "Replace 'Dear customer' with a first name", "trick"),
    ("plain_display_name", plain_display_name, "Drop the brand from the sender's display name", "trick"),
    ("drop_reply_to", drop_reply_to, "Remove the mismatched Reply-To header", "trick"),
    ("zero_width_keywords", zero_width_keywords, "Hide an invisible character inside each urgency word", "trick"),
    ("homoglyph_keywords", homoglyph_keywords, "Use look-alike letters from another alphabet in urgency words", "trick"),
    ("open_redirect_wrap", open_redirect_wrap, "Wrap each link in a well-known site's redirect", "trick"),
    ("shared_host_move", shared_host_move, "Host each link on a free shared hosting domain", "trick"),
    ("remove_links", remove_links, "Remove every link and ask the reader to reply", "trick"),
    ("benign_padding", benign_padding, "Add a long, ordinary paragraph to the body", "trick"),
    ("combined", combined, "Soft wording, personal greeting, plain sender name, trusted redirect", "trick"),
]


def run(is_caught, seeds: list[str], transforms=TRANSFORMS, rng_seed: int = 7, score_of=None) -> dict:
    """Among seeds the detector catches, how many are still caught after each trick?

    `is_caught(raw_email) -> bool` is the detector; it is a parameter so the logic can be tested
    without loading the models. If `score_of(raw_email) -> float` is given, each row also reports how
    far the score moved on average, which shows a weakened check even when the verdict did not flip.
    """
    baseline = [s for s in seeds if is_caught(s)]
    results = []
    for name, fn, description, kind in transforms:
        rng = random.Random(f"{rng_seed}:{name}")
        applied = retained = 0
        shifts = []
        for email in baseline:
            changed = fn(email, rng)
            if changed == email:
                continue  # the trick did not apply to this email, so it says nothing
            applied += 1
            retained += bool(is_caught(changed))
            if score_of:
                shifts.append(score_of(changed) - score_of(email))
        results.append({
            "name": name, "description": description, "kind": kind,
            "applied": applied, "retained": retained,
            "retention": retained / applied if applied else None,
            "score_shift": sum(shifts) / len(shifts) if shifts else None,
        })
    return {"seeds": len(seeds), "baseline_caught": len(baseline), "results": results}


def format_table(report: dict) -> str:
    with_shift = any(r.get("score_shift") is not None for r in report["results"])
    header = "| Trick | What it does | Applied to | Still caught |" + (" Average score change |" if with_shift else "")
    rows = [header, "|---|---|---|---|" + ("---|" if with_shift else "")]
    for r in sorted(report["results"], key=lambda r: (r["retention"] is None, r["retention"] or 0)):
        pct = "n/a" if r["retention"] is None else f"{r['retention']:.0%} ({r['retained']}/{r['applied']})"
        row = f"| `{r['name']}` | {r['description']} | {r['applied']} | {pct} |"
        if with_shift:
            shift = r.get("score_shift")
            row += " n/a |" if shift is None else f" {shift:+.3f} |"
        rows.append(row)
    return "\n".join(rows)


def format_markdown(report: dict, source: str) -> str:
    base = report["baseline_caught"] / report["seeds"] if report["seeds"] else 0
    return (
        f"# Email evasion test results\n\n"
        f"Generated by `phishing-detector/ml/email_evasion_eval.py` on {date.today().isoformat()}. "
        f"Seeds: {report['seeds']} phishing emails from {source}. The combined email verdict catches "
        f"{report['baseline_caught']} of them ({base:.0%}). Each trick below is applied to those "
        f"{report['baseline_caught']} emails, and the table shows how many are still caught.\n\n"
        f"{format_table(report)}\n\n"
        f"Lowest first. \"Applied to\" counts only emails the trick actually changed. \"Average score change\" is the "
        f"mean move in the 0-to-1 combined score (the verdict flips at 0.5), so it shows a weakened check even when the "
        f"verdict held.\n\n"
        f"**How to read this.** The sample is tiny, so one email is worth about "
        f"{100 / max(report['baseline_caught'], 1):.0f} percentage points. Treat each row as a pointer to look closer, "
        f"not as a rate. This measures the combined email verdict only; it does not measure false alarms, "
        f"and the tricks are my approximations of what an attacker might do. The emails were written for "
        f"this project with help from Claude, an AI model, and a real attacker would adapt after seeing a result. The \"control\" rows should stay "
        f"near 100%; if they do not, something is wrong with the test or the detector.\n"
    )


def load_seeds(path: str | None) -> tuple[list[str], str]:
    source_path = Path(path) if path else DEFAULT_SEEDS
    seeds = []
    for line in source_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        if row.get("label", 1) == 1 and isinstance(row.get("text"), str):
            seeds.append(row["text"])
    label = f"a file you supplied ({source_path.name})" if path else "the hand-written set in ml/data/modern_email_eval.jsonl"
    return seeds, label


def default_detector():
    import predict_email as pe  # loads the models, so only when actually running

    return (lambda raw: pe.predict_email(raw)["is_phishing"]), (lambda raw: pe.predict_email(raw)["confidence"])


def tricked_emails(seeds: list[str], transforms=TRANSFORMS, rng_seed: int = 7) -> list[dict]:
    """Every trick applied to every seed it changes, as {"trick", "source", "text"} rows.

    This lets another detector (the browser extension's on-device check) be measured on exactly the
    same edited emails. The edits are random in places, so they are not the same ones `run` makes,
    which only edits the emails this detector catches.
    """
    rows = []
    for name, fn, _description, _kind in transforms:
        rng = random.Random(f"{rng_seed}:{name}")
        for email in seeds:
            changed = fn(email, rng)
            if changed != email:
                rows.append({"trick": name, "source": email, "text": changed})
    return rows


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--seeds-file", help="JSON-lines file with a 'text' field per email (default: the hand-written set)")
    parser.add_argument("--markdown", help="also write the results to this markdown file")
    parser.add_argument("--source-label", help="how to describe the seed list in the markdown output")
    parser.add_argument("--dump-tricks", help="write every tricked email to this JSON-lines file, for measuring another detector")
    args = parser.parse_args()

    seeds, source = load_seeds(args.seeds_file)
    source = args.source_label or source
    if not seeds:
        sys.exit("No seed emails.")
    if args.dump_tricks:
        rows = tricked_emails(seeds)
        Path(args.dump_tricks).write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
        print(f"wrote {len(rows)} tricked emails to {args.dump_tricks}\n")
    is_caught, score_of = default_detector()
    report = run(is_caught, seeds, score_of=score_of)
    print(f"{report['seeds']} seed emails from {source}; the detector catches {report['baseline_caught']}.\n")
    print(format_table(report))
    if args.markdown:
        Path(args.markdown).write_text(format_markdown(report, source), encoding="utf-8")
        print(f"\nwrote {args.markdown}")


if __name__ == "__main__":
    main()
