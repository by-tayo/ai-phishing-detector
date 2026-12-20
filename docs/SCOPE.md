# Project scope

**Goal:** a phishing detector for links, web pages and emails that is honest about its limits and built with a security mindset.

This page says what the project covers, what it does not, and where each part stands as of 2026-12-19. Numbers are from the README and the results files in `docs/`; where a sample is small, that is said.

## In scope

| Part | What it does | Where it stands |
|---|---|---|
| URL model | Scores a URL from its text, after a known-site check | 91.2% accuracy on 2,120 held-out URLs from websites it never saw in training (with the known-site check). Against live OpenPhish feeds it caught 74.7% to 86.7%, depending on the copy of the feed |
| Email API (`/predict/email`) | Combines link scoring (50%), sender and header checks including SPF, DKIM and DMARC (30%) and a text model (20%) | On 56 hand-written modern emails it caught 12 of 18 phishing emails and flagged 1 of 38 legitimate ones. The set is small |
| PhishSeeker (Chrome and Firefox) | Scores links and pages on the device with no network requests | 45 automated tests; tried by hand once in Chrome (badge, popup and page checks). Hover badge and Firefox not yet checked |
| Dashboard | URL and email scanning in a browser (Plotly Dash) | Calls the API's URL and email endpoints |
| Optional explanations (`/explain/email`) | An AI model writes a plain-language explanation; the model is treated as untrusted and the verdict stays rule-based | Off by default. Tried against a real model in a small hand test |
| Security work | Threat model, fixes, evasion testing for URLs and emails, CI, Docker and tests | 12 findings (PS-01 and PS-06 fixed); evasion results in `docs/EVASION_RESULTS.md` and `docs/EMAIL_EVASION_RESULTS.md` |

## Out of scope for now

* **Blocking.** PhishSeeker warns; it never blocks a page.
* **Reading an inbox.** Emails are scanned only when pasted into the dashboard or sent to the API.
* **Hosting and accounts.** The AWS setup is written as Terraform, and nothing in this repository shows it deployed; the scan-history database is planned. There are no user accounts.
* **Retraining.** The models are not retrained until after 2026-12-31. DistilBERT has not been retrained on the new URL dataset.
* **Calibrated probabilities.** The extension's score is a risk score, not a percentage chance.
* **Sending data to third parties by default.** The extension makes no network requests. The explanation endpoint is off unless an operator turns it on, and then sends the first 4,000 characters of the email to the model provider.

## Known weak spots

* The email text model is close to a coin flip on modern email, so links and headers carry the verdict. Emails with no links are mostly missed (see PS-12).
* Phishing hosted on free shared hosting or behind a trusted site's redirect is caught less often (PS-11 and PS-12).
* Six threat-model findings are still open: PS-02, PS-03, PS-04, PS-07, PS-08 and PS-09.

## Ground rules

* Report only numbers that were measured, with the sample size.
* Keep the extension's promise: nothing leaves the device by default.
* Treat anything an attacker writes (an email, a page) as untrusted input, including what an AI model says about it.

## Possible next steps

* Show the optional explanation in the dashboard.
* Unwrap known redirects before scoring links, and give the sender and authentication checks more weight when an email has no links.
* Move some email checks into the extension so they run on the device.
* Grow the email test set with real mail (kept out of the repository) before changing any weights.
