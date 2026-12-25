# Project scope

**Goal:** a phishing detector for links, web pages and emails that is honest about its limits and built with a security mindset.

This page says what the project covers, what it does not, and where each part stands as of 2026-12-25. Numbers are from [`DETAILS.md`](DETAILS.md) and the results files in `docs/`; where a sample is small, that is said.

## In scope

| Part | What it does | Where it stands |
|---|---|---|
| URL model | Scores a URL from its text, after a known-site check | 91.7% accuracy on 6,953 held-out URLs from websites it never saw in training (with the known-site check). It caught 88.2% of the OpenPhish feed on 2026-12-25, but only 69.8% of the OpenPhish links from June to December 2026 on websites it had not seen |
| Email API (`/predict/email`) | Combines link scoring (50%), sender and header checks including SPF, DKIM and DMARC (30%) and a text model (20%) | On 56 hand-written modern emails it caught 13 of 18 phishing emails and flagged 1 of 38 legitimate ones. On reworded versions it caught 21 of 36 and flagged 0 of 38. The set is small |
| PhishSeeker (Chrome) | Scores links and pages on the device with no network requests by default, checks a pasted email on the device ("Check an email"), and warns about risky downloads from the file name and link (the file is never opened) | 129 automated tests, plus a scripted real-Chrome check (hover badge, late login form, popup, Trust button, download warnings, on local pages). The email page was run end to end in Chrome |
| Dashboard | URL and email scanning in a browser (Plotly Dash), with an optional "Explain in plain words" button | Calls the API's URL, email and explanation endpoints; the explanation helper has automated tests, the Dash page itself does not |
| Optional explanations (`/explain/email`) | An AI model writes a plain-language explanation; the model is treated as untrusted and the verdict stays rule-based | Off by default. Tried against a real model in a small hand test |
| Security work | Threat model, fixes, evasion testing for URLs and emails, CI, Docker and tests | 15 findings (PS-01, PS-02, PS-03, PS-04, PS-06 and PS-13 fixed; PS-08 partly fixed; PS-07 resolved by removing the Terraform); evasion results in `docs/EVASION_RESULTS.md` and `docs/EMAIL_EVASION_RESULTS.md` |

## Out of scope for now

* **Blocking.** PhishSeeker warns; it never blocks a page.
* **Reading an inbox.** Emails are checked only when pasted into the dashboard, the extension's email page or sent to the API. The extension never reads a webmail page.
* **Hosting and accounts.** Nothing here is deployed. The unused Terraform configuration was removed, and a scan-history database is only an idea. There are no user accounts.
* **Automatic retraining.** Both models were retrained by hand on 2026-12-25, which replaced an earlier rule to wait until after 2026-12-31. A new retraining needs before and after numbers on the same tests, including any that get worse. The first-version DistilBERT model was removed (see [`DETAILS.md`](DETAILS.md)).
* **Calibrated probabilities.** The extension's score is a risk score, not a percentage chance.
* **Sending data to third parties by default.** The extension makes no network requests unless the user turns on the PhishTank list, which is downloaded whole and compared on the device. The explanation endpoint is off unless an operator turns it on, and then sends the first 4,000 characters of the email to the model provider.

## Known weak spots

* The email text model alone misses 8 of 18 modern phishing emails and 25 of 36 reworded ones, so links and headers carry the verdict. In the API, emails with no links are mostly missed (see PS-12); the extension's on-device check can still flag some of them from the sender and wording.
* The extension says "can't tell from the link" for shared documents, forms and short links, so phishing there gets no warning unless another check finds something. The API has no such rule and rates those links too high.
* Phishing hosted on free shared hosting or behind a trusted site's redirect is caught less often (PS-11 and PS-12).
* Threat-model findings still open: PS-11 and PS-12 are measured evasion weaknesses that are not fixed. PS-08 is partly fixed (model hashes, pinned Actions, blocking audit; no CodeQL or image scan) and PS-09 is documented, not changed in code. PS-05, PS-14 and PS-15 are accepted and PS-10 is informational.

## Ground rules

* Report only numbers that were measured, with the sample size.
* Keep the extension's promise: nothing leaves the device by default.
* Treat anything an attacker writes (an email, a page) as untrusted input, including what an AI model says about it.

## Possible next steps

* Show the optional explanation in the dashboard.
* Unwrap known redirects before scoring links, and give the sender and authentication checks more weight when an email has no links.
* Try the extension's email check on real mail (kept out of the repository) and compare it with the API's verdict.
* Grow the email test set with real mail (kept out of the repository) before changing any weights.
