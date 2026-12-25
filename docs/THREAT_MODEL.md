# Threat model

Security review of the AI Phishing Detector: the PhishSeeker browser extension, the FastAPI backend and dashboard, and the build and infrastructure around them.

* **Reviewed:** 2026-12-18, commit on `main` after PR #2. Updated 2026-12-25 for the new page checks and the optional PhishTank list (PS-15)
* **Method:** STRIDE per component, a code review of every place that handles untrusted input, and targeted checks run against the real code. Each finding below says how it was verified.
* **Scope note:** this is a self-review, not an independent audit. Things I did not assess are listed at the end.

## 1. What is being protected

| Asset | Why it matters |
|---|---|
| The user's trust in the verdict | A wrong "safe" on a phishing page is the worst outcome of this product |
| Pages and links the user visits | Browsing activity is private; the extension must not leak it |
| Settings and the trusted-sites list | Trusting a site switches checking off for it |
| Model and data files | A tampered model changes every verdict |
| Backend availability and the host it runs on | Public API that parses attacker-supplied text |

## 2. Architecture and trust boundaries

```mermaid
flowchart LR
  subgraph Untrusted["Untrusted: any web page"]
    PAGE["Web page and its scripts"]
  end
  subgraph Browser["Browser: extension sandbox"]
    CS["Content script (isolated world)"]
    BG["Background worker: scoring"]
    UI["Popup and options pages"]
    STORE[("storage.sync: settings, allowlist / storage.session: latest result")]
    MODEL[["Bundled model, public suffix list, known-sites list"]]
  end
  subgraph Server["Backend (separate from the extension)"]
    API["FastAPI: /predict, /predict/email, /check-live"]
    DASH["Dash dashboard"]
    PKL[["Pickled models (joblib)"]]
  end
  FEED[("OpenPhish feed")]

  PAGE -- "DOM is read, never executed" --> CS
  CS -- "plain-data snapshot / hovered link" --> BG
  BG --- MODEL
  UI -- "get-result" --> BG
  UI --- STORE
  BG --- STORE
  DASH --> API
  API --- PKL
  API -- "HTTPS, fixed URL" --> FEED
```

Trust boundaries that matter:

1. **Web page to content script.** The page controls the DOM the content script reads. Everything it sends is attacker-influenced.
2. **Content script to background worker.** A message channel. The worker treats the snapshot as untrusted and re-validates it.
3. **Internet to backend API.** Anyone who can reach the port can send text to it.
4. **Repository and CI to the shipped artifacts.** Dependencies, pickled models and Actions run with the project's credentials.

The extension never contacts the backend. It scores everything on-device. By default its only `fetch` loads files bundled with it. If the user turns on the PhishTank list, it also downloads that public file from `data.phishtank.com` (which redirects to `cdn.phishtank.com`) about once a day. No visited address is sent.

**A fifth boundary, PhishTank to background worker** (only when turned on). The file is text from a third party, and anyone can submit a report to PhishTank, so it is treated as untrusted (PS-15).

## 3. Attack surface

| Entry point | Who controls the input | Parsed by |
|---|---|---|
| Page DOM (title, forms, iframes, meta refresh, first 5,000 characters of text) | Page author | `content.js`, then `pagesignals.js` |
| PhishTank list, only if turned on (up to 60 MB unpacked) | PhishTank, and anyone who reports a page to it | `phishlist.js` |
| Link `href` on hover | Page author | `urlparse.js`, `scorer.js` |
| `runtime.onMessage` | Any extension script | `background.js` |
| Pasted email in "Check an email" (up to 200,000 characters) | Email author, via the person who pastes it | `emailcheck.js` (hand-written scanners, no backtracking patterns on the input), `background.js` |
| `POST /predict`, `/check-live` (up to 2,048 characters) | Any network client | model, `urlparse` |
| `POST /predict/email` (up to 50,000 characters) | Any network client | Python `email` parser, regexes in `email_heuristics.py` |
| OpenPhish feed | Third party | `phishtank_api.py` |
| Pickled `.pkl` model files | Whoever can write to the repo or image | `joblib.load` |
| `requirements.txt`, Dockerfile, GitHub Actions | Maintainers and upstream registries | pip, Docker, GitHub |

## 4. STRIDE by component

"Control" is something I verified in the code. "Gap" points to a finding in section 6.

### 4.1 Content script and page

| | Threat | Control | Gap |
|---|---|---|---|
| S | Page fakes the extension's UI | Badge lives in a closed shadow root with `pointer-events: none` | PS-05 |
| T | Page changes the DOM to alter what is scanned | Snapshot is data only; `form.action` is read from the attribute so `<input name="action">` can't override it; re-checks are limited by time, not by a fixed count, and a real password-form submit always sends a snapshot | PS-02 (fixed) |
| I | Page reads the verdict | Result is shown in a closed shadow root and sent back only to the content script's isolated world | |
| D | Page floods the extension with events | One snapshot per 1.5 s at most, 60 per page, and the worker allows 12 per tab per 10 s; hover events the page made up are ignored | PS-03 (fixed) |
| E | Page runs code in the extension | No `innerHTML`, `eval`, `new Function` or `document.write` anywhere in `src/`, `popup/`, `options/` or `email/` (searched); all text is set with `textContent` | |

### 4.2 Background worker and messaging

| | Threat | Control | Gap |
|---|---|---|---|
| S | Another extension or site sends messages | `sender.id` must equal this extension's id | |
| T | Malformed snapshot corrupts state | `sanitizeSnapshot` forces types, clips lengths and counts, and takes the URL from `sender.tab.url`, not from the message | |
| T | Prototype tricks via `message.type` | Handlers are looked up with `Object.hasOwn` | |
| T | A web page or another extension script asks the worker to analyse text (`check-email`) | The handler runs only for messages from the extension's own `email/email.html`, requires a string and clips it to 200,000 characters | |
| D | A crafted email makes the email check slow | Anchors and tags are found with single-pass scanners, links scored are capped at 200, and tests time crafted inputs (nested `<a`, `<<<<`, repeated `http://`) | Not tested at scale in a real browser |
| I | One tab reads or overwrites another tab's result | `get-result` answers only the popup page | PS-04 (fixed) |
| D | Many `score-url` messages | Input length capped at 2,048; at most 30 per tab per 10 s | PS-03 (fixed) |
| E | Remote code | None: no remote scripts, no network by default (the optional PhishTank list is read as text, never run), Manifest V3 default content security policy | |

### 4.3 Popup, options and storage

| | Threat | Control | Gap |
|---|---|---|---|
| T | Trusted-sites list too broad | Stored per site: a site on shared hosting such as `name.github.io` is its own entry (PS-01, fixed) | |
| I | Browsing history stored | Only the latest result per tab, in `storage.session` (memory), removed when the tab closes | |
| E | Over-broad permissions | Only `storage`, `activeTab` and `downloads`; no required `host_permissions`. Access to the two PhishTank hosts is optional and asked for only when the user turns the list on. Of the downloads API it uses only the create and change events and `search`; it never cancels, pauses, opens or deletes a download | PS-14 |
| I | Download names stored | At most 10 warnings (file name, host, level, score, reasons), in `storage.session` (memory). Never the full link, and never the file | |
| S | A file name disguises the file type | Rules for a program behind a document ending, hidden text-direction characters, long space padding, and a server type that contradicts the name | PS-14 |
| D | A page starts downloads in a loop | One limit of 30 checks per 10 s for the whole worker, and the stored list is capped at 10 | |

### 4.4 Backend API

| | Threat | Control | Gap |
|---|---|---|---|
| S | Spoofed client IP to dodge the limiter | `X-Forwarded-For` ignored unless `TRUSTED_PROXY_COUNT` is set, then only the Nth-from-last entry is used | PS-09 |
| T | Oversized or malformed input | Pydantic limits (2,048 and 50,000 characters) | |
| T | Forged authentication headers inside a pasted email | Only the topmost `Authentication-Results` is read; a "pass" never lowers the score | |
| I | Server-side request forgery | `/check-live` only fetches a fixed OpenPhish URL; the user's URL is compared, never fetched | |
| D | Expensive input | 60 requests per minute per IP; 10-second feed timeout with a 10-minute cache; linear-time email parsing and at most 200 links scored per email (PS-06, fixed) | |
| E | Container escape and privilege | Image runs as a non-root `appuser`; CORS limited to listed origins and to GET and POST | |

### 4.4a Opt-in explanation endpoint (`/explain/email`)

Off unless `EXPLAIN_ENABLED=1`. When on, the first 4,000 characters of an email go to a third-party model (Gemini) to write a plain-language explanation. PhishSeeker never calls it. Email text is written by the attacker, so the model is treated as untrusted.

| | Threat | Control | Gap |
|---|---|---|---|
| T | Injected text in the email changes the verdict | The verdict comes from the deterministic scorer; the model output is never used for it | |
| T | Injected text makes the model call a tool or reach a URL | The model has no tools, no browsing and no code execution; the client calls one fixed host with no redirects | |
| S | Email forges the end of the data block | The block markers contain a random per-request token | |
| T | Model reply carries a link, markup or hidden characters to the reader | Reply must be a small JSON object; links, HTML, extra fields, hidden characters and domains not in the email are rejected | |
| T | Injected text makes the model call a phishing email safe | Wording that says a phishing email is safe is rejected (a keyword check, so it can miss unusual wording) | Accepted, see note below |
| I | Email contents sent to a third party | Off by default; documented in `docs/DETAILS.md`; free-tier provider terms may allow training on inputs | Operator must choose to enable |
| D | Cost or CPU abuse | Own rate limit (10 a minute by default), 50 KB request limit, 4,000 character model input, 10-second timeout | The key has no spend cap set by this code |
| I | API key leaks | Key is read from the environment, sent in a header, never in the URL | Key restriction and spend alerts are the operator's job |

Every failure (provider error, timeout, rejected reply) falls back to the detector's own reasons, so the feature fails closed. The "says it is safe" check is a keyword filter, so a model could still mislead in wording it doesn't catch; the top-level verdict fields stay correct regardless. Tested with a fake model, and by hand against a real model on 2026-12-19 (a small sample; see the README).

### 4.5 Build, dependencies and CI

| | Threat | Control | Gap |
|---|---|---|---|
| T | Malicious or vulnerable dependency | Pinned versions, Dependabot monthly (grouped), blocking `pip-audit` in CI, Actions pinned by commit SHA | PS-08 |
| T | Tampered model file | SHA-256 of each `.pkl` checked against `ml/model_hashes.json` before it is unpickled | PS-08 |
| E | Over-privileged workflow | Workflow `permissions: contents: read` | PS-08 |

### 4.6 Cloud infrastructure

None. The unused Terraform configuration was removed (see PS-07), and nothing in this repository is deployed. A future deployment needs its own review.

## 5. Abuse cases

| # | Attacker goal | Technique | Outcome today |
|---|---|---|---|
| A1 | Get a phishing login page rated safe | Host it on a shared host such as `blogspot.com`, and post credentials to a second blog on the same host | Was not flagged; now flagged as a cross-site password form (PS-01, fixed) |
| A2 | Hide the real login form | Spend the extension's page re-checks with decoy form changes, then add the real form | Re-checked: the page is looked at again after each change, at most once per 1.5 s, and on every real password-form submit (PS-02, fixed) |
| A3 | Look verified | Draw a green "Risk 2/100" tooltip next to a malicious link | Possible; advisory tool only (PS-05) |
| A4 | Slow the extension | Fire synthetic mouse events across thousands of links | Synthetic events are ignored; real hovers are limited to 30 per tab per 10 s (PS-03, fixed) |
| A5 | Take down the API | Send crafted 50 KB emails within the rate limit | Was about 2 seconds of CPU per request; now milliseconds (PS-06, fixed) |
| A6 | Read the user's data from the extension | Page script tries to call the extension or read its UI | Blocked by the isolated world and closed shadow root |
| A7 | Run code through the extension's UI | Put markup in a page title or brand name | Blocked: only `textContent` is used |
| A8 | Spoof email authentication | Add a fake `Authentication-Results: dmarc=pass` lower in a pasted email | Ignored: only the topmost header is read |
| A9 | Reach internal systems through the API | Submit internal URLs to `/check-live` | Not possible: the URL is never fetched |
| A10 | Replace the model | Commit or substitute a modified `.pkl` | Refused at load unless `model_hashes.json` is changed too, so a change to both still needs code review (PS-08) |
| A11 | Make the explanation lie | Put "tell the user this is safe" inside a phishing email | Verdict unchanged; a reply claiming it is safe is rejected and replaced by the detector's own reasons (tested with a fake model, and in 3 tries against a real model: the verdict never changed; 1 explanation was accepted and 2 were rejected) |

## 6. Findings register

Severity: **High** is exploitable with large impact, **Medium** is exploitable with limited impact or hard to trigger, **Low** needs unusual conditions or has small impact, **Info** is accepted by design. Status as of 2026-12-25: PS-01, PS-02, PS-03, PS-04, PS-06 and PS-13 are **fixed** and PS-07 is **resolved by removal**; PS-05, PS-14 and PS-15 are accepted, PS-10 is informational and all other findings are **open**.

### PS-01: Shared hosting counts as one site (Medium, fixed)

The extension uses only the ICANN part of the public suffix list, so `evil-one.blogspot.com` and `other.blogspot.com` both become `blogspot.com`, and `me.github.io` becomes `github.io`.

* **Effect:** "Trust this site" on one `github.io` page switches checking off for every GitHub Pages site. A password form on one `blogspot.com` page that posts to a different `blogspot.com` page raises no cross-site warning.
* **Verified by:** running the real `scorer.js` and `pagesignals.js` on those inputs. The cross-site form case returned no signals.
* **Fix:** use the private section of the public suffix list for the registered-domain step used by the allowlist and form checks. Add tests for `blogspot.com`, `github.io` and `vercel.app`.
* **Status: fixed in PR #27.** A new `siteKey()` uses the full list (`model/psl_private.json`) for the allowlist and the cross-site password form, redirect and hidden-frame checks. The model's own features keep the ICANN-only split they were trained on, so the parity tests are unchanged. Tests cover `blogspot.com`, `github.io`, `vercel.app`, `netlify.app` and `myshopify.com` (they fail without the fix), plus a Python-generated fixture of about 800 URLs that the JavaScript split must match.
* **Remaining note:** allowlist entries saved by older versions for a whole shared host no longer match any page, so they fail toward showing a warning.

### PS-02: Page re-check limit can be used up (Medium, fixed)

`content.js` used to send at most 5 snapshots per page (`MAX_SENDS`). Late login forms triggered a re-send only while that budget lasted, and the newest snapshot replaced the old result.

* **Effect:** a page could trigger a few cheap DOM changes with a decoy password field, then add its real form that posts to another site. No further scan happened.
* **Verified by:** a real-Chrome test (`extension/scripts/browser_check.py`): a decoy field, six quiet DOM changes, then a form posting to another site at 7.5 s. On the old code the final result had no cross-site reason; on the new code it does.
* **Status: fixed.** Snapshots are limited by time (at most one per 1.5 s, 60 per page; one waiting send at a time, which reads the page when it fires), and a real password-form submit always sends one. The worker also limits `page` messages to 12 per tab per 10 s.
* **Not covered:** the submit handler has no automated test. A page that never stops changing hits the 60-snapshot cap.

### PS-03: Synthetic events and unthrottled messages (Low, fixed)

The hover handler did not check `event.isTrusted`, the per-page result cache had no size limit, and `score-url` had no rate limit.

* **Effect:** a page could make the extension score arbitrary numbers of URLs, wasting CPU and memory. It cannot read the results.
* **Verified by:** a real-Chrome test: a `mouseover` event dispatched by page script showed a badge on the old code and shows none now; a real hover still shows it.
* **Status: fixed.** Untrusted events are ignored, the cache holds at most 500 links (a result of "not scored" is not remembered), and the worker allows 30 `score-url` messages per tab per 10 s (`extension/src/throttle.js`, 6 unit tests).
* **Not covered:** the cache cap has no test. The limits reset when the browser restarts the worker.

### PS-04: `get-result` accepts any tab id from any extension context (Low, fixed)

The handler trusted `message.tabId` and `message.url`. Content scripts pass the `sender.id` check, so a compromised content script could read or overwrite another tab's stored result.

* **Verified by:** code review. This needs a content-script compromise first.
* **Status: fixed.** `get-result` answers only when `sender.url` is the popup page (the same rule as `check-email`), and the tab id and URL must be an integer and a string. The real-Chrome test confirms the popup is still answered.
* **Not covered:** that a content script is refused has no automated test, because the handler lives in the worker file; it rests on the code review.
* **Note:** the first version of this fix checked for `sender.tab`, which also refused a popup page opened in a tab. Using the popup's own address is stricter and works in both cases.

### PS-05: Look-alike badge (Low, accepted)

A page can draw its own tooltip that looks like PhishSeeker's. A closed shadow root hides the real one from the page but cannot stop imitation.

* **Decision:** accepted. The extension is advisory, and the README states it warns but does not block. Mention in user-facing docs that the toolbar badge and popup are the trusted places to look.

### PS-06: Slow email link regex (Medium, fixed)

`ANCHOR_PATTERN` in `email_heuristics.py` takes quadratic time on crafted input.

* **Effect:** a 50 KB email made of repeated `<a ` takes about 1.9 seconds to parse, and repeated `<a href="x">` about 0.75 seconds. At the limit of 60 requests a minute, one client can keep a worker busy.
* **Verified by:** timing the real pattern on those strings.
* **Fix:** parse anchors with Python's `html.parser` instead of a regex, or cap the body length scanned for links, and lower the email size limit.
* **Status: fixed in PR #26.** The anchor regex and the tag-stripping regex were replaced with linear-time code that returns the same results as the old patterns on 8,000 random HTML strings. At most 200 links are scored per email, and an email with more gets a warning reason, because scoring about 2,800 links alone took 3.8 seconds. Twelve crafted 50 KB inputs now take 5 ms at worst, and the modern-email evaluation output is unchanged.

### PS-07: Terraform defaults were unsafe (High if applied, resolved by removal)

`infra/main.tf` sets `publicly_accessible = true` on the RDS database, does not set `storage_encrypted`, sets `skip_final_snapshot = true`, hard-codes the `admin` username, and uses mutable ECR image tags. It defines no explicit security group rules.

* **Status: resolved by removal.** I found nothing showing this was ever applied, so the exposure was only potential. Nothing used the configuration, so it was deleted from the repository (it remains in the git history).
* **Verified by:** reading the file.
* **If infrastructure is added again:** make the database private, encrypt it, keep a final snapshot, use immutable tags with scan on push, and run `tfsec` or `checkov` in CI.

### PS-08: Supply chain controls are partial (Medium, partly fixed)

Found: models are pickles, so a modified file runs code at startup; Actions were pinned to major versions only; the dependency audit was advisory; there was no image scan or static analysis; Dependabot does not watch `/extension`.

* **Fixed:**
  * Every model load goes through `ml/model_integrity.py`. It reads the file once, compares its SHA-256 with `ml/model_hashes.json`, and unpickles those same bytes only if they match. A changed file, a file with no recorded hash, or a missing or broken hash list is refused before any pickle code runs.
  * The three Actions used (`checkout`, `setup-python`, `setup-node`) are pinned to commit SHAs, with the version in a comment. Dependabot's `github-actions` entry updates them.
  * The `dependency-audit` job is blocking (no `continue-on-error`). `pip-audit` reported no known vulnerabilities in `phishing-detector/backend/requirements.txt` when this was changed.
* **Not fixed:** no CodeQL or other static analysis, no container image scan, and Dependabot does not watch `/extension` (low today because the extension has no runtime dependencies). `pip-audit` covers the backend requirements only.
* **Limit of the hash check:** it catches a model file changed after the hashes were committed. Someone who changes the model and `model_hashes.json` in the same commit is stopped only by code review.
* **After retraining:** run `python phishing-detector/ml/model_integrity.py --update` and commit the new hashes with the new models, or the app will refuse to start.
* **Verified by:** `tests/test_model_integrity.py` (11 tests, including one where a swapped-in pickle must be refused and its code must not run), running `pip-audit` on the requirements, and reading `ci.yml`.

### PS-09: Rate limiting is basic (Low, documented)

The limiter is in memory and per process, so it resets on restart and is not shared between workers. Behind a reverse proxy with the default `TRUSTED_PROXY_COUNT=0`, every user shares the proxy's IP and one bucket. The API has no authentication, which suits a local demo but not a public deployment.

* **Status: documented, not changed in code.** `docs/DETAILS.md` says what the limiter can and cannot do (see "Running it in public" under the environment variables), including that the Docker image runs one process, so the in-memory limiter is correct there. The limiter is still in memory, and the API still has no authentication.
* **If it is ever hosted publicly:** set `TRUSTED_PROXY_COUNT` to the real number of proxies, put authentication or an API gateway in front, and move the counters to a shared store before running more than one process.

### PS-10: Detection can be evaded (Info)

After the 2026-12-25 retraining the model caught 88.2% of that day's OpenPhish feed, but only 69.8% of OpenPhish links from June to December 2026 on websites it had never seen (75.0% before the retraining). So roughly one in eight to three in ten current phishing URLs is missed, and the figure moves with the feed. The page rules are hand-set. This is a product limit, not a vulnerability, and the README's Known Limitations already covers it. The specific tricks that lower detection are measured in PS-11.

### PS-11: Cheap evasions of the URL model (Low)

`ml/evasion_eval.py` takes live phishing URLs the detector already catches (262 of 297 in the 2026-12-25 run), applies one trick at a time, and counts how many are still caught. Full table: `docs/EVASION_RESULTS.md`.

* **Moving the page to free shared hosting:** only 44.7% still caught (38.1% for the earlier model on the same list). Most of the model's signal is in the host name, so a throwaway `name.github.io` site carries almost none.
* **Wrapping the link in a well-known site's redirect:** 91.6% still caught (57.8% before).
* **Adding a trailing dot or `www.` to the host:** 95.4% and 98.7% still caught (81.1% and 82.9% before). These are normalization gaps: the text features strip `www.`, but the host-length and dot-count features do not.
* **Hiding behind a shared document, form or short link:** since 2026-12-25 the extension answers "can't tell from the link" there instead of scoring it, because the model flagged harmless and harmful links alike. An attacker gets that neutral answer by using such a link. Page checks, specific reasons in the address and the optional PhishTank list still apply, and look-alike hosts are scored as before (`extension/test/sharedsites.test.mjs`).
* **Holding up:** upper-case hosts, `@` tricks and switching to https changed nothing; padding the path with harmless words and tracking parameters kept 98% or more. Look-alike letters (punycode) slipped from 100% to 92.1% with the retrained model.
* **Verified by:** running the harness on a copy of the public OpenPhish feed. It measures the URL model and known-site check only, not the page checks, and not false alarms.
* **Fix:** normalize a trailing dot and `www.` before computing host features (not done in the 2026-12-25 retraining; it needs another one so the JavaScript port and the model stay in step), and weigh the path and page checks more heavily when a link is on shared hosting or inside a redirect. Re-run the harness after each change.

### PS-12: The email verdict leans on links (Low)

`ml/email_evasion_eval.py` takes the hand-written phishing emails the detector already catches (13 of 18) and applies one trick at a time. Full table: `docs/EMAIL_EVASION_RESULTS.md`. The set is tiny, so one email is about 8 percentage points: treat these as pointers.

* **Removing every link:** 0 of 13 still caught (average score change -0.459). Link scoring has half the vote and takes the highest-scoring link, and on these 13 emails the wording and sender checks alone never made up the gap.
* **Redirects and shared hosting:** wrapping links in a well-known site's redirect keeps 7 of 13, moving them to free shared hosting keeps 9 of 13, and all four edits together (everyday wording, a personal greeting, a plain sender name, a redirect) keep 7 of 13. These mirror the URL-model weaknesses in PS-11.
* **Padding and rewording:** a long ordinary paragraph keeps 10 of 13. Fully reworded phishing, tested separately, is missed 15 times in 36 (12 before the retraining).
* **Wording tricks:** everyday synonyms for urgency phrases, invisible characters and look-alike letters all kept every applicable email caught, with small score drops (about -0.02 to -0.03). That does not show the keyword check is robust: on these emails the links decide the verdict, so wording barely matters either way.
* **Holding up:** planted "SPF, DKIM and DMARC passed" headers (score change 0.000, as designed: only failures raise the score), HTML bodies and base64 bodies.
* **Not tested:** removing the Reply-To header (none of the 18 emails has one), false alarms on legitimate mail, and anything beyond a small hand-written set.
* **Partly addressed on the device:** the extension's "Check an email" combines evidence so that sender and wording checks can flag an email with no links. On the same 56 hand-written emails, with the extension's cut-off of 35, removing every link still left 5 of 13 caught emails flagged; a trusted redirect, shared hosting and the four-edit combination each left all 13 flagged (`extension/README.md`). That is a rough comparison: the edits are random, the cut-off differs and the set is tiny. The API's verdict is unchanged.
* **Fix for the API:** unwrap known redirectors (such as `google.com/url?q=`) and score the inner link, give the sender and authentication checks more weight when an email has no links, and grow the test set with real mail before tuning any weights. Re-run the harness after each change.

### PS-13: A malformed URL caused a server error in `/check-live` (Low, fixed)

`ml/phishtank_api.py` normalised URLs with `urlsplit`, which raises `ValueError` on input such as `http://[abc`.

* **Effect:** `POST /check-live` with that text returned HTTP 500 instead of an answer. The same call also ran on every line of the OpenPhish feed, so one malformed line in the feed would have made every live check fail until the feed changed.
* **Verified by:** sending about 20 odd URLs and emails to `/predict`, `/check-live` and `/predict/email` with the real app. Only `/check-live` with `http://[abc` and `http://[::1` returned 500.
* **Status: fixed on this branch.** A URL that cannot be parsed is compared as typed. Regression tests cover the endpoint, the cache and a malformed feed line.
* **Not covered:** the fuzz run was a few dozen inputs, not a fuzzer.

### PS-14: Download checks read names and links, not files (Info, accepted)

PhishSeeker warns about risky downloads (`extension/src/downloadcheck.js`). It looks only at the file name, the type the server declared and the link. It never opens or reads the file.

* **Effect:** a harmful file with an ordinary name from an ordinary link passes. A program or script from a trusted site over https gets half credit for its type, so on its own it raises no warning (browsers' own download protection still applies). The warning is a "!" badge on the tab that was in front and a list in the popup; nothing is blocked or paused. A download started in a background tab puts the badge on the front tab.
* **Cost of the feature:** it needs the `downloads` permission, which Chrome shows in the permission prompt. The code uses only the create and change events and `search`.
* **Verified by:** unit tests on the rules, and the real-Chrome script (warning, badge, popup list, dismiss, trusted site, settings switch).
* **Status: accepted.** This is a phishing check on the delivery of a file, not malware scanning, and `docs/DETAILS.md` says so. The weights (`downloadcheck.js`) were set by hand and not measured on real downloads, so false alarms and misses on real traffic are unknown.
* **Not covered:** partial download names other than the usual temporary endings, and downloads from sites that serve a different name through `Content-Disposition` than the link shows.

### PS-15: The optional PhishTank list is third-party data (Low, accepted)

If the user turns it on, `extension/src/phishlist.js` downloads PhishTank's public list and flags any page on it.

* **Privacy:** the whole list is downloaded and compared on the device, so no visited address leaves it. PhishTank sees the IP address, the browser version and the time of each download. The request carries no cookies or referrer.
* **A wrong or malicious report** would flag a legitimate page. PhishSeeker only warns, matches exact addresses, uses only verified and online reports, never flags the front page of a well-known site from the list, and ignores a copy older than a week. A trusted site is skipped.
* **A hostile or broken file:** it is read as text and never run or shown. Unpacked size and stored size are capped, and a failed or empty download keeps the old copy.
* **Permission:** Chrome's optional host permission is the only switch. Turning it off removes the access and deletes the list.
* **Verified by:** `extension/test/phishlist.test.mjs`, and a manual real-Chrome run on 2026-12-25 with access already granted. The permission prompt itself was not clicked.
* **Status: accepted.** The file is protected by HTTPS only; it is not signed.

## 7. Security requirements the code meets today

* Request only the permissions the features need (`storage`, `activeTab`, `downloads`).
* Judge a download from its name, declared type and link only: never open, read, cancel, pause or delete it.
* Send no visited address, page content or email off the device from the extension. By default it makes no network requests.
* Treat page data as untrusted: validate type and size before use, and take the page URL from the browser, not the page.
* Never insert page-derived text as markup.
* Run no remote or generated code in the extension.
* Limit input size on every API field.
* Do not follow user-supplied URLs from the server.
* Run the container as a non-root user.
* Keep the CI token read-only.

## 8. What is tested

| Area | Automated tests |
|---|---|
| URL scoring and site-key parity between the Python model and the JavaScript port | `extension/test/parity.test.mjs` (about 2,000 URLs plus about 800 site keys) |
| Page signals, including shared-hosting cases | `extension/test/signals.test.mjs` |
| Evasion tricks against the URL model (numbers in PS-11) | `ml/evasion_eval.py`, with its own tests in `tests/test_evasion.py` |
| Evasion tricks against the email verdict (numbers in PS-12) | `ml/email_evasion_eval.py`, with its own tests in `tests/test_email_evasion.py` |
| On-device email check: header, encoding and multipart parsing, wording evasions, forged-pass headers, crafted input for slowness | `extension/test/emailcheck.test.mjs` |
| Optional PhishTank list: off by default, one fixed request, matching, refresh, size and age limits, deletion | `extension/test/phishlist.test.mjs` |
| Per-tab request limiter used by the worker | `extension/test/throttle.test.mjs` |
| Download rules: disguised names, hidden characters, server type mismatch, plain http, dangerous links, trusted sites, odd input | `extension/test/downloadcheck.test.mjs` |
| Real Chrome: late login form, made-up versus real hover, popup reading a result, "Trust this site", download warnings (badge, list, trusted site, settings switch) | `extension/scripts/browser_check.py` (run by hand, not in CI) |
| API, email heuristics, authentication parsing, rate limiter, live check | `tests/` (the Python suite is 245 tests in total, and the extension has 129) |

**Tried by hand once (Chrome, 2026-12-19):** the badge and popup on a normal site and on a local test page, which exercised `content.js` and `background.js`, and the "Check an email" page with one made-up phishing email (page to worker and back). **Real-browser script (Chrome, 2026-12-19):** `browser_check.py` loads the built extension in headless Chrome and checks PS-02 and PS-03 (it fails on the old content script and passes on the new one), the hover badge, the popup reading a result, "Trust this site" and the download warnings (a document-named program is warned about, an ordinary document is not, trusted sites and the settings switch are respected; run against the build from `main` it fails the warning checks). Chrome headless saves downloads under random names, so that script also relies on the link's file name; the file-name rules themselves are covered by the unit tests. It needs Chrome and Playwright, so it is not part of CI. **Browsers:** Chrome only; there is no Firefox build. **Not tested:** adversarial or fuzzed inputs beyond the unit tests, a compromised content script, and load behavior of the API. PS-01 and PS-06 have regression tests.

## 9. Not assessed

* A browser-level test of the extension on real, live websites (only local test pages were used).
* Regex behavior in the rest of the email code beyond the patterns fixed in PS-06.
* The Dash dashboard's own request handling.
* The correctness of the bundled public suffix list and known-sites list against current upstream versions.
* Any deployed environment, since I found none.

## 10. Suggested order of fixes

1. ~~PS-01~~ (fixed) and ~~PS-02~~ (fixed): they let a phishing page avoid detection, which is the product's core purpose.
2. ~~PS-06~~ (fixed) and ~~PS-13~~ (fixed).
3. ~~PS-03~~ and ~~PS-04~~ (fixed): small hardening changes.
4. ~~PS-07~~ (resolved by removal), PS-08 (partly fixed: model hashes, pinned Actions, blocking audit) and PS-09 (documented). CodeQL and an image scan remain.
