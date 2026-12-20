# PhishSeeker browser extension

Scores links and pages for phishing risk entirely on the device. It runs the same URL model as the API (ported to JavaScript), plus page-level checks only a browser can do. It makes no network requests.

## What it does

* **Toolbar badge and popup:** a 0-100 risk score for the current page, a level (safe / suspicious / likely phishing), and the plain-English reasons.
* **Hover badge:** hover a link to see the risk of where it goes before you click.
* **Page checks:** a password field on an unencrypted page, a password form that posts to a different website or a raw IP, a brand name in the title of a login page on an unrelated domain, automatic redirects to another site, fake-alert wording, and hidden cross-site frames.
* **Check an email:** the popup's "Check an email" link opens a page where you paste an email. It scores every link with the URL model and checks the sender name against the real brand domains, Reply-To mismatches, SPF/DKIM/DMARC failures (only failures raise the score), urgent wording, generic greetings, links whose shown address differs from the real one, and links to raw IP addresses. Evidence is combined the same way as for pages. It reads multipart, base64 and quoted-printable messages, runs entirely on the device, and keeps nothing. It never reads your webmail page.
* **Download warnings:** when a download starts, PhishSeeker looks at its file name, the type the server declared and the link, never at the file. It warns about a program or script dressed up as a document (`invoice.pdf.exe`, hidden text-direction characters, a long run of spaces), a name that contradicts the server's declared type, a program or script over plain http, and a download from a link the URL model rates as dangerous. A "!" badge appears on the tab in front and the popup lists the warnings, with a Dismiss button. It does not block anything and it is not malware scanning: a harmful file with an ordinary name from an ordinary link passes. Turn it off in settings. It needs the `downloads` permission.
* **Trusted sites:** allowlist a site from the popup; manage the list in settings. Sites on shared hosting (`name.github.io`, `name.blogspot.com`, `name.vercel.app`) are allowlisted one by one, never as the whole host. Entries saved by earlier versions for a shared host such as `github.io` no longer match anything; remove them and allow the specific site again.

### How the score works

`score = 100 × (1 − (1 − url_risk) × (1 − page_risk))`

The URL risk is the model's probability (0 for well-known Tranco sites). The page risk is the sum of the triggered page signals' points, capped at 100, and counted at 30% on well-known sites. Evidence can only raise the score, and several weak signals add up. Levels: below 35 safe, 35-69 suspicious, 70 and above likely phishing. The thresholds and signal points are hand-set and live in `src/scoring.js` and `src/pagesignals.js`. The model's probabilities are not calibrated, so this is a risk score, not a percentage chance.

## Build and load

```bash
cd extension
npm run build        # writes dist/chrome and dist/firefox
npm test             # model parity + page-signal tests
```

* **Chrome / Edge / Brave:** open `chrome://extensions`, enable Developer mode, **Load unpacked**, choose `extension/dist/chrome`.
* **Firefox:** open `about:debugging#/runtime/this-firefox`, **Load Temporary Add-on**, choose `extension/dist/firefox/manifest.json`.

## Publish to Firefox Add-ons

```bash
cd extension
npm run build
npx web-ext lint --source-dir dist/firefox      # Mozilla's validator; currently 0 errors, 0 warnings
npx web-ext build --source-dir dist/firefox --artifacts-dir dist/packages --overwrite-dest
```

Upload `dist/packages/phishseeker-0.1.0.zip` at https://addons.mozilla.org/developers/. Notes for the listing:

* **Add-on ID:** `phishseeker@by-tayo.github.io` (set in `scripts/build.mjs`). It can't be changed after the first upload, so change it first if you want a different one.
* **Data collection:** declared as "none" in the manifest. The privacy policy is in `PRIVACY.md`; host it somewhere public (for example the repo's GitHub Pages) and paste the link or text into the listing.
* **Source code:** the extension has no build or minification step, so the uploaded files are the source. `model/*.json` are generated data files; reviewers can regenerate them with `phishing-detector/ml/export_js_model.py` as described below.
* **Reviewer notes:** the content script runs on all http/https pages because the page checks need the DOM; it sends data only to the extension's own background script.
* Bump `version` in `manifest.base.json` for every upload.

The Chrome build (`dist/chrome`) is not yet validated against the Chrome Web Store; it needs a developer account and a privacy-policy URL.

## How it is tested

`model/` is generated from the trained pickle by `phishing-detector/ml/export_js_model.py`, which also writes `test/fixtures/parity.json`: Python's own features, probabilities, known-site flags and reasons for about 2,000 URLs, including malformed ones. `test/parity.test.mjs` requires the JavaScript port to match. The same script writes `model/psl_private.json` (the Public Suffix List's private section, used only to tell sites on shared hosting apart) and `test/fixtures/site_key.json` to check that split the same way. Regenerate after retraining the model:

```bash
python phishing-detector/ml/export_js_model.py
```

The page-signal logic is pure (`src/pagesignals.js` takes a plain snapshot) and is tested without a browser. So is the email check (`src/emailcheck.js`, in `test/emailcheck.test.mjs`, including timing checks on crafted input). The download rules (`src/downloadcheck.js`, in `test/downloadcheck.test.mjs`) are pure too. The content script, popup and email page need a real browser and are not covered by automated tests; the email page was run once end to end in Chrome on 2026-12-19 (paste, worker, result).

To measure the email check on the hand-written email set, and on the same set after each evasion trick:

```bash
python phishing-detector/ml/email_evasion_eval.py --dump-tricks /tmp/tricks.jsonl
node extension/scripts/eval-emails.mjs --tricks /tmp/tricks.jsonl
```

On the same 56 hand-written emails it flags 13 of 18 phishing emails at "suspicious or worse" (score 35 or more) with 3 of 38 legitimate emails flagged, and 12 of 18 at "likely phishing" (70 or more) with none flagged. All three false alarms come from the URL model scoring one link in a legitimate email at 43 to 69. Among the 13 it flags at 35 or more, these tricks still got through: removing every link (5 of 13 still flagged, because the sender and wording checks remain), wrapping links in a trusted redirect (11 of 13), moving links to shared hosting (11 of 13) and the four-edit combination (11 of 13). Every other trick, including forged "passed" headers and encoded bodies, kept all of them. The edits are random, the cut-off differs from the API's, and the set is tiny (one email is about 8 points), so this is not a like-for-like comparison with the API. The checks were ported from the API's before this was measured and no weights were tuned on this set, but the set has been looked at, so expect worse on real mail.

## Layout

| Path | Purpose |
|---|---|
| `src/urlparse.js`, `src/psl.js`, `src/scorer.js` | Port of the URL model and its feature code |
| `src/pagesignals.js`, `src/scoring.js` | Page checks and the combined score |
| `src/emailcheck.js`, `email/` | On-device email check and its page |
| `src/downloadcheck.js` | File-name, type and link rules for download warnings |
| `src/background.js` | Service worker: scoring, per-tab results, badge |
| `src/content.js` | Reads the page, shows hover badges |
| `popup/`, `options/` | Extension UI |
| `scripts/build.mjs` | Builds per-browser manifests |
| `scripts/eval-emails.mjs` | Measures the email check on the hand-written email set |
| `scripts/make-icons.mjs` | Generates `icons/` (no dependencies) |
| `PRIVACY.md` | Privacy policy |

## Known limits

* Only runs on http and https pages; no tooltips inside cross-origin iframes.
* Download warnings use hand-set weights that were not measured on real downloads, so false alarms and misses on real traffic are unknown. A program or script from a trusted https site gets half credit for its type, and a download started in a background tab puts the badge on the front tab.
* Page checks are simple heuristics and will miss pages that hide their login form until after load or inside shadow DOM or canvas.
* The model sees URL text only, so a clean-looking URL on an attacker's own domain can pass.
* Long links with random-looking parts, such as the tracking links in newsletters (unsubscribe links, for example), can score high even though they are legitimate. When a high score has no specific reason behind it, the popup says so and that it can be a false alarm. Measured on the held-out URLs, requiring a second signal before "Likely phishing" would have softened about 23 real phishing links for each false alarm it fixed, so the verdict was not changed; adding such links as legitimate examples is planned for the next retraining.
* Tried in Chrome by the author on 2026-12-19: the toolbar badge and popup on a normal site (32, safe) and on a local test page (97, likely phishing, with the password-form and scare-wording reasons). A scripted real-Chrome check (`extension/scripts/browser_check.py`, run by hand) later covered the hover badge, a late login form, the popup, "Trust this site" and the download warnings on local test pages. Firefox: the build passes `web-ext lint`, but it has not been run in Firefox.
