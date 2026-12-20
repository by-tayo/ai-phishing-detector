# PhishSeeker browser extension

Scores links and pages for phishing risk entirely on the device. It runs the same URL model as the API (ported to JavaScript), plus page-level checks only a browser can do. It makes no network requests.

## What it does

* **Toolbar badge and popup:** a 0-100 risk score for the current page, a level (safe / suspicious / likely phishing), and the plain-English reasons.
* **Hover badge:** hover a link to see the risk of where it goes before you click.
* **Page checks:** a password field on an unencrypted page, a password form that posts to a different website or a raw IP, a brand name in the title of a login page on an unrelated domain, automatic redirects to another site, fake-alert wording, and hidden cross-site frames.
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

The page-signal logic is pure (`src/pagesignals.js` takes a plain snapshot) and is tested without a browser. The content script and popup, which need a real browser, are not covered by automated tests.

## Layout

| Path | Purpose |
|---|---|
| `src/urlparse.js`, `src/psl.js`, `src/scorer.js` | Port of the URL model and its feature code |
| `src/pagesignals.js`, `src/scoring.js` | Page checks and the combined score |
| `src/background.js` | Service worker: scoring, per-tab results, badge |
| `src/content.js` | Reads the page, shows hover badges |
| `popup/`, `options/` | Extension UI |
| `scripts/build.mjs` | Builds per-browser manifests |
| `scripts/make-icons.mjs` | Generates `icons/` (no dependencies) |
| `PRIVACY.md` | Privacy policy |

## Known limits

* Only runs on http and https pages; no tooltips inside cross-origin iframes.
* Page checks are simple heuristics and will miss pages that hide their login form until after load or inside shadow DOM or canvas.
* The model sees URL text only, so a clean-looking URL on an attacker's own domain can pass.
* Tried in Chrome by the author on 2026-12-19: the toolbar badge and popup on a normal site (32, safe) and on a local test page (97, likely phishing, with the password-form and scare-wording reasons). Not yet checked: the hover badge, what "Trust this site" does, and Firefox.
