# PhishSeeker privacy policy

_Last updated: 2026-12-18_

**PhishSeeker does not collect, store on any server, share or sell any personal data. It makes no network requests.**

## What it does with your data, on your device only

To warn you about phishing, PhishSeeker reads, locally in your browser:

* the address (URL) of pages you visit and of links you hover over;
* limited information about the current page: its title, whether it has a password field, where its forms submit to, embedded frames, automatic redirects, and the first 5,000 characters of visible text (looked at for scare wording).

This is analysed on your device by a model and rules that ship inside the extension. None of it is sent anywhere. The extension has no analytics, no telemetry, no remote code, and no server.

## What it stores

* **Settings and your trusted-sites list**, in the browser's extension storage. If you use browser sync (for example Firefox Sync), your browser may sync these between your devices under your own account. PhishSeeker never receives them.
* **The latest result for each open tab** (URL, score and reasons), in memory for the session only. It is discarded when the tab closes or the browser quits.

Page content and visited addresses are not saved.

## Permissions

* `storage`: save your settings and trusted-sites list.
* `activeTab`: read the address of the tab you open the popup on.
* Content script on http and https pages: read the page as described above, so it can show the badge and the hover tooltip.

## Third parties

None. The extension contacts no external service.

## Changes and contact

If this policy changes, the new version will be published with the extension and the date above updated. Questions or concerns: open an issue at https://github.com/by-tayo/ai-phishing-detector.
