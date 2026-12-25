# PhishSeeker privacy policy

_Last updated: 2026-12-25_

**PhishSeeker does not collect, store on any server, share or sell any personal data. It makes no network requests unless you turn on the optional PhishTank list, and it never sends the pages you visit to anyone.**

## What it does with your data, on your device only

To warn you about phishing, PhishSeeker reads, locally in your browser:

* the address (URL) of pages you visit and of links you hover over;
* the name, declared type and link of files you download (never the file itself), to warn about risky ones;
* limited information about the current page: its title, whether it has a password or payment card field, how many text boxes it has and whether a box's label asks for a wallet recovery phrase (never what you type in any of them), where its forms submit to, embedded frames, automatic redirects, and the first 5,000 characters of visible text (looked at for scare wording and "paste this command" tricks).

If you use **Check an email**, the email text you paste is analysed the same way: on your device, by the same bundled model and rules. It is not stored and not sent anywhere, and it is gone when you close the page.

This is analysed on your device by a model and rules that ship inside the extension. None of it is sent anywhere. The extension has no analytics, no telemetry, no remote code, and no server.

## What it stores

* **Settings and your trusted-sites list**, in the browser's extension storage. If you use browser sync (Chrome sync), your browser may sync these between your devices under your own account. PhishSeeker never receives them.
* **The latest result for each open tab** (URL, score and reasons), in memory for the session only. It is discarded when the tab closes or the browser quits.
* **Download warnings:** for up to 10 risky downloads, the file name, the host it came from, the score and the reasons, in memory for the session only. The full link and the file are not stored. They are discarded when you press Dismiss or the browser quits.

* **PhishTank's list**, only if you turn it on. It is a public list of reported pages, not a record of pages you visited.

Page content and visited addresses are not saved.

## Permissions

* `storage`: save your settings and trusted-sites list.
* `activeTab`: read the address of the tab you open the popup on.
* `downloads`: be told when a download starts and read its name, type and link, so it can warn about risky files. It never opens, cancels, pauses or deletes a download. You can turn this off in settings.
* `data.phishtank.com` and `cdn.phishtank.com` (optional): asked for only when you turn on **Known phishing pages**.
* Content script on http and https pages: read the page as described above, so it can show the badge and the hover tooltip.

## Third parties

None by default.

If you turn on **Known phishing pages** in settings, the extension downloads PhishTank's public list from `data.phishtank.com` and `cdn.phishtank.com` about once a day and compares pages with it on your device. The request contains no visited address, page content or cookies. As with any download, PhishTank can see your IP address and browser version. Turning the setting off removes the access and deletes the list.

## Changes and contact

If this policy changes, the new version will be published with the extension and the date above updated. Questions or concerns: open an issue at https://github.com/by-tayo/ai-phishing-detector.
