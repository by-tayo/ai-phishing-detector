# Security policy

## Reporting a vulnerability

If GitHub shows a **Report a vulnerability** button under this repository's **Security** tab, use it. Otherwise open an issue titled "Security" and leave out exploit details; the maintainer will arrange a private channel.

Please include what you found, where (file or endpoint), and how to reproduce it. This is a personal project, so there is no formal response time, but reports are read.

## What to expect

* The project's own security review, including known open issues, is in [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md). Check it first; a finding may already be listed.
* The PhishSeeker extension makes no network requests unless the user turns on the optional PhishTank list (it then downloads a public file and never sends a visited address), and stores no browsing history. See [`extension/PRIVACY.md`](extension/PRIVACY.md).

## Supported versions

Only the latest commit on `main` is supported.
