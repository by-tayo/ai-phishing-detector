# Phishing Detector

[![CI](https://github.com/by-tayo/ai-phishing-detector/actions/workflows/ci.yml/badge.svg)](https://github.com/by-tayo/ai-phishing-detector/actions/workflows/ci.yml)

A phishing detector for links, web pages and emails. It has three parts:

* **PhishSeeker**, a Chrome extension that scores links, pages, downloads and pasted emails on your device and says why.
* **A FastAPI service** that scores URLs and emails, with a small Plotly Dash dashboard.
* **The training and test code** behind it: a scikit-learn logistic regression for URLs, a text model for emails, and hand-written rules.

![PhishSeeker showing a link's risk on hover, explaining a dangerous page, and checking a pasted email](images/PhishSeeker_Demo.gif)

*Recorded in Chrome on made-up test pages. The popup is placed over the page it describes.*

## Three things this project found

1. **A 99.98% score was a data shortcut.** The first model had learned how the dataset was formatted, not phishing. It was removed, the data was rebuilt, and the URL model is now tested only on websites it never saw in training.
2. **The email "phishing" data was mostly spam.** 93% of its distinct phishing emails match ordinary spam in public collections. That helps explain why the text model does badly on modern email, so it gets the smallest vote in the verdict.
3. **Simple tricks still work.** Moving a caught phishing page to free shared hosting cut detection to 37.1%. The results are published in [the evasion tests](docs/EVASION_RESULTS.md).

## Results

| Test | Phishing missed | Legitimate wrongly flagged |
|---|---|---|
| URLs from websites not seen in training (2,120) | 12.2% | 6.1% |
| Newer URLs: PhishTank and Tranco (3,337) | 20.3% | 14.5% |
| Modern test emails (56) | 6 of 18 | 1 of 38 |

**What that means in real use:** if 1 in 100 links were phishing, only about 1 in 8 warnings on links would be right.

## Known limits

* **Ordinary Google Docs, Drive, SharePoint and short links are often rated "likely phishing"**, because anyone can publish there and the model only sees the link.
* The training URLs are from 2021, and the email test set is small.
* Some settings were chosen on the same data used for testing, so the first and last rows above are slightly optimistic.
* PhishSeeker warns. It never blocks a page.

The full list is in [the reference](docs/DETAILS.md#-known-limitations).

## Privacy and security

The extension makes no network requests by default and never sends the pages you visit. An optional setting downloads PhishTank's public list and compares it on your device. See the [privacy policy](extension/PRIVACY.md) and the [threat model](docs/THREAT_MODEL.md), which has 15 findings and their status.

## Run it

You need Python 3.12, and Node.js 22 or later for the extension.

```bash
# API: open http://localhost:8000/docs
pip install -r phishing-detector/backend/requirements.txt
cd phishing-detector/backend && uvicorn main:app --port 8000

# Tests (from the repo root)
pytest -q

# Extension: load extension/dist/chrome at chrome://extensions with Developer mode on
cd extension && npm test && npm run build
```

Training, Docker, the dashboard and the API reference are in [`docs/DETAILS.md`](docs/DETAILS.md). Data sources and their terms are in [`docs/DATA_SOURCES.md`](docs/DATA_SOURCES.md).

## Credits

* [by-tayo](https://github.com/by-tayo): owner and maintainer.
* [summer-waves](https://github.com/summer-waves): collaborator, who made the first commit and contributed to the first version.
* [Claude](https://claude.com/claude-code), an AI model by Anthropic: wrote a large share of the code, tests, test emails and documentation. Many of those commits are marked in the history.
* Data: Hannousse and Yahiouche, Kaggle user Cyber Cop, Champa, Rabbi and Zibran, PhishTank, OpenPhish and Tranco.

## License

The code is [MIT](LICENSE). The datasets are not covered by it and keep their own terms. The email model was trained on an LGPL-3.0 dataset.
