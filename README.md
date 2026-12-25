# Phishing Detector

[![CI](https://github.com/by-tayo/ai-phishing-detector/actions/workflows/ci.yml/badge.svg)](https://github.com/by-tayo/ai-phishing-detector/actions/workflows/ci.yml)

A phishing detector for links, web pages and emails. It has three parts:

* **PhishSeeker**, a Chrome extension that scores links, pages, downloads and pasted emails on your device and says why.
* **A FastAPI service** that scores URLs and emails, with a small Plotly Dash dashboard.
* **The training and test code** behind it: a scikit-learn logistic regression for URLs, a text model for emails, and hand-written rules.

![PhishSeeker showing a link's risk on hover, explaining a risky page, and checking a pasted email](images/PhishSeeker_Demo.gif)

*Recorded in Chrome on made-up test pages. The popup is placed over the page it describes.*

## Three things this project found

1. **A 99.98% score was a data shortcut.** The first model had learned how the dataset was formatted, not phishing. It was removed, the data was rebuilt, and the URL model is now tested only on websites it never saw in training.
2. **The email "phishing" data was mostly spam.** 93% of its distinct phishing emails match ordinary spam in public collections. The email model is now trained on real phishing instead. It raises fewer false alarms but misses more reworded phishing, so it still gets the smallest vote in the verdict.
3. **Simple tricks still work.** Moving a caught phishing page to free shared hosting cuts detection to 44.7%. The results are published in [the evasion tests](docs/EVASION_RESULTS.md).

## Results

The models were retrained on 2026-12-25 with newer phishing links, ordinary links and real phishing emails. Each cell shows before, then after.

| Test | Phishing missed | Legitimate wrongly flagged |
|---|---|---|
| 2021 links | 14.4%, now 11.2% | 3.4%, now 5.4% |
| PhishTank links and popular home pages | 21.9%, now 17.0% | 12.3%, now 3.3% |
| Ordinary links with paths | | 18.9%, now 4.9% |
| **OpenPhish links, June to December 2026** | **25.0%, now 30.2% (worse)** | |
| Modern test emails (56) | 6 of 18, now 5 of 18 | 1 of 38, now 1 of 38 |
| **The same emails, reworded (74)** | **12 of 36, now 15 of 36 (worse)** | 0 of 38, now 0 of 38 |

All links are from websites the new model never saw in training. Sample sizes and the reasons for the worse numbers are in [the reference](docs/DETAILS.md#-ml-models--results).

**What that means in real use:** if 1 in 100 links were phishing, only about 1 in 6 warnings on links would be right.

## Known limits

* **For shared documents, forms and short links (Google Docs, Drive, SharePoint, Dropbox, bit.ly and similar), the extension says "can't tell from the link"** unless another check finds something. The link alone gives nothing away, so phishing behind one gets that answer too. The API still scores these links and often rates them too high.
* About 3 in 10 recent phishing links from new websites are missed, and so are 15 of 36 reworded phishing emails.
* The email test sets are small and made up, and the email weights were chosen on the first one, so that row is slightly optimistic.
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

* **People:** [TAYO](https://github.com/by-tayo) and [Summer Waves](https://github.com/summer-waves).
* **Data:** Hannousse and Yahiouche (2021), Phishing Email Detection by Kaggle user Cyber Cop, Phishing Email Curated Datasets by Champa, Rabbi and Zibran, PhishTank, OpenPhish, Tranco, free-programming-books by the Free Ebook Foundation and its contributors, and public-apis.
* **Tools:** Python, scikit-learn, FastAPI, Plotly Dash, tldextract, Docker, GitHub Actions and Chrome's extension platform (Manifest V3).

## License

* **Code:** [MIT](LICENSE).
* **Bundled lists and training data:** not covered by MIT. Each keeps its own license, listed in the [third-party notices](THIRD_PARTY_NOTICES.md).
* **Commercial use or public hosting:** read the notices first. The known-site lists include non-commercial data, and OpenPhish allows personal, non-commercial use only.
