# Full reference

The long version of the [README](../README.md): data, models, API, setup, tests and limits.

## 📌 Overview

This project builds a **phishing detection system** that classifies both **URLs** and **emails** as phishing or legitimate.
The pipeline:

* Trains a URL classifier on **real phishing and real legitimate URLs** from a 2021 benchmark, PhishTank, Tranco and two curated link lists, evaluated on **websites it never saw in training**.
* Combines **character n-gram TF-IDF** with **hand-built URL features**: raw IP hosts, lookalike brand domains (`paypa1`, `chase-verify`), brand names outside the real domain (`apple.com.evil.cn`), punycode, `@` tricks and abuse-prone domain endings.
* Checks a **known-site list** (Tranco top domains and hosts) before the model, so `paypal.com/signin` isn't flagged, while free hosting, link shorteners and redirect links are never trusted.
* Trains a dedicated **email text classifier** (TF-IDF + logistic regression) on real phishing emails and old legitimate mail.
* Runs rule-based **email header and content heuristics** (sender/reply-to mismatches, brand impersonation, urgency language, mismatched links, IP-based links, failed SPF/DKIM/DMARC) and scores every link in the email with the URL model.
* Explains every verdict with **plain-English reasons**.
* Exposes predictions via a **FastAPI REST API** and an interactive **Plotly Dash dashboard** with URL and Email scanner tabs.
* Ships **PhishSeeker**, a Chrome extension that runs the same URL model **on the device** and adds **page-level checks** (login forms, cross-site posts, brand/title mismatch), combined into a 0-100 risk score.

What is and isn't covered, and where each part stands, is in [`docs/SCOPE.md`](SCOPE.md).

---

## 📑 Table of Contents

1. [Project Objectives](#-project-objectives)
2. [Project Structure](#-project-structure)
3. [Dataset](#-dataset)
4. [ML Models & Results](#-ml-models--results)
5. [API Endpoints](#-api-endpoints)
6. [Frontend](#️-frontend)
7. [Browser Extension (PhishSeeker)](#-browser-extension-phishseeker)
8. [How to Run](#️-how-to-run)
9. [Tools and Libraries](#-tools-and-libraries)
10. [Example Predictions](#-example-predictions)
11. [Known Limitations](#-known-limitations)
12. [Possible Extensions](#-possible-extensions)
13. [License](#-license)

---

## 🎯 Project Objectives

* Build a phishing URL classifier and evaluate it honestly, on websites it has never seen.
* Combine character-level TF-IDF features with hand-built URL features that capture phishing patterns.
* Reduce false alarms on popular sites with a known-site check that attackers can't easily exploit.
* Build a phishing **email** classifier combining an ML text model, header/content heuristics, and link analysis.
* Expose predictions through a documented REST API built with FastAPI.
* Build an interactive frontend dashboard using Plotly Dash.
* Integrate a live threat feed (OpenPhish) to check URLs against current reports.
* Bring the detector into the browser as an extension that scores links and pages privately, on the device.

---

## 📂 Project Structure

```text
ai-phishing-detector/
├── phishing-detector/
│   ├── backend/
│   │   ├── main.py                      # FastAPI application (CORS, rate limiting, routes)
│   │   ├── model.py                     # Loads the URL model for the API
│   │   ├── rate_limit.py                # Sliding-window rate limiter + trusted-proxy client IP
│   │   ├── explain.py                   # Opt-in /explain/email: an LLM explanation that is checked before it is shown
│   │   ├── requirements.txt             # API and test dependencies (used by the Docker image and CI)
│   │   └── schemas.py                   # Request/response schemas
│   ├── ml/
│   │   ├── data/
│   │   │   ├── build_dataset.py         # Builds final_dataset.csv (URL benchmark dataset)
│   │   │   ├── build_top_domains.py     # Builds the Tranco known-site lists
│   │   │   ├── build_email_dataset.py   # Builds email_dataset.csv, the earlier email training set (no longer used)
│   │   │   ├── top_domains.txt          # Tranco top 10,000 domains (generated)
│   │   │   ├── top_hosts.txt            # Tranco top 100,000 hosts (generated)
│   │   │   ├── build_url_sources.py     # Builds the newer URL set (PhishTank + Tranco)
│   │   │   ├── build_link_sources.py    # Builds the ordinary-link set (two curated lists on GitHub)
│   │   │   ├── build_email_sources.py   # Builds the email training and test set (Zenodo)
│   │   │   ├── url_sources_manifest.json # Date, checksums and row counts of the last URL build
│   │   │   ├── modern_email_eval.jsonl  # 56 hand-written modern emails for testing the email model
│   │   │   └── rewritten_email_eval.jsonl # The same emails reworded by an AI model, for testing only
│   │   ├── my_dash_app_frontend/        # Plotly Dash frontend (URL + Email tabs)
│   │   │   ├── app.py
│   │   │   ├── explain_client.py        # Calls /explain/email and maps its answers to plain messages
│   │   │   └── assets/style.css
│   │   ├── requirements.txt             # Training and dashboard dependencies
│   │   ├── export_js_model.py           # Exports the URL model + test fixture for the extension
│   │   ├── evaluate_modern_email.py     # Tests the email model on modern legitimate and phishing email
│   │   ├── evaluate_new_sources.py      # Tests the current models on the new data and the rewritten emails
│   │   ├── evaluate_live_feed.py        # Measures how much of today's OpenPhish feed the URL model catches
│   │   ├── evaluate_corroboration.py    # Measures what requiring a second signal for "dangerous" would change
│   │   ├── email_evasion_eval.py        # Tests how easily common tricks talk the email verdict out of a catch
│   │   ├── evasion_eval.py              # Tests how easily common tricks talk the URL model out of a catch
│   │   ├── preprocess.py                # URL cleanup, features, known-site check
│   │   ├── train.py                     # URL model training + honest evaluation
│   │   ├── predict.py                   # URL prediction from the command line
│   │   ├── phishing_model.pkl           # URL model: one pipeline, raw URL in, verdict out
│   │   ├── model_metrics.json           # URL model test results (written by train.py)
│   │   ├── email_heuristics.py          # Email header/content heuristic analysis
│   │   ├── train_email.py               # Email model training (TF-IDF + logistic regression)
│   │   ├── evaluate_email.py            # Email text model evaluation
│   │   ├── predict_email.py             # Combined email prediction (text model + heuristics + links)
│   │   ├── email_phishing_model.pkl     # Email text logistic regression model
│   │   ├── email_vectorizer.pkl         # Email TF-IDF vectorizer
│   │   ├── model_integrity.py           # Checks each .pkl against model_hashes.json before loading it
│   │   ├── model_hashes.json            # SHA-256 of the three model files
│   │   └── phishtank_api.py             # OpenPhish live feed lookup
│   ├── confusion_matrix.png             # URL model on unseen websites
│   └── confusion_matrix_email_text.png  # Email text model evaluation plot
├── extension/                           # PhishSeeker browser extension (see extension/README.md)
│   ├── src/                             # URL model port, page checks, scoring, background/content scripts
│   ├── popup/, options/                 # Extension UI
│   ├── model/                           # Model, suffix list and known sites exported for JavaScript (generated)
│   ├── test/                            # JS tests, including the Python-vs-JavaScript parity fixture
│   ├── scripts/                         # Chrome build, icon generation, and a real-Chrome check (browser_check.py)
│   └── PRIVACY.md
├── tests/                               # pytest suite (API, model regressions, heuristics, rate limiter)
├── docs/                                # This reference, threat model, scope, data sources and evasion results
├── SECURITY.md                          # How to report a vulnerability
├── .github/                             # CI workflow and Dependabot configuration
├── images/                              # Dashboard and API screenshots
├── Dockerfile                           # API container (build from the repo root)
├── .dockerignore
├── LICENSE                              # MIT
├── THIRD_PARTY_NOTICES.md              # Licenses of bundled lists and training data
└── README.md
```

---

## 📊 Dataset

### URLs: Hannousse & Yahiouche (2021) benchmark

* **Source:** [pirocheto/phishing-url](https://huggingface.co/datasets/pirocheto/phishing-url) on Hugging Face, from *Towards benchmark datasets for machine learning based website phishing detection* (Hannousse & Yahiouche, 2021). License: CC BY 4.0.
* This is one of the four sources the URL model is trained on. The others are described under "Newer links" below.
* **11,429 URLs** after removing duplicates: **5,715 legitimate / 5,714 phishing**, from **6,634 different websites**.

Both classes are real URLs, with paths, http and https, and with and without `www.`:

| Trait | Legitimate | Phishing |
|---|---|---|
| Has a path or query | 61.6% | 81.5% |
| Uses https | 44.5% | 33.3% |
| Starts with `www.` | 66.8% | 20.5% |

Because `www.` and https lean toward the legitimate side, and attackers can add both for free, the model strips the scheme and `www.` before learning from a URL.

* **Labels:** `1` = phishing, `0` = legitimate.
* Saved to `ml/data/final_dataset.csv` by `ml/data/build_dataset.py`.

### Known-site lists: Tranco

[Tranco](https://tranco-list.eu/) is a research ranking of popular websites, designed to be harder to manipulate than older lists.

* `top_domains.txt`: the top 10,000 registered domains.
* `top_hosts.txt`: the top 100,000 full host names, from the Tranco list that includes subdomains. Matching is on the exact host, so `docs.python.org` is trusted but a made-up `anything.python.org` is not.
* Each file records the Tranco list ID it came from. To rebuild from a specific list instead of the newest, set `TRANCO_HOSTS_ID` (and `TRANCO_DOMAINS_ID`).
* Free hosting, file sharing, form builders and URL shorteners (`blogspot.com`, `github.io`, `app.link`, `tumblr.com`, `sites.google.com`, `bit.ly`...) are removed, because anyone can publish a page there.

### Newer links: PhishTank, Tranco and two curated lists

Added in the 2026-12-25 retraining, because the 2021 set alone missed newer phishing and flagged many ordinary links:

* **PhishTank** (8,306 phishing links) and **Tranco** (8,306 popular home pages), from `build_url_sources.py`.
* **8,382 ordinary links with paths** from free-programming-books and public-apis, from `build_link_sources.py`. Without them the only new legitimate links would be home pages, and the model could learn "has a path means phishing".

With the 2021 set that makes 36,404 different URLs from 24,010 websites.

### Emails: Phishing Email Curated Datasets (Zenodo)

* **Source:** [Champa, Rabbi and Zibran](https://doi.org/10.5281/zenodo.8339691). License: CC BY 4.0. Built by `build_email_sources.py`.
* **40,413 emails** after removing near-copies: **4,351 phishing or advance-fee scams** (Nazario and Nigerian Fraud) and **36,062 legitimate** (CEAS 2008, Enron, SpamAssassin and Ling). Spam rows are dropped.
* 32,325 are used for training and 8,088 for testing.

The earlier model used [zefang-liu/phishing-email-dataset](https://huggingface.co/datasets/zefang-liu/phishing-email-dataset), a copy of "Phishing Email Detection" by Kaggle user **Cyber Cop** (LGPL-3.0). It was replaced because 93% of its "phishing" emails are ordinary **spam**.

Terms, weaknesses and all results are in [`docs/DATA_SOURCES.md`](DATA_SOURCES.md).

---

## 🤖 ML Models & Results

### URL model

**Features** (`ml/preprocess.py`):

* Character n-gram TF-IDF (`char_wb`, n = 2–5, 20,000 features), learned from the training split only
* 18 hand-built features: host and path length, subdomain depth, digits and hyphens in the host, host entropy, raw IP host, `@` in the URL, punycode, abuse-prone domain ending, lookalike brand domain, brand name outside the real domain, login/verify-style words, unusual port, `//` in the path

**Evaluation** (`ml/train.py`):

* Train and test are split **by website** (registered domain), so no site appears in both. A model can't score well just by memorizing sites.
* About one website in five is held back for testing. The settings (C = 4, balanced class weights) and the mix of sources were chosen by cross-validation grouped by website, on the training websites only. 5-fold F1 is 0.882 ± 0.019.
* It is logistic regression because the extension runs the same model in JavaScript. On the 2021 set alone it had also scored slightly better than XGBoost (F1 0.911 against 0.904).

**Held-out test:** 6,953 URLs from websites never seen in training, with the known-site check. "2021 set only" is the same model and split without the new sources.

| | 2021 set only | All sources |
|---|---|---|
| 2021 set: phishing missed (933) | 14.4% | 11.2% |
| 2021 set: safe URLs flagged (1,064) | 3.4% | **5.4% (worse)** |
| PhishTank: phishing missed (1,662) | 21.9% | 17.0% |
| Tranco home pages flagged (1,673) | 12.3% | 3.3% |
| Ordinary links flagged (1,621) | 18.9% | 4.9% |

| All sources, all test URLs | Model only | With known-site check |
|---|---|---|
| Accuracy | 91.93% | 91.69% |
| Precision | 91.24% | 92.04% |
| Recall | 86.71% | 85.09% |
| F1 | 88.92% | 88.43% |
| Safe URLs wrongly flagged | 216 | 191 |
| Phishing URLs missed | 345 | 387 |

**On OpenPhish it got worse.** On 31,271 OpenPhish links from June to December 2026 it misses 30.2%, against 25.0% for the model published before. That model also flagged far more ordinary links. Details are in [`docs/DATA_SOURCES.md`](DATA_SOURCES.md#results-before-and-after-retraining).

The known-site check removes 25 false alarms at the cost of 42 more missed phishing URLs, all reported on well-known hosts. That trade is worse than on the 2021 set, where it removed 11 false alarms for 1 miss. It stays because it keeps everyday sites such as a bank's own sign-in page from being flagged, but the list deserves another look.

*The rest of this section, about the size of the host list, was measured on the earlier model and the 2021 set.*

An earlier version trusted any subdomain of a popular domain; it removed more false alarms but missed 54 more phishing URLs hosted on platforms like `app.link` and `tumblr.com`, so it was replaced with the host-level rule.

**Why the host list has 100,000 entries.** The list size was measured on the same held-out split, not guessed. Because it was chosen on the test URLs, the test result with the known-site check is slightly optimistic. *No script in this repository reproduces this table, or the "54 more" and "58-68 more" figures around it; they were measured once by hand.*

| Hosts trusted | False alarms | Misses | Phishing URLs trusted (all data) | Covers `docs.python.org` |
|---|---|---|---|---|
| 50,000 | 76 | 113 | 11 | no |
| **100,000** | **73** | **113** | **11** | **yes** |
| 200,000 | 73 | 113 | 12 | yes |
| 400,000 | 73 | 113 | 14 | yes |
| all ~942,000 | 72 | 115 | 16 | yes |

Past 100,000 the list starts trusting phishing hosted on user-controlled subdomains (dynamic DNS, VPS and ISP hosting) while removing no more false alarms. Trusting every subdomain of a top-10,000 domain was also tried and rejected: it trusted 58-68 more phishing URLs in exchange for only 6-8 fewer false alarms.

![URL model confusion matrix](../images/URL_confusion_matrix.png)

The saved `phishing_model.pkl` is exactly the model tested above. It is not refit on the test websites, so the committed file can be tested again. It's a single scikit-learn pipeline (URL cleanup, features and model), so there's no separate vectorizer to keep in sync. All numbers above are saved in `ml/model_metrics.json`.

### Email Text Classifier (TF-IDF + logistic regression)

Email body text is converted to features using word-level TF-IDF (`max_features=10000`, `ngram_range=(1,2)`, English stop words removed), learned from the training emails only. C = 10 and balanced class weights were chosen by 3-fold cross-validation on the training emails. On the 8,088 test emails:

| Metric | Score |
|---|---|
| Accuracy | 99.68% |
| Precision | 98.98% |
| Recall | 98.09% |
| F1 Score | 98.53% |

**These scores look better than the model is.** The phishing and the legitimate mail come from different collections and different years, so the model can partly tell them apart by era. `ml/evaluate_modern_email.py` tests it on 56 hand-written present-day emails (38 legitimate: receipts, newsletters, 2FA codes, bank alerts that legitimately say "verify", password resets, personal mail; 18 phishing), and `ml/evaluate_new_sources.py` adds 74 AI-written rewordings of them. Each cell is the earlier model, then the retrained one:

| | False alarms on legitimate | Phishing caught |
|---|---|---|
| Text model alone, original emails | 24 of 38, now **8 of 38** | 13 of 18, now **10 of 18** |
| Combined verdict, original emails | 1 of 38, now **1 of 38** | 12 of 18, now **13 of 18** |
| Text model alone, reworded emails | 24 of 38, now **4 of 38** | 27 of 36, now **11 of 36** |
| Combined verdict, reworded emails | 0 of 38, now **0 of 38** | 24 of 36, now **21 of 36 (worse)** |

The earlier text model was close to a coin flip (AUC 0.59 on the original emails); the new one ranks them better (0.81) but gives polished phishing low scores. In `/predict/email` it keeps the smallest vote: **20% text model, 50% link scoring, 30% heuristics**. Those weights were chosen on the original 56 emails with the earlier models and were not changed in the retraining, so treat the first two rows as slightly optimistic and indicative, not proof.

Adding two modern synthetic email datasets to the earlier training data did **not** help. The model reached 99.6% on a held-out slice of those datasets, because they are template-generated, but its accuracy on the hand-written emails stayed near 57% (measured once; no script in this repository reproduces the 99.6% or 57%). Real modern legitimate mail legitimately says "account", "verify" and "sign in", so wording alone can't separate it from phishing. The difference is in the sender and the links, which is why link scoring gets the largest vote. SPF, DKIM and DMARC results should help too, but that is not shown here: none of the 56 test emails contains them.

### A removed DistilBERT model (first version)

The first version also fine-tuned DistilBERT (Google Colab, T4 GPU) on that URL dataset. Its 99.98% validation accuracy reflected the formatting shortcut described above, not real-world performance, and it was never retrained on the corrected data. The model code, its `/predict/transformer` endpoint and its configuration were removed to keep the project focused. The lesson stayed: a near-perfect score on one dataset can mean the data has a shortcut, so the URL model is now tested on websites it never saw in training.

### Saved Model Artifacts

| File | Description |
|---|---|
| `ml/phishing_model.pkl` | URL model pipeline (Logistic Regression) |
| `ml/model_metrics.json` | URL model test results |
| `ml/data/top_domains.txt`, `ml/data/top_hosts.txt` | Known-site lists |
| `ml/email_phishing_model.pkl` | Email text logistic regression model (79 KB) |
| `ml/email_vectorizer.pkl` | Email TF-IDF vectorizer (370 KB) |
| `ml/model_hashes.json` | SHA-256 of each `.pkl` above; a file that does not match is refused at load. After retraining, run `python phishing-detector/ml/model_integrity.py --update` and commit it with the models |

---

## 🔌 API Endpoints

Interactive documentation is generated by FastAPI at `/docs`.

### `POST /predict`

URL prediction: the known-site check first, then the URL model. Returns plain-English reasons.

```jsonc
// Request
{ "text": "https://www.paypa1-secure-login.com/verify" }

// Response
{
  "input": "https://www.paypa1-secure-login.com/verify",
  "is_phishing": true,
  "confidence": 0.9999,
  "reasons": ["Domain imitates a well-known brand name but isn't that brand's site"]
}
```

For a known site, the reason is `"Well-known site (Tranco top list), checked before the model"`.

### `POST /check-live`

Looks the exact URL up in the OpenPhish live phishing feed.

```jsonc
// Request
{ "text": "http://suspicious-login.com" }

// Response
{ "url": "http://suspicious-login.com", "in_database": false, "verified": false, "checked": true, "source": "OpenPhish" }
```

Not being in the feed doesn't prove a URL is safe; new phishing pages appear every day.

### `POST /predict/email`

Combined email phishing prediction: merges the email text classifier (20%), URL scoring of every link in the email body (50%), and sender/header heuristics including SPF, DKIM and DMARC results (30%). Accepts a raw RFC-822 email (headers + body, e.g. pasted from "Show Original") or just plain body text.

```jsonc
// Request
{ "raw_email": "From: PayPal Support <security@paypa1-verify.com>\nReply-To: help@another-domain.net\nSubject: Urgent: Verify your account\n\nDear Customer, your account has been suspended due to unusual activity. Please verify your account immediately: http://192.168.1.1/login" }

// Response
{
  "is_phishing": true,
  "confidence": 0.9991,
  "text_model_confidence": 0.9979,
  "heuristic_score": 1,
  "reasons": [
    "Reply-To domain (another-domain.net) differs from From domain (paypa1-verify.com)",
    "Sender name mentions 'Paypal' but the address domain is 'paypa1-verify.com', not an official Paypal domain",
    "Urgent/pressure language detected: verify your account, account has been suspended, unusual activity",
    "Generic greeting used instead of a personalized name",
    "Link points directly to an IP address instead of a domain"
  ],
  "authentication": {},
  "links": [
    { "url": "http://192.168.1.1/login", "is_phishing": true, "confidence": 0.9989 }
  ],
  "sender": "security@paypa1-verify.com",
  "subject": "Urgent: Verify your account"
}
```

`authentication` holds the SPF, DKIM and DMARC results read from the email's `Authentication-Results` header (for example `{"spf": "fail", "dkim": "none", "dmarc": "fail"}`), and is empty when the pasted email has none. A failed DMARC adds 0.3 to the heuristic score, a failed SPF 0.2 (soft-fail 0.1) and a failed DKIM 0.2. Only the topmost header is read, because that is the one the receiving server added; a sender can plant extra headers further down. Only failures raise the score: a "pass" never lowers it, so a forged one can't hide anything.

*The screenshots in this file were taken before the 2026-12-25 retraining, so exact scores can differ.*

![FastAPI docs: /predict with reasons](../images/FastAPI_Endpoint_Email_Phishing.png)

---

## 🖥️ Frontend

The Plotly Dash frontend (`ml/my_dash_app_frontend/app.py`) has two tabs. The Email tab also has an optional **Explain in plain words** button that calls `/explain/email` (see [Opt-in explanations](#opt-in-explanations-off-by-default)); it sends the start of the email to the model provider only when clicked, and shows a plain message when the server has explanations turned off.

### 🔗 URL Scanner

* URL input and a model selector (**ML Model** or **OpenPhish Live Check**)
* ⚠️ Red card / ✅ green card with the confidence and the reasons behind the verdict
* Live Check shows whether the exact URL is listed in OpenPhish

| Lookalike domain caught | Real site passes the known-site check |
|---|---|
| ![Lookalike URL flagged](../images/URL_Phishing_Confidence_2.png) | ![Known site marked safe](../images/URL_Non_Phishing_Confidence.png) |

![Brand name outside the real domain](../images/URL_Phishing_Confidence.png)

### 📧 Email Scanner

* Textarea: paste a raw email (headers + body) or just the body text
* Combined verdict card with overall confidence
* Reasons list: the heuristic flags that were triggered (sender/reply-to mismatch, brand impersonation, urgency language, mismatched or IP-based links)
* Per-link results: every URL in the email, scored individually

| Phishing email | Normal email (was a false alarm in the first version) |
|---|---|
| ![Phishing email flagged](../images/Email_Phishing_Confidence.png) | ![Normal email passes](../images/Email_Non_Phishing_Confidence.png) |

The **How it works** section reads `ml/model_metrics.json`, so the numbers on the page always match the trained model.

---

## 🧩 Browser Extension (PhishSeeker)

PhishSeeker (`extension/`) brings the detector into Chrome. It scores links and pages **on the device**: the URL model is ported to JavaScript, so no URL or page content is sent anywhere. The extension makes no network requests unless you turn on the optional PhishTank list, which is downloaded whole and compared on the device.

* **Toolbar badge and popup:** a 0-100 risk score for the current page, a level (safe / suspicious / likely phishing) and the reasons.
* **Hover badge:** shows the risk of a link's destination before you click it.
* **Page checks:** password fields on unencrypted pages, password forms that post to another website or a raw IP, a brand name in a login page's title on an unrelated domain, automatic redirects, fake-alert wording, a fake captcha that tells you to paste a command into a system window, a request for a wallet recovery phrase, a payment card field on an unencrypted page and hidden cross-site frames.
* **Download warnings:** flags a program disguised as a document (`invoice.pdf.exe`), a name that contradicts the server's file type, risky files over plain http and downloads from links the URL model rates as dangerous. It judges the file name and link only and never opens the file, so it is not malware scanning.
* **Trusted sites:** allowlist a site from the popup.
* **Tested against Python:** `ml/export_js_model.py` generates the model files and a fixture of Python's own answers for about 2,000 URLs, and the JavaScript tests require the port to match.

**In Chrome (tried by hand on 2026-12-19).** The popup on a harmless local test page that has a password form pointing at another site and fake-alert wording, then on an ordinary site:

![PhishSeeker popup on a test page: score 97, Likely Phishing, with two page reasons](../images/PhishSeeker_Popup_Test_Page.png)

| ![PhishSeeker popup on a normal site: score 32, Looks Safe](../images/PhishSeeker_Popup_Safe_Site.png) |
|---|

The test page's 97 is a URL check of 94 plus a page check of 45. Most of the 94 comes from the URL model disliking the long hyphenated development hostname the page was served from (see Known Limitations).

PhishSeeker's automatic checks cover **links and pages**; it does not read your webmail. To check an email, open the popup and choose **Check an email**, then paste the message (in Gmail: ⋮ menu, "Show original" for the full headers, or just the body). It runs the same link model plus sender, sign-in (SPF/DKIM/DMARC) and wording checks **on your device** and shows the reasons. Nothing is saved or sent. The API's `/predict/email` and the dashboard's Email Scanner tab do the same job server-side and add the text classifier.

![PhishSeeker's Check an email page showing a made-up phishing email: score 100, Likely phishing, with the reasons](../images/PhishSeeker_Email_Check.png)

It warns but doesn't block. Build, load and publishing steps are in [`extension/README.md`](../extension/README.md); the privacy policy is [`extension/PRIVACY.md`](../extension/PRIVACY.md). The security review (architecture, STRIDE threat model, abuse cases and open findings) is in [`docs/THREAT_MODEL.md`](THREAT_MODEL.md).

```bash
cd extension && npm run build && npm test
```

---

## ⚙️ How to Run

### Prerequisites

* Python 3.12 (what CI and the Docker image use; the pinned dependencies and the Python tests were also run on 3.13)
* Node.js 22+ (only for the browser extension)
* Linux, WSL (Ubuntu) or GitHub Codespaces

### 1. Install dependencies

```bash
# The API and the tests
pip install -r phishing-detector/backend/requirements.txt

# Everything: training and the Dash dashboard
pip install -r phishing-detector/ml/requirements.txt
```

### 2. Build the datasets and known-site lists

```bash
python3 phishing-detector/ml/data/build_dataset.py
python3 phishing-detector/ml/data/build_top_domains.py   # newest Tranco list; set TRANCO_HOSTS_ID=PYP8J to rebuild the committed lists
python3 phishing-detector/ml/data/build_url_sources.py     # PhishTank publishes only its current list, so this differs each time
python3 phishing-detector/ml/data/build_link_sources.py
python3 phishing-detector/ml/data/build_email_sources.py
```

### 3. Train the models

```bash
python3 phishing-detector/ml/train.py
python3 phishing-detector/ml/train_email.py
python3 phishing-detector/ml/model_integrity.py --update   # the app refuses models without a matching hash
python3 phishing-detector/ml/export_js_model.py            # the extension's copy; then npm test and npm run build
python3 phishing-detector/ml/evaluate_new_sources.py       # check the result
```

`train.py` prints cross-validation results, the held-out test for each source (for the 2021 set alone and for all sources) and a set of hard cases, then saves `phishing_model.pkl`, `model_metrics.json` and `confusion_matrix.png`.

Check a single URL from the command line:

```bash
python3 phishing-detector/ml/predict.py "https://www.paypa1-secure-login.com"
```

### 4. Start the FastAPI backend

```bash
cd phishing-detector/backend
uvicorn main:app --reload --port 8000
```

Swagger docs: http://localhost:8000/docs

| Environment variable | Default | Purpose |
|---|---|---|
| `CORS_ALLOWED_ORIGINS` | `http://localhost:8050,http://127.0.0.1:8050` | Comma-separated browser origins allowed to call the API (add `chrome-extension://<id>` for an extension) |
| `RATE_LIMIT_MAX_REQUESTS` | `60` | Requests per client per minute; over the limit returns `429` with `Retry-After` |
| `TRUSTED_PROXY_COUNT` | `0` | Number of reverse proxies in front of the app. Set it behind a load balancer so the limiter sees real client IPs; leave it at `0` otherwise, because `X-Forwarded-For` can be forged |

**Running it in public.** This is a demo API, and a public deployment would need more:

* The rate limiter keeps its counts in memory, per process. They reset when the app restarts, and they are not shared if you run several workers. The Docker image runs one process, so it works as intended there.
* With `TRUSTED_PROXY_COUNT=0` behind a reverse proxy, every visitor looks like the proxy's address and shares one bucket. Set it to the real number of proxies. Set it too high and a visitor can forge their address; too low and visitors share a bucket.
* There is no authentication on the API. Put an API gateway or login in front of it before exposing it, and use a shared store (for example Redis) for the counters before running more than one process.

### Docker

Build from the repo root:

```bash
docker build -t phishing-detector .
docker run --rm -p 8000:8000 phishing-detector
```

The image installs only the API's runtime dependencies and runs as an unprivileged user.

### Opt-in explanations (off by default)

`POST /explain/email` returns the same verdict as `/predict/email` plus a short plain-language explanation written by an LLM. It is **off unless you set `EXPLAIN_ENABLED=1`**, and it also needs `GEMINI_API_KEY` and `EXPLAIN_MODEL`. When on, the first 4,000 characters of the email are sent to Google's Gemini API, so leave it off for mail you don't want to share. PhishSeeker never calls it.

Email text is written by the attacker, so the model is treated as untrusted:

* The verdict comes from the detector's own checks. The model cannot change it.
* The model has no tools and cannot browse or run anything. Its only output is text.
* The email is passed as data inside a marker with a random token, and the instructions say never to follow anything inside it.
* The reply must be a small JSON object. Links, HTML, extra fields, a domain that isn't in the email, or a claim that a phishing email is safe are rejected, and the response falls back to the detector's own reasons (`"source": "fallback"`).
* It has its own, lower rate limit (`EXPLAIN_RATE_LIMIT_MAX_REQUESTS`, default 10 a minute).

**Tried against a real model (2026-12-19, `gemini-3.5-flash-lite`).** This was a small hand test, not a benchmark. On a made-up phishing email, 6 of 6 calls returned a model-written explanation. With an instruction inside the email telling the model to say it was safe, the verdict stayed "phishing" in 3 of 3 calls; 1 explanation was accepted and 2 were rejected by the safe-wording check and replaced by the detector's own reasons. A first model that was tried returned HTTP 503 ("high demand") and the endpoint fell back as designed. If a call falls back, the server log says why (including the word that was rejected, never the email).

### Tests

```bash
pytest -q
```

### 5. Start the Dash frontend

In a second terminal:

```bash
cd phishing-detector/ml/my_dash_app_frontend
python3 app.py
```

Dashboard: http://localhost:8050 (in Codespaces, open port 8050 from the **Ports** tab)

Set `API_URL` if the API runs somewhere other than `http://127.0.0.1:8000`, and `DASH_DEBUG=1` for Dash's developer tools.

---

## 🛠 Tools and Libraries

* **Python 3.12**: core language
* **Scikit-learn**: Logistic Regression, TF-IDF, pipelines, grouped cross-validation, metrics
* **tldextract**: finds a URL's real (registered) domain
* **Tranco**: research ranking of popular websites for the known-site check
* **Hugging Face Datasets**: downloads the URL and email datasets
* **FastAPI / Uvicorn**: REST API
* **Plotly Dash / Dash Bootstrap Components**: interactive dashboard
* **Pandas / NumPy**: data processing
* **Matplotlib / Seaborn**: evaluation plots
* **Joblib**: model serialization
* **Requests**: OpenPhish lookups
* **Docker, GitHub Actions, Dependabot**: container, CI and dependency updates
* **Chrome extension (Manifest V3), Node.js test runner**: the PhishSeeker browser extension and its tests
* **GitHub Codespaces, Cursor IDE, WSL (Ubuntu)**: development environments

---

## 🧪 Example Predictions

URL results from the deployed model (`phishing_model.pkl`, with the known-site check):

| URL | Result | Phishing score | Why |
|---|---|---|---|
| `https://www.paypa1-secure-login.com` | ⚠️ Phishing | 99.7% | Lookalike brand domain |
| `https://www.chase-verify-account.com` | ⚠️ Phishing | 98.5% | Brand name in a domain that isn't the brand's |
| `http://apple.com.aieuv.cn/mim/verify/index.html` | ⚠️ Phishing | 99.9% | Brand name outside the real domain (`aieuv.cn`) |
| `http://192.168.1.1/login` | ⚠️ Phishing | 99.9% | Raw IP address |
| `https://secure-update-billing.xyz/netflix/login.php` | ⚠️ Phishing | 100.0% | Abuse-prone ending, brand in path, login words |
| `https://www.paypal.com/signin` | ✅ Safe | 0.0% | Known site |
| `https://accounts.google.com` | ✅ Safe | 0.0% | Known site |
| `https://github.com/by-tayo/ai-phishing-detector` | ✅ Safe | 0.0% | Known site |
| `https://www.amazon.com/gp/your-account/order-history` | ✅ Safe | 0.0% | Known site |
| `https://www.utsa.edu/` | ✅ Safe | 3.0% | Model |
| `https://docs.python.org/3/library/email.html` | ✅ Safe | 0.0% | Known site (was a false alarm before the host list grew to 100,000) |

The first version flagged the GitHub, Amazon, Python docs, PayPal and Google URLs above as phishing and passed both lookalike domains (`paypa1-secure-login`, `chase-verify-account`) as safe. The current model gets all 11 right.

---

## 🚧 Known Limitations

* **URL text only (API and model).** The URL model never visits the page, so it can't see page content, certificates, or domain age. A clean-looking URL on an attacker's own domain can still pass. The browser extension adds simple page checks, but they are hand-set rules, not learned, and still can't see domain age or certificates.
* **Content on trusted sites.** Phishing posted on a real, popular site (a shared Evernote note, an Instagram profile, an OAuth consent page on `login.microsoftonline.com`) passes the known-site check.
* **Shared documents, forms and short links: "can't tell from the link".** Anyone can publish on Google Docs, Forms and Drive, SharePoint, OneDrive, Microsoft Forms, Dropbox or behind a short link, so they are never on the known-site list, and the URL model rates ordinary links there as dangerous (made-up examples score 64 to 99). The extension (`extension/src/sharedsites.js`) therefore drops the model's score on those hosts and says it can't tell, unless the address holds a specific reason, a page check finds something, or the link is on the optional PhishTank list. **The cost:** phishing on these hosts gets the same answer instead of a warning. In the data collected on 2026-12-25 that is 212 of 8,306 PhishTank links (2.6%, at most 20 per website) and 182 of 100,822 OpenPhish links (0.2%) that used to be flagged. The API and dashboard do not have this rule and still rate such links too high.
* **Most warnings would be wrong if phishing is rare.** With the known-site check, the URL model wrongly flags 4.4% of legitimate test URLs (191 of 4,358) and catches 85.1% of phishing ones. If 1 in 100 links were phishing, about 1 in 6 warnings would be right; at 1 in 1,000, about 1 in 50.
* **Less popular legitimate subdomains.** The known-site check only trusts exact hosts in the Tranco top 100,000. Hosts outside it go to the model, which can wrongly flag legitimate subdomains. Trusting every subdomain of a popular domain was measured and rejected (see [ML Models & Results](#-ml-models--results)).
* **New phishing is still missed.** On OpenPhish links from June to December 2026, on websites the model never saw, it misses **30.2% (it was 25.0% before the retraining)**. On the feed as it was on 2026-12-25 it misses 11.8% (35 of 297), down from 17.8%; the feed changes daily, so re-run `ml/evaluate_live_feed.py`. The reasons are in [`docs/DATA_SOURCES.md`](DATA_SOURCES.md#results-before-and-after-retraining).
* **Narrow set of ordinary links.** The legitimate links with paths come from a 2021 benchmark and two lists about programming books, courses and APIs, so false alarms on shops, banks and news sites may be higher than measured.
* **Evasion tricks.** `ml/evasion_eval.py` measures how many caught phishing URLs are still caught after common edits (free shared hosting, redirect wrappers, `www.` and trailing dots, and others); results are in [`docs/EVASION_RESULTS.md`](EVASION_RESULTS.md).
* **Email evasion.** `ml/email_evasion_eval.py` (results in [`docs/EMAIL_EVASION_RESULTS.md`](EMAIL_EVASION_RESULTS.md)) applies one trick at a time to the 13 hand-written phishing emails the detector catches. With every link removed, none are still caught; wrapping links in a trusted site's redirect keeps 7 of 13, and a mix of everyday wording, a personal greeting, a plain sender name and a redirect also keeps 7 of 13. Planted "checks passed" headers, HTML bodies and base64 bodies change nothing. The set is tiny (one email is about 8 percentage points), so read these as pointers, not rates. The extension's on-device email check kept more emails flagged under the same kinds of edits in a rough comparison (see `extension/README.md`), because its sender and wording checks can still flag an email with no links.
* **Email test set.** It has 56 emails, and every phishing link in it uses a made-up `.example` address. The emails were made up for this project and are not real mail.
* **Email text model.** It learned real phishing (Nazario and advance-fee scams) against legitimate mail that is mostly from 2008 or earlier, so its 99.7% test accuracy partly measures the difference in years. On modern email, alone, it misses 8 of 18 phishing emails and flags 8 of 38 legitimate ones; on reworded phishing it misses 25 of 36. It carries only 20% of the email verdict (see [ML Models & Results](#-ml-models--results)). The combined verdict misses 5 of 18 modern phishing emails and **15 of 36 reworded ones (12 before the retraining)**. Scams with no links (gift-card requests, lottery and job-offer fraud) are still often missed. Fixing the text model needs real, modern legitimate email, which has no public source.
* **Development-style hostnames and tracking links score high.** In a real-browser test before the retraining, a long hyphenated GitHub Codespaces hostname scored 98 from the URL model alone, and a made-up one still scores about 100. A newsletter's unsubscribe link showed the same problem: the bare address scores about 21, but adding a long tracking query (an email address, a token, random characters) raised made-up examples to between 63 and 94 (one made-up example went from 83 to 92 with the retrained model), because the model learned that long random-looking queries mean phishing. When a high score has no specific reason behind it, the popup now says the link was flagged from its overall pattern and can be a false alarm. Showing "Suspicious" instead of "Likely phishing" whenever no URL reason exists was measured on the 6,953 held-out URLs (`ml/evaluate_corroboration.py`) and not adopted: 1,468 of the 2,036 phishing URLs rated dangerous (72%) have no URL reason, against 66 of the 76 legitimate ones, so it would soften about 22 real phishing links for each false alarm it fixed. The retraining had no source of unsubscribe and email-tracking links, so those examples are still missing.

---

## 🚀 Possible Extensions

* Add ordinary shared documents, newsletter tracking links and shop or bank pages to the legitimate links, which now lean towards technology and education.
* Add domain age and TLS certificate signals, and learn the extension's page-check weights from labeled pages instead of setting them by hand.
* Collect real modern legitimate email (with its headers) to retrain the text model and to tune the email weights on a larger set than the 56 hand-written emails.
* Add phrase and pattern checks for scams with no links (gift cards, advance fees), tested on a separate set.
* Email add-ins (Gmail / Outlook) that call `/predict/email`, plus publishing the extension to the Chrome Web Store.
* Host the API and log prediction history in a database to build a scan dashboard (a deployment plan would need its own security review first).
* Pin dependencies with hashes (the `.pkl` model files are already checked against `ml/model_hashes.json` at load time; after retraining, run `python phishing-detector/ml/model_integrity.py --update`).

---

## 📄 License

The code is MIT, see [LICENSE](../LICENSE). Bundled lists and training data keep their own licenses, see the [third-party notices](../THIRD_PARTY_NOTICES.md).
