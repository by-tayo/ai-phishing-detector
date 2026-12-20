# 🛡️ AI-Powered Phishing Detector

## 📌 Overview

This project builds a **full-stack AI-powered phishing detection system** that classifies both **URLs** and **emails** as phishing or legitimate in real time.
The pipeline:

* Trains a URL classifier on a **benchmark dataset of real phishing and real legitimate URLs** (Hannousse & Yahiouche, 2021), evaluated on **websites it never saw in training**.
* Combines **character n-gram TF-IDF** with **hand-built URL features**: raw IP hosts, lookalike brand domains (`paypa1`, `chase-verify`), brand names outside the real domain (`apple.com.evil.cn`), punycode, `@` tricks and abuse-prone domain endings.
* Checks a **known-site list** (Tranco top domains and hosts) before the model, so `paypal.com/signin` isn't flagged, while free hosting, link shorteners and redirect links are never trusted.
* Trains a dedicated **email text classifier** (TF-IDF + Random Forest) on a labeled phishing/legitimate email corpus.
* Runs rule-based **email header and content heuristics** (sender/reply-to mismatches, brand impersonation, urgency language, mismatched links, IP-based links, failed SPF/DKIM/DMARC) and scores every link in the email with the URL model.
* Explains every verdict with **plain-English reasons**.
* Exposes predictions via a **FastAPI REST API** and an interactive **Plotly Dash dashboard** with URL and Email scanner tabs.
* Ships **PhishSeeker**, a Firefox/Chrome extension that runs the same URL model **on the device** and adds **page-level checks** (login forms, cross-site posts, brand/title mismatch), combined into a 0-100 risk score.
* Includes **Terraform** configuration for AWS resources.

What is and isn't covered, and where each part stands, is in [`docs/SCOPE.md`](docs/SCOPE.md).

---

## 📑 Table of Contents

1. [Project Objectives](#-project-objectives)
2. [Project Structure](#-project-structure)
3. [Dataset](#-dataset)
4. [ML Models & Results](#-ml-models--results)
5. [API Endpoints](#-api-endpoints)
6. [Frontend](#️-frontend)
7. [Browser Extension (PhishSeeker)](#-browser-extension-phishseeker)
8. [AWS Infrastructure](#️-aws-infrastructure)
9. [How to Run](#️-how-to-run)
10. [Tools and Libraries](#-tools-and-libraries)
11. [Example Predictions](#-example-predictions)
12. [Known Limitations](#-known-limitations)
13. [Possible Extensions](#-possible-extensions)
14. [License](#-license)

---

## 🎯 Project Objectives

* Build a real-time phishing URL classifier and evaluate it honestly, on websites it has never seen.
* Combine character-level TF-IDF features with hand-built URL features that capture phishing patterns.
* Reduce false alarms on popular sites with a known-site check that attackers can't easily exploit.
* Build a real-time phishing **email** classifier combining an ML text model, header/content heuristics, and link analysis.
* Expose predictions through a documented REST API built with FastAPI.
* Build an interactive frontend dashboard using Plotly Dash.
* Provision cloud infrastructure on AWS using Terraform IaC.
* Integrate a live threat feed (OpenPhish) for real-time phishing verification.
* Bring the detector into the browser as an extension that scores links and pages privately, on the device.

---

## 📂 Project Structure

```text
ai-phishing-detector/
├── phishing-detector/
│   ├── backend/
│   │   ├── infra/                       # Terraform AWS configuration
│   │   │   ├── .terraform.lock.hcl      # Terraform dependency lock
│   │   │   ├── main.tf                  # Core AWS resource definitions
│   │   │   ├── outputs.tf               # Resource URLs and identifiers
│   │   │   ├── provider.tf              # AWS provider configuration
│   │   │   └── variables.tf             # Input variables
│   │   ├── main.py                      # FastAPI application (CORS, rate limiting, routes)
│   │   ├── model.py                     # Loads the URL model for the API
│   │   ├── rate_limit.py                # Sliding-window rate limiter + trusted-proxy client IP
│   │   ├── requirements.txt             # API and test dependencies (used by the Docker image and CI)
│   │   └── schemas.py                   # Request/response schemas
│   ├── ml/
│   │   ├── data/
│   │   │   ├── build_dataset.py         # Builds final_dataset.csv (URL benchmark dataset)
│   │   │   ├── build_top_domains.py     # Builds the Tranco known-site lists
│   │   │   ├── build_email_dataset.py   # Builds email_dataset.csv (Hugging Face)
│   │   │   ├── top_domains.txt          # Tranco top 10,000 domains (generated)
│   │   │   ├── top_hosts.txt            # Tranco top 100,000 hosts (generated)
│   │   │   └── modern_email_eval.jsonl  # 56 hand-written modern emails for testing the email model
│   │   ├── models/
│   │   │   └── phishing-bert/           # DistilBERT configuration files (first version)
│   │   ├── my_dash_app_frontend/        # Plotly Dash frontend (URL + Email tabs)
│   │   │   ├── app.py
│   │   │   └── assets/style.css
│   │   ├── requirements.txt             # Training, dashboard and DistilBERT dependencies
│   │   ├── export_js_model.py           # Exports the URL model + test fixture for the extension
│   │   ├── evaluate_modern_email.py     # Tests the email model on modern legitimate and phishing email
│   │   ├── evaluate_live_feed.py        # Measures how much of today's OpenPhish feed the URL model catches
│   │   ├── email_evasion_eval.py        # Tests how easily common tricks talk the email verdict out of a catch
│   │   ├── preprocess.py                # URL cleanup, features, known-site check
│   │   ├── train.py                     # URL model training + honest evaluation
│   │   ├── predict.py                   # URL prediction from the command line
│   │   ├── phishing_model.pkl           # URL model: one pipeline, raw URL in, verdict out
│   │   ├── model_metrics.json           # URL model test results (written by train.py)
│   │   ├── email_heuristics.py          # Email header/content heuristic analysis
│   │   ├── preprocess_email.py          # Email TF-IDF preprocessing
│   │   ├── train_email.py               # Email model training (LR, RF, XGBoost)
│   │   ├── evaluate_email.py            # Email text model evaluation
│   │   ├── predict_email.py             # Combined email prediction (text model + heuristics + links)
│   │   ├── email_phishing_model.pkl     # Email text Random Forest model
│   │   ├── email_phishing_model_xgb.pkl # Email text XGBoost model
│   │   ├── email_vectorizer.pkl         # Email TF-IDF vectorizer
│   │   ├── phishtank_api.py             # OpenPhish live feed lookup
│   │   ├── fine_tune.py                 # DistilBERT fine-tuning (first version)
│   │   ├── tokenize_data.py             # Hugging Face tokenization
│   │   ├── evaluate_transformer.py      # DistilBERT evaluation
│   │   └── predict_transformer.py       # DistilBERT inference
│   ├── confusion_matrix.png             # URL model on unseen websites
│   ├── confusion_matrix_bert.png        # DistilBERT evaluation plot (first version)
│   └── confusion_matrix_email_text.png  # Email text model evaluation plot
├── extension/                           # PhishSeeker browser extension (see extension/README.md)
│   ├── src/                             # URL model port, page checks, scoring, background/content scripts
│   ├── popup/, options/                 # Extension UI
│   ├── model/                           # Model, suffix list and known sites exported for JavaScript (generated)
│   ├── test/                            # JS tests, including the Python-vs-JavaScript parity fixture
│   ├── scripts/                         # Chrome/Firefox build and icon generation
│   └── PRIVACY.md
├── tests/                               # pytest suite (API, model regressions, heuristics, rate limiter)
├── .github/                             # CI workflow and Dependabot configuration
├── images/                              # Dashboard and API screenshots
├── Dockerfile                           # API container (build from the repo root)
├── .dockerignore
├── LICENSE                              # MIT
└── README.md
```

---

## 📊 Dataset

### URLs: Hannousse & Yahiouche (2021) benchmark

* **Source:** [pirocheto/phishing-url](https://huggingface.co/datasets/pirocheto/phishing-url) on Hugging Face, from *Towards benchmark datasets for machine learning based website phishing detection* (Hannousse & Yahiouche, 2021). License: CC BY 4.0.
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

### Emails: Phishing Email Dataset (Hugging Face)

* **Source:** [zefang-liu/phishing-email-dataset](https://huggingface.co/datasets/zefang-liu/phishing-email-dataset), a combined Enron (legitimate) and Nazario (phishing) email corpus.
* **18,650** raw labeled emails (`Email Text` / `Email Type`) → **17,537** after dropping nulls and duplicates (**10,979 legitimate / 6,558 phishing**).
* **Labels:** `1` = phishing, `0` = legitimate (safe).
* Saved to `ml/data/email_dataset.csv`.

---

## 🤖 ML Models & Results

### URL model

**Features** (`ml/preprocess.py`):

* Character n-gram TF-IDF (`char_wb`, n = 2–5, 20,000 features), learned from the training split only
* 18 hand-built features: host and path length, subdomain depth, digits and hyphens in the host, host entropy, raw IP host, `@` in the URL, punycode, abuse-prone domain ending, lookalike brand domain, brand name outside the real domain, login/verify-style words, unusual port, `//` in the path

**Evaluation** (`ml/train.py`):

* Train and test are split **by website** (registered domain), so no site appears in both. A model can't score well just by memorizing sites.
* The model type is chosen with 5-fold cross-validation, also grouped by website, on the training split only:

| Model | F1 (5-fold CV) |
|---|---|
| **Logistic Regression (chosen)** | **0.911 ± 0.024** |
| XGBoost | 0.904 ± 0.033 |

**Held-out test:** 2,120 URLs from websites never seen in training

| Metric | Model only | With known-site check |
|---|---|---|
| Accuracy | 90.75% | 91.23% |
| Precision | 90.67% | 91.78% |
| Recall | 87.93% | 87.82% |
| F1 | 89.28% | 89.76% |
| Safe URLs wrongly flagged | 84 | 73 |
| Phishing URLs missed | 112 | 113 |

The known-site check removes 11 false alarms at the cost of 1 missed phishing URL. An earlier version trusted any subdomain of a popular domain; it removed more false alarms but missed 54 more phishing URLs hosted on platforms like `app.link` and `tumblr.com`, so it was replaced with the host-level rule.

**Why the host list has 100,000 entries.** The list size was measured on the same held-out split, not guessed:

| Hosts trusted | False alarms | Misses | Phishing URLs trusted (all data) | Covers `docs.python.org` |
|---|---|---|---|---|
| 50,000 | 76 | 113 | 11 | no |
| **100,000** | **73** | **113** | **11** | **yes** |
| 200,000 | 73 | 113 | 12 | yes |
| 400,000 | 73 | 113 | 14 | yes |
| all ~942,000 | 72 | 115 | 16 | yes |

Past 100,000 the list starts trusting phishing hosted on user-controlled subdomains (dynamic DNS, VPS and ISP hosting) while removing no more false alarms. Trusting every subdomain of a top-10,000 domain was also tried and rejected: it trusted 58-68 more phishing URLs in exchange for only 6-8 fewer false alarms.

![URL model confusion matrix](images/URL_confusion_matrix.png)

The final `phishing_model.pkl` is refit on all 11,429 URLs after evaluation. It's a single scikit-learn pipeline (URL cleanup, features and model), so there's no separate vectorizer to keep in sync. All numbers above are saved in `ml/model_metrics.json`.

### Email Text Classifier (TF-IDF + Random Forest)

Email body text was converted to features using word-level TF-IDF (`max_features=10000`, `ngram_range=(1,2)`, English stop words removed) and trained on the 17,537-email dataset above:

| Metric | Score |
|---|---|
| Accuracy | 97.21% |
| Precision | 95.85% |
| Recall | 96.73% |
| F1 Score | 96.29% |

XGBoost validation log-loss on the same split dropped from 0.621 at round 0 to 0.113 by round 199.

**These scores mostly measure "Enron vs. Nazario".** Enron is the only legitimate mail and it dates from about 2001, so the model can win by recognising the era. `ml/evaluate_modern_email.py` tests it on 56 hand-written present-day emails (38 legitimate: receipts, newsletters, 2FA codes, bank alerts that legitimately say "verify", password resets, personal mail; 18 phishing):

| | False alarms on legitimate | Phishing caught |
|---|---|---|
| Text model alone | **24 of 38 (63%)** | 13 of 18 (72%) |
| Combined verdict | 1 of 38 (3%) | 12 of 18 (67%) |

On this set the text model is close to a coin flip (AUC 0.59), while link scores (0.84) and the header heuristics (0.74) carry real signal. So in `/predict/email` the text model now gets the smallest vote: **20% text model, 50% link scoring, 30% heuristics** (it was 50/30/20). That moved the combined verdict from 11 to 12 phishing emails caught with false alarms unchanged; the set is small, so treat that as indicative, not proof.

Adding two modern synthetic email datasets to the training data did **not** fix this. The model reached 99.6% on a held-out slice of those datasets, because they are template-generated, but its accuracy on the hand-written emails stayed near 57%. Real modern legitimate mail legitimately says "account", "verify" and "sign in", so wording alone can't separate it from phishing. The difference is in the sender, the links and the authentication results, which is why SPF/DKIM/DMARC and link scoring matter more than the text model.

### DistilBERT Transformer (first version)

DistilBERT was fine-tuned (Google Colab, T4 GPU) on the first version's URL dataset, which had the formatting shortcut described above. Its 99.98% validation accuracy reflects that shortcut, not real-world performance, so it's hidden from the dashboard until it's retrained on `final_dataset.csv`. The `/predict/transformer` endpoint still exists, and its weights are `.gitignore`d.

### Saved Model Artifacts

| File | Description |
|---|---|
| `ml/phishing_model.pkl` | URL model pipeline (Logistic Regression) |
| `ml/model_metrics.json` | URL model test results |
| `ml/data/top_domains.txt`, `ml/data/top_hosts.txt` | Known-site lists |
| `ml/email_phishing_model.pkl` | Email text Random Forest model (~41 MB) |
| `ml/email_phishing_model_xgb.pkl` | Email text XGBoost model (368 KB) |
| `ml/email_vectorizer.pkl` | Email TF-IDF vectorizer (373 KB) |
| `ml/models/phishing-bert/` | DistilBERT configuration (weights not committed) |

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
  "confidence": 0.9977,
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
  "confidence": 0.983,
  "text_model_confidence": 0.9253,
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
    { "url": "http://192.168.1.1/login", "is_phishing": true, "confidence": 0.9958 }
  ],
  "sender": "security@paypa1-verify.com",
  "subject": "Urgent: Verify your account"
}
```

`authentication` holds the SPF, DKIM and DMARC results read from the email's `Authentication-Results` header (for example `{"spf": "fail", "dkim": "none", "dmarc": "fail"}`), and is empty when the pasted email has none. A failed DMARC adds 0.3 to the heuristic score, a failed SPF 0.2 (soft-fail 0.1) and a failed DKIM 0.2. Only the topmost header is read, because that is the one the receiving server added; a sender can plant extra headers further down. Only failures raise the score: a "pass" never lowers it, so a forged one can't hide anything.

### `POST /predict/transformer`

DistilBERT prediction (first version; see [DistilBERT](#distilbert-transformer-first-version)). Requires the model weights and `torch`/`transformers`; the rest of the API runs without them.

![FastAPI docs: /predict with reasons](images/FastAPI_Endpoint_Email_Phishing.png)

---

## 🖥️ Frontend

The Plotly Dash frontend (`ml/my_dash_app_frontend/app.py`) has two tabs. The Email tab also has an optional **Explain in plain words** button that calls `/explain/email` (see [Opt-in explanations](#opt-in-explanations-off-by-default)); it sends the start of the email to the model provider only when clicked, and shows a plain message when the server has explanations turned off.

### 🔗 URL Scanner

* URL input and a model selector (**ML Model** or **OpenPhish Live Check**)
* ⚠️ Red card / ✅ green card with the confidence and the reasons behind the verdict
* Live Check shows whether the exact URL is listed in OpenPhish

| Lookalike domain caught | Real site passes the known-site check |
|---|---|
| ![Lookalike URL flagged](images/URL_Phishing_Confidence_2.png) | ![Known site marked safe](images/URL_Non_Phishing_Confidence.png) |

![Brand name outside the real domain](images/URL_Phishing_Confidence.png)

### 📧 Email Scanner

* Textarea: paste a raw email (headers + body) or just the body text
* Combined verdict card with overall confidence
* Reasons list: the heuristic flags that were triggered (sender/reply-to mismatch, brand impersonation, urgency language, mismatched or IP-based links)
* Per-link results: every URL in the email, scored individually

| Phishing email | Normal email (was a false alarm in the first version) |
|---|---|
| ![Phishing email flagged](images/Email_Phishing_Confidence.png) | ![Normal email passes](images/Email_Non_Phishing_Confidence.png) |

The **How it works** section reads `ml/model_metrics.json`, so the numbers on the page always match the trained model.

---

## 🧩 Browser Extension (PhishSeeker)

PhishSeeker (`extension/`) brings the detector into Firefox and Chrome. It scores links and pages **on the device**: the URL model is ported to JavaScript, so no URL or page content is sent anywhere and the extension makes no network requests.

* **Toolbar badge and popup:** a 0-100 risk score for the current page, a level (safe / suspicious / likely phishing) and the reasons.
* **Hover badge:** shows the risk of a link's destination before you click it.
* **Page checks:** password fields on unencrypted pages, password forms that post to another website or a raw IP, a brand name in a login page's title on an unrelated domain, automatic redirects, fake-alert wording and hidden cross-site frames.
* **Trusted sites:** allowlist a site from the popup.
* **Tested against Python:** `ml/export_js_model.py` generates the model files and a fixture of Python's own answers for about 2,000 URLs, and the JavaScript tests require the port to match.

**In Chrome (tried by hand on 2026-12-19).** The popup on a harmless local test page that has a password form pointing at another site and fake-alert wording, then on an ordinary site:

![PhishSeeker popup on a test page: score 97, Likely Phishing, with two page reasons](images/PhishSeeker_Popup_Test_Page.png)

| ![PhishSeeker popup on a normal site: score 32, Looks Safe](images/PhishSeeker_Popup_Safe_Site.png) |
|---|

The test page's 97 is a URL check of 94 plus a page check of 45. Most of the 94 comes from the URL model disliking the long hyphenated development hostname the page was served from (see Known Limitations).

PhishSeeker's automatic checks cover **links and pages**; it does not read your webmail. To check an email, open the popup and choose **Check an email**, then paste the message (in Gmail: ⋮ menu, "Show original" for the full headers, or just the body). It runs the same link model plus sender, sign-in (SPF/DKIM/DMARC) and wording checks **on your device** and shows the reasons. Nothing is saved or sent. The API's `/predict/email` and the dashboard's Email Scanner tab do the same job server-side and add the text classifier.

![PhishSeeker's Check an email page showing a made-up phishing email: score 100, Likely phishing, with the reasons](images/PhishSeeker_Email_Check.png)

It warns but doesn't block. Build, load and publishing steps are in [`extension/README.md`](extension/README.md); the privacy policy is [`extension/PRIVACY.md`](extension/PRIVACY.md). The security review (architecture, STRIDE threat model, abuse cases and open findings) is in [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).

```bash
cd extension && npm run build && npm test
```

---

## ☁️ AWS Infrastructure

AWS resources are defined with Terraform (Infrastructure as Code):

| AWS Resource | Details |
|---|---|
| IAM Role | ECS task role |
| VPC | Isolated network |
| S3 Bucket | ML model artifact and log storage |
| ECR Repository | Container image registry for the API |
| ECS Cluster | Cluster for running the API container |
| RDS MySQL 8.0 | Planned scan history database (db.t3.micro, 20 GB) |

### Terraform Commands

```bash
cd phishing-detector/backend/infra
terraform init      # Initialize providers
terraform plan      # Preview changes
terraform apply     # Deploy infrastructure
terraform destroy   # Tear down infrastructure
```

---

## ⚙️ How to Run

### Prerequisites

* Python 3.12 (the pinned dependencies don't have wheels for newer versions yet)
* Node.js 22+ (only for the browser extension)
* Linux, WSL (Ubuntu) or GitHub Codespaces
* AWS CLI and Terraform (only for the infrastructure)

### 1. Install dependencies

```bash
# The API and the tests
pip install -r phishing-detector/backend/requirements.txt

# Everything: training, the Dash dashboard and the DistilBERT endpoint
pip install -r phishing-detector/ml/requirements.txt
```

`torch` and `transformers` are only in the last file. Without them `/predict/transformer` returns `503`, and the rest of the API works.

### 2. Build the datasets and known-site lists

```bash
python3 phishing-detector/ml/data/build_dataset.py
python3 phishing-detector/ml/data/build_top_domains.py   # newest Tranco list; set TRANCO_HOSTS_ID=PYP8J to rebuild the committed lists
cd phishing-detector && python3 ml/data/build_email_dataset.py && cd ..
```

### 3. Train the models

```bash
python3 phishing-detector/ml/train.py
cd phishing-detector && python3 ml/train_email.py && cd ..
```

`train.py` prints cross-validation results, the held-out test (with and without the known-site check) and a set of hard cases, then saves `phishing_model.pkl`, `model_metrics.json` and `confusion_matrix.png`.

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
* **Scikit-learn**: Logistic Regression, Random Forest, TF-IDF, pipelines, grouped cross-validation, metrics
* **XGBoost**: gradient boosting classifier
* **tldextract**: finds a URL's real (registered) domain
* **Tranco**: research ranking of popular websites for the known-site check
* **Hugging Face Datasets**: downloads the URL and email datasets
* **Hugging Face Transformers / PyTorch**: DistilBERT fine-tuning and inference
* **FastAPI / Uvicorn**: REST API
* **Plotly Dash / Dash Bootstrap Components**: interactive dashboard
* **Pandas / NumPy**: data processing
* **Matplotlib / Seaborn**: evaluation plots
* **Joblib**: model serialization
* **Requests**: OpenPhish lookups
* **Terraform / AWS CLI**: infrastructure as code
* **Docker, GitHub Actions, Dependabot**: container, CI and dependency updates
* **WebExtensions (Manifest V3), Node.js test runner, web-ext**: the PhishSeeker browser extension and its tests and lint
* **Google Colab (T4 GPU)**: DistilBERT training
* **GitHub Codespaces, Cursor IDE, WSL (Ubuntu)**: development environments

---

## 🧪 Example Predictions

URL results from the deployed model (`phishing_model.pkl`, refit on all data, with the known-site check). `ml/train.py` prints slightly different scores for the same URLs because it scores them with the model trained on the 80% training split:

| URL | Result | Phishing score | Why |
|---|---|---|---|
| `https://www.paypa1-secure-login.com` | ⚠️ Phishing | 93.4% | Lookalike brand domain |
| `https://www.chase-verify-account.com` | ⚠️ Phishing | 91.1% | Brand name in a domain that isn't the brand's |
| `http://apple.com.aieuv.cn/mim/verify/index.html` | ⚠️ Phishing | 100.0% | Brand name outside the real domain (`aieuv.cn`) |
| `http://192.168.1.1/login` | ⚠️ Phishing | 99.6% | Raw IP address |
| `https://secure-update-billing.xyz/netflix/login.php` | ⚠️ Phishing | 100.0% | Abuse-prone ending, brand in path, login words |
| `https://www.paypal.com/signin` | ✅ Safe | 0.0% | Known site |
| `https://accounts.google.com` | ✅ Safe | 0.0% | Known site |
| `https://github.com/by-tayo/ai-phishing-detector` | ✅ Safe | 0.0% | Known site |
| `https://www.amazon.com/gp/your-account/order-history` | ✅ Safe | 0.0% | Known site |
| `https://www.utsa.edu/` | ✅ Safe | 2.6% | Model |
| `https://docs.python.org/3/library/email.html` | ✅ Safe | 0.0% | Known site (was a false alarm before the host list grew to 100,000) |

The first version flagged the GitHub, Amazon, Python docs, PayPal and Google URLs above as phishing and passed both lookalike domains (`paypa1-secure-login`, `chase-verify-account`) as safe. The current model gets all 11 right.

---

## 🚧 Known Limitations

* **URL text only (API and model).** The URL model never visits the page, so it can't see page content, certificates, or domain age. A clean-looking URL on an attacker's own domain can still pass. The browser extension adds simple page checks, but they are hand-set rules, not learned, and still can't see domain age or certificates.
* **Content on trusted sites.** Phishing posted on a real, popular site (a shared Evernote note, an Instagram profile, an OAuth consent page on `login.microsoftonline.com`) passes the known-site check.
* **Less popular legitimate subdomains.** The known-site check only trusts exact hosts in the Tranco top 100,000. Hosts outside it go to the model, which can wrongly flag legitimate subdomains. Trusting every subdomain of a popular domain was measured and rejected (see [ML Models & Results](#-ml-models--results)).
* **Dataset age and size.** The URL dataset is from 2021 and has about 11,000 URLs. Measured against the live OpenPhish feed (`ml/evaluate_live_feed.py`, run on 2026-12-18), the model catches **86.7% of current phishing URLs (260 of 300)**; the feed changes daily, and a different copy of it on 2026-12-19 gave 74.7% (224 of 300), so re-run it for a fresh number and expect it to move. The misses are mostly lookalike endings such as `roblox.com.ss`, shared hosting such as `blogspot.com` and dynamic DNS, and ordinary-looking `.com` domains. Retraining on newer data wasn't done because the only legitimate URLs with realistic paths are from the 2021 benchmark, and mixing sources would bring back the "host-only vs. has-a-path" shortcut that broke the first version.
* **Evasion tricks.** `ml/evasion_eval.py` measures how many caught phishing URLs are still caught after common edits (free shared hosting, redirect wrappers, `www.` and trailing dots, and others); results are in [`docs/EVASION_RESULTS.md`](docs/EVASION_RESULTS.md).
* **Email evasion.** `ml/email_evasion_eval.py` (results in [`docs/EMAIL_EVASION_RESULTS.md`](docs/EMAIL_EVASION_RESULTS.md)) applies one trick at a time to the 12 hand-written phishing emails the detector catches. With every link removed, none are still caught; wrapping links in a trusted site's redirect keeps 6 of 12, and a mix of everyday wording, a personal greeting, a plain sender name and a redirect keeps 4 of 12. Planted "checks passed" headers, HTML bodies and base64 bodies change nothing. The set is tiny (one email is about 8 percentage points), so read these as pointers, not rates. The extension's on-device email check kept more emails flagged under the same kinds of edits in a rough comparison (see `extension/README.md`), because its sender and wording checks can still flag an email with no links.
* **Email text model.** It was trained on Enron (about 2001) and Nazario, and on modern email it is close to a coin flip, so it now carries only 20% of the email verdict (see [ML Models & Results](#-ml-models--results)). Scams with no links (gift-card requests, lottery and job-offer fraud) are still often missed: the combined verdict caught 12 of 18 phishing emails in the modern test set. Fixing the text model needs a corpus of real, modern legitimate email, which has no public source.
* **DistilBERT** hasn't been retrained on the new URL dataset yet.
* **Development-style hostnames score high.** In a real-browser test, a long hyphenated GitHub Codespaces hostname scored 98 from the URL model alone. Because no page check fired, the popup then said "No warning signs found" next to a "Likely Phishing" score, which is confusing; it should list the URL model's contribution.

---

## 🚀 Possible Extensions

* Retrain DistilBERT on `final_dataset.csv` and compare it with the current model on the same website-grouped test.
* Train on a larger, more recent URL dataset, once there is a source of recent legitimate URLs with realistic paths to pair with the newer phishing feeds. Re-measure with `ml/evaluate_live_feed.py`.
* Add domain age and TLS certificate signals, and learn the extension's page-check weights from labeled pages instead of setting them by hand.
* Collect real modern legitimate email (with its headers) to retrain the text model and to tune the email weights on a larger set than the 56 hand-written emails.
* Add phrase and pattern checks for scams with no links (gift cards, advance fees), tested on a separate set.
* Email add-ins (Gmail / Outlook) that call `/predict/email`, plus publishing the extension to the Firefox and Chrome stores.
* Lock down the Terraform configuration (private RDS, encryption at rest).
* Integrate the RDS MySQL database to log prediction history and build a scan dashboard.
* Pin dependencies with hashes, and verify a checksum for the `.pkl` model files at load time (loading a pickle runs code).

---

## 📄 License

MIT. See [LICENSE](LICENSE).
