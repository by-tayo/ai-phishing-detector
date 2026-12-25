# Data sources

Where the training and test data comes from, what its terms allow, and what is wrong with it. Checked on 2026-12-25. Nothing here has been used to retrain a model yet.

Downloaded data is never committed (`*.csv` is in `.gitignore`). The build scripts download it again.

## Sources

| Source | Used for | Terms | Pinned? |
|---|---|---|---|
| [pirocheto/phishing-url](https://huggingface.co/datasets/pirocheto/phishing-url) (Hannousse & Yahiouche, 2021) | Training the current URL model | CC BY 4.0 | Yes, by commit |
| [zefang-liu/phishing-email-dataset](https://huggingface.co/datasets/zefang-liu/phishing-email-dataset), a copy of "Phishing Email Detection" by Kaggle user Cyber Cop | Training the current email model | LGPL-3.0 | Yes, by commit |
| [PhishTank](https://phishtank.org/) | New URL set, phishing half. PhishSeeker can also download it directly, if the user turns that on | Its FAQ says the data is free, including for commercial use. It does not spell out redistribution, so the data is not redistributed here | No, only the current list is published. Each build records the file's SHA-256 |
| [Tranco](https://tranco-list.eu/list/P5W4J) | New URL set, legitimate half | Free to download. It combines lists with their own terms, including one that is CC BY-NC 4.0 | Yes, list P5W4J |
| [Phishing Email Curated Datasets](https://doi.org/10.5281/zenodo.8339691) (Champa, Rabbi and Zibran) | New email set | CC BY 4.0 | Yes, by MD5 |
| [OpenPhish community feed](https://openphish.com/terms.html) | Testing only (`evaluate_live_feed.py`) and the live check | Personal, non-commercial use; no redistribution and no derivative works | No |

**OpenPhish is not used for training.** Its terms forbid derivative works, and a model trained on the feed and published in this repository could count as one.

**License note.** The repository's MIT license covers the code, not these datasets. The current email model was trained on LGPL-3.0 data. Its saved vocabulary also contains names of real people from the public Enron emails.

## New URL set (`build_url_sources.py`)

16,612 URLs in the 2026-12-25 build: 8,306 from PhishTank and 8,306 from Tranco. At most 20 URLs are kept per website. About one website in five is held out for testing, and a website is never on both sides.

**Known shortcut:** Tranco lists websites, not pages, so every legitimate URL here is a home page, while 65.7% of the phishing URLs have a path. A model trained only on this set can learn "has a path means phishing" and score well for the wrong reason. Judge it on the Hannousse & Yahiouche test split too, where legitimate URLs have paths.

Tranco sites are popular, not checked by hand, so a few may be harmful.

## New email set (`build_email_sources.py`)

40,413 emails after removing near-copies.

| Class | File | Emails |
|---|---|---|
| Phishing | Nazario | 1,390 |
| Phishing (advance-fee scams) | Nigerian_Fraud | 2,961 |
| Legitimate | CEAS_08 | 15,764 |
| Legitimate | Enron | 13,984 |
| Legitimate | SpamAssasin | 3,975 |
| Legitimate | Ling | 2,339 |

In the other files label 1 means spam, not phishing, so those rows are dropped. The phishing and legitimate mail still come from different years (most dated Nazario mail is from 2015 or later, the dated legitimate mail is almost all from 2008 or earlier), so a high score on this set can still mean the model learned the era.

## What the current email model was really trained on

The README used to describe the current training set as Enron and Nazario. Matching the first 80 letters of each email against the Zenodo files shows something else:

* 5,350 of the 5,758 distinct "phishing" emails (93%) match *spam* from Enron, Ling-Spam or SpamAssassin.
* 10,129 of the 10,473 distinct safe emails (97%) match legitimate mail from the same three.
* None of them match Nazario.

So most of what the current text model learned to call "phishing" is ordinary spam.

## Rewritten test set (`ml/data/rewritten_email_eval.jsonl`)

74 rewrites of the 56 hand-written modern emails. Each of the 18 phishing emails has a calm, professional version and a short, casual one, without the usual pressure phrases. Each of the 38 legitimate emails has one paraphrase, so false alarms are measured too. The sender and links are the same as in the source email, so only the wording changes. All domains used for phishing end in `.example`.

The rewrites were written by an AI model (Claude), so they show how the detector handles polished, AI-written wording. They are not real attacks, and the set is small. Never train on this file.

## Results of the current models

Run `python phishing-detector/ml/evaluate_new_sources.py`. Measured on 2026-12-25, test splits only:

| Test set | Missed phishing | False alarms |
|---|---|---|
| URLs: PhishTank and Tranco | 338 of 1,664 (20.3%) | 243 of 1,673 (14.5%) |
| Email text model: Nazario | 56 of 284 (19.7%) | |
| Email text model: Nigerian_Fraud | 17 of 605 (2.8%) | |
| Email text model: CEAS_08 | | 432 of 3,163 (13.7%) |
| Combined email verdict: original modern emails | 6 of 18 (33.3%) | 1 of 38 (2.6%) |
| Combined email verdict: rewritten emails | 12 of 36 (33.3%) | 0 of 38 (0.0%) |
| Text model alone: original modern emails | 5 of 18 (27.8%) | 24 of 38 (63.2%) |
| Text model alone: rewritten emails | 9 of 36 (25.0%) | 24 of 38 (63.2%) |

The current email model has already seen much of Enron, Ling and SpamAssasin, so its false alarms on those files are left out of this table.
