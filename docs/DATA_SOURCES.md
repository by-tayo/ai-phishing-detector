# Data sources

Where the training and test data comes from, what its terms allow, and what is wrong with it. Checked on 2026-12-25, the day both models were retrained.

Downloaded data is never committed (`*.csv` is in `.gitignore`). The build scripts download it again.

## Sources

| Source | Used for | Terms | Pinned? |
|---|---|---|---|
| [pirocheto/phishing-url](https://huggingface.co/datasets/pirocheto/phishing-url) (Hannousse & Yahiouche, 2021) | Training the URL model | CC BY 4.0 | Yes, by commit |
| [zefang-liu/phishing-email-dataset](https://huggingface.co/datasets/zefang-liu/phishing-email-dataset), a copy of "Phishing Email Detection" by Kaggle user Cyber Cop | Training the earlier email model, replaced on 2026-12-25 | LGPL-3.0 | Yes, by commit |
| [PhishTank](https://phishtank.org/) | Training the URL model, phishing half of the newer links. PhishSeeker can also download it directly, if the user turns that on | Its FAQ says the data is free, including for commercial use. It does not spell out redistribution, so the data is not redistributed here | No, only the current list is published. Each build records the file's SHA-256 |
| [Tranco](https://tranco-list.eu/list/P5W4J) | Training the URL model (popular home pages) | Free to download. It combines lists with their own terms, including one that is CC BY-NC 4.0 | Yes, list P5W4J |
| [Phishing Email Curated Datasets](https://doi.org/10.5281/zenodo.8339691) (Champa, Rabbi and Zibran) | Training the email model | CC BY 4.0 | Yes, by MD5 |
| [free-programming-books](https://github.com/EbookFoundation/free-programming-books) (Free Ebook Foundation and contributors) | Training the URL model (ordinary links with paths) | CC BY 4.0. Only the links were taken | Yes, by commit |
| [public-apis](https://github.com/public-apis/public-apis) | Training the URL model (ordinary links with paths) | MIT. Only the links were taken | Yes, by commit |
| [OpenPhish community feed](https://openphish.com/terms.html) | Testing only (`evaluate_live_feed.py`) and the live check | Personal, non-commercial use; no redistribution and no derivative works | No |

**OpenPhish is not used for training.** Its terms forbid derivative works, and a model trained on the feed and published in this repository could count as one.

**License note.** The repository's MIT license covers the code, not these datasets. Credits and license links are in the [third-party notices](../THIRD_PARTY_NOTICES.md). The email model's saved vocabulary contains names of real people from the public Enron emails.

## New URL set (`build_url_sources.py`)

16,612 URLs in the 2026-12-25 build: 8,306 from PhishTank and 8,306 from Tranco. At most 20 URLs are kept per website. About one website in five is held out for testing, and a website is never on both sides.

**Known shortcut:** Tranco lists websites, not pages, so every legitimate URL here is a home page, while 65.7% of the phishing URLs have a path. A model trained only on this set can learn "has a path means phishing" and score well for the wrong reason. That is why the link set below is trained with it, and why every source is tested separately.

Tranco sites are popular, not checked by hand, so a few may be harmful.

## Ordinary link set (`build_link_sources.py`)

8,382 links from the two curated lists, at most 20 per website, with the same split rule. They are real pages with paths, including pages on shared hosts such as `github.io`.

**Known bias:** the lists cover programming books, courses and public APIs, so they lean towards technology and education. They hold few shop, bank, news or tracking links, and almost none like a shared Google Doc. Links are not checked one by one, so a few may be dead or have changed owner.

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

## What the earlier email model was really trained on

The README used to describe the current training set as Enron and Nazario. Matching the first 80 letters of each email against the Zenodo files shows something else:

* 5,350 of the 5,758 distinct "phishing" emails (93%) match *spam* from Enron, Ling-Spam or SpamAssassin.
* 10,129 of the 10,473 distinct safe emails (97%) match legitimate mail from the same three.
* None of them match Nazario.

So most of what that text model learned to call "phishing" is ordinary spam.

## Rewritten test set (`ml/data/rewritten_email_eval.jsonl`)

74 rewrites of the 56 hand-written modern emails. Each of the 18 phishing emails has a calm, professional version and a short, casual one, without the usual pressure phrases. Each of the 38 legitimate emails has one paraphrase, so false alarms are measured too. The sender and links are the same as in the source email, so only the wording changes. All domains used for phishing end in `.example`.

The rewrites are AI-written, so they show how the detector handles polished, AI-written wording. They are not real attacks, and the set is small. Never train on this file.

## Results before and after retraining

Measured on 2026-12-25. Links are from websites the retrained model never saw. "Before" is the same kind of model trained on the 2021 set only, with the same split (`train.py` prints both).

| Links | Before | After |
|---|---|---|
| 2021 set, missed phishing (933) | 14.4% | 11.2% |
| 2021 set, false alarms (1,064) | 3.4% | 5.4% |
| PhishTank, missed phishing (1,662) | 21.9% | 17.0% |
| Tranco home pages, false alarms (1,673) | 12.3% | 3.3% |
| Ordinary links, false alarms (1,621) | 18.9% | 4.9% |

OpenPhish is used for testing only. Here "before" is the model that was published before:

| OpenPhish links | Before | After |
|---|---|---|
| **June to December 2026, unseen websites, at most 20 each (31,271), missed** | **25.0%** | **30.2%** |
| The feed on 2026-12-25 (297), missed | 17.8% | 11.8% |
| The same feed, unseen websites only (121), missed | 30.6% | 23.1% |

**Why the first row got worse.** The earlier model flagged far more of everything, including 12% to 19% of the newer legitimate links. Set to the same average false alarm rate (about 4.5% over the three legitimate sets), a model trained on the 2021 set only misses 43.0% of these OpenPhish links and the retrained one 30.1%. So the new model separates the two better, but at the cut-off the product uses it does catch fewer of them. The cut-off was not moved to improve this number, because that would be tuning on test data. The six-month history and the equal-rate comparison were measured once by hand; no script here reproduces them.

| Emails | Before | After |
|---|---|---|
| Text model: Nazario, missed (284) | 19.7% | 3.2% |
| Text model: Nigerian_Fraud, missed (605) | 2.8% | 1.3% |
| Text model: CEAS_08, false alarms (3,163) | 13.7% | 0.0% (1 email) |
| Combined verdict: modern emails, missed | 6 of 18 | 5 of 18 |
| Combined verdict: modern emails, false alarms | 1 of 38 | 1 of 38 |
| **Combined verdict: reworded emails, missed** | **12 of 36** | **15 of 36** |
| Combined verdict: reworded emails, false alarms | 0 of 38 | 0 of 38 |
| Text model alone: modern emails, missed | 5 of 18 | 8 of 18 |
| Text model alone: modern emails, false alarms | 24 of 38 | 8 of 38 |
| **Text model alone: reworded emails, missed** | **9 of 36** | **25 of 36** |
| Text model alone: reworded emails, false alarms | 24 of 38 | 4 of 38 |

**Why the reworded emails got worse.** The earlier text model called most modern email phishing, good or bad (24 of 38 legitimate ones), which pushed some phishing over the line by accident. The new one is calmer and ranks these emails better (AUC 0.74, was 0.54), but gives polished phishing low scores. The near-perfect scores on the first three rows are partly the difference in years between the phishing and the legitimate mail, not proof that it works on today's email.

Run `python phishing-detector/ml/evaluate_new_sources.py` to repeat the "after" columns for PhishTank, Tranco and email.
