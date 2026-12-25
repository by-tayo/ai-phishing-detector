# Third-party notices

The code in this repository is under the [MIT License](LICENSE). The files and data below come from other people and keep their own terms. The MIT License does not cover them.

## Files included in this repository and in the PhishSeeker extension

### Public Suffix List

* **Files:** `extension/model/psl.json` and `extension/model/psl_private.json` (`model/` in the built extension).
* **License:** [Mozilla Public License 2.0](https://mozilla.org/MPL/2.0/). These two files are available under the terms of that license.
* **Source:** the [Public Suffix List](https://publicsuffix.org/), at [github.com/publicsuffix/list](https://github.com/publicsuffix/list), maintained by Mozilla and volunteers. The copy came with the [tldextract](https://github.com/john-kurkowski/tldextract) package.
* **Changes:** the comments were removed and the rules were sorted, split into two files and saved as JSON.

### Known-site lists (Tranco)

* **Files:** `phishing-detector/ml/data/top_domains.txt`, `phishing-detector/ml/data/top_hosts.txt` and `extension/model/known_sites.json` (`model/` in the built extension). `extension/test/fixtures/` holds test addresses built from some of these names.
* **Source:** [Tranco](https://tranco-list.eu/), lists [8PX5V](https://tranco-list.eu/list/8PX5V) and [PYP8J](https://tranco-list.eu/list/PYP8J). Research paper: Le Pochat, Van Goethem, Tajalizadehkhoob, Korczyński and Joosen, "Tranco: A Research-Oriented Top Sites Ranking Hardened Against Manipulation", NDSS 2019.
* **Changes:** cut to the top 10,000 domains and top 100,000 hosts, with free hosting, file sharing and short-link sites removed.
* **Terms:** Tranco combines rankings from these providers, and their terms still apply to the lists:
  * Cisco Umbrella: free of charge
  * [Majestic](https://majestic.com/reports/majestic-million): [CC BY 3.0](https://creativecommons.org/licenses/by/3.0/)
  * Farsight
  * Chrome User Experience Report: [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/)
  * [Cloudflare Radar](https://radar.cloudflare.com/): [CC BY-NC 4.0](https://creativecommons.org/licenses/by-nc/4.0/), **non-commercial use only**

## Data used to train the models

The data itself is not included here. The trained models (`phishing_model.pkl`, `email_phishing_model.pkl`, `email_vectorizer.pkl` and `extension/model/model.json`) were made from it.

| Data | License or terms | Used for |
|---|---|---|
| A. Hannousse and S. Yahiouche, "Towards benchmark datasets for machine learning based website phishing detection" (2021), from [pirocheto/phishing-url](https://huggingface.co/datasets/pirocheto/phishing-url) | [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) | Link model |
| [PhishTank](https://phishtank.org/) | Free, including for commercial use, according to [its FAQ](https://phishtank.org/faq.php) | Link model |
| [Tranco](https://tranco-list.eu/list/P5W4J), list P5W4J | See the providers above | Link model |
| [free-programming-books](https://github.com/EbookFoundation/free-programming-books) by the Free Ebook Foundation and contributors | [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) | Link model (its links only) |
| [public-apis](https://github.com/public-apis/public-apis) | [MIT](https://github.com/public-apis/public-apis/blob/master/LICENSE) | Link model (its links only) |
| A. I. Champa, M. F. Rabbi and M. F. Zibran, [Phishing Email Curated Datasets](https://doi.org/10.5281/zenodo.8339691) | [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) | Email model |

Rows were filtered, near-copies were removed and the text was turned into word and character statistics. The authors of this data do not endorse this project.

Email models in older versions of this repository were trained on a copy of "Phishing Email Detection" by Kaggle user Cyber Cop, from [zefang-liu/phishing-email-dataset](https://huggingface.co/datasets/zefang-liu/phishing-email-dataset) ([LGPL-3.0](https://www.gnu.org/licenses/lgpl-3.0.html)).

## Services used for testing or lookups

* **OpenPhish** is used only for testing and for the API's live lookup, never for training. None of its links are included here. Its [terms](https://openphish.com/terms.html) allow personal, non-commercial use and forbid passing its data on to others.
* **PhishTank's list** is downloaded by the extension only if the user turns it on.

## Before commercial use or public hosting

* **Commercial use:** get OpenPhish's written permission or remove the lookup, and rebuild the known-site lists and the link model without non-commercial data.
* **Hosting the API or dashboard for other people:** turn off or remove the OpenPhish lookup first (`/check-live`).

The Python packages are installed separately and are not included here. Each keeps its own open-source license.
