"""Train the URL model on four sources and test it on websites it never saw.

Needs three files, built by data/build_dataset.py, data/build_url_sources.py and data/build_link_sources.py.
About one website in five is held back for testing (`split_of`). The same settings are also trained on the 2021
set alone, on the same split, so the effect of the new data can be seen. The saved model is the one that was
tested: it is not refit on the test websites, so evaluate_new_sources.py stays a fair test of the committed file.

Run from the repo root:  python phishing-detector/ml/train.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import GroupKFold
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.preprocessing import FunctionTransformer, MaxAbsScaler

ML_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(ML_DIR))
sys.path.insert(0, str(ML_DIR / "data"))
from build_url_sources import split_of  # noqa: E402
from preprocess import (  # noqa: E402
    MODEL_PATH, known_domain, lexical_matrix, normalize_many, registered_domain,
)

DATA_DIR = ML_DIR / "data"
BENCHMARK = DATA_DIR / "final_dataset.csv"
ADDED = (DATA_DIR / "url_sources_dataset.csv", DATA_DIR / "link_sources_dataset.csv")
MODEL_OUT = MODEL_PATH
METRICS_OUT = ML_DIR / "model_metrics.json"
PLOT_OUT = ML_DIR.parent / "confusion_matrix.png"

HARD_CASES = [
    ("https://github.com/by-tayo/ai-phishing-detector", 0),
    ("https://www.amazon.com/gp/your-account/order-history", 0),
    ("https://docs.python.org/3/library/email.html", 0),
    ("https://www.paypal.com/signin", 0),
    ("https://accounts.google.com", 0),
    ("https://www.utsa.edu/", 0),
    ("https://www.paypa1-secure-login.com", 1),
    ("https://www.chase-verify-account.com", 1),
    ("http://apple.com.aieuv.cn/mim/verify/index.html", 1),
    ("http://192.168.1.1/login", 1),
    ("https://secure-update-billing.xyz/netflix/login.php", 1),
]


def build_pipeline() -> Pipeline:
    """Logistic regression, because the extension runs the same model in JavaScript.

    C and the class weights were picked by cross-validation on the training websites only.
    """
    features = FeatureUnion([
        ("chars", Pipeline([
            ("normalize", FunctionTransformer(normalize_many)),
            ("tfidf", TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 5),
                                      max_features=20000, sublinear_tf=True)),
        ])),
        ("lexical", Pipeline([
            ("extract", FunctionTransformer(lexical_matrix)),
            ("scale", MaxAbsScaler()),
        ])),
    ])
    return Pipeline([("features", features),
                     ("model", LogisticRegression(max_iter=3000, C=4.0, class_weight="balanced"))])


def load_data() -> pd.DataFrame:
    """Every URL with its label, source, website, split and known-site result."""
    missing = [p.name for p in (BENCHMARK, *ADDED) if not p.exists()]
    if missing:
        sys.exit(f"Missing {', '.join(missing)} in {DATA_DIR}. Run the build scripts there first.")
    frames = [pd.read_csv(BENCHMARK)[["url", "label"]].assign(source="benchmark_2021")]
    frames += [pd.read_csv(p)[["url", "label", "source"]] for p in ADDED]
    df = pd.concat(frames).dropna(subset=["url", "label"]).drop_duplicates("url").reset_index(drop=True)
    df["label"] = df["label"].astype(int)
    df["site"] = df["url"].map(registered_domain)
    df["split"] = df["url"].map(split_of)
    df["known"] = df["url"].map(known_domain)
    return df


def fit(rows: pd.DataFrame) -> Pipeline:
    return build_pipeline().fit(rows["url"].to_numpy(), rows["label"].to_numpy())


def scores(y_true, y_pred) -> dict:
    return {
        "accuracy": round(accuracy_score(y_true, y_pred), 4),
        "precision": round(precision_score(y_true, y_pred, zero_division=0), 4),
        "recall": round(recall_score(y_true, y_pred, zero_division=0), 4),
        "f1": round(f1_score(y_true, y_pred, zero_division=0), 4),
    }


def errors_by_source(rows: pd.DataFrame, pred: np.ndarray) -> dict:
    """Missed phishing and false alarms counted for each source, because one average hides weak spots."""
    result = {}
    for (source, label), idx in rows.groupby(["source", "label"]).indices.items():
        wrong = int((pred[idx] != label).sum())
        result[f"{source}_{'missed' if label else 'false_alarms'}"] = {
            "count": wrong, "of": len(idx), "rate": round(wrong / len(idx), 4)}
    return result


def save_confusion_matrix(cm) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    fig, ax = plt.subplots(figsize=(5, 4))
    ax.imshow(cm, cmap="Blues")
    labels = ["Legitimate", "Phishing"]
    ax.set_xticks([0, 1], labels)
    ax.set_yticks([0, 1], labels)
    for i in range(2):
        for j in range(2):
            ax.text(j, i, f"{cm[i][j]:,}", ha="center", va="center",
                    color="white" if cm[i][j] > max(map(max, cm)) / 2 else "black")
    ax.set_xlabel("Predicted")
    ax.set_ylabel("Actual")
    ax.set_title("URL model on unseen websites")
    fig.tight_layout()
    fig.savefig(PLOT_OUT, dpi=150)
    plt.close(fig)


def main() -> None:
    df = load_data()
    train, test = (df[df["split"] == s].reset_index(drop=True) for s in ("train", "test"))
    assert not set(train["site"]) & set(test["site"]), "a website is in both train and test"
    print(f"{len(df):,} URLs from {df['site'].nunique():,} different websites, {len(test):,} held back for testing\n")

    fold_f1 = []
    for tr, va in GroupKFold(n_splits=5).split(train, groups=train["site"]):
        pred = fit(train.iloc[tr]).predict(train["url"].to_numpy()[va])
        fold_f1.append(f1_score(train["label"].to_numpy()[va], pred))
    print(f"5-fold CV  F1 {np.mean(fold_f1):.3f} ± {np.std(fold_f1):.3f}")

    y, known = test["label"].to_numpy(), test["known"].to_numpy()
    before_pred = fit(train[train["source"] == "benchmark_2021"]).predict(test["url"].to_numpy())
    pipe = fit(train)
    pred = pipe.predict(test["url"].to_numpy())
    pred_known = np.where(known, 0, pred)
    before = errors_by_source(test, np.where(known, 0, before_pred))
    after = errors_by_source(test, pred_known)

    print("\nHeld-out websites, with the known-site check:   2021 set only   all sources")
    for name in after:
        print(f"  {name:<42} {before[name]['rate']:>12.1%} {after[name]['rate']:>13.1%}   of {after[name]['of']:,}")
    tn, fp, fn, tp = (int(v) for v in confusion_matrix(y, pred).ravel())
    fp_known, fn_known = int((pred_known[y == 0] == 1).sum()), int((pred_known[y == 1] == 0).sum())
    print(f"  accuracy {accuracy_score(y, pred):.2%}, with the known-site check {accuracy_score(y, pred_known):.2%}")
    save_confusion_matrix([[tn, fp], [fn, tp]])

    print("\nHard cases with the known-site check (✓ = correct):")
    hard_ok = 0
    for url, want in HARD_CASES:
        p = 0.0 if known_domain(url) else float(pipe.predict_proba([url])[0][1])
        ok = (p >= 0.5) == bool(want)
        hard_ok += ok
        print(f"  {'✓' if ok else '✗'} {'PHISH' if p >= 0.5 else 'safe ':5} {p:5.1%}  {url}")
    print(f"  {hard_ok}/{len(HARD_CASES)} correct")

    joblib.dump(pipe, MODEL_OUT)
    METRICS_OUT.write_text(json.dumps({
        "dataset": "Hannousse & Yahiouche (2021), PhishTank, Tranco and two curated link lists (docs/DATA_SOURCES.md)",
        "urls": len(train), "websites": int(train["site"].nunique()),
        "split": "grouped by registered domain; no website in both train and test",
        "model": "logistic_regression",
        "cross_validation": {"f1_mean": round(float(np.mean(fold_f1)), 4), "f1_std": round(float(np.std(fold_f1)), 4)},
        "held_out_test": {**scores(y, pred), "test_urls": len(test), "false_positives": fp, "false_negatives": fn},
        "held_out_test_with_known_domains": {**scores(y, pred_known), "known_domain_urls": int(known.sum()),
                                             "false_positives": fp_known, "false_negatives": fn_known},
        "held_out_errors_by_source": after,
        "held_out_errors_by_source_2021_set_only": before,
        "hard_cases_correct": f"{hard_ok}/{len(HARD_CASES)}",
    }, indent=2) + "\n")
    print(f"\nSaved {MODEL_OUT.name}, {METRICS_OUT.name} and {PLOT_OUT.name}")


if __name__ == "__main__":
    main()
