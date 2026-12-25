"""Train the email text model: TF-IDF words and word pairs with logistic regression.

Needs data/email_sources_dataset.csv, built by data/build_email_sources.py. Only its training rows are used, for
the vocabulary as well as the model, so evaluate_email.py can test the saved files on rows neither has seen.
C and the class weights were picked by cross-validation on the training rows.

Run from the repo root:  python phishing-detector/ml/train_email.py
"""
from pathlib import Path

import joblib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression

ML_DIR = Path(__file__).resolve().parent


def main() -> None:
    df = pd.read_csv(ML_DIR / "data" / "email_sources_dataset.csv")
    train = df[df["split"] == "train"]
    vectorizer = TfidfVectorizer(max_features=10000, ngram_range=(1, 2), stop_words="english", min_df=2,
                                 sublinear_tf=True)
    model = LogisticRegression(max_iter=2000, C=10, class_weight="balanced")
    model.fit(vectorizer.fit_transform(train["text"]), train["label"])
    joblib.dump(model, ML_DIR / "email_phishing_model.pkl")
    joblib.dump(vectorizer, ML_DIR / "email_vectorizer.pkl")
    print(f"Trained on {len(train):,} emails. Now run model_integrity.py --update, then evaluate_email.py.")


if __name__ == "__main__":
    main()
