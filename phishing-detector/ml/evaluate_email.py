import json
from pathlib import Path

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    classification_report,
    confusion_matrix,
)
import matplotlib.pyplot as plt
import pandas as pd
import seaborn as sns
from model_integrity import load_verified

ML_DIR = Path(__file__).resolve().parent
METRICS_OUT = ML_DIR / "email_model_metrics.json"

# The model only works with the vectorizer it was trained with, so load both. Never fit a new one here.
model = load_verified(ML_DIR / "email_phishing_model.pkl")
vectorizer = load_verified(ML_DIR / "email_vectorizer.pkl")

# The rows train_email.py leaves out. evaluate_new_sources.py shows the same rows source by source.
df = pd.read_csv(ML_DIR / "data" / "email_sources_dataset.csv")
test = df[df["split"] == "test"]
X_test, y_test = vectorizer.transform(test["text"]), test["label"]

y_pred = model.predict(X_test)

accuracy = accuracy_score(y_test, y_pred)
precision = precision_score(y_test, y_pred)
recall = recall_score(y_test, y_pred)
f1 = f1_score(y_test, y_pred)

print("Accuracy: ", accuracy)
print("Precision:", precision)
print("Recall: ", recall)
print("F1 Score: ", f1)
print("\nClassification Report:\n", classification_report(y_test, y_pred))

METRICS_OUT.write_text(json.dumps({
    "accuracy": accuracy,
    "precision": precision,
    "recall": recall,
    "f1": f1,
    "test_emails": len(y_test),
}, indent=2) + "\n")

cm = confusion_matrix(y_test, y_pred)
sns.heatmap(
    cm,
    annot=True,
    fmt="d",
    cmap="Blues",
    xticklabels=["Legitimate", "Phishing"],
    yticklabels=["Legitimate", "Phishing"],
)
plt.title("Confusion Matrix — Email Text Detector")
plt.ylabel("Actual")
plt.xlabel("Predicted")
plt.tight_layout()
plt.savefig(ML_DIR.parent / "confusion_matrix_email_text.png")
