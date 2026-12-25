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
from sklearn.model_selection import train_test_split
import matplotlib.pyplot as plt
import pandas as pd
import seaborn as sns
from model_integrity import load_verified

ML_DIR = Path(__file__).resolve().parent
METRICS_OUT = ML_DIR / "email_model_metrics.json"

# The model only works with the vectorizer it was trained with. Fitting a new one puts the words in different
# columns, which made this script print about 76% for a model that scores 97%.
model = load_verified(ML_DIR / "email_phishing_model.pkl")
vectorizer = load_verified(ML_DIR / "email_vectorizer.pkl")

# The same rows and split as train_email.py.
df = pd.read_csv(ML_DIR / "data" / "email_dataset.csv").dropna(subset=["text", "label"])
_, test_text, _, y_test = train_test_split(df["text"], pd.to_numeric(df["label"]), test_size=0.2, random_state=42)
X_test = vectorizer.transform(test_text)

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
}, indent=2))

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
plt.savefig("confusion_matrix_email_text.png")
plt.show()