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
import seaborn as sns
from model_integrity import load_verified
from preprocess_email import load_and_preprocess

METRICS_OUT = Path(__file__).resolve().parent / "email_model_metrics.json"

model = load_verified(Path(__file__).resolve().parent / "email_phishing_model.pkl")
X_train, X_test, y_train, y_test, _ = load_and_preprocess("ml/data/email_dataset.csv")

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