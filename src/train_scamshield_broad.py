import json
import joblib
import pandas as pd

from pathlib import Path
from sklearn.pipeline import Pipeline, FeatureUnion
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score, f1_score, classification_report, confusion_matrix
)

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data" / "processed" / "scamshield"
MODEL_DIR = ROOT / "models"
REPORT_DIR = ROOT / "reports"

MODEL_DIR.mkdir(exist_ok=True)
REPORT_DIR.mkdir(exist_ok=True)

train = pd.read_csv(DATA / "train.csv")
val = pd.read_csv(DATA / "val.csv")

X_train = train["text"].fillna("").astype(str)
y_train = train["source_binary_label"].astype(int)

X_val = val["text"].fillna("").astype(str)
y_val = val["source_binary_label"].astype(int)

model = Pipeline([
    ("features", FeatureUnion([
        ("word", TfidfVectorizer(
            ngram_range=(1, 2),
            min_df=2,
            max_features=250000,
            sublinear_tf=True
        )),
        ("char", TfidfVectorizer(
            analyzer="char",
            ngram_range=(3, 5),
            min_df=2,
            max_features=300000,
            sublinear_tf=True
        ))
    ])),
    ("classifier", LogisticRegression(max_iter=2000))
])

print("Training broad ScamShield classifier...")
model.fit(X_train, y_train)

pred = model.predict(X_val)

report = {
    "task": "Broad spam_or_suspicious_vs_benign",
    "warning": "Source positive class includes general spam/telemarketing; NOT a fraud probability.",
    "train_rows": len(train),
    "validation_rows": len(val),
    "accuracy": float(accuracy_score(y_val, pred)),
    "macro_f1": float(f1_score(y_val, pred, average="macro")),
    "weighted_f1": float(f1_score(y_val, pred, average="weighted")),
    "confusion_matrix": confusion_matrix(y_val, pred).tolist(),
    "classification_report": classification_report(
        y_val, pred, output_dict=True, zero_division=0
    )
}

joblib.dump(model, MODEL_DIR / "scamshield_broad_classifier.joblib")

with open(REPORT_DIR / "scamshield_broad_validation.json", "w") as f:
    json.dump(report, f, indent=2)

print("\nVALIDATION RESULTS")
print("Accuracy:", round(report["accuracy"], 4))
print("Macro F1:", round(report["macro_f1"], 4))
print("Weighted F1:", round(report["weighted_f1"], 4))
print("Confusion matrix:", report["confusion_matrix"])
print("\n", classification_report(y_val, pred, zero_division=0))
print("\nModel saved:", MODEL_DIR / "scamshield_broad_classifier.joblib")
print("Report saved:", REPORT_DIR / "scamshield_broad_validation.json")
print("\nTEST SPLIT WAS NOT USED.")
