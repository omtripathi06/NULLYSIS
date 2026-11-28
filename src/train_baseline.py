import json
import joblib
import pandas as pd

from pathlib import Path
from sklearn.pipeline import Pipeline, FeatureUnion
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score
)

DATA = Path("data/processed/bsis_classifier")
MODEL_DIR = Path("models")
REPORT_DIR = Path("reports")

MODEL_DIR.mkdir(exist_ok=True)
REPORT_DIR.mkdir(exist_ok=True)

train_file = next(DATA.glob("train-*.parquet"))
val_file = next(DATA.glob("validation-*.parquet"))

train = pd.read_parquet(train_file)
val = pd.read_parquet(val_file)

print("Loading dataset...")
print("Training records:", len(train))
print("Validation records:", len(val))

X_train = train["text"].astype(str)
y_train = train["label"]

X_val = val["text"].astype(str)
y_val = val["label"]

features = FeatureUnion([
    ("word", TfidfVectorizer(
        analyzer="word",
        ngram_range=(1, 2),
        max_features=100000,
        sublinear_tf=True
    )),
    ("char", TfidfVectorizer(
        analyzer="char",
        ngram_range=(3, 5),
        max_features=100000,
        sublinear_tf=True
    ))
])

model = Pipeline([
    ("features", features),
    ("classifier", LogisticRegression(
        max_iter=2000,
        random_state=42
    ))
])

print("\nTraining TF-IDF + Logistic Regression...")
model.fit(X_train, y_train)

predictions = model.predict(X_val)

print("\n===== VALIDATION RESULTS =====")
print("Accuracy:", round(accuracy_score(y_val, predictions), 4))
print("Macro F1:", round(f1_score(y_val, predictions, average="macro"), 4))
print("Weighted F1:", round(f1_score(y_val, predictions, average="weighted"), 4))

print("\nClassification Report:")
report = classification_report(
    y_val, predictions, output_dict=True, zero_division=0
)
print(classification_report(y_val, predictions, zero_division=0))

print("Confusion Matrix:")
matrix = confusion_matrix(y_val, predictions)
print(matrix)

joblib.dump(model, MODEL_DIR / "nullsyis_baseline.joblib")

with open(REPORT_DIR / "baseline_validation.json", "w") as f:
    json.dump({
        "model": "TF-IDF + Logistic Regression",
        "accuracy": accuracy_score(y_val, predictions),
        "macro_f1": f1_score(y_val, predictions, average="macro"),
        "weighted_f1": f1_score(y_val, predictions, average="weighted"),
        "classification_report": report,
        "confusion_matrix": matrix.tolist()
    }, f, indent=4)

print("\nMODEL SAVED: models/nullsyis_baseline.joblib")
print("REPORT SAVED: reports/baseline_validation.json")
print("\nBASELINE TRAINING COMPLETE")
