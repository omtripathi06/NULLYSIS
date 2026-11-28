from pathlib import Path
import json
import joblib
import pandas as pd

from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline, FeatureUnion
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.svm import LinearSVC
from sklearn.metrics import (
    accuracy_score,
    f1_score,
    classification_report,
    confusion_matrix
)

ROOT = Path(".")
DATA = ROOT / "data/raw/global/spamshield/combined.parquet"
OUT = ROOT / "data/processed/global_spamshield"
MODEL_DIR = ROOT / "models"
REPORT_DIR = ROOT / "reports"

OUT.mkdir(parents=True, exist_ok=True)
MODEL_DIR.mkdir(exist_ok=True)
REPORT_DIR.mkdir(exist_ok=True)

print("Loading Global SpamShield...")
df = pd.read_parquet(DATA)

df = df[["text", "label", "category", "language"]].copy()
df["text"] = df["text"].fillna("").astype(str)
df["label"] = df["label"].astype(int)
df = df[df["text"].str.strip().ne("")].reset_index(drop=True)

print("Records:", len(df))
print("Labels:", df["label"].value_counts().to_dict())

# Stratified 80:10:10 split
train_df, temp_df = train_test_split(
    df,
    test_size=0.20,
    random_state=42,
    stratify=df["label"]
)

val_df, test_df = train_test_split(
    temp_df,
    test_size=0.50,
    random_state=42,
    stratify=temp_df["label"]
)

for name, part in [
    ("train", train_df),
    ("validation", val_df),
    ("test", test_df)
]:
    part.to_parquet(OUT / f"{name}.parquet", index=False)
    print(f"{name}: {len(part):,} rows")

print("\nBuilding word + character TF-IDF SVM...")

model = Pipeline([
    ("features", FeatureUnion([
        ("word", TfidfVectorizer(
            analyzer="word",
            ngram_range=(1, 2),
            min_df=2,
            sublinear_tf=True,
            max_features=250000
        )),
        ("char", TfidfVectorizer(
            analyzer="char_wb",
            ngram_range=(3, 5),
            min_df=2,
            sublinear_tf=True,
            max_features=250000
        ))
    ])),
    ("classifier", LinearSVC(
        C=1.0,
        class_weight="balanced",
        random_state=42
    ))
])

print("\nTraining started...")
model.fit(train_df["text"], train_df["label"])
print("Training complete.")

# Validation evaluation
val_pred = model.predict(val_df["text"])

validation_report = {
    "accuracy": float(accuracy_score(val_df["label"], val_pred)),
    "macro_f1": float(f1_score(
        val_df["label"], val_pred, average="macro"
    )),
    "classification_report": classification_report(
        val_df["label"], val_pred, output_dict=True, zero_division=0
    )
}

with open(REPORT_DIR / "global_spamshield_validation.json", "w") as f:
    json.dump(validation_report, f, indent=2)

print("\nVALIDATION")
print("Accuracy:", round(validation_report["accuracy"], 4))
print("Macro F1:", round(validation_report["macro_f1"], 4))

# Save model before final test evaluation
model_path = MODEL_DIR / "global_spamshield_svm.joblib"
joblib.dump(model, model_path)

# Final test evaluation: do not use this split for tuning
print("\nFinal test evaluation...")
test_pred = model.predict(test_df["text"])

test_report = {
    "accuracy": float(accuracy_score(test_df["label"], test_pred)),
    "macro_f1": float(f1_score(
        test_df["label"], test_pred, average="macro"
    )),
    "confusion_matrix": confusion_matrix(
        test_df["label"], test_pred, labels=[0, 1]
    ).tolist(),
    "classification_report": classification_report(
        test_df["label"], test_pred, output_dict=True, zero_division=0
    ),
    "language_wise": {}
}

test_results = test_df[["text", "label", "category", "language"]].copy()
test_results["prediction"] = test_pred

for language, group in test_results.groupby("language"):
    test_report["language_wise"][str(language)] = {
        "records": int(len(group)),
        "accuracy": float(accuracy_score(
            group["label"], group["prediction"]
        )),
        "macro_f1": float(f1_score(
            group["label"], group["prediction"],
            average="macro", zero_division=0
        ))
    }

with open(REPORT_DIR / "global_spamshield_test.json", "w") as f:
    json.dump(test_report, f, indent=2)

print("\nFINAL TEST")
print("Accuracy:", round(test_report["accuracy"], 4))
print("Macro F1:", round(test_report["macro_f1"], 4))
print("Confusion matrix:", test_report["confusion_matrix"])

print("\nLANGUAGE-WISE TEST RESULTS")
for lang, metrics in test_report["language_wise"].items():
    print(
        f"{lang:15} | n={metrics['records']:5} | "
        f"Accuracy={metrics['accuracy']:.3f} | "
        f"Macro-F1={metrics['macro_f1']:.3f}"
    )

print("\nMODEL:", model_path)
print("VALIDATION REPORT:", REPORT_DIR / "global_spamshield_validation.json")
print("TEST REPORT:", REPORT_DIR / "global_spamshield_test.json")
print("\nGLOBAL SPAMSHIELD EXPERIMENT COMPLETE")
