"""
NULLYSIS Unified Intelligence Engine
Builds one shared multilingual text representation with three task-specific heads.
All four datasets participate; source-specific label meanings are preserved.
Held-out test splits are never loaded or used here.
Run from the NULLYSIS project root:
    python src/train_unified_engine.py
"""
from pathlib import Path
import json
import warnings

import joblib
import numpy as np
import pandas as pd
from scipy.sparse import vstack
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.pipeline import FeatureUnion
from sklearn.svm import LinearSVC
from sklearn.metrics import accuracy_score, f1_score, classification_report

ROOT = Path(".")
UNIFIED = ROOT / "data" / "processed" / "unified"
GLOBAL = ROOT / "data" / "processed" / "global_spamshield"
SYNTHETIC = UNIFIED / "indian_synthetic_audited.parquet"
MODEL_OUT = ROOT / "models" / "nullsyis_unified_engine.joblib"
REPORT_OUT = ROOT / "reports" / "unified_engine_validation.json"

def read_frame(path):
    if not path.exists():
        raise FileNotFoundError(f"Required dataset file not found: {path}")
    return pd.read_parquet(path)

def find_column(df, candidates, required=True):
    for col in candidates:
        if col in df.columns:
            return col
    if required:
        raise ValueError(
            f"Could not find any of {candidates} in columns: {list(df.columns)}"
        )
    return None

def clean_frame(df, dataset_name):
    text_col = find_column(df, ["text", "message", "content"])
    label_col = find_column(df, ["label", "source_label", "is_scam", "target"])
    out = pd.DataFrame({
        "text": df[text_col].fillna("").astype(str).str.strip(),
        "label_raw": df[label_col]
    })
    out = out[out["text"].str.len() > 0].copy()

    def to_binary(value):
        if isinstance(value, (bool, np.bool_)):
            return int(value)
        if isinstance(value, (int, np.integer, float, np.floating)):
            if value in (0, 1):
                return int(value)
        value = str(value).strip().lower()
        if value in {"0", "normal", "ham", "safe", "benign", "legitimate", "legit"}:
            return 0
        if value in {"1", "spam", "scam", "fraud", "phishing", "malicious"}:
            return 1
        raise ValueError(f"{dataset_name}: unsupported label value {value!r}")

    out["label"] = out["label_raw"].map(to_binary).astype("int8")
    return out[["text", "label"]].reset_index(drop=True)


def clean_intent_frame(df, dataset_name):
    text_col = find_column(df, ["text", "message", "content"])
    intent_col = find_column(
        df, ["category", "source_category", "head2_scam_intent", "intent", "scam_type"],
        required=False
    )
    if intent_col is None:
        print(f"WARNING: {dataset_name} has no intent/category column; intent head will be skipped.")
        return None
    out = pd.DataFrame({
        "text": df[text_col].fillna("").astype(str).str.strip(),
        "intent": df[intent_col].fillna("").astype(str).str.strip()
    })
    out = out[(out["text"].str.len() > 0) & (out["intent"].str.len() > 0)]
    out = out[out["intent"].str.lower().ne("nan")]
    return out.reset_index(drop=True)

def assert_two_classes(frame, name):
    found = sorted(frame["label"].unique().tolist())
    if found != [0, 1]:
        raise ValueError(
            f"{name} training/validation data must contain both classes; found {found}"
        )

def metrics(model, X, y, name):
    pred = model.predict(X)
    return {
        "accuracy": float(accuracy_score(y, pred)),
        "macro_f1": float(f1_score(y, pred, average="macro")),
        "classification_report": classification_report(
            y, pred, labels=[0, 1], target_names=["normal_or_safe", "positive_source_label"],
            output_dict=True, zero_division=0
        )
    }

def main():
    print("Loading training and validation partitions (test partitions remain untouched)...")
    bsis_train = clean_frame(read_frame(UNIFIED / "bsis_train.parquet"), "BSIS train")
    bsis_val = clean_frame(read_frame(UNIFIED / "bsis_validation.parquet"), "BSIS validation")

    scam_train = clean_frame(read_frame(UNIFIED / "scamshield_train.parquet"), "ScamShield train")
    scam_val = clean_frame(read_frame(UNIFIED / "scamshield_val.parquet"), "ScamShield validation")
    scam_intent_train = clean_intent_frame(read_frame(UNIFIED / "scamshield_train.parquet"), "ScamShield train")
    scam_intent_val = clean_intent_frame(read_frame(UNIFIED / "scamshield_val.parquet"), "ScamShield validation")

    global_train = clean_frame(read_frame(GLOBAL / "train.parquet"), "Global SpamShield train")
    global_val = clean_frame(read_frame(GLOBAL / "validation.parquet"), "Global SpamShield validation")

    synthetic = clean_frame(read_frame(SYNTHETIC), "Audited synthetic augmentation")

    for name, frame in [
        ("BSIS train", bsis_train), ("BSIS validation", bsis_val),
        ("ScamShield train", scam_train), ("ScamShield validation", scam_val),
        ("Global train", global_train), ("Global validation", global_val),
        ("Audited synthetic", synthetic)
    ]:
        print(f"{name}: {len(frame):,} rows | labels {frame.label.value_counts().sort_index().to_dict()}")

    for frame, name in [
        (bsis_train, "BSIS train"), (bsis_val, "BSIS validation"),
        (scam_train, "ScamShield train"), (scam_val, "ScamShield validation"),
        (global_train, "Global train"), (global_val, "Global validation")
    ]:
        assert_two_classes(frame, name)
    assert_two_classes(synthetic, "Audited synthetic augmentation")

    # Fit one shared multilingual vocabulary using training text only.
    # Synthetic audited rows are included as training augmentation.
    all_train_texts = (
        bsis_train.text.tolist()
        + scam_train.text.tolist()
        + global_train.text.tolist()
        + synthetic.text.tolist()
    )
    print(f"\nFitting shared word/character representation on {len(all_train_texts):,} training messages...")
    vectorizer = FeatureUnion([
        ("word", TfidfVectorizer(
            analyzer="word", ngram_range=(1, 2), min_df=2,
            max_features=120_000, sublinear_tf=True, dtype=np.float32
        )),
        ("char", TfidfVectorizer(
            analyzer="char_wb", ngram_range=(3, 5), min_df=2,
            max_features=150_000, sublinear_tf=True, dtype=np.float32
        ))
    ], n_jobs=1)
    vectorizer.fit(all_train_texts)
    print("Shared vocabulary fitted.")

    print("Training BSIS scam head with audited synthetic augmentation...")
    X_bsis = vectorizer.transform(bsis_train.text.tolist())
    X_synthetic = vectorizer.transform(synthetic.text.tolist())
    X_bsis_aug = vstack([X_bsis, X_synthetic], format="csr", dtype=np.float32)
    y_bsis_aug = np.concatenate([bsis_train.label.to_numpy(), synthetic.label.to_numpy()])
    weights = np.concatenate([
        np.ones(len(bsis_train), dtype=np.float32),
        np.full(len(synthetic), 0.35, dtype=np.float32)
    ])
    bsis_head = LinearSVC(C=1.0, class_weight="balanced", max_iter=5000, random_state=42)
    bsis_head.fit(X_bsis_aug, y_bsis_aug, sample_weight=weights)
    del X_bsis, X_synthetic, X_bsis_aug, y_bsis_aug, weights
    X_val = vectorizer.transform(bsis_val.text.tolist())
    bsis_metrics = metrics(bsis_head, X_val, bsis_val.label, "BSIS")
    del X_val

    print("Training ScamShield broad scam/spam head...")
    X_train = vectorizer.transform(scam_train.text.tolist())
    scam_head = LinearSVC(C=1.0, class_weight="balanced", max_iter=5000, random_state=42)
    scam_head.fit(X_train, scam_train.label)
    del X_train
    X_val = vectorizer.transform(scam_val.text.tolist())
    scam_metrics = metrics(scam_head, X_val, scam_val.label, "ScamShield")
    del X_val

    intent_head = None
    intent_metrics = None
    if scam_intent_train is not None and scam_intent_val is not None and scam_intent_train["intent"].nunique() > 1:
        print("Training ScamShield intent classification head...")
        X_train = vectorizer.transform(scam_intent_train.text.tolist())
        intent_head = LinearSVC(C=1.0, class_weight="balanced", max_iter=5000, random_state=42)
        intent_head.fit(X_train, scam_intent_train.intent)
        del X_train
        X_val = vectorizer.transform(scam_intent_val.text.tolist())
        intent_pred = intent_head.predict(X_val)
        intent_metrics = {
            "accuracy": float(accuracy_score(scam_intent_val.intent, intent_pred)),
            "macro_f1": float(f1_score(scam_intent_val.intent, intent_pred, average="macro")),
            "classes": sorted(scam_intent_train.intent.unique().tolist())
        }
        del X_val

    print("Training Global SpamShield spam/normal head...")
    X_train = vectorizer.transform(global_train.text.tolist())
    global_head = LinearSVC(C=1.0, class_weight="balanced", max_iter=5000, random_state=42)
    global_head.fit(X_train, global_train.label)
    del X_train
    X_val = vectorizer.transform(global_val.text.tolist())
    global_metrics = metrics(global_head, X_val, global_val.label, "Global SpamShield")
    del X_val

    report = {
        "engine": "NULLYSIS Unified Intelligence Engine",
        "architecture": "shared word/character TF-IDF representation with source-specific task heads",
        "training_policy": "source labels preserved; test partitions not loaded or used",
        "datasets": {
            "bsis_train": len(bsis_train),
            "scamshield_train": len(scam_train),
            "global_spamshield_train": len(global_train),
            "indian_synthetic_audited_augmentation": len(synthetic),
            "synthetic_sample_weight": 0.35
        },
        "validation": {
            "bsis_scam_head": bsis_metrics,
            "scamshield_broad_spam_scam_head": scam_metrics,
            "scamshield_intent_head": intent_metrics,
            "global_spam_normal_head": global_metrics
        },
        "limitations": [
            "The three heads preserve different source label meanings and must not be collapsed into one universal fraud probability.",
            "Global SpamShield represents spam-vs-normal, not pure fraud.",
            "ScamShield positive labels include spam and telemarketing.",
            "Audited synthetic messages are synthetic augmentation, not independent real-world evidence.",
            "Validation metrics are internal to the source datasets and do not establish global real-world performance."
        ]
    }

    bundle = {
        "engine_name": "NULLYSIS Unified Intelligence Engine",
        "version": "1.0",
        "vectorizer": vectorizer,
        "heads": {
            "bsis_scam": bsis_head,
            "scamshield_broad": scam_head,
            "scamshield_intent": intent_head,
            "global_spam": global_head
        },
        "manifest": report
    }

    MODEL_OUT.parent.mkdir(parents=True, exist_ok=True)
    REPORT_OUT.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(bundle, MODEL_OUT, compress=3)
    REPORT_OUT.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print("\nUNIFIED ENGINE TRAINING COMPLETE")
    print(f"Model: {MODEL_OUT}")
    print(f"Validation report: {REPORT_OUT}")
    for head, values in report["validation"].items():
        if values is None:
            print(f"{head}: skipped (no usable intent/category column)")
        else:
            print(f"{head}: accuracy={values['accuracy']:.4f}, macro_f1={values['macro_f1']:.4f}")
    print("\nAll four datasets participated. Existing original models and test splits were not modified.")

if __name__ == "__main__":
    main()
