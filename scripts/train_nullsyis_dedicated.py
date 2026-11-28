"""Train and evaluate a reproducible three-class NULLYSIS model candidate.

Validation selects among fixed lightweight baselines. The held-out test is read
once after selection and is never used to alter model settings.
"""
from __future__ import annotations

import hashlib
import json
import platform
import sys
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.pipeline import FeatureUnion
from sklearn.svm import LinearSVC
from sklearn.linear_model import LogisticRegression
from sklearn.naive_bayes import ComplementNB
from sklearn.multiclass import OneVsRestClassifier
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, f1_score

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
DATA = ROOT / "data/processed/nullsyis_dedicated"
OUT = ROOT / "reports/dedicated_training"
ARTIFACT = ROOT / "models/candidates/nullsyis_three_class_candidate.joblib"
LABELS = ["BENIGN", "SPAM", "FRAUD"]


class NoWriteCache:
    def get(self, _key): return None
    def set(self, *_args, **_kwargs): return None
    def sight(self, *_args, **_kwargs): return {"sightings": 0}


def feature_union():
    return FeatureUnion([
        ("word", TfidfVectorizer(analyzer="word", ngram_range=(1, 2), min_df=2,
                                 max_features=90000, sublinear_tf=True, dtype=np.float32)),
        ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=2,
                                 max_features=110000, sublinear_tf=True, dtype=np.float32)),
    ], n_jobs=1)


def metrics(y, pred):
    report = classification_report(y, pred, labels=LABELS, output_dict=True, zero_division=0)
    cm = confusion_matrix(y, pred, labels=LABELS)
    supported_labels = sorted(set(y))
    benign_support = int(cm[0, :].sum())
    benign_false_alarms = int(cm[0, 1:].sum())
    return {"n": len(y), "accuracy": float(accuracy_score(y, pred)),
            "macro_f1": float(f1_score(y, pred, labels=supported_labels, average="macro", zero_division=0)),
            "macro_f1_scope": supported_labels,
            "fraud_recall": float(report["FRAUD"]["recall"]),
            "benign_false_alarm_rate": benign_false_alarms / benign_support if benign_support else 0.0,
            "per_class": {label: report[label] for label in LABELS},
            "confusion_matrix_actual_rows_predicted_columns": cm.tolist()}


def grouped_metrics(frame, pred, key):
    result = {}
    for val, group in frame.groupby(key, dropna=False):
        if len(group) >= 5:
            ix = group.index.to_numpy()
            result[str(val)] = metrics(group.label.tolist(), [pred[i] for i in ix])
    return result


def infer_existing(engine, texts):
    X = engine["vectorizer"].transform(texts)
    outputs = {}
    for key, head in engine.get("heads", {}).items():
        if head is not None:
            outputs[key] = head.predict(X).astype(str).tolist()
    return outputs


def mapped_intent(pred):
    if pred == "Legitimate / Benign": return "BENIGN"
    if pred == "General Spam / Telemarketing": return "SPAM"
    if pred and pred not in {"nan", "None"}: return "FRAUD"
    return "INSUFFICIENT EVIDENCE"


def policy_predictions(engine, texts):
    from src.intelligence_v2.pipeline import analyze
    features = engine["vectorizer"].transform(texts)
    head_rows = {}
    for key, head in engine.get("heads", {}).items():
        if head is None: continue
        preds = head.predict(features)
        scores = np.asarray(head.decision_function(features), dtype=float)
        classes = list(head.classes_)
        head_rows[key] = (preds, scores, classes)
    results = []
    cache = NoWriteCache()
    for i, text in enumerate(texts):
        signals = {}
        for key, (predictions, scores, classes) in head_rows.items():
            raw = np.asarray(scores[i], dtype=float).reshape(-1)
            if len(classes) > 2 and len(raw) == len(classes):
                order = np.argsort(raw); w, r = int(order[-1]), int(order[-2])
                signals[key] = {"prediction": str(predictions[i]), "margin": float(raw[w] - raw[r]),
                                "score_type": "multiclass_top1_top2_gap", "probability": None}
            else:
                p = predictions[i]
                signals[key] = {"prediction": int(p) if str(p).isdigit() else str(p), "margin": float(raw[0]) if raw.size else None,
                                "score_type": "binary_signed_decision_margin", "probability": None}
        result = analyze(text, enable_network=False, cache=cache, model_predictions=signals)
        results.append(result.risk["verdict"])
    return results


def selective_policy_metrics(frame, predicted):
    accepted = [(y, p) for y, p in zip(frame.label.tolist(), predicted) if p in LABELS]
    return {"population_n": len(frame), "covered_n": len(accepted),
            "coverage": len(accepted) / len(frame) if len(frame) else 0.0,
            "selective_metrics": metrics([x[0] for x in accepted], [x[1] for x in accepted]) if accepted else None,
            "verdict_counts": pd.Series(predicted).value_counts().to_dict(),
            "interpretation": "SUSPICIOUS and INSUFFICIENT EVIDENCE are abstentions for this three-label source benchmark."}


def main():
    OUT.mkdir(parents=True, exist_ok=True); ARTIFACT.parent.mkdir(parents=True, exist_ok=True)
    train = pd.read_csv(DATA / "train.csv", encoding="utf-8").reset_index(drop=True)
    val = pd.read_csv(DATA / "val.csv", encoding="utf-8").reset_index(drop=True)
    test = pd.read_csv(DATA / "test.csv", encoding="utf-8").reset_index(drop=True)
    print(f"Corpus sizes: train={len(train):,}, validation={len(val):,}, held-out test={len(test):,}")
    vec = feature_union()
    t0 = time.time()
    X_train = vec.fit_transform(train.text.fillna("").tolist())
    X_val = vec.transform(val.text.fillna("").tolist())
    y_train, y_val = train.label.to_numpy(), val.label.to_numpy()
    candidates = {
        "complement_nb": ComplementNB(alpha=0.2),
        "logistic_regression": OneVsRestClassifier(LogisticRegression(C=2.0, class_weight="balanced", max_iter=300, solver="liblinear", random_state=42, tol=1e-3)),
        "linear_svc": LinearSVC(C=1.0, class_weight="balanced", max_iter=5000, random_state=42),
    }
    experiments = {}; fitted = {}
    for name, model in candidates.items():
        started = time.time(); model.fit(X_train, y_train)
        pred = model.predict(X_val)
        experiments[name] = {"validation": metrics(y_val, pred), "fit_seconds": round(time.time()-started, 2),
                             "configuration": model.get_params()}
        fitted[name] = model
        print(f"{name}: val macro-F1={experiments[name]['validation']['macro_f1']:.4f}; fraud recall={experiments[name]['validation']['fraud_recall']:.4f}")
    selected = max(candidates, key=lambda name: (experiments[name]["validation"]["macro_f1"],
                                                  experiments[name]["validation"]["fraud_recall"],
                                                  -experiments[name]["validation"]["benign_false_alarm_rate"]))
    print("Selected from validation:", selected)
    del X_train, X_val, fitted

    # Freeze settings, then refit vocabulary/model on train + validation.
    final_frame = pd.concat([train, val], ignore_index=True)
    final_vec = feature_union()
    X_fit = final_vec.fit_transform(final_frame.text.fillna("").tolist())
    selected_model = candidates[selected]
    selected_model.fit(X_fit, final_frame.label.to_numpy())
    del X_fit
    bundle = {"name": "NULLYSIS Dedicated Three-Class Candidate", "version": "1.0",
              "labels": LABELS, "selected_model": selected, "vectorizer": final_vec,
              "classifier": selected_model,
              "scope": "BENIGN/SPAM/FRAUD source labels only; not a replacement for five-verdict L1-L7 decisions",
              "training_data_manifest": str((DATA / "dataset_manifest.json").relative_to(ROOT)),
              "selection": "validation macro-F1, then fraud recall, then lower benign false-alarm rate"}
    joblib.dump(bundle, ARTIFACT, compress=3)
    model_hash = hashlib.sha256(ARTIFACT.read_bytes()).hexdigest()

    # The only held-out evaluation occurs after candidate selection and final refit.
    X_test = final_vec.transform(test.text.fillna("").tolist())
    candidate_pred = selected_model.predict(X_test).tolist()
    del X_test
    test_result = {"dedicated_candidate": metrics(test.label.tolist(), candidate_pred),
                   "by_source": grouped_metrics(test, candidate_pred, "source"),
                   "by_language": grouped_metrics(test, candidate_pred, "language")}

    # Existing model comparison: preserve source ontology and explicitly map the 12-topic intent head.
    engine_path = ROOT / "models/nullsyis_unified_engine.joblib"
    engine = joblib.load(engine_path)
    old_heads = infer_existing(engine, test.text.fillna("").tolist())
    if "scamshield_intent" in old_heads:
        mapped = [mapped_intent(x) for x in old_heads["scamshield_intent"]]
        test_result["existing_unified_scamshield_intent_mapped"] = metrics(test.label.tolist(), mapped)
    if "scamshield_broad" in old_heads:
        broad = ["FRAUD" if str(x).casefold() in {"1", "true", "scam", "fraud"} else "BENIGN" for x in old_heads["scamshield_broad"]]
        test_result["existing_scamshield_broad_mapped_as_binary_only"] = metrics(test.label.tolist(), broad)
    if "global_spam" in old_heads:
        glob = ["SPAM" if str(x).casefold() in {"1", "true", "spam"} else "BENIGN" for x in old_heads["global_spam"]]
        test_result["existing_global_spam_mapped_as_binary_only"] = metrics(test.label.tolist(), glob)
    # Full current L1-L7 policy uses raw source scores and evidence, and may abstain.
    # Limit this expensive interpretation run to rows in the untouched test set; no settings change follows.
    policy_pred = policy_predictions(engine, test.text.fillna("").tolist())
    test_result["existing_full_l1_l7_policy_selective"] = selective_policy_metrics(test, policy_pred)

    # Separate synthetic stress corpus is reported apart from real/public-source test metrics.
    synthetic_path = ROOT / "data/evaluation/intelligence_lab/test.jsonl"
    synthetic_report = None
    if synthetic_path.exists():
        syn = pd.read_json(synthetic_path, lines=True)
        syn_X = final_vec.transform(syn.message.fillna("").tolist())
        syn_pred = selected_model.predict(syn_X).tolist()
        syn_map = syn.expected_class.isin(LABELS)
        synthetic_report = {"rows": len(syn), "all_five_class_labels": syn.expected_class.value_counts().to_dict(),
                            "three_class_subset_n": int(syn_map.sum()),
                            "three_class_subset_metrics": metrics(syn.loc[syn_map, "expected_class"].tolist(),
                                                                  [p for p, keep in zip(syn_pred, syn_map) if keep]),
                            "note": "Agent-generated stress data; synthetic only and not real-world evidence."}

    # Authored challenge samples are diagnostic examples, not an independent human-reviewed benchmark.
    challenge = [
        ("just give me $50 i will double this, tap on the link", "SUSPICIOUS"),
        ("Your bank KYC expires today. Share OTP to avoid account block: https://bank-check.example", "FRAUD"),
        ("Meeting moved to 3 pm, please bring the signed form", "BENIGN"),
        ("UPI collect request received. Approve only if you made this payment.", "BENIGN"),
        ("Congratulations, you won a prize. Pay a small fee to release it now", "FRAUD"),
        ("Hi, ghar aa jao, dinner ready hai", "BENIGN"),
        ("Naukri ke liye registration fee bhejo aur APK install karo", "FRAUD"),
        ("Limited offer! Buy one get one free this weekend", "SPAM"),
        ("Parcel held. Pay customs charge using this link immediately", "FRAUD"),
        ("Can you call me when free?", "INSUFFICIENT EVIDENCE"),
        ("Your salary has been credited. Thank you for banking with us.", "BENIGN"),
        ("Please review the invoice attached to our scheduled vendor payment", "INSUFFICIENT EVIDENCE"),
    ]
    ch_pred = selected_model.predict(final_vec.transform([x[0] for x in challenge])).tolist()
    challenge_result = [{"text": text, "expected_triage": expected,
                         "candidate_three_class_prediction": pred,
                         "note": "Diagnostic, authored by this project task; expected labels are illustrative, not independently annotated."}
                        for (text, expected), pred in zip(challenge, ch_pred)]

    # The specific source model outputs and policy result for the previously reported failure.
    example = "just give me $50 i will double this, tap on the link"
    old_report, old_signals = __import__("src.intelligence_v2.integration", fromlist=["analyze_with_engine"]).analyze_with_engine(
        example, engine, enable_network=False, cache=NoWriteCache())
    dedicated_example = selected_model.predict(final_vec.transform([example]))[0]

    source_hashes = {}
    for p in [DATA / "train.csv", DATA / "val.csv", DATA / "test.csv", DATA / "dataset_manifest.json", engine_path]:
        source_hashes[str(p.relative_to(ROOT))] = hashlib.sha256(p.read_bytes()).hexdigest()
    report = {"project": "NULLYSIS dedicated three-class candidate training",
              "status": "trained_and_evaluated_candidate_not_integrated",
              "selection_protocol": "fixed experiments selected on validation; selected configuration refit on train+validation; held-out test evaluated after freeze; no post-test tuning",
              "taxonomy_limit": "No source-native SUSPICIOUS or INSUFFICIENT EVIDENCE labels exist. Candidate is not integrated into five-verdict decision path.",
              "software": {"python": platform.python_version(), "scikit_learn": sklearn.__version__, "platform": platform.platform()},
              "hardware": "Training used CPU sparse scikit-learn; the available CUDA GPU is not suitable for these TF-IDF baselines.",
              "training_rows": len(train), "validation_rows": len(val), "final_fit_rows": len(final_frame),
              "validation_experiments": experiments, "selected_model": selected,
              "held_out_test": test_result, "synthetic_stress": synthetic_report,
              "authored_challenge": challenge_result,
              "previous_failure_example": {"message": example, "existing_policy_verdict": old_report.risk["verdict"],
                                            "existing_model_signals": old_signals,
                                            "dedicated_three_class_prediction": str(dedicated_example)},
              "candidate_artifact": str(ARTIFACT.relative_to(ROOT)), "candidate_sha256": model_hash,
              "source_sha256": source_hashes, "elapsed_training_experiments_seconds": round(time.time()-t0, 2),
              "limitations": ["English performance dominates; Hindi/Hinglish test groups are small and uncertain.",
                             "Reported smishing labels can include user-report false positives.",
                             "Three-class dataset evaluation does not validate all five NULLYSIS verdicts.",
                             "Synthetic challenge and stress results are not real-world accuracy evidence.",
                             "Existing topic and binary heads have incompatible source semantics; mappings are comparison-only."]}
    (OUT / "experiment_report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    print(json.dumps({"selected": selected, "validation": {k: v["validation"] for k, v in experiments.items()},
                      "held_out_test": test_result, "artifact_sha256": model_hash}, indent=2, ensure_ascii=False, default=str))


if __name__ == "__main__": main()
