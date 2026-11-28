"""Offline five-class benchmark and layer ablation runner for NULLYSIS.

The synthetic test split is accessible only with --allow-test. When included,
this runner writes aggregate metrics, never row-level predictions or error text.
It does not train or overwrite model artifacts.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, f1_score

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from src.intelligence_v2.pipeline import analyze
from src.intelligence_v2.layers import l6_decision

DATA_DIR = ROOT / "data" / "evaluation" / "intelligence_lab"
MODEL_PATH = ROOT / "models" / "nullsyis_unified_engine.joblib"
LABELS = ["BENIGN", "SPAM", "SUSPICIOUS", "FRAUD", "INSUFFICIENT EVIDENCE"]


class NoWriteCache:
    """Prevent offline evaluation from creating or mutating the app SQLite cache."""
    def get(self, _key): return None
    def set(self, *_args, **_kwargs): return None
    def sight(self, *_args, **_kwargs): return {"sightings": 0}


def batch_predictions(engine, texts):
    features = engine["vectorizer"].transform(texts)
    outputs = {key: [None] * len(texts) for key in engine.get("heads", {})}
    for key, head in engine.get("heads", {}).items():
        if head is None: continue
        predicted = head.predict(features)
        raw = np.asarray(head.decision_function(features), dtype=float)
        classes = list(getattr(head, "classes_", []))
        if raw.ndim == 1:
            rows = raw.reshape(-1, 1)
        else:
            rows = raw
        for i, pred in enumerate(predicted):
            scores = np.asarray(rows[i]).reshape(-1)
            if len(classes) > 2 and len(scores) == len(classes):
                order = np.argsort(scores)
                winner, runner = int(order[-1]), int(order[-2])
                outputs[key][i] = {"prediction": str(pred), "margin": float(scores[winner] - scores[runner]),
                                   "decision_score": float(scores[winner]), "score_type": "multiclass_top1_top2_gap",
                                   "probability": None}
            else:
                signed = float(scores[0]) if scores.size else None
                outputs[key][i] = {"prediction": int(pred) if str(pred).isdigit() else str(pred),
                                   "margin": signed, "decision_score": signed,
                                   "positive_class": classes[1] if len(classes) == 2 else 1,
                                   "score_type": "binary_signed_decision_margin", "probability": None}
    return [{key: values[i] for key, values in outputs.items() if values[i] is not None}
            for i in range(len(texts))]


def _metrics(frame, predicted):
    if len(frame) == 0:
        return {"n": 0, "accuracy": None, "macro_f1": None, "per_class": {},
                "confusion_matrix_rows_actual_columns_predicted": [],
                "false_rates_one_vs_rest": {}, "status": "no_records_in_subgroup"}
    truth = frame.expected_class.tolist()
    report = classification_report(truth, predicted, labels=LABELS, output_dict=True, zero_division=0)
    cm = confusion_matrix(truth, predicted, labels=LABELS)
    one_vs_rest = {}
    for i, label in enumerate(LABELS):
        tp = int(cm[i, i]); fn = int(cm[i, :].sum() - tp)
        fp = int(cm[:, i].sum() - tp); tn = int(cm.sum() - tp - fn - fp)
        one_vs_rest[label] = {"false_positive_rate": fp / (fp + tn) if fp + tn else 0.0,
                              "false_negative_rate": fn / (fn + tp) if fn + tp else 0.0,
                              "false_positives": fp, "false_negatives": fn}
    return {"n": len(frame), "accuracy": float(accuracy_score(truth, predicted)),
            "macro_f1": float(f1_score(truth, predicted, labels=LABELS, average="macro", zero_division=0)),
            "per_class": {label: report[label] for label in LABELS},
            "confusion_matrix_rows_actual_columns_predicted": cm.tolist(),
            "false_rates_one_vs_rest": one_vs_rest}


def _group_metrics(frame, predicted, key):
    groups = {}
    for value, idxs in frame.groupby(key, dropna=False).groups.items():
        ix = list(idxs)
        if len(ix) < 5: continue
        groups[str(value)] = _metrics(frame.loc[ix], [predicted[i] for i in ix])
    return groups


def run_split(split: str, engine, ablate: bool = False, save_errors: bool = False):
    path = DATA_DIR / f"{split}.jsonl"
    frame = pd.read_json(path, lines=True).reset_index(drop=True)
    texts = frame.message.fillna("").astype(str).tolist()
    model_signals = batch_predictions(engine, texts)
    preds, ablations = [], {"no_model_signals": [], "no_l3_behavior_rules": [], "model_only": []}
    cache = NoWriteCache()
    for i, (text, signals) in enumerate(zip(texts, model_signals)):
        report = analyze(text, enable_network=False, cache=cache, model_predictions=signals)
        preds.append(report.risk["verdict"])
        if ablate:
            layers = report.layers
            l1 = layers["L1"].findings[0]
            l2 = layers["L2"].findings[0]
            l3 = layers["L3"].findings[0]
            l4 = layers["L4"].findings
            l5 = layers["L5"].findings
            ablations["no_model_signals"].append(l6_decision.decide(l1, l2, l3, l4, l5, {})["verdict"])
            ablations["no_l3_behavior_rules"].append(l6_decision.decide(
                l1, l2, {"intents": [], "tactics": [], "behaviour_signals": [],
                         "safe_context": None, "promotional_content": False},
                l4, l5, signals)["verdict"])
            ablations["model_only"].append(l6_decision.decide(
                l1, l2, {"intents": [], "tactics": [], "behaviour_signals": [],
                         "safe_context": None, "promotional_content": False},
                l4, l5, signals)["verdict"])

    short_mask = frame.message.str.len() <= 80
    long_mask = ~short_mask
    financial_mask = (frame.category.isin({"banking_kyc_otp", "upi_qr_payment", "investment_returns", "loan_credit", "crypto_trading", "payment_diversion"}) & frame.expected_class.isin({"BENIGN", "SPAM"}))
    result = {"split": split, "protocol": "Offline full L1-L7 integration; network lookups disabled; models frozen; synthetic records only.",
              "metrics": _metrics(frame, preds),
              "by_language": _group_metrics(frame, preds, "language"),
              "by_category": _group_metrics(frame, preds, "category"),
              "by_difficulty": _group_metrics(frame, preds, "difficulty"),
              "by_length": {"short_le_80_chars": _metrics(frame.loc[short_mask],
                                                             [preds[i] for i in frame.index[short_mask]]),
                            "over_80_chars": _metrics(frame.loc[long_mask],
                                                       [preds[i] for i in frame.index[long_mask]])},
              "legitimate_financial_subset": _metrics(
                  frame.loc[financial_mask], [preds[i] for i in frame.index[financial_mask]]),
              "unseen_generation_families": sorted(frame.split_group.str.rsplit("|", n=1).str[-1].unique().tolist())}
    if ablate:
        result["layer_ablations"] = {name: _metrics(frame, values) for name, values in ablations.items()}
        result["layer_ablation_limits"] = {
            "L1/L2": "These provide language and indicator observations; the current L6 policy does not use them as standalone verdict evidence.",
            "L4/L5": "Network disabled for reproducibility/privacy; no live identity or threat-feed contribution is measured.",
            "L7": "Response guidance is downstream of risk and is not an independent classification layer.",
            "no_l3_behavior_rules_and_model_only": "The rule-only removal ablation is equivalent to model-only under this policy.",
        }
    if save_errors:
        wrong = frame.loc[np.asarray(preds) != np.asarray(frame.expected_class)].copy()
        wrong["prediction"] = np.asarray(preds)[np.asarray(preds) != np.asarray(frame.expected_class)]
        result["recurring_error_pairs"] = wrong.groupby(["expected_class", "prediction", "category", "language"]).size().sort_values(ascending=False).head(80).rename("count").reset_index().to_dict("records")
        result["example_errors"] = wrong[["id", "message", "expected_class", "prediction", "category", "language", "difficulty"]].head(120).to_dict("records")
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--splits", nargs="+", default=["development"], choices=["development", "validation", "test"])
    parser.add_argument("--allow-test", action="store_true", help="Required before reading the isolated test split.")
    parser.add_argument("--ablate", action="store_true", help="Run L6 input ablations; development split only.")
    parser.add_argument("--save-errors", action="store_true", help="Save message-level errors; prohibited for test.")
    parser.add_argument("--tag", default="run")
    args = parser.parse_args()
    if "test" in args.splits and not args.allow_test:
        raise SystemExit("Refusing to read the held-out test split without --allow-test.")
    if "test" in args.splits and (args.ablate or args.save_errors):
        raise SystemExit("The final test run is aggregate-only and cannot emit row-level errors or ablations.")
    if args.ablate and args.splits != ["development"]:
        raise SystemExit("Ablations are limited to the development split.")
    engine = joblib.load(MODEL_PATH)
    output = {"engine_bundle_sha256": __import__("hashlib").sha256(MODEL_PATH.read_bytes()).hexdigest(),
              "engine_version": engine.get("version"), "tag": args.tag,
              "corpus_manifest": json.loads((DATA_DIR / "manifest.json").read_text(encoding="utf-8")),
              "splits": {}}
    for split in args.splits:
        print(f"Evaluating {split}...", flush=True)
        output["splits"][split] = run_split(split, engine, ablate=args.ablate, save_errors=args.save_errors)
        print(f"Finished {split}: accuracy={output['splits'][split]['metrics']['accuracy']:.4f} macro_f1={output['splits'][split]['metrics']['macro_f1']:.4f}", flush=True)
    report_dir = ROOT / "reports" / "intelligence_lab"
    report_dir.mkdir(parents=True, exist_ok=True)
    out = report_dir / f"{args.tag}.json"
    out.write_text(json.dumps(output, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Wrote {out}")


if __name__ == "__main__":
    main()
