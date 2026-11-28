"""Optional, source-specific model adapters for the central investigation service.

Only the unified model's source-specific heads feed the production L6 path.
Older bundles and the three-class candidate are diagnostics and cannot change it.
"""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from time import perf_counter
from typing import Any

import joblib
import numpy as np


PROJECT_ROOT = Path(__file__).resolve().parents[2]

MODEL_SPECS = {
    "bsis_baseline": {
        "path": PROJECT_ROOT / "models" / "nullsyis_baseline.joblib",
        "task": "BSIS binary source label",
        "interpretation": {0: "BSIS source negative", 1: "BSIS source positive; not fraud-specific"},
    },
    "scamshield_broad": {
        "path": PROJECT_ROOT / "models" / "scamshield_broad_classifier.joblib",
        "task": "ScamShield broad spam/scam versus benign source label",
        "interpretation": {0: "source negative", 1: "source positive; includes spam/telemarketing"},
    },
    "global_spamshield": {
        "path": PROJECT_ROOT / "models" / "global_spamshield_svm.joblib",
        "task": "Global SpamShield spam versus normal source label",
        "interpretation": {0: "normal source label", 1: "spam source label; not fraud-specific"},
    },
    "three_class_candidate": {
        "path": PROJECT_ROOT / "models" / "candidates" / "nullsyis_three_class_candidate.joblib",
        "task": "Three-class source candidate; not a five-verdict model",
        "interpretation": "Candidate class is source-specific; diagnostic only",
    },
}


@lru_cache(maxsize=8)
def _load_model(path: str) -> Any:
    return joblib.load(path)


def _classifier_and_features(bundle: Any, text: str):
    if isinstance(bundle, dict) and "classifier" in bundle and "vectorizer" in bundle:
        return bundle["classifier"], bundle["vectorizer"].transform([text])
    if hasattr(bundle, "predict"):
        # sklearn Pipeline handles its own preprocessing.
        return bundle, [text]
    raise TypeError("Unsupported saved-model interface")


def _run_one(name: str, spec: dict, text: str) -> dict:
    started = perf_counter()
    path = Path(spec["path"])
    base = {"model": name, "path": path.relative_to(PROJECT_ROOT).as_posix(),
            "task": spec["task"], "authority": "diagnostic_only",
            "calibrated_probability": None}
    if not path.is_file():
        return {**base, "status": "unavailable", "reason": "model_file_missing",
                "latency_ms": round((perf_counter() - started) * 1000, 3)}
    try:
        bundle = _load_model(str(path.resolve()))
        classifier, features = _classifier_and_features(bundle, text)
        prediction = classifier.predict(features)[0]
        classes = list(getattr(classifier, "classes_", []))
        raw = np.asarray(classifier.decision_function(features), dtype=float)
        if raw.ndim == 0:
            raw = raw.reshape(1)
        if raw.ndim == 1 and len(classes) == 2:
            raw_scores = {str(classes[1]): float(raw.reshape(-1)[0])}
            score_type = "binary_signed_decision_margin_toward_classes_1"
        else:
            values = raw.reshape(-1)
            raw_scores = {str(label): float(value) for label, value in zip(classes, values)}
            score_type = "class_decision_scores_not_probabilities"
        interpretation = spec["interpretation"]
        try:
            display = interpretation.get(int(prediction), str(prediction)) if isinstance(interpretation, dict) else interpretation
        except (TypeError, ValueError):
            display = str(prediction)
        return {**base, "status": "available", "prediction": str(prediction),
                "prediction_interpretation": display, "classes": [str(x) for x in classes],
                "raw_class_scores": raw_scores, "score_type": score_type,
                "latency_ms": round((perf_counter() - started) * 1000, 3),
                "limitations": ["Source labels are not interchangeable with the five production verdicts.",
                                "Decision scores are not calibrated probabilities."]}
    except Exception as exc:
        return {**base, "status": "error", "reason": type(exc).__name__,
                "latency_ms": round((perf_counter() - started) * 1000, 3)}


def run_diagnostic_models(text: str) -> dict[str, dict]:
    """Run every locally configured non-production sklearn model fail-soft."""
    return {name: _run_one(name, spec, text) for name, spec in MODEL_SPECS.items()}
