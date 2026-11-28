"""Adapter used by the Streamlit app and integration tests."""
import numpy as np
from .pipeline import analyze


def _scalar(value):
    array = np.asarray(value)
    return float(array.reshape(-1)[0]) if array.size else None


def _model_signal(head, features):
    prediction = head.predict(features)[0]
    raw = head.decision_function(features)
    scores = np.asarray(raw, dtype=float)
    classes = list(getattr(head, "classes_", []))
    if scores.ndim == 0:
        scores = scores.reshape(1)
    scores = scores.reshape(-1)
    if len(classes) > 2 and len(scores) == len(classes):
        order = np.argsort(scores)
        winner = int(order[-1])
        runner_up = int(order[-2])
        return {"prediction": str(prediction), "margin": float(scores[winner] - scores[runner_up]),
                "decision_score": float(scores[winner]), "score_type": "multiclass_top1_top2_gap",
                "probability": None}
    # sklearn binary SVM decision_function is signed toward classes_[1]. Keep
    # that signed value; abs(score) is a distance, not confidence.
    signed = _scalar(scores)
    positive_class = classes[1] if len(classes) == 2 else 1
    return {"prediction": int(prediction) if str(prediction).isdigit() else str(prediction),
            "margin": signed, "decision_score": signed, "positive_class": positive_class,
            "score_type": "binary_signed_decision_margin", "probability": None}


def analyze_with_engine(text, engine, user_actions=None, country="IN", enable_network=True, cache=None, input_source="pasted_text"):
    predictions = {}
    # A classifier's default class for an empty vector is not evidence. Leave
    # all model heads absent so L6 can return INSUFFICIENT EVIDENCE.
    if str(text or "").strip():
        features = engine["vectorizer"].transform([text])
        for key, head in engine.get("heads", {}).items():
            if head is None:
                continue
            predictions[key] = _model_signal(head, features)
    report = analyze(text, user_actions=user_actions, country=country,
                     enable_network=enable_network, cache=cache,
                     model_predictions=predictions, input_source=input_source)
    return report, predictions
