"""Optional research-model signal, isolated from the production decision path."""
from __future__ import annotations

from pathlib import Path
from typing import Callable


def run_shadow_inference(
    text: str,
    *,
    enabled: bool,
    candidate_dir: Path,
    load_candidate: Callable[[], object],
    analyze: Callable[[str, object], dict] | None = None,
) -> dict:
    """Return a safe status envelope; this signal never supplies a verdict.

    Model imports are deliberately injected/lazy so the CPU production install
    does not need Transformers and an absent candidate cannot break the app.
    """
    candidate_dir = Path(candidate_dir)
    if not enabled:
        return {"status": "disabled", "production_verdict": None}
    if not (candidate_dir / "model.safetensors").is_file():
        return {"status": "unavailable", "reason": "candidate_checkpoint_missing",
                "production_verdict": None}
    if not str(text or "").strip():
        return {"status": "not_applicable", "reason": "empty_input",
                "production_verdict": None}
    try:
        candidate = load_candidate()
        if analyze is None:
            from research.super_brain_v2.brain.inference import analyze_shadow
            analyze = analyze_shadow
        output = analyze(text, candidate)
        # Defence in depth if the adapter's schema changes in a later research run.
        output = dict(output)
        output["production_verdict"] = None
        return {"status": "available", "result": output,
                "production_verdict": None,
                "authority": "experimental_shadow_signal_only"}
    except Exception as exc:  # Optional model failure must not fail L1-L7.
        return {"status": "unavailable", "reason": type(exc).__name__,
                "production_verdict": None}
