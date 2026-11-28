"""Single backend entry point for message, URL, and screenshot investigations.

The service keeps external research and diagnostic models separate from the
submitted-message evidence and the L1-L7 production decision.
"""
from __future__ import annotations

import hashlib
import io
import os
import time
from functools import lru_cache
from pathlib import Path
from typing import Any

from .image_scan import validate_image_bytes
from .integration import analyze_with_engine


def _local_ocr(image_bytes: bytes, languages: tuple[str, ...], mode: str,
               allow_download: bool) -> str:
    import easyocr
    from .ocr import cached_ocr_languages, extract_ocr_text

    model_dir = Path.home() / ".EasyOCR" / "model"
    cached = set(cached_ocr_languages(model_dir))
    if not allow_download and not set(languages).issubset(cached):
        raise FileNotFoundError("Selected OCR model is not cached locally; opt in to download it or choose an available language.")
    reader_factory = lambda codes: _cached_reader(tuple(codes), str(model_dir), allow_download)
    return extract_ocr_text(image_bytes, languages, reader_factory, mode=mode)


@lru_cache(maxsize=2)
def _cached_reader(languages: tuple[str, ...], model_dir: str, allow_download: bool):
    import easyocr
    return easyocr.Reader(list(languages), gpu=False,
                          model_storage_directory=model_dir,
                          download_enabled=allow_download, verbose=False)


def _report_dict(report):
    return report.model_dump(mode="json") if hasattr(report, "model_dump") else report


def run_investigation(
    *,
    engine: Any,
    mode: str,
    text: str = "",
    url: str = "",
    claimed_organisation: str = "",
    input_source: str | None = None,
    image_bytes: bytes | None = None,
    image_languages: tuple[str, ...] = ("en", "hi"),
    ocr_mode: str = "auto",
    allow_ocr_model_download: bool = False,
    user_actions: list[str] | None = None,
    country: str = "IN",
    enable_network: bool = True,
    cache: Any = None,
    include_model_diagnostics: bool = False,
    include_research_shadow: bool = False,
    include_public_research: bool = False,
    ocr_extract: Any = None,
    url_scan_fn: Any = None,
) -> dict:
    """Analyze all supported input modes using the same seven-layer pathway.

    This function performs no persistent storage. Raw submitted content is not
    copied into the returned metadata; evidence spans in the analysis report
    retain their normal provenance for the current request only.
    """
    mode = str(mode or "").strip().lower()
    if mode not in {"message", "url", "image"}:
        return {"schema_version": 1, "status": "invalid_input", "mode": mode,
                "errors": [{"code": "unsupported_mode", "message": "Use message, url, or image input."}]}

    processing = {"status": "ready", "source": input_source or {"message": "pasted_text", "url": "standalone_url", "image": "screenshot_ocr"}[mode]}
    url_scan_result = None
    analysis_text = str(text or "")
    if mode == "url":
        analysis_text = str(url or text or "")
        if not analysis_text.strip():
            processing = {**processing, "status": "invalid", "error": "empty_url"}
        elif enable_network or url_scan_fn is not None:
            try:
                from .url_scan import URLScanError, scan_url
                url_scan_result = (url_scan_fn or scan_url)(
                    analysis_text, claimed_organisation=claimed_organisation, cache=cache
                )
            except URLScanError as exc:
                url_scan_result = {"status": "invalid", "error": str(exc),
                                   "safety": {"page_content_fetched": False, "javascript_executed": False}}
                processing = {**processing, "status": "partial", "error": "url_validation_failed"}
            except Exception as exc:
                url_scan_result = {"status": "unavailable", "error": type(exc).__name__,
                                   "safety": {"page_content_fetched": False, "javascript_executed": False}}
                processing = {**processing, "status": "partial", "error": "url_scan_unavailable"}
        else:
            url_scan_result = {"status": "not_run", "reason": "network_disabled",
                               "safety": {"page_content_fetched": False, "javascript_executed": False}}
            processing = {**processing, "status": "partial", "error": "network_checks_disabled"}
    elif mode == "image":
        image_bytes = bytes(image_bytes or b"")
        validation = validate_image_bytes(image_bytes)
        processing["image_validation"] = validation
        if not validation.get("valid"):
            analysis_text = ""
            processing.update(status="failed", error="invalid_image")
        else:
            try:
                extractor = ocr_extract or _local_ocr
                analysis_text = str(extractor(image_bytes, tuple(image_languages), ocr_mode,
                                              allow_ocr_model_download) or "").strip()
                if analysis_text:
                    processing.update(status="complete", extracted_characters=len(analysis_text),
                                      limitations=["OCR may misread characters, punctuation, links, and numbers; compare the extracted text with the screenshot."])
                else:
                    processing.update(status="empty", error="no_text_recognized",
                                      limitations=["OCR returned no readable text; this is not evidence that the image is safe."])
            except ImportError:
                analysis_text = ""
                processing.update(status="unavailable", error="ocr_dependency_missing")
            except FileNotFoundError:
                analysis_text = ""
                processing.update(status="unavailable", error="ocr_model_unavailable")
            except Exception as exc:
                analysis_text = ""
                processing.update(status="failed", error=type(exc).__name__)

    started = time.perf_counter()
    try:
        report, production_predictions = analyze_with_engine(
            analysis_text, engine, user_actions=user_actions, country=country,
            enable_network=enable_network, cache=cache,
            input_source=processing["source"],
        )
    except Exception as exc:
        return {"schema_version": 1, "status": "error", "mode": mode,
                "input_processing": processing,
                "errors": [{"code": "analysis_failed", "type": type(exc).__name__}],
                "url_scan": url_scan_result, "analysis": None,
                "model_signals": {"production_unified": {"status": "error", "reason": type(exc).__name__}}}
    elapsed_ms = round((time.perf_counter() - started) * 1000, 3)

    model_signals = {
        "production_unified": {"status": "available", "authority": "production_l1_l7",
                               "heads": production_predictions,
                               "latency_ms": elapsed_ms,
                               "score_semantics": "Source-specific margins; not calibrated probabilities."}
    }
    if include_model_diagnostics:
        from .model_signals import run_diagnostic_models
        model_signals["diagnostic_models"] = run_diagnostic_models(analysis_text)
    if include_research_shadow:
        try:
            from .research_shadow import run_shadow_inference
            from research.super_brain_v2.brain.inference import analyze_shadow, load_candidate

            default_candidate = Path(__file__).resolve().parents[2] / "research" / "super_brain_v2" / "artifacts" / "muril_multitask_mtl"
            candidate_dir = Path(os.environ.get("NULLYSIS_MURIL_CANDIDATE_PATH", str(default_candidate)))
            device = os.environ.get("NULLYSIS_MURIL_DEVICE", "cpu").lower()
            if device not in {"cpu", "cuda"}:
                device = "cpu"
            research_started = time.perf_counter()
            shadow = run_shadow_inference(
                analysis_text, enabled=True, candidate_dir=candidate_dir,
                load_candidate=lambda: load_candidate(candidate_dir, device=device),
                analyze=analyze_shadow,
            )
            shadow["latency_ms"] = round((time.perf_counter() - research_started) * 1000, 3)
            model_signals["muril_research_shadow"] = shadow
        except Exception as exc:
            model_signals["muril_research_shadow"] = {"status": "unavailable",
                                                        "reason": type(exc).__name__,
                                                        "production_verdict": None}

    public_context = None
    if include_public_research:
        try:
            from .threat_knowledge import lookup_public_context, patterns_from_report
            patterns = patterns_from_report(report)
            public_context = lookup_public_context(patterns, cache=cache) if patterns else {
                "status": "not_applicable", "articles": [], "same_campaign_verified": False}
        except Exception as exc:
            public_context = {"status": "unavailable", "reason": type(exc).__name__,
                              "articles": [], "same_campaign_verified": False}

    report_payload = _report_dict(report)
    report_payload["input_metadata"] = {"mode": mode, "source": processing["source"],
                                         "text_sha256": hashlib.sha256(analysis_text.encode("utf-8")).hexdigest() if analysis_text else None,
                                         "raw_input_persisted": False}
    report_payload["url_scan"] = url_scan_result
    report_payload["public_research"] = public_context
    errors = []
    if processing.get("error"):
        errors.append({"code": processing["error"], "message": processing.get("message")})
    return {"schema_version": 1,
            "status": "ok" if processing["status"] in {"ready", "complete"} else "partial",
            "mode": mode, "input_processing": processing,
            "investigation_id": report.analysis_id,
            "production_verdict": report.risk.get("verdict"),
            "risk": report.risk, "response": report.response,
            "language": report.language, "indicators": report.indicators,
            "layers": {key: value.model_dump(mode="json") for key, value in report.layers.items()},
            "evidence": [item.model_dump(mode="json") for item in report.evidence],
            "limitations": report.limitations + processing.get("limitations", []),
            "model_signals": model_signals, "url_scan": url_scan_result,
            "public_research": public_context, "errors": errors,
            "analysis": report_payload}
