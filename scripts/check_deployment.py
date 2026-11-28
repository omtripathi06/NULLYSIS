"""Offline CPU preflight for the Streamlit Community Cloud app bundle."""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.intelligence_v2.integration import analyze_with_engine


class NoCache:
    def get(self, _key):
        return None

    def set(self, _key, _value, ttl_hours=24):
        return None


def main() -> int:
    model_path = ROOT / "models" / "nullsyis_unified_engine.joblib"
    required_files = [
        model_path,
        ROOT / "data" / "reporting" / "country_directory.json",
        ROOT / "data" / "reporting" / "verified_contacts.json",
        ROOT / "data" / "learning" / "safety_guides.json",
        ROOT / "data" / "learning" / "home_advisories.json",
        ROOT / "assets" / "branding" / "nullysis_logo.svg",
        ROOT / "assets" / "branding" / "favicon.svg",
        ROOT / "assets" / "branding" / "threat_network.svg",
    ]
    missing = [str(path.relative_to(ROOT)) for path in required_files if not path.is_file()]
    if missing:
        print(json.dumps({"status": "failed", "missing_files": missing}))
        return 1

    import joblib

    engine = joblib.load(model_path)
    examples = [
        ("Your monthly statement is ready in the official app. No reply is needed.", "BENIGN", "pasted_text"),
        ("Aapka account band ho jayega, abhi OTP bhejo.", "FRAUD", "pasted_text"),
        ("This text came from a screenshot: do not share your OTP.", None, "screenshot_ocr"),
    ]
    runs = []
    allowed = {"BENIGN", "SPAM", "SUSPICIOUS", "FRAUD", "INSUFFICIENT EVIDENCE"}
    for text, expected, source in examples:
        report, _ = analyze_with_engine(
            text, engine, enable_network=False, cache=NoCache(), input_source=source,
        )
        assert set(report.layers) == {f"L{i}" for i in range(1, 8)}
        assert report.risk["verdict"] in allowed
        if expected:
            assert report.risk["verdict"] == expected, (expected, report.risk["verdict"])
        if source == "screenshot_ocr":
            assert any("OCR" in item for item in report.limitations)
        runs.append({"source": source, "verdict": report.risk["verdict"],
                     "layers": len(report.layers), "ocr_limitations": len(report.limitations)})

    digest = hashlib.sha256(model_path.read_bytes()).hexdigest()
    print(json.dumps({"status": "ok", "mode": "offline_cpu_compatible",
                      "model_sha256": digest, "runs": runs,
                      "research_candidate_loaded": False}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
