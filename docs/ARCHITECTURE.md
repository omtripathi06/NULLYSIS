# NULLYSIS backend architecture (2026-11-28)

## Runtime path

`app/app.py` is the Streamlit entry point. Message, standalone URL and image investigations are routed through `src/intelligence_v2/service.py::run_investigation`, which returns a versioned result envelope with input mode, status, the L1–L7 report, evidence/provenance, optional diagnostic model signals, and optional research-only shadow output. The Streamlit session retains the current result so country/reporting interactions do not rerun the investigation.

Messages enter the seven-layer integration in `src/intelligence_v2/integration.py`. L1 language/context and L2 entity/brand analysis feed L3 intent, L4 identity/relationship checks and L5 threat correlation. L6 is the production decision authority; L7 supplies response guidance. The current production artifact is `models/nullsyis_unified_engine.joblib`. Only the source-specific intent/topic result can influence the L6 topic decision rule; model margins are source diagnostics, never probabilities. High-impact requested actions conflict with a benign/spam source topic and are surfaced for conservative decision handling. Empty text skips classifier inference so an empty OCR result cannot acquire a default benign label.

Standalone URLs use the existing safe URL scanner (`src/intelligence_v2/url_scanner.py`): bounded DNS/RDAP/TLS and threat-feed checks plus HEAD-only redirects with public-address controls. It does not fetch page bodies, execute scripts, or navigate a browser to the submitted page. Message results and URL reports remain separate modes in the central envelope. Image uploads are type/size validated and passed to the existing local OCR path; OCR errors and empty extraction are explicit, and extracted text is only analyzed when available. OCR-derived context remains identified as such.

## External intelligence

External lookups are evidence sources with explicit verified, inconclusive and unavailable states; a failed source is not treated as a clean result. GLEIF/Wikidata and the v2 threat feeds are bounded optional enrichment. Public pattern research is stored separately from submitted-message evidence. Optional secrets are read from Streamlit secrets/environment; no key is required for offline core analysis. Network exceptions are fail-soft and do not crash the verdict path.

## Candidate models and learning

`src/intelligence_v2/model_signals.py` can expose optional standalone model diagnostics. `research/super_brain_v2` contains two MuRIL research candidates, dataset preparation, source-held-out evaluation and release metadata. The central service can load one candidate as an opt-in shadow signal; it cannot set a production verdict (`production_verdict` is null). The optional human-review subsystem (`src/intelligence_v2/human_review.py`, `app/review_console.py`, `scripts/manage_human_review.py`) is consent-gated, redacts common secrets/identifiers, requires authenticated roles and two independent agreeing reviewers for verified labels, and has audit, export, candidate-only train/evaluate/decision/rollback and retention operations. It uses local SQLite only, not authenticated cloud storage. Candidate training is a separate operator action and never changes production verdict authority.

## Data and release boundaries

`reports/FINAL_COMPONENT_REGISTRY.csv`, `FINAL_DATASET_REGISTRY.csv`, `FINAL_MODEL_REGISTRY.csv` and `FINAL_TEST_MATRIX.csv` enumerate discovered components, installed dependency records, local/referenced datasets, model heads/checkpoints and test cases. Raw corpora, evaluation errors, caches, training environments, candidate weights, review databases, rollback snapshots and historical bundles are excluded by `.gitignore`; local preservation is unchanged. The production model depends on sources with incomplete redistribution provenance (notably Global SpamShield and synthetic examples in its shared vocabulary), so public deployment remains blocked by production data-rights review. Candidate source licenses and lineage are summarized separately in `reports/rights_lineage_review.md`. See `DEPLOYMENT.md` for operational setup and caveats.
