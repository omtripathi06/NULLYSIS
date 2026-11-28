# NULLYSIS deployment preparation

## Streamlit Community Cloud setup

The application entry point is `app/app.py`; dependencies are pinned in the repository-root `requirements.txt`. Deploy from the private `omtripathi06/NULLYSIS` repository and keep the Streamlit app private for invited live testing. A private repository defaults to a private Community Cloud app; do not switch it to public while the production model's source rights/provenance review remains unresolved.

1. The private repository must contain `models/nullsyis_unified_engine.joblib`, `app/`, `src/`, `assets/branding/`, `data/learning/`, `data/reporting/`, and root `requirements.txt`. `.gitignore` excludes raw/processed training corpora, evaluation sets, SQLite databases and sidecars, caches, secrets, virtual environments, rollback snapshots, candidate weights and local review data.
2. Sign in to Streamlit Community Cloud with GitHub, grant it access to private repositories, and create an app from `omtripathi06/NULLYSIS`, branch `main`, entry file `app/app.py`. Select Python 3.13 in Advanced settings to match the tested runtime.
3. Leave the Secrets field blank for the first live test. No API key is required for core analysis. Do not copy `.env`, `.streamlit/secrets.toml`, passwords, tokens or local SQLite paths into Community Cloud.
4. Keep `NULLYSIS_ENABLE_MURIL_SHADOW` unset. The research checkpoint and Transformers runtime are not included in deployment: the candidate is experimental, is about 927 MB, underperforms the production baseline, and cannot emit all five production verdicts.
5. Keep `NULLYSIS_ENABLE_FEEDBACK_QUEUE`, `NULLYSIS_ENABLE_REVIEWER_CONSOLE`, `NULLYSIS_ENABLE_MURIL_SHADOW` and `NULLYSIS_DEV_DIAGNOSTICS` unset in Community Cloud. Community Cloud storage is not a durable, authenticated human-review service. The local opt-in review tools are for controlled local use only.
6. OCR uses the existing EasyOCR implementation on CPU. English/Hindi recognition weights are not packaged. The user must explicitly allow an on-demand download, and the UI reports unavailable, failed, or empty OCR rather than silently substituting text.

Streamlit Community Cloud copies the repository and launches from its root. Keep the app private and invite only testers through the Community Cloud sharing settings. If you cannot see the private repository when creating the app, authorize Streamlit for private-repository access in the GitHub-linked account settings.

## Current release gate

The production bundle contains features derived from datasets whose redistribution rights and per-row lineage are not fully established, including Global SpamShield and synthetic examples. Keep this deployment private and limited to controlled live testing until the owner resolves source-rights/provenance questions. Do not announce, share publicly, or switch the app to public. The research MuRIL checkpoints and other candidate models are excluded from the deployment commit. `docs/ARCHITECTURE.md` documents the request paths and authority boundaries.

## Local preflight and tests

From a clean CPU environment with `requirements.txt` installed, run:

```powershell
python scripts/check_deployment.py
python -m unittest discover -s tests -v
```

The preflight loads only the existing sparse production model, runs offline English, Hinglish and OCR-provenance examples through all seven layers, and does not load MuRIL or make network requests. AppTest verifies the actual Streamlit investigation, reporting, feedback consent and result persistence paths.

## Optional controlled local settings

The existing L1–L7 result remains authoritative. To inspect the candidate separately in the developer diagnostics panel, run the app using the research environment, set `NULLYSIS_ENABLE_MURIL_SHADOW=1`, keep `NULLYSIS_MURIL_DEVICE=cpu` unless local GPU use is explicitly desired, and set `NULLYSIS_DEV_DIAGNOSTICS=1`. The candidate must exist under `research/super_brain_v2/artifacts/muril_multitask_mtl/`; missing optional packages or weights are reported as unavailable without failing analysis.

For controlled local human review, use the opt-in reviewer console (`NULLYSIS_ENABLE_REVIEWER_CONSOLE=1`) with `NULLYSIS_HUMAN_REVIEW_DB_PATH` set to a protected local path. Create reviewers using `scripts/manage_human_review.py`; keep this console off in public deployments. The store is local SQLite on one host, not cloud storage, and has no external identity provider or encryption-at-rest layer. Consent, redaction, two-reviewer agreement, audit trail, withdrawal before training-batch export, export, candidate-only training/evaluation/decision/rollback and explicit retention purge are implemented. Training requires a separately described independent test source and never changes production verdict authority. Keep feedback and review databases out of Git; never treat user feedback or model predictions as verified ground truth.

## Runtime caveats

- Community Cloud dependency installation and resource allocations can change. Its published resource limits are approximate and subject to change; test the deployed build after publication approval.
- EasyOCR and its CPU inference dependencies are larger than the production L1–L7 runtime. OCR model weights download only after the user opts in. A low-memory deployment may need OCR disabled or may return a clear resource error.
- Public DNS, RDAP, threat-feed, FIRST and article-search providers can fail or rate-limit. These findings remain unavailable/inconclusive and do not alter a verdict solely because a source is missing.
- Do not publish the candidate artifacts, research raw datasets, local cache files, review queue or `.streamlit/secrets.toml`.

## Official deployment references

- [Deploy an app on Streamlit Community Cloud](https://docs.streamlit.io/deploy/streamlit-community-cloud/deploy-your-app/deploy)
- [Community Cloud dependencies and requirements files](https://docs.streamlit.io/deploy/streamlit-community-cloud/deploy-your-app/app-dependencies)
- [Community Cloud file organization](https://docs.streamlit.io/deploy/streamlit-community-cloud/deploy-your-app/file-organization)
- [Community Cloud resource limits](https://docs.streamlit.io/deploy/streamlit-community-cloud/manage-your-app#app-resources-and-limits)
