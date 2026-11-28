# Optional Hindi UI localization

English copy in `app/app.py` is the source of truth. Hindi values live only in
`assets/locales/hi.json`; `src/presentation/i18n.py` is a presentation-only
adapter with exact English fallback for missing, invalid, or unavailable
translations. The intelligence service, models, verdicts, evidence and risk
scores do not depend on this module. The Learn & Protect English source dataset
is unchanged; its user guidance is translated by exact source-text lookup.
Dynamic evidence, country and organisation names, official contact data, source
titles and public article text remain in their original source language.
Translated dynamic content includes the five verdict labels and summaries,
severity bands, risk-meter labels, known incident-response guidance, configured
threat-pattern explanations, reporting instructions and all safety-guide text.

## Disable Hindi mode

Set `NULLYSIS_ENABLE_HINDI_UI=0` in the app environment and restart. The
selector is hidden and rendering uses the original English strings. The default
is enabled so the selector remains available in normal development.

## Remove the feature completely

1. Remove the language selector block and
   `preserve_navigation_after_language_change` from `app/app.py`.
2. Remove the `translate_ui_text` import and `ui_text` helper. Replace each
   `ui_text("English source")` call with its literal English argument; for the
   formatted labels, retain their `.format(...)` calls. Restore the direct
   `risk_meter_html(risk_payload)` call.
3. Remove the `translate_ui_text` import and `_ui` adapter from
   `app/review_console.py` if the optional reviewer console is retained.
4. Delete `src/presentation/`, `assets/locales/hi.json`, this document and
   `tests/test_ui_localization.py`; remove the localization-only tests in
   `tests/test_product_app.py`.

These changes are confined to presentation code and resources. No changes to
the intelligence engine, production models, datasets, verdict logic, scoring,
or existing scanner services are needed to disable or remove localization.
