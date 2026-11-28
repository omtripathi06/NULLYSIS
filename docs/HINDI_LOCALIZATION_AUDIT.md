# Hindi UI localization audit

## Scope and design

Hindi is an optional presentation layer. English remains the source copy and the exact fallback. The language selector can be disabled with `NULLYSIS_ENABLE_HINDI_UI=0`; removing it, the adapter, and `assets/locales/hi.json` does not require edits to the analysis engine, model files, scoring, verdict logic, or scanner services. Hindi strings are centralized in `assets/locales/hi.json` and resolved by `src/presentation/i18n.py`.

Changing language preserves the selected page, investigation text, reporting country, and OCR language. The selector is global and India remains accessible through the existing pinned-country control.

## Page and workflow coverage

| Page/workflow | Hindi coverage | Preserved in original form |
| --- | --- | --- |
| Home | Navigation, hero, advisory category/copy, actions, capabilities, captions | NULLYSIS brand name, official India contact and portal |
| Investigate | Input labels, OCR states/errors, exposure questions, result/verdict/category/explanation, risk meter, response guidance, reporting UI | User-provided message/OCR evidence, extracted indicators, official contact values |
| Standalone URL scan | Controls, progress, findings-state labels and limitations | Submitted URL/domain, certificate and source identifiers |
| Reporting directory | Labels, routes, verification status, help text and reporting methods | Country/agency names, helplines, emails, official URLs and citations |
| Global intelligence | Headings, filters, status/empty/error copy | Publisher names, article/advisory titles, source summaries, dates, links and quoted material |
| Learn & Protect | All configured guide titles, explanations, warning signs and advice | Official source names and URLs; English source dataset remains unchanged |
| Optional review console | Shared labels, outcomes and known operational messages | Review evidence and opaque IDs |

The homepage's embedded network SVG is rendered from its unchanged source asset with the visible title, description and threat-marker labels translated through the same catalog.

Dynamic errors and formatted UI strings use placeholder-preserving catalog templates. Unmatched strings fall back to English. Technical terms and proper names such as URL, OTP, UPI, DNS, TLS, API, country names, agency names and user-submitted content may remain in English by design to avoid altering evidence or official identifiers.

## Verification evidence

The localization contract tests check active literal UI call sites against the catalog, every guide/advisory, the five verdict labels, configured threat-pattern and response guidance, reporting methods, template placeholder parity, English fallback, preserved official identifiers, dynamic error interpolation, and presentation-only risk-meter translation. Product AppTests exercise language switching and state preservation, Hindi URL/reporting/intelligence/learning screens, OCR text preservation, all five verdict presentations, feature-flag behavior, and the optional reviewer console.

Run from the project root:

```powershell
.venv\Scripts\python.exe -m unittest tests.test_ui_localization -v
.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Final verification: `python -m unittest discover -s tests -v` ran 92 tests and passed, including a decoded rendered-SVG assertion for Hindi labels. `python -m py_compile` passed for the changed Python modules, and `git diff --check` passed. OCR and app tests emit upstream Streamlit/EasyOCR/PyTorch deprecation and bare-mode warnings; those warnings did not fail assertions.

## Limitations

- Source-provided public articles, advisories, organization names, citations and user evidence are not translated because doing so could change attribution or investigative evidence.
- Free-form operating-system/network exception text and unseen content can remain English when no matching catalog entry exists; the English fallback prevents a broken interface.
- Hindi translations are maintained in-repository and should receive fluent-speaker review before public launch. Automated completeness checks establish key coverage and behavior, not translation quality.
- Hindi OCR availability depends on the local EasyOCR model being installed or the user explicitly allowing its free model download. Localization does not change OCR language capability.
- Streamlit AppTests verified the page content and user workflows. A local browser inspection confirmed the Hindi desktop homepage, but the browser-control connection dropped during the server restart after the SVG update; a refreshed visual review of the final SVG and a physical mobile-viewport browser review remain manual checks. Existing responsive CSS breakpoints were left intact.
