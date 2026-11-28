"""Developer-only diagnostics; imported into the UI only with an explicit environment flag."""
import json


def render(st, model_signals, report, risk, research_shadow=None):
    with st.sidebar.expander("Developer diagnostics", expanded=False):
        st.caption("Internal diagnostic output. Keep this feature disabled in customer deployments.")
        st.json({"model_signals": model_signals, "risk": risk})
        for key, layer in report.layers.items():
            st.markdown(f"**{key} — {layer.summary}**")
            st.code(json.dumps({"status": str(layer.status), "findings": layer.findings,
                                "evidence": [item.model_dump(mode="json") for item in layer.evidence],
                                "warnings": layer.warnings}, ensure_ascii=False, indent=2), language="json")
        with st.expander("Experimental MuRIL shadow signal", expanded=False):
            st.caption("Research-only three-class output. It is not evidence of identity and never affects the production verdict.")
            st.json(research_shadow or {"status": "not_run", "production_verdict": None})
