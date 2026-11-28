"""Authenticated local human-review console (only loaded when explicitly enabled)."""
from __future__ import annotations

import os
from pathlib import Path

from src.intelligence_v2.human_review import (
    ADJUDICATION_ROLES,
    AuthenticationError,
    RETENTION_POLICY,
    VALID_REVIEW_LABELS,
    HumanReviewStore,
)
from src.presentation.i18n import translate as translate_ui_text


def _ui(st, source: str) -> str:
    if os.environ.get("NULLYSIS_ENABLE_HINDI_UI", "1").strip().lower() in {"0", "false", "no", "off"}:
        return source
    language = "hi" if st.session_state.get("ui_language") == "हिन्दी" else "en"
    return translate_ui_text(source, language)


def _get_store() -> HumanReviewStore:
    db_path = os.environ.get("NULLYSIS_HUMAN_REVIEW_DB_PATH")
    store = HumanReviewStore(db_path)
    store.bootstrap_from_env()
    return store


def render(st) -> None:
    """Render an authenticated sidebar/panel console for local human review."""
    store = _get_store()
    with st.sidebar.expander(_ui(st, "Human review console (local)"), expanded=True):
        st.warning(
            _ui(st, "Local SQLite storage only (not durable cloud storage). Public review deployment is blocked without managed storage and an external identity provider."),
            title=_ui(st, "Local controlled review"),
        )
        auth = st.session_state.get("reviewer_auth")
        if auth:
            try:
                session_info = store.require_session(auth["session_token"])
            except AuthenticationError:
                st.session_state.pop("reviewer_auth", None)
                auth = None
                session_info = None
        else:
            session_info = None

        if not auth or not session_info:
            if not store.has_any_reviewer():
                st.info(
                    _ui(st, "No active reviewer accounts exist. Provision an account via CLI (`scripts/manage_human_review.py create-reviewer`) or environment secrets."),
                    title=_ui(st, "Provisioning required"),
                )
            with st.form("reviewer_login_form", border=True):
                username = st.text_input(_ui(st, "Reviewer username"), key="reviewer_login_user")
                password = st.text_input(_ui(st, "Password"), type="password", key="reviewer_login_pw")
                submitted = st.form_submit_button(_ui(st, "Sign in"), width="stretch")
            if submitted:
                try:
                    st.session_state["reviewer_auth"] = store.authenticate(username, password)
                    st.rerun()
                except Exception as exc:
                    st.error(_ui(st, str(exc)), title=_ui(st, "Authentication failed"))
            return

        token = auth["session_token"]
        st.caption(
            f"{_ui(st, 'Signed in as')} **{session_info['username']}** · {_ui(st, 'role')}: `{session_info['role']}` · "
            f"{_ui(st, 'pending TTL')}: {RETENTION_POLICY['pending_review_ttl_days']}d"
        )
        if st.button(_ui(st, "Sign out"), key="reviewer_logout", width="content"):
            store.logout(token)
            st.session_state.pop("reviewer_auth", None)
            st.rerun()

        summary = store.status_summary()
        st.caption(
            f"{_ui(st, 'Audit chain valid')}: `{summary['audit_chain']['valid']}` · "
            f"{_ui(st, 'entries')}: {summary['audit_chain']['entries']}"
        )

        pending = store.list_samples(token, statuses=("pending_review", "under_review"), limit=25)
        if not pending:
            st.caption(_ui(st, "No pending or under-review samples."))
        else:
            options = [f"{item['sample_id']} ({item['status']}, votes={item['decision_count']})" for item in pending]
            choice = st.selectbox(_ui(st, "Pending sample"), options=options, key="review_selected_sample")
            idx = options.index(choice)
            selected = pending[idx]
            st.text_area(
                _ui(st, "Redacted text"),
                value=selected["redacted_text"],
                height=100,
                disabled=True,
                key=f"review_preview_{selected['sample_id']}",
            )
            st.caption(
                f"{_ui(st, 'Submitted source')}: {selected['input_source']} · {_ui(st, 'model verdict at submission (advisory only, never truth)')}: "
                f"{_ui(st, selected.get('model_verdict_at_submission') or 'none')}"
            )
            if selected["decisions"]:
                st.caption(_ui(st, "Recorded independent reviews:"))
                for dec in selected["decisions"]:
                    st.caption(
                        f"- {dec['username']} ({dec['reviewer_role']}): {_ui(st, dec['proposed_label'])} "
                        f"| {_ui(st, 'verified source')}={bool(dec['independently_verified_source'])} | {_ui(st, 'reference')}={dec['evidence_reference'] or _ui(st, 'none')}"
                    )

            with st.form(f"review_decision_form_{selected['sample_id']}", border=True):
                proposed = st.selectbox(
                _ui(st, "Verified assessment label"),
                    options=sorted(VALID_REVIEW_LABELS),
                    format_func=lambda value: _ui(st, value),
                    key=f"review_label_{selected['sample_id']}",
                )
                verified_src = st.checkbox(
                    _ui(st, "Independently verified against external/source evidence"),
                    key=f"review_verified_src_{selected['sample_id']}",
                )
                evidence_ref = st.text_input(
                    _ui(st, "Evidence reference (URL, advisory ID, or case ref)"),
                    key=f"review_evidence_{selected['sample_id']}",
                )
                notes = st.text_input(_ui(st, "Notes (optional)"), key=f"review_notes_{selected['sample_id']}")
                save_decision = st.form_submit_button(_ui(st, "Submit review decision"), width="stretch")

            if save_decision:
                try:
                    res = store.submit_review_decision(
                        token,
                        selected["sample_id"],
                        proposed,
                        independently_verified_source=verified_src,
                        evidence_reference=evidence_ref,
                        notes=notes,
                    )
                    st.success(_ui(st, "Recorded {decision_id} ({label}).").format(
                        decision_id=res['decision_id'], label=_ui(st, res['proposed_label'])))
                    st.rerun()
                except Exception as exc:
                    st.error(_ui(st, str(exc)), title=_ui(st, "Decision rejected"))

            if session_info["role"] in ADJUDICATION_ROLES:
                if st.button(_ui(st, "Finalize adjudication"), key=f"adjudicate_{selected['sample_id']}", width="stretch"):
                    try:
                        adj = store.adjudicate_sample(token, selected["sample_id"])
                        if adj.get("status") in {"adjudicated_verified", "rejected"}:
                            st.success(_ui(st, "Adjudication complete: {status} ({label}).").format(
                                status=_ui(st, adj['status']), label=_ui(st, adj.get('verified_label', 'REJECT'))))
                            st.rerun()
                        else:
                            st.warning(_ui(st, "Cannot finalize yet: {reason}").format(
                                reason=_ui(st, adj.get('reason', ''))))
                    except Exception as exc:
                        st.error(_ui(st, str(exc)), title=_ui(st, "Adjudication failed"))

        if session_info["role"] in ADJUDICATION_ROLES:
            if st.button(_ui(st, "Export approved training dataset"), key="export_approved_dataset", width="stretch"):
                try:
                    batch = store.export_approved_training_dataset(token)
                    st.success(_ui(st, "Exported {count} verified samples to {filename}.").format(
                        count=batch['sample_count'], filename=Path(batch['dataset_path']).name))
                except Exception as exc:
                    st.warning(_ui(st, str(exc)))

        if session_info["role"] == "release_manager":
            st.info(
                _ui(st, "Verified export is not automatic training. Use the local operator CLI to train and independently evaluate a candidate, then record a candidate-only decision or rollback. The production L1–L7 verdict engine is never changed by these actions."),
                title=_ui(st, "Candidate-only learning"),
            )
