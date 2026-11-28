"""Durable local authenticated human-review and controlled-learning store.

Implements the full local lifecycle:
Consent -> Redaction -> Persistent SQLite storage -> Reviewer authentication ->
Pending review -> Human adjudication -> Verified labels -> Approved training
dataset -> Candidate retraining -> Independent evaluation -> Promotion or
rejection -> Rollback.

NOTE: Local SQLite storage is durable on a single controlled host only. It is
NOT a multi-region cloud database and must NOT be exposed publicly on ephemeral
hosting without external persistent storage and an external identity provider.
"""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import time
import unicodedata
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, f1_score
from sklearn.pipeline import FeatureUnion
from sklearn.svm import LinearSVC

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DB_PATH = ROOT / "data" / "feedback" / "human_review.sqlite3"
DEFAULT_REGISTRY_PATH = ROOT / "models" / "candidates" / "human_review_candidate_registry.json"

REVIEWER_ROLES = {"reviewer", "senior_adjudicator", "release_manager"}
ADJUDICATION_ROLES = {"senior_adjudicator", "release_manager"}
RELEASE_ROLES = {"release_manager"}

VALID_REVIEW_LABELS = {
    "BENIGN",
    "SPAM",
    "FRAUD",
    "SUSPICIOUS",
    "INSUFFICIENT EVIDENCE",
    "REJECT",
}
TRAINABLE_THREE_CLASS_LABELS = ("BENIGN", "SPAM", "FRAUD")

RETENTION_POLICY = {
    "storage_backend": "local_sqlite",
    "durable_cloud_storage": False,
    "pending_review_ttl_days": 30,
    "under_review_ttl_days": 90,
    "withdrawn_text_retention_days": 0,
    "audit_log_retention_days": 365,
    "session_ttl_hours": 8,
    "max_pending_items": 5000,
    "min_submit_interval_seconds": 3,
}

PBKDF2_ITERATIONS = 210_000
MAX_FAILED_LOGINS = 5
LOCKOUT_SECONDS = 900


class ConsentRequired(ValueError):
    pass


class AuthenticationError(PermissionError):
    pass


class AuthorizationError(PermissionError):
    pass


def redact_sensitive_text(text: str) -> str:
    """Redact common authentication, contact, payment and account values before persistence.

    This is a conservative local safety filter, not a guarantee that arbitrary
    personal information is recognized. Keep the consent notice explicit and
    never treat redacted user submissions as ground truth.
    """
    value = unicodedata.normalize("NFKC", str(text or ""))
    value = re.sub(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", "[EMAIL]", value)
    value = re.sub(r"(?i)\b(?:https?://|www\.)\S+", "[URL]", value)
    # VPA/UPI identifiers often have no dot and therefore are not email-shaped.
    value = re.sub(r"(?i)\b[a-z0-9][a-z0-9._-]{0,63}\s*@\s*[a-z][a-z0-9.-]{1,31}\b", "[PAYMENT_ID]", value)

    # Authentication values are sensitive even when a short OTP would not
    # match the phone-number pattern below. Preserve the surrounding request.
    auth_label = (
        r"(?:otp|one[ -]?time(?:\s+password)?|verification\s+(?:code|number)|"
        r"security\s+(?:code|number)|authentication\s+code|auth\s+code|"
        r"passcode|pin|cvv|cvc|ओटीपी|सत्यापन\s+कोड|एक\s+बार\s+का\s+पासवर्ड)"
    )
    value = re.sub(
        r"(?i)((?<![A-Za-z0-9])(?:cvv|cvc)(?![A-Za-z0-9])[^\d\r\n]{0,12})\d{3,4}(?!\d)",
        r"\1[AUTH_CODE]",
        value,
    )
    value = re.sub(
        rf"(?i)((?<![A-Za-z0-9]){auth_label}(?![A-Za-z0-9])[^\d\r\n]{{0,24}})(?<!\d)(?:\d[\s-]*){{4,8}}(?!\d)",
        r"\1[AUTH_CODE]",
        value,
    )

    # Explicitly assigned credentials only; phrases such as "share your
    # password" remain useful evidence, while actual values are hidden.
    value = re.sub(
        r"(?i)(?<!one-time )(?<!one time )((?<![A-Za-z0-9])(?:password|passwd|pwd|passphrase|"
        r"secret|credential|credentials|access\s+token|security\s+token|api\s+key|"
        r"username|user\s*id)(?![A-Za-z0-9])\s*"
        r"(?:is\s+|[:=]\s*))[^\s,;.!?]{1,100}",
        r"\1[CREDENTIAL]",
        value,
    )

    # Financial identifiers: common Indian identifiers plus globally shaped
    # card/IBAN values. Contextual account/card patterns reduce false positives.
    value = re.sub(r"(?i)\b[A-Z]{5}\d{4}[A-Z]\b", "[TAX_ID]", value)
    value = re.sub(r"(?i)\b[A-Z]{4}0[A-Z0-9]{6}\b", "[BANK_ROUTING_ID]", value)
    value = re.sub(r"(?i)\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]){11,30}\b", "[IBAN]", value)
    value = re.sub(
        r"(?i)(\b(?:account|acct|a/c|card|debit\s+card|credit\s+card|"
        r"aadhaar|aadhar|account\s*(?:no\.?|number)|card\s*(?:no\.?|number))\b"
        r"[^\r\n\w]{0,12})(?:[xX*]{0,8}\s*)?(?:\d[\d -]{4,}\d|[A-Z0-9-]{8,34})",
        r"\1[FINANCIAL_ID]",
        value,
    )
    value = re.sub(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)", "[CARD_NUMBER]", value)
    value = re.sub(r"(?<!\w)\+?\d[\d ().-]{7,}\d(?!\w)", "[PHONE_OR_ACCOUNT]", value)
    value = re.sub(r"(?<!\d)(?:\d[ -]?){11}\d(?!\d)", "[FINANCIAL_ID]", value)
    return re.sub(r"\s+", " ", value).strip()


def _sample_digest(clean_text: str) -> str:
    norm = unicodedata.normalize("NFKC", clean_text).casefold()
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()


def _hash_password(password: str, salt: bytes) -> str:
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return dk.hex()


def _new_id(prefix: str) -> str:
    return f"{prefix}-{secrets.token_hex(6).upper()}"


class HumanReviewStore:
    """SQLite-backed authenticated human-review and candidate-learning store."""

    def __init__(self, db_path: Path | str | None = None):
        self.db_path = Path(db_path or os.environ.get("NULLYSIS_HUMAN_REVIEW_DB_PATH") or DEFAULT_DB_PATH)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connect(self):
        conn = sqlite3.connect(self.db_path, timeout=15)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA foreign_keys=ON")
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS reviewers (
                    reviewer_id TEXT PRIMARY KEY,
                    username TEXT UNIQUE NOT NULL,
                    role TEXT NOT NULL,
                    password_salt_hex TEXT NOT NULL,
                    password_hash_hex TEXT NOT NULL,
                    active INTEGER NOT NULL DEFAULT 1,
                    failed_attempts INTEGER NOT NULL DEFAULT 0,
                    locked_until REAL NOT NULL DEFAULT 0,
                    created_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS reviewer_sessions (
                    token_sha256 TEXT PRIMARY KEY,
                    reviewer_id TEXT NOT NULL REFERENCES reviewers(reviewer_id),
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS review_samples (
                    sample_id TEXT PRIMARY KEY,
                    sample_sha256 TEXT NOT NULL,
                    redacted_text TEXT NOT NULL,
                    input_source TEXT NOT NULL,
                    model_verdict_at_submission TEXT,
                    uncertainty_flag INTEGER NOT NULL DEFAULT 0,
                    disagreement_flag INTEGER NOT NULL DEFAULT 0,
                    consent_granted INTEGER NOT NULL,
                    consent_version TEXT NOT NULL,
                    consent_recorded_at REAL NOT NULL,
                    session_hash TEXT NOT NULL,
                    status TEXT NOT NULL,
                    verified_label TEXT,
                    training_eligible INTEGER NOT NULL DEFAULT 0,
                    duplicate_hits INTEGER NOT NULL DEFAULT 0,
                    dataset_batch_id TEXT,
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    withdrawn_at REAL
                );

                CREATE INDEX IF NOT EXISTS idx_samples_sha_status
                ON review_samples(sample_sha256, status);

                CREATE TABLE IF NOT EXISTS review_decisions (
                    decision_id TEXT PRIMARY KEY,
                    sample_id TEXT NOT NULL REFERENCES review_samples(sample_id),
                    reviewer_id TEXT NOT NULL REFERENCES reviewers(reviewer_id),
                    reviewer_role TEXT NOT NULL,
                    proposed_label TEXT NOT NULL,
                    independently_verified_source INTEGER NOT NULL DEFAULT 0,
                    evidence_reference TEXT NOT NULL DEFAULT '',
                    notes TEXT NOT NULL DEFAULT '',
                    created_at REAL NOT NULL,
                    UNIQUE(sample_id, reviewer_id)
                );

                CREATE TABLE IF NOT EXISTS verified_labels (
                    sample_id TEXT PRIMARY KEY REFERENCES review_samples(sample_id),
                    verified_label TEXT NOT NULL,
                    adjudicated_by TEXT NOT NULL REFERENCES reviewers(reviewer_id),
                    reviewer_count INTEGER NOT NULL,
                    evidence_references_json TEXT NOT NULL,
                    prediction_used_as_label INTEGER NOT NULL DEFAULT 0,
                    training_eligible INTEGER NOT NULL DEFAULT 0,
                    ineligibility_reason TEXT,
                    adjudicated_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS dataset_batches (
                    batch_id TEXT PRIMARY KEY,
                    dataset_path TEXT NOT NULL,
                    dataset_sha256 TEXT NOT NULL,
                    sample_count INTEGER NOT NULL,
                    created_by TEXT NOT NULL REFERENCES reviewers(reviewer_id),
                    created_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS training_runs (
                    run_id TEXT PRIMARY KEY,
                    batch_id TEXT NOT NULL REFERENCES dataset_batches(batch_id),
                    candidate_id TEXT NOT NULL,
                    candidate_path TEXT NOT NULL,
                    candidate_sha256 TEXT NOT NULL,
                    eval_report_path TEXT NOT NULL,
                    eval_metrics_json TEXT NOT NULL,
                    gate_passed INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    triggered_by TEXT NOT NULL REFERENCES reviewers(reviewer_id),
                    decided_by TEXT,
                    decision_reason TEXT,
                    created_at REAL NOT NULL,
                    decided_at REAL
                );

                CREATE TABLE IF NOT EXISTS audit_log (
                    audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_type TEXT NOT NULL,
                    actor_id TEXT NOT NULL,
                    actor_role TEXT NOT NULL,
                    target_id TEXT NOT NULL,
                    details_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL,
                    created_at REAL NOT NULL
                );
                """
            )

    def _append_audit(
        self,
        conn: sqlite3.Connection,
        *,
        event_type: str,
        actor_id: str,
        actor_role: str,
        target_id: str,
        details: dict[str, Any],
        now: float,
    ) -> None:
        last = conn.execute("SELECT entry_hash FROM audit_log ORDER BY audit_id DESC LIMIT 1").fetchone()
        prev_hash = last["entry_hash"] if last else "GENESIS"
        details_json = json.dumps(details, sort_keys=True, ensure_ascii=False)
        payload = f"{prev_hash}|{event_type}|{actor_id}|{target_id}|{details_json}|{now:.6f}"
        entry_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        conn.execute(
            """
            INSERT INTO audit_log(event_type, actor_id, actor_role, target_id, details_json, prev_hash, entry_hash, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (event_type, actor_id, actor_role, target_id, details_json, prev_hash, entry_hash, now),
        )

    def verify_audit_chain(self) -> dict[str, Any]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM audit_log ORDER BY audit_id ASC").fetchall()
        expected_prev = "GENESIS"
        for row in rows:
            if row["prev_hash"] != expected_prev:
                return {"valid": False, "entries": len(rows), "broken_at_audit_id": row["audit_id"]}
            payload = f"{row['prev_hash']}|{row['event_type']}|{row['actor_id']}|{row['target_id']}|{row['details_json']}|{row['created_at']:.6f}"
            expected_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()
            if not hmac.compare_digest(row["entry_hash"], expected_hash):
                return {"valid": False, "entries": len(rows), "broken_at_audit_id": row["audit_id"]}
            expected_prev = row["entry_hash"]
        return {"valid": True, "entries": len(rows), "head_hash": expected_prev}

    # ------------------------------------------------------------------
    # Reviewer management & authentication (no hardcoded passwords)
    # ------------------------------------------------------------------
    def create_reviewer(
        self,
        username: str,
        password: str,
        *,
        role: str = "reviewer",
        actor_id: str = "system_cli",
        now: float | None = None,
    ) -> dict[str, Any]:
        clean_user = str(username or "").strip()
        if not re.fullmatch(r"[A-Za-z0-9_.-]{3,48}", clean_user):
            raise ValueError("Username must be 3-48 characters of [A-Za-z0-9_.-].")
        if role not in REVIEWER_ROLES:
            raise ValueError(f"Unsupported role {role!r}; choose from {sorted(REVIEWER_ROLES)}.")
        if not isinstance(password, str) or len(password) < 12:
            raise ValueError("Reviewer password must be at least 12 characters.")
        current = time.time() if now is None else float(now)
        salt = secrets.token_bytes(16)
        pw_hash = _hash_password(password, salt)
        reviewer_id = _new_id("REV")
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO reviewers(reviewer_id, username, role, password_salt_hex, password_hash_hex, active, created_at)
                VALUES (?, ?, ?, ?, ?, 1, ?)
                """,
                (reviewer_id, clean_user, role, salt.hex(), pw_hash, current),
            )
            self._append_audit(
                conn,
                event_type="reviewer_created",
                actor_id=actor_id,
                actor_role="system",
                target_id=reviewer_id,
                details={"username": clean_user, "role": role},
                now=current,
            )
        return {"reviewer_id": reviewer_id, "username": clean_user, "role": role}

    def has_any_reviewer(self) -> bool:
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS n FROM reviewers WHERE active = 1").fetchone()
        return bool(row and row["n"] > 0)

    def bootstrap_from_env(self) -> bool:
        """Create an initial release_manager ONLY when explicit env credentials exist."""
        username = os.environ.get("NULLYSIS_REVIEW_ADMIN_USER", "").strip()
        password = os.environ.get("NULLYSIS_REVIEW_ADMIN_PASSWORD", "")
        if not username or not password:
            return False
        with self._connect() as conn:
            existing = conn.execute("SELECT 1 FROM reviewers WHERE username = ?", (username,)).fetchone()
        if existing:
            return False
        self.create_reviewer(username, password, role="release_manager", actor_id="env_bootstrap")
        return True

    def authenticate(self, username: str, password: str, *, now: float | None = None) -> dict[str, Any]:
        current = time.time() if now is None else float(now)
        clean_user = str(username or "").strip()
        auth_error: str | None = None
        result: dict[str, Any] | None = None
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM reviewers WHERE username = ?", (clean_user,)).fetchone()
            if not row or not row["active"]:
                auth_error = "Invalid reviewer credentials."
            elif row["locked_until"] and current < float(row["locked_until"]):
                auth_error = "Reviewer account is temporarily locked due to failed attempts."
            else:
                salt = bytes.fromhex(row["password_salt_hex"])
                candidate_hash = _hash_password(str(password or ""), salt)
                if not hmac.compare_digest(candidate_hash, row["password_hash_hex"]):
                    attempts = int(row["failed_attempts"]) + 1
                    locked_until = current + LOCKOUT_SECONDS if attempts >= MAX_FAILED_LOGINS else 0.0
                    conn.execute(
                        "UPDATE reviewers SET failed_attempts = ?, locked_until = ? WHERE reviewer_id = ?",
                        (attempts, locked_until, row["reviewer_id"]),
                    )
                    self._append_audit(
                        conn,
                        event_type="reviewer_login_failed",
                        actor_id=row["reviewer_id"],
                        actor_role=row["role"],
                        target_id=row["reviewer_id"],
                        details={"attempts": attempts, "locked": bool(locked_until)},
                        now=current,
                    )
                    auth_error = "Invalid reviewer credentials."
                else:
                    token = secrets.token_urlsafe(32)
                    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
                    expires_at = current + RETENTION_POLICY["session_ttl_hours"] * 3600
                    conn.execute(
                        "UPDATE reviewers SET failed_attempts = 0, locked_until = 0 WHERE reviewer_id = ?",
                        (row["reviewer_id"],),
                    )
                    conn.execute(
                        "INSERT INTO reviewer_sessions(token_sha256, reviewer_id, created_at, expires_at, revoked) VALUES (?, ?, ?, ?, 0)",
                        (token_hash, row["reviewer_id"], current, expires_at),
                    )
                    self._append_audit(
                        conn,
                        event_type="reviewer_login_succeeded",
                        actor_id=row["reviewer_id"],
                        actor_role=row["role"],
                        target_id=row["reviewer_id"],
                        details={"username": row["username"]},
                        now=current,
                    )
                    result = {
                        "session_token": token,
                        "reviewer_id": row["reviewer_id"],
                        "username": row["username"],
                        "role": row["role"],
                        "expires_at": expires_at,
                    }
        if auth_error is not None:
            raise AuthenticationError(auth_error)
        assert result is not None
        return result

    def logout(self, session_token: str, *, now: float | None = None) -> None:
        current = time.time() if now is None else float(now)
        token_hash = hashlib.sha256(str(session_token or "").encode("utf-8")).hexdigest()
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT s.reviewer_id, r.role FROM reviewer_sessions s
                JOIN reviewers r ON r.reviewer_id = s.reviewer_id
                WHERE s.token_sha256 = ?
                """,
                (token_hash,),
            ).fetchone()
            conn.execute("UPDATE reviewer_sessions SET revoked = 1 WHERE token_sha256 = ?", (token_hash,))
            if row:
                self._append_audit(
                    conn,
                    event_type="reviewer_logout",
                    actor_id=row["reviewer_id"],
                    actor_role=row["role"],
                    target_id=row["reviewer_id"],
                    details={},
                    now=current,
                )

    def require_session(
        self,
        session_token: str,
        *,
        allowed_roles: set[str] | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        if not session_token:
            raise AuthenticationError("Reviewer authentication is required.")
        current = time.time() if now is None else float(now)
        token_hash = hashlib.sha256(str(session_token).encode("utf-8")).hexdigest()
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT s.expires_at, s.revoked, r.reviewer_id, r.username, r.role, r.active
                FROM reviewer_sessions s
                JOIN reviewers r ON r.reviewer_id = s.reviewer_id
                WHERE s.token_sha256 = ?
                """,
                (token_hash,),
            ).fetchone()
        if not row or row["revoked"] or not row["active"] or current > float(row["expires_at"]):
            raise AuthenticationError("Reviewer session is invalid or expired.")
        if allowed_roles and row["role"] not in allowed_roles:
            raise AuthorizationError(f"Role {row['role']!r} is not permitted for this action.")
        return {
            "reviewer_id": row["reviewer_id"],
            "username": row["username"],
            "role": row["role"],
            "expires_at": row["expires_at"],
        }

    # ------------------------------------------------------------------
    # Consent -> Redaction -> Persistent storage -> Withdrawal -> Retention
    # ------------------------------------------------------------------
    def purge_expired(self, *, now: float | None = None) -> dict[str, int]:
        current = time.time() if now is None else float(now)
        pending_cutoff = current - RETENTION_POLICY["pending_review_ttl_days"] * 86400
        review_cutoff = current - RETENTION_POLICY["under_review_ttl_days"] * 86400
        with self._connect() as conn:
            cur1 = conn.execute(
                """
                UPDATE review_samples
                SET status = 'expired', redacted_text = '[EXPIRED]', training_eligible = 0
                WHERE (status = 'pending_review' AND created_at < ?)
                   OR (status = 'under_review' AND created_at < ?)
                """,
                (pending_cutoff, review_cutoff),
            )
            cur2 = conn.execute("DELETE FROM reviewer_sessions WHERE expires_at < ?", (current,))
            expired_samples = cur1.rowcount
            expired_sessions = cur2.rowcount
            if expired_samples:
                self._append_audit(
                    conn,
                    event_type="retention_purge",
                    actor_id="retention_policy",
                    actor_role="system",
                    target_id="review_samples",
                    details={"expired_samples": expired_samples},
                    now=current,
                )
        return {"expired_samples": expired_samples, "expired_sessions": expired_sessions}

    def submit_sample(
        self,
        text: str,
        *,
        consent: bool,
        session_key: str,
        input_source: str = "pasted_text",
        model_verdict_at_submission: str | None = None,
        disagreement: bool = False,
        uncertain: bool = False,
        consent_version: str = "v1",
        now: float | None = None,
    ) -> dict[str, Any]:
        if consent is not True:
            raise ConsentRequired("Explicit user consent is required before queueing a sample.")
        clean = redact_sensitive_text(text)
        if len(clean) < 12:
            raise ValueError("Text is too short to submit for review.")
        current = time.time() if now is None else float(now)
        self.purge_expired(now=current)
        digest = _sample_digest(clean)
        session_hash = hashlib.sha256(str(session_key).encode("utf-8")).hexdigest()

        with self._connect() as conn:
            active_count = conn.execute(
                "SELECT COUNT(*) AS n FROM review_samples WHERE status IN ('pending_review', 'under_review')"
            ).fetchone()["n"]
            if active_count >= RETENTION_POLICY["max_pending_items"]:
                raise ValueError("Review queue capacity reached; no sample was added.")

            dup = conn.execute(
                """
                SELECT sample_id, status FROM review_samples
                WHERE sample_sha256 = ? AND status NOT IN ('withdrawn', 'expired')
                LIMIT 1
                """,
                (digest,),
            ).fetchone()
            if dup:
                conn.execute(
                    "UPDATE review_samples SET duplicate_hits = duplicate_hits + 1 WHERE sample_id = ?",
                    (dup["sample_id"],),
                )
                self._append_audit(
                    conn,
                    event_type="sample_duplicate_detected",
                    actor_id=session_hash[:12],
                    actor_role="submitter",
                    target_id=dup["sample_id"],
                    details={"sample_sha256": digest, "existing_status": dup["status"]},
                    now=current,
                )
                return {
                    "status": "duplicate_not_added",
                    "sample_id": dup["sample_id"],
                    "sample_sha256": digest,
                }

            last_row = conn.execute(
                "SELECT MAX(created_at) AS last_at FROM review_samples WHERE session_hash = ?",
                (session_hash,),
            ).fetchone()
            last_at = float(last_row["last_at"]) if last_row and last_row["last_at"] is not None else 0.0
            if last_at and current - last_at < RETENTION_POLICY["min_submit_interval_seconds"]:
                raise ValueError("Please wait before submitting another review item.")

            sample_id = _new_id("SMP")
            expires_at = current + RETENTION_POLICY["pending_review_ttl_days"] * 86400
            conn.execute(
                """
                INSERT INTO review_samples(
                    sample_id, sample_sha256, redacted_text, input_source,
                    model_verdict_at_submission, uncertainty_flag, disagreement_flag,
                    consent_granted, consent_version, consent_recorded_at, session_hash,
                    status, verified_label, training_eligible, created_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, 'pending_review', NULL, 0, ?, ?)
                """,
                (
                    sample_id,
                    digest,
                    clean,
                    str(input_source or "pasted_text"),
                    str(model_verdict_at_submission) if model_verdict_at_submission else None,
                    int(bool(uncertain)),
                    int(bool(disagreement)),
                    consent_version,
                    current,
                    session_hash,
                    current,
                    expires_at,
                ),
            )
            self._append_audit(
                conn,
                event_type="sample_submitted",
                actor_id=session_hash[:12],
                actor_role="submitter",
                target_id=sample_id,
                details={
                    "sample_sha256": digest,
                    "consent_version": consent_version,
                    "input_source": input_source,
                    "training_eligible": False,
                },
                now=current,
            )
        return {
            "status": "queued_for_human_review",
            "sample_id": sample_id,
            "sample_sha256": digest,
            "redacted_text": clean,
            "human_label": None,
            "promotion_eligible": False,
        }

    def withdraw_sample(
        self,
        sample_identifier: str,
        *,
        session_key: str,
        now: float | None = None,
    ) -> bool:
        """Withdraw a user-submitted pending/under-review sample by sample_id or sample_sha256."""
        current = time.time() if now is None else float(now)
        session_hash = hashlib.sha256(str(session_key).encode("utf-8")).hexdigest()
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT sample_id, status FROM review_samples
                WHERE (sample_id = ? OR sample_sha256 = ?)
                  AND session_hash = ?
                  AND status IN ('pending_review', 'under_review', 'adjudicated_verified')
                  AND dataset_batch_id IS NULL
                LIMIT 1
                """,
                (sample_identifier, sample_identifier, session_hash),
            ).fetchone()
            if not row:
                return False
            conn.execute(
                """
                UPDATE review_samples
                SET status = 'withdrawn', redacted_text = '[WITHDRAWN]',
                    verified_label = NULL, training_eligible = 0, withdrawn_at = ?
                WHERE sample_id = ?
                """,
                (current, row["sample_id"]),
            )
            self._append_audit(
                conn,
                event_type="sample_withdrawn",
                actor_id=session_hash[:12],
                actor_role="submitter",
                target_id=row["sample_id"],
                details={"previous_status": row["status"]},
                now=current,
            )
        return True

    # ------------------------------------------------------------------
    # Pending review -> Reviewer decisions -> Human adjudication -> Verified labels
    # ------------------------------------------------------------------
    def list_samples(
        self,
        session_token: str,
        *,
        statuses: tuple[str, ...] = ("pending_review", "under_review"),
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        self.purge_expired()
        self.require_session(session_token, allowed_roles=REVIEWER_ROLES)
        placeholders = ",".join("?" for _ in statuses)
        with self._connect() as conn:
            rows = conn.execute(
                f"""
                SELECT s.*, COUNT(d.decision_id) AS decision_count
                FROM review_samples s
                LEFT JOIN review_decisions d ON d.sample_id = s.sample_id
                WHERE s.status IN ({placeholders})
                GROUP BY s.sample_id
                ORDER BY s.created_at ASC
                LIMIT ?
                """,
                (*statuses, int(limit)),
            ).fetchall()
            result = []
            for r in rows:
                decs = conn.execute(
                    """
                    SELECT d.decision_id, d.reviewer_id, r.username, d.reviewer_role,
                           d.proposed_label, d.independently_verified_source,
                           d.evidence_reference, d.notes, d.created_at
                    FROM review_decisions d
                    JOIN reviewers r ON r.reviewer_id = d.reviewer_id
                    WHERE d.sample_id = ?
                    ORDER BY d.created_at ASC
                    """,
                    (r["sample_id"],),
                ).fetchall()
                item = dict(r)
                item["decisions"] = [dict(d) for d in decs]
                result.append(item)
        return result

    def submit_review_decision(
        self,
        session_token: str,
        sample_id: str,
        proposed_label: str,
        *,
        independently_verified_source: bool = False,
        evidence_reference: str = "",
        notes: str = "",
        now: float | None = None,
    ) -> dict[str, Any]:
        actor = self.require_session(session_token, allowed_roles=REVIEWER_ROLES, now=now)
        label = str(proposed_label or "").strip().upper()
        if label not in VALID_REVIEW_LABELS:
            raise ValueError(f"Invalid label {label!r}; allowed: {sorted(VALID_REVIEW_LABELS)}.")
        evidence = str(evidence_reference or "").strip()
        if bool(independently_verified_source) and not evidence:
            raise ValueError("evidence_reference is required when independently_verified_source is True.")
        current = time.time() if now is None else float(now)

        with self._connect() as conn:
            sample = conn.execute("SELECT * FROM review_samples WHERE sample_id = ?", (sample_id,)).fetchone()
            if not sample:
                raise KeyError(f"Unknown sample_id: {sample_id}")
            if sample["status"] not in {"pending_review", "under_review"}:
                raise ValueError(f"Sample {sample_id} cannot be reviewed in status {sample['status']!r}.")
            existing = conn.execute(
                "SELECT 1 FROM review_decisions WHERE sample_id = ? AND reviewer_id = ?",
                (sample_id, actor["reviewer_id"]),
            ).fetchone()
            if existing:
                raise ValueError("This reviewer has already submitted a decision for this sample.")

            decision_id = _new_id("DEC")
            conn.execute(
                """
                INSERT INTO review_decisions(
                    decision_id, sample_id, reviewer_id, reviewer_role,
                    proposed_label, independently_verified_source, evidence_reference, notes, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    decision_id,
                    sample_id,
                    actor["reviewer_id"],
                    actor["role"],
                    label,
                    int(bool(independently_verified_source)),
                    evidence[:500],
                    str(notes or "")[:500],
                    current,
                ),
            )
            if sample["status"] == "pending_review":
                conn.execute("UPDATE review_samples SET status = 'under_review' WHERE sample_id = ?", (sample_id,))
            self._append_audit(
                conn,
                event_type="review_decision_recorded",
                actor_id=actor["reviewer_id"],
                actor_role=actor["role"],
                target_id=sample_id,
                details={
                    "decision_id": decision_id,
                    "proposed_label": label,
                    "independently_verified_source": bool(independently_verified_source),
                },
                now=current,
            )
        return {"decision_id": decision_id, "sample_id": sample_id, "proposed_label": label}

    def adjudicate_sample(
        self,
        session_token: str,
        sample_id: str,
        *,
        now: float | None = None,
    ) -> dict[str, Any]:
        actor = self.require_session(session_token, allowed_roles=ADJUDICATION_ROLES, now=now)
        current = time.time() if now is None else float(now)

        with self._connect() as conn:
            sample = conn.execute("SELECT * FROM review_samples WHERE sample_id = ?", (sample_id,)).fetchone()
            if not sample:
                raise KeyError(f"Unknown sample_id: {sample_id}")
            if sample["status"] not in {"pending_review", "under_review"}:
                return {"eligible": False, "reason": f"invalid_status:{sample['status']}"}
            if current > float(sample["expires_at"]):
                return {"eligible": False, "reason": "expired_review_item"}

            decisions = conn.execute(
                """
                SELECT d.*, r.active FROM review_decisions d
                JOIN reviewers r ON r.reviewer_id = d.reviewer_id
                WHERE d.sample_id = ? AND r.active = 1
                """,
                (sample_id,),
            ).fetchall()
            distinct_reviewers = {d["reviewer_id"]: d for d in decisions}
            if len(distinct_reviewers) < 2:
                return {"eligible": False, "reason": "two_independent_human_reviews_required"}

            labels = {d["proposed_label"] for d in distinct_reviewers.values()}
            if len(labels) != 1:
                return {"eligible": False, "reason": "human_review_disagreement", "labels": sorted(labels)}

            verified_refs = [
                d["evidence_reference"]
                for d in distinct_reviewers.values()
                if d["independently_verified_source"] == 1 and str(d["evidence_reference"]).strip()
            ]
            if not verified_refs:
                return {"eligible": False, "reason": "independent_evidence_reference_required"}

            agreed_label = next(iter(labels))
            if agreed_label == "REJECT":
                conn.execute(
                    "UPDATE review_samples SET status = 'rejected', verified_label = 'REJECT', training_eligible = 0 WHERE sample_id = ?",
                    (sample_id,),
                )
                self._append_audit(
                    conn,
                    event_type="sample_rejected",
                    actor_id=actor["reviewer_id"],
                    actor_role=actor["role"],
                    target_id=sample_id,
                    details={"reviewer_count": len(distinct_reviewers)},
                    now=current,
                )
                return {"eligible": False, "status": "rejected", "reason": "human_rejected"}

            trainable = agreed_label in set(TRAINABLE_THREE_CLASS_LABELS)
            ineligible_reason = None if trainable else "non_three_class_triage_label"
            conn.execute(
                """
                UPDATE review_samples
                SET status = 'adjudicated_verified', verified_label = ?, training_eligible = ?
                WHERE sample_id = ?
                """,
                (agreed_label, int(trainable), sample_id),
            )
            conn.execute(
                """
                INSERT INTO verified_labels(
                    sample_id, verified_label, adjudicated_by, reviewer_count,
                    evidence_references_json, prediction_used_as_label,
                    training_eligible, ineligibility_reason, adjudicated_at
                ) VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?)
                """,
                (
                    sample_id,
                    agreed_label,
                    actor["reviewer_id"],
                    len(distinct_reviewers),
                    json.dumps(verified_refs, ensure_ascii=False),
                    int(trainable),
                    ineligible_reason,
                    current,
                ),
            )
            self._append_audit(
                conn,
                event_type="sample_adjudicated_verified",
                actor_id=actor["reviewer_id"],
                actor_role=actor["role"],
                target_id=sample_id,
                details={
                    "verified_label": agreed_label,
                    "reviewer_count": len(distinct_reviewers),
                    "training_eligible": trainable,
                    "prediction_used_as_label": False,
                },
                now=current,
            )
        return {
            "eligible": trainable,
            "status": "adjudicated_verified",
            "sample_id": sample_id,
            "verified_label": agreed_label,
            "training_eligible": trainable,
            "prediction_used_as_label": False,
            "evidence_references": verified_refs,
        }

    # ------------------------------------------------------------------
    # Approved training dataset -> Candidate retraining -> Independent eval -> Promotion/Reject -> Rollback
    # ------------------------------------------------------------------
    def export_approved_training_dataset(
        self,
        session_token: str,
        output_dir: Path | str | None = None,
        *,
        now: float | None = None,
    ) -> dict[str, Any]:
        actor = self.require_session(session_token, allowed_roles=ADJUDICATION_ROLES, now=now)
        current = time.time() if now is None else float(now)
        batch_id = _new_id("BATCH")
        target_dir = Path(output_dir or (self.db_path.parent / "approved_datasets"))
        target_dir.mkdir(parents=True, exist_ok=True)
        out_path = target_dir / f"{batch_id}.jsonl"

        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT s.sample_id, s.sample_sha256, s.redacted_text, s.verified_label,
                       v.reviewer_count, v.evidence_references_json, v.adjudicated_at
                FROM review_samples s
                JOIN verified_labels v ON v.sample_id = s.sample_id
                WHERE s.status = 'adjudicated_verified'
                  AND s.training_eligible = 1
                  AND v.training_eligible = 1
                  AND v.prediction_used_as_label = 0
                  AND s.withdrawn_at IS NULL
                  AND s.dataset_batch_id IS NULL
                  AND s.verified_label IN ('BENIGN', 'SPAM', 'FRAUD')
                ORDER BY s.created_at ASC
                """
            ).fetchall()
            if not rows:
                raise ValueError("No approved training-eligible verified samples are available.")
            lines = []
            for r in rows:
                lines.append(
                    json.dumps(
                        {
                            "sample_id": r["sample_id"],
                            "sample_sha256": r["sample_sha256"],
                            "text": r["redacted_text"],
                            "label": r["verified_label"],
                            "reviewer_count": r["reviewer_count"],
                            "evidence_references": json.loads(r["evidence_references_json"]),
                            "prediction_used_as_label": False,
                        },
                        ensure_ascii=False,
                    )
                )
            out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            dataset_sha256 = hashlib.sha256(out_path.read_bytes()).hexdigest()
            conn.execute(
                """
                INSERT INTO dataset_batches(batch_id, dataset_path, dataset_sha256, sample_count, created_by, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (batch_id, str(out_path), dataset_sha256, len(rows), actor["reviewer_id"], current),
            )
            sample_ids = [r["sample_id"] for r in rows]
            placeholders = ",".join("?" for _ in sample_ids)
            conn.execute(
                f"UPDATE review_samples SET dataset_batch_id = ? WHERE sample_id IN ({placeholders})",
                (batch_id, *sample_ids),
            )
            self._append_audit(
                conn,
                event_type="approved_dataset_exported",
                actor_id=actor["reviewer_id"],
                actor_role=actor["role"],
                target_id=batch_id,
                details={"sample_count": len(rows), "dataset_sha256": dataset_sha256},
                now=current,
            )
        return {
            "batch_id": batch_id,
            "dataset_path": str(out_path),
            "dataset_sha256": dataset_sha256,
            "sample_count": len(rows),
        }

    def retrain_candidate(
        self,
        session_token: str,
        batch_id: str,
        *,
        base_train_records: list[dict[str, str]] | None = None,
        independent_test_records: list[dict[str, str]],
        independent_test_source: str,
        candidate_dir: Path | str | None = None,
        min_macro_f1: float = 0.75,
        min_fraud_recall: float = 0.75,
        max_benign_fpr: float = 0.05,
        min_test_support: int = 15,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Train a separate candidate artifact from approved dataset + optional clean base, and evaluate independently."""
        actor = self.require_session(session_token, allowed_roles=RELEASE_ROLES, now=now)
        current = time.time() if now is None else float(now)
        if not str(independent_test_source or "").strip():
            raise ValueError("Independent test source/provenance description is required.")

        with self._connect() as conn:
            batch = conn.execute("SELECT * FROM dataset_batches WHERE batch_id = ?", (batch_id,)).fetchone()
        if not batch:
            raise KeyError(f"Unknown batch_id: {batch_id}")
        batch_path = Path(batch["dataset_path"])
        actual_sha = hashlib.sha256(batch_path.read_bytes()).hexdigest()
        if actual_sha != batch["dataset_sha256"]:
            raise ValueError("Approved dataset batch checksum mismatch.")

        approved_rows = [json.loads(line) for line in batch_path.read_text(encoding="utf-8").splitlines() if line.strip()]
        # Verify every record corresponds to an adjudicated_verified non-withdrawn sample in SQLite
        with self._connect() as conn:
            for item in approved_rows:
                db_row = conn.execute(
                    "SELECT status, training_eligible, withdrawn_at FROM review_samples WHERE sample_id = ?",
                    (item["sample_id"],),
                ).fetchone()
                if not db_row or db_row["status"] != "adjudicated_verified" or not db_row["training_eligible"] or db_row["withdrawn_at"] is not None:
                    raise ValueError(f"Sample {item['sample_id']} failed training eligibility verification.")

        train_records = [{"text": r["text"], "label": r["label"]} for r in approved_rows]
        if base_train_records:
            train_records.extend({"text": str(r["text"]), "label": str(r["label"])} for r in base_train_records)

        if not independent_test_records:
            raise ValueError("Independent test records are required.")
        allowed = set(TRAINABLE_THREE_CLASS_LABELS)
        for record in [*train_records, *independent_test_records]:
            if not str(record.get("text", "")).strip() or record.get("label") not in allowed:
                raise ValueError("Training and test records must contain non-empty text and an allowed label.")
        test_norm_list = [unicodedata.normalize("NFKC", str(r["text"])).casefold().strip() for r in independent_test_records]
        if len(set(test_norm_list)) != len(test_norm_list):
            raise ValueError("Independent test records contain duplicate normalized text.")
        if len({r["label"] for r in train_records}) < 2:
            raise ValueError("Training set must include at least two classes.")

        # Enforce zero exact text overlap between training and independent test records
        test_norms = {redact_sensitive_text(r["text"]).casefold() for r in independent_test_records}
        overlap_count = sum(redact_sensitive_text(r["text"]).casefold() in test_norms for r in train_records)
        filtered_train = [r for r in train_records if redact_sensitive_text(r["text"]).casefold() not in test_norms]
        if not filtered_train:
            raise ValueError("No non-overlapping training records remain.")
        if len({r["label"] for r in filtered_train}) < 2:
            raise ValueError("Leakage filtering left fewer than two training classes.")

        vec = FeatureUnion([
            ("word", TfidfVectorizer(analyzer="word", ngram_range=(1, 2), min_df=1, max_features=60_000, sublinear_tf=True, dtype=np.float32)),
            ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=2, max_features=80_000, sublinear_tf=True, dtype=np.float32)),
        ], n_jobs=1)
        X_train = vec.fit_transform([r["text"] for r in filtered_train])
        y_train = np.array([r["label"] for r in filtered_train])
        clf = LinearSVC(C=1.0, class_weight="balanced", max_iter=5000, random_state=42)
        clf.fit(X_train, y_train)

        test_texts = [str(r["text"]) for r in independent_test_records]
        y_test = [str(r["label"]) for r in independent_test_records]
        t0 = time.perf_counter()
        X_test = vec.transform(test_texts)
        pred = clf.predict(X_test).tolist()
        eval_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        report = classification_report(y_test, pred, labels=list(TRAINABLE_THREE_CLASS_LABELS), output_dict=True, zero_division=0)
        cm = confusion_matrix(y_test, pred, labels=list(TRAINABLE_THREE_CLASS_LABELS))
        supported = sorted(set(y_test))
        macro_f1 = float(f1_score(y_test, pred, labels=supported, average="macro", zero_division=0))
        fraud_recall = float(report["FRAUD"]["recall"]) if "FRAUD" in supported else 0.0
        benign_support = int(cm[0, :].sum())
        benign_fpr = int(cm[0, 1:].sum()) / benign_support if benign_support else 0.0

        gates = {
            "macro_f1": macro_f1 >= min_macro_f1,
            "fraud_recall": fraud_recall >= min_fraud_recall,
            "benign_false_positive_rate": benign_fpr <= max_benign_fpr,
            "min_test_support": len(y_test) >= min_test_support,
            "no_unverified_feedback": True,
            "zero_test_overlap": overlap_count == 0,
        }
        gate_passed = all(gates.values())

        run_id = _new_id("RUN")
        candidate_id = f"nullsyis-review-candidate-{run_id.lower()}"
        out_dir = Path(candidate_dir or (ROOT / "models" / "candidates" / "human_review_runs"))
        out_dir.mkdir(parents=True, exist_ok=True)
        model_path = out_dir / f"{run_id}.joblib"
        eval_path = out_dir / f"{run_id}_eval.json"

        bundle = {
            "name": "NULLYSIS Human-Review Controlled Candidate",
            "candidate_id": candidate_id,
            "run_id": run_id,
            "batch_id": batch_id,
            "labels": list(TRAINABLE_THREE_CLASS_LABELS),
            "vectorizer": vec,
            "classifier": clf,
            "production_authority": False,
        }
        joblib.dump(bundle, model_path, compress=3)
        candidate_sha256 = hashlib.sha256(model_path.read_bytes()).hexdigest()

        eval_payload = {
            "run_id": run_id,
            "candidate_id": candidate_id,
            "batch_id": batch_id,
            "approved_feedback_count": len(approved_rows),
            "base_train_count": len(base_train_records or []),
            "train_count_after_leakage_filter": len(filtered_train),
            "independent_test_n": len(y_test),
            "independent_test_source": str(independent_test_source).strip()[:240],
            "independent_test_sha256": hashlib.sha256(json.dumps(independent_test_records, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest(),
            "accuracy": float(accuracy_score(y_test, pred)),
            "macro_f1": macro_f1,
            "fraud_recall": fraud_recall,
            "benign_false_positive_rate": benign_fpr,
            "per_class": {lbl: report[lbl] for lbl in TRAINABLE_THREE_CLASS_LABELS},
            "confusion_matrix": cm.tolist(),
            "latency_ms": eval_ms,
            "gates": gates,
            "gate_passed": gate_passed,
        }
        eval_path.write_text(json.dumps(eval_payload, indent=2), encoding="utf-8")

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO training_runs(
                    run_id, batch_id, candidate_id, candidate_path, candidate_sha256,
                    eval_report_path, eval_metrics_json, gate_passed, status, triggered_by, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'evaluated', ?, ?)
                """,
                (
                    run_id,
                    batch_id,
                    candidate_id,
                    str(model_path),
                    candidate_sha256,
                    str(eval_path),
                    json.dumps(eval_payload, ensure_ascii=False),
                    int(gate_passed),
                    actor["reviewer_id"],
                    current,
                ),
            )
            self._append_audit(
                conn,
                event_type="candidate_retrained_and_evaluated",
                actor_id=actor["reviewer_id"],
                actor_role=actor["role"],
                target_id=run_id,
                details={
                    "candidate_id": candidate_id,
                    "candidate_sha256": candidate_sha256,
                    "gate_passed": gate_passed,
                    "macro_f1": macro_f1,
                },
                now=current,
            )
        return {
            "run_id": run_id,
            "candidate_id": candidate_id,
            "candidate_path": str(model_path),
            "candidate_sha256": candidate_sha256,
            "eval_report_path": str(eval_path),
            "gate_passed": gate_passed,
            "metrics": eval_payload,
        }

    def decide_candidate(
        self,
        session_token: str,
        run_id: str,
        *,
        action: str,
        reason: str = "",
        registry_path: Path | str | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Promote (to candidate registry, never overwriting production L1-L7) or reject a candidate run."""
        actor = self.require_session(session_token, allowed_roles=RELEASE_ROLES, now=now)
        current = time.time() if now is None else float(now)
        action = str(action or "").strip().lower()
        if action not in {"promote", "reject"}:
            raise ValueError("action must be 'promote' or 'reject'.")

        reg_path = Path(registry_path or DEFAULT_REGISTRY_PATH)
        reg_path.parent.mkdir(parents=True, exist_ok=True)
        registry = json.loads(reg_path.read_text(encoding="utf-8")) if reg_path.exists() else {
            "registry_version": "1.0",
            "active_candidate": None,
            "previous_candidate": None,
            "production_authority": False,
            "releases": [],
        }

        with self._connect() as conn:
            run = conn.execute("SELECT * FROM training_runs WHERE run_id = ?", (run_id,)).fetchone()
            if not run:
                raise KeyError(f"Unknown run_id: {run_id}")
            if action == "promote":
                if not run["gate_passed"]:
                    raise ValueError(f"Candidate {run_id} cannot be promoted because evaluation gates failed.")
                actual_sha = hashlib.sha256(Path(run["candidate_path"]).read_bytes()).hexdigest()
                if actual_sha != run["candidate_sha256"]:
                    raise ValueError("Candidate checksum mismatch; promotion blocked.")
                registry["previous_candidate"] = registry.get("active_candidate")
                registry["active_candidate"] = run["candidate_id"]
                registry["releases"].append({
                    "run_id": run_id,
                    "candidate_id": run["candidate_id"],
                    "candidate_sha256": run["candidate_sha256"],
                    "promoted_by": actor["reviewer_id"],
                    "promoted_at": current,
                    "reason": reason or "All evaluation gates passed.",
                    "status": "promoted_candidate",
                    "production_l1_l7_overwritten": False,
                })
                reg_path.write_text(json.dumps(registry, indent=2), encoding="utf-8")
                new_status = "promoted"
            else:
                registry["releases"].append({
                    "run_id": run_id,
                    "candidate_id": run["candidate_id"],
                    "candidate_sha256": run["candidate_sha256"],
                    "rejected_by": actor["reviewer_id"],
                    "rejected_at": current,
                    "reason": reason or "Rejected by release manager.",
                    "status": "rejected",
                })
                reg_path.write_text(json.dumps(registry, indent=2), encoding="utf-8")
                new_status = "rejected"

            conn.execute(
                "UPDATE training_runs SET status = ?, decided_by = ?, decision_reason = ?, decided_at = ? WHERE run_id = ?",
                (new_status, actor["reviewer_id"], reason, current, run_id),
            )
            self._append_audit(
                conn,
                event_type=f"candidate_{new_status}",
                actor_id=actor["reviewer_id"],
                actor_role=actor["role"],
                target_id=run_id,
                details={"candidate_id": run["candidate_id"], "reason": reason},
                now=current,
            )
        return {"run_id": run_id, "status": new_status, "registry": registry}

    def rollback_candidate(
        self,
        session_token: str,
        *,
        reason: str = "",
        registry_path: Path | str | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        actor = self.require_session(session_token, allowed_roles=RELEASE_ROLES, now=now)
        current = time.time() if now is None else float(now)
        reg_path = Path(registry_path or DEFAULT_REGISTRY_PATH)
        if not reg_path.exists():
            raise ValueError("Candidate registry does not exist.")
        registry = json.loads(reg_path.read_text(encoding="utf-8"))
        prev = registry.get("previous_candidate")
        curr = registry.get("active_candidate")
        if not curr and not prev:
            raise ValueError("No candidate release available for rollback.")
        registry["active_candidate"] = prev
        registry["previous_candidate"] = curr
        registry["releases"].append({
            "event": "rollback",
            "restored_candidate": prev,
            "rolled_back_candidate": curr,
            "actor_id": actor["reviewer_id"],
            "timestamp": current,
            "reason": reason or "Explicit rollback by release manager.",
        })
        reg_path.write_text(json.dumps(registry, indent=2), encoding="utf-8")

        with self._connect() as conn:
            if curr:
                conn.execute(
                    "UPDATE training_runs SET status = 'rolled_back', decision_reason = ?, decided_at = ? WHERE candidate_id = ? AND status = 'promoted'",
                    (reason or "Rolled back", current, curr),
                )
            self._append_audit(
                conn,
                event_type="candidate_rolled_back",
                actor_id=actor["reviewer_id"],
                actor_role=actor["role"],
                target_id=curr or "none",
                details={"restored_candidate": prev, "reason": reason},
                now=current,
            )
        return {"active_candidate": prev, "rolled_back": curr, "registry": registry}

    def status_summary(self) -> dict[str, Any]:
        self.purge_expired()
        with self._connect() as conn:
            counts = {
                row["status"]: row["n"]
                for row in conn.execute("SELECT status, COUNT(*) AS n FROM review_samples GROUP BY status").fetchall()
            }
            reviewers = conn.execute("SELECT COUNT(*) AS n FROM reviewers WHERE active = 1").fetchone()["n"]
            runs = conn.execute("SELECT COUNT(*) AS n FROM training_runs").fetchone()["n"]
        audit = self.verify_audit_chain()
        return {
            "db_path": str(self.db_path),
            "retention_policy": RETENTION_POLICY,
            "active_reviewers": reviewers,
            "sample_counts_by_status": counts,
            "training_runs": runs,
            "audit_chain": audit,
        }
