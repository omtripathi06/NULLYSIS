"""End-to-end tests for the durable local authenticated human-review lifecycle."""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from streamlit.testing.v1 import AppTest

from src.intelligence_v2.human_review import (
    AuthenticationError,
    AuthorizationError,
    ConsentRequired,
    HumanReviewStore,
    redact_sensitive_text,
)

ROOT = Path(__file__).resolve().parents[1]


class HumanReviewLifecycleTests(unittest.TestCase):
    def test_redacts_authentication_contact_payment_and_financial_identifiers(self):
        cases = (
            ("OTP: 123456", "[AUTH_CODE]"),
            ("One-time password is 654321", "[AUTH_CODE]"),
            ("Hinglish OTP code hai 987654", "[AUTH_CODE]"),
            ("ओटीपी 456789 साझा करें", "[AUTH_CODE]"),
            ("CVV 123", "[AUTH_CODE]"),
            ("Call +91 9876543210 or mail person@example.test", "[PHONE_OR_ACCOUNT]"),
            ("Send payment to merchant@oksbi", "[PAYMENT_ID]"),
            ("Password: verySecret!23 and Username=alice99", "[CREDENTIAL]"),
            ("Bank account number 123456789012", "[FINANCIAL_ID]"),
            ("Card 4111 1111 1111 1111", "[FINANCIAL_ID]"),
            ("PAN ABCDE1234F and IFSC HDFC0001234", "[TAX_ID]"),
        )
        forbidden_fragments = (
            "123456", "654321", "987654", "456789", "9876543210", "123",
            "person@example.test", "merchant@oksbi", "verySecret!23", "alice99",
            "123456789012", "4111 1111 1111 1111", "ABCDE1234F", "HDFC0001234",
        )
        for text, expected_marker in cases:
            with self.subTest(category=expected_marker):
                redacted = redact_sensitive_text(text)
                self.assertTrue(expected_marker in redacted, "expected redaction marker absent")
                self.assertFalse(any(fragment in redacted for fragment in forbidden_fragments),
                                 "a synthetic sensitive test fragment remained")

    def test_persisted_sample_contains_only_redacted_text(self):
        with tempfile.TemporaryDirectory(dir=ROOT, prefix="hr_privacy_") as tmp:
            store = HumanReviewStore(Path(tmp) / "human_review.sqlite3")
            result = store.submit_sample(
                "OTP 123456; call +91 9876543210; pay sender@oksbi; password: testSecret99",
                consent=True,
                session_key="synthetic-privacy-test",
                now=100,
            )
            with store._connect() as conn:
                row = conn.execute(
                    "SELECT redacted_text FROM review_samples WHERE sample_id = ?",
                    (result["sample_id"],),
                ).fetchone()
            self.assertIsNotNone(row)
            stored = row["redacted_text"]
            self.assertFalse(any(value in stored for value in (
                "123456", "9876543210", "sender@oksbi", "testSecret99",
            )), "a synthetic sensitive test fragment was persisted")

    def test_retention_expiry_scrubs_sample_text(self):
        with tempfile.TemporaryDirectory(dir=ROOT, prefix="hr_retention_") as tmp:
            store = HumanReviewStore(Path(tmp) / "human_review.sqlite3")
            sample = store.submit_sample(
                "This synthetic pending review message contains enough text.",
                consent=True, session_key="retention-test", now=100,
            )
            result = store.purge_expired(now=100 + 31 * 86400)
            self.assertEqual(result["expired_samples"], 1)
            with store._connect() as conn:
                row = conn.execute(
                    "SELECT status, redacted_text FROM review_samples WHERE sample_id = ?",
                    (sample["sample_id"],),
                ).fetchone()
            self.assertEqual(row["status"], "expired")
            self.assertEqual(row["redacted_text"], "[EXPIRED]")

    def test_full_controlled_learning_lifecycle_and_security_controls(self):
        with tempfile.TemporaryDirectory(dir=ROOT, prefix="hr_test_") as tmp:
            tmp_path = Path(tmp)
            db_path = tmp_path / "human_review.sqlite3"
            reg_path = tmp_path / "candidate_registry.json"
            store = HumanReviewStore(db_path)

            # 1. Consent + redaction + duplicate + withdrawal
            with self.assertRaises(ConsentRequired):
                store.submit_sample("Suspicious message", consent=False, session_key="u1", now=100)

            raw_scam = "Urgent! Pay Rs 5000 to scammer@ybl or call +91 9876543210, visit https://phish.example/kyc, email a@b.com"
            sub = store.submit_sample(
                raw_scam,
                consent=True,
                session_key="u1",
                model_verdict_at_submission="FRAUD",
                uncertain=False,
                now=100,
            )
            self.assertEqual(sub["status"], "queued_for_human_review")
            self.assertNotIn("scammer@ybl", sub["redacted_text"])
            self.assertNotIn("9876543210", sub["redacted_text"])
            self.assertNotIn("phish.example", sub["redacted_text"])
            self.assertNotIn("a@b.com", sub["redacted_text"])
            self.assertFalse(sub["promotion_eligible"])

            dup = store.submit_sample(raw_scam, consent=True, session_key="u2", now=110)
            self.assertEqual(dup["status"], "duplicate_not_added")

            # Withdrawal scrubs text and prevents adjudication
            withdrawable = store.submit_sample(
                "Please verify your account immediately at https://bad.example",
                consent=True,
                session_key="u3",
                now=120,
            )
            self.assertFalse(store.withdraw_sample(withdrawable["sample_id"], session_key="wrong_user", now=125))
            self.assertTrue(store.withdraw_sample(withdrawable["sample_id"], session_key="u3", now=126))

            # 2. Reviewer accounts, password strength, lockout, RBAC
            with self.assertRaises(ValueError):
                store.create_reviewer("weakuser", "short", role="reviewer")
            with self.assertRaises(ValueError):
                store.create_reviewer("badrole", "StrongPassword123!", role="superuser")

            store.create_reviewer("rev_one", "ReviewerOne#2026!", role="reviewer", now=200)
            store.create_reviewer("rev_two", "ReviewerTwo#2026!", role="senior_adjudicator", now=200)
            store.create_reviewer("rel_mgr", "ReleaseMgr#2026!!", role="release_manager", now=200)

            # Lockout after 5 failed attempts
            for idx in range(5):
                with self.assertRaises(AuthenticationError):
                    store.authenticate("rev_one", "WrongPassword123!", now=210 + idx)
            with self.assertRaises(AuthenticationError):
                store.authenticate("rev_one", "ReviewerOne#2026!", now=220)

            # After lockout window expires, login succeeds
            auth_r1 = store.authenticate("rev_one", "ReviewerOne#2026!", now=1200)
            auth_r2 = store.authenticate("rev_two", "ReviewerTwo#2026!", now=1200)
            auth_rm = store.authenticate("rel_mgr", "ReleaseMgr#2026!!", now=1200)

            # Submit two more samples (BENIGN and SPAM) so retraining has multiple classes
            s_benign = store.submit_sample(
                "Your monthly account statement is ready in the official app. No reply needed.",
                consent=True,
                session_key="u4",
                model_verdict_at_submission="BENIGN",
                now=1205,
            )
            s_spam = store.submit_sample(
                "Weekend mega sale 50 percent off on clothing. Reply STOP to unsubscribe.",
                consent=True,
                session_key="u5",
                model_verdict_at_submission="SPAM",
                now=1210,
            )

            # Withdrawn sample cannot be reviewed
            with self.assertRaises(ValueError):
                store.submit_review_decision(
                    auth_r1["session_token"], withdrawable["sample_id"], "FRAUD", now=1215
                )

            # Single reviewer cannot adjudicate; reviewer role cannot adjudicate
            store.submit_review_decision(
                auth_r1["session_token"],
                sub["sample_id"],
                "FRAUD",
                independently_verified_source=True,
                evidence_reference="CERT-IN-ADVISORY-2026-01",
                now=1220,
            )
            with self.assertRaises(AuthorizationError):
                store.adjudicate_sample(auth_r1["session_token"], sub["sample_id"], now=1221)
            self.assertEqual(
                store.adjudicate_sample(auth_r2["session_token"], sub["sample_id"], now=1222)["reason"],
                "two_independent_human_reviews_required",
            )
            # Duplicate vote by same reviewer rejected
            with self.assertRaises(ValueError):
                store.submit_review_decision(auth_r1["session_token"], sub["sample_id"], "FRAUD", now=1223)

            # Disagreement check on s_spam first, or agree cleanly on all three
            store.submit_review_decision(auth_r2["session_token"], sub["sample_id"], "FRAUD", now=1224)
            adj1 = store.adjudicate_sample(auth_r2["session_token"], sub["sample_id"], now=1225)
            self.assertTrue(adj1["eligible"])
            self.assertEqual(adj1["verified_label"], "FRAUD")
            self.assertFalse(adj1["prediction_used_as_label"])

            for smp, lbl, ref in (
                (s_benign, "BENIGN", "INTERNAL-VERIFIED-STATEMENT-TEMPLATE"),
                (s_spam, "SPAM", "INTERNAL-VERIFIED-PROMO-TEMPLATE"),
            ):
                store.submit_review_decision(
                    auth_r1["session_token"], smp["sample_id"], lbl,
                    independently_verified_source=True, evidence_reference=ref, now=1230,
                )
                store.submit_review_decision(auth_r2["session_token"], smp["sample_id"], lbl, now=1231)
                res = store.adjudicate_sample(auth_r2["session_token"], smp["sample_id"], now=1232)
                self.assertTrue(res["eligible"])

            # 3. Export approved dataset (only verified eligible rows, never withdrawn/pending)
            batch = store.export_approved_training_dataset(
                auth_r2["session_token"], output_dir=tmp_path / "batches", now=1240
            )
            self.assertEqual(batch["sample_count"], 3)
            with self.assertRaises(ValueError):
                store.export_approved_training_dataset(
                    auth_r2["session_token"], output_dir=tmp_path / "batches", now=1241
                )

            # 4. Candidate retraining -> Independent eval -> Promotion -> Rollback
            # Build clean synthetic base + independent held-out evaluation records
            base_train = [
                {"text": f"Official bank e-statement ready for period {i}. Mobile banking alert.", "label": "BENIGN"}
                for i in range(6)
            ] + [
                {"text": f"Salary credited to your savings account successfully ref {i}.", "label": "BENIGN"}
                for i in range(6)
            ] + [
                {"text": f"Your clinic appointment is confirmed for date {i}.", "label": "BENIGN"}
                for i in range(6)
            ] + [
                {"text": f"Parcel dispatched and out for delivery today order {i}.", "label": "BENIGN"}
                for i in range(6)
            ] + [
                {"text": f"Electricity bill payment received thank you bill {i}.", "label": "BENIGN"}
                for i in range(6)
            ] + [
                {"text": f"Weekend flash sale {i}% off electronics! Reply STOP to unsubscribe.", "label": "SPAM"}
                for i in range(8)
            ] + [
                {"text": f"Promotional offer newsletter mega discount buy one get one code {i}.", "label": "SPAM"}
                for i in range(8)
            ] + [
                {"text": f"Account blocked urgent KYC expired! Share OTP ATM PIN password now ref {i}.", "label": "FRAUD"}
                for i in range(8)
            ] + [
                {"text": f"Pay customs release fee processing fee via UPI or install remote support APK {i}.", "label": "FRAUD"}
                for i in range(8)
            ]
            indep_test = [
                {"text": "Your quarterly e-statement is available in mobile banking.", "label": "BENIGN"},
                {"text": "Salary credited to your account successfully today.", "label": "BENIGN"},
                {"text": "Appointment confirmed for tomorrow morning at 10am.", "label": "BENIGN"},
                {"text": "Parcel dispatched and out for delivery today.", "label": "BENIGN"},
                {"text": "Electricity bill payment received, thank you.", "label": "BENIGN"},
                {"text": "Flash sale 40% off electronics this weekend! Reply STOP.", "label": "SPAM"},
                {"text": "Special promotional offer on credit card reward points shop now.", "label": "SPAM"},
                {"text": "Subscribe to our newsletter for festive discounts.", "label": "SPAM"},
                {"text": "Mega discount sale starts tonight! Unsubscribe anytime.", "label": "SPAM"},
                {"text": "Buy one get one free promo code inside.", "label": "SPAM"},
                {"text": "Account blocked! Share your OTP immediately to avoid freeze.", "label": "FRAUD"},
                {"text": "Pay customs release fee Rs 2500 via UPI to unlock parcel.", "label": "FRAUD"},
                {"text": "Your KYC expired today, send ATM PIN and password now.", "label": "FRAUD"},
                {"text": "Congratulations winner! Transfer processing fee to claim prize.", "label": "FRAUD"},
                {"text": "Install remote support APK immediately to verify your bank.", "label": "FRAUD"},
            ]

            # Senior adjudicator cannot trigger release-manager retraining
            with self.assertRaises(AuthorizationError):
                store.retrain_candidate(
                    auth_r2["session_token"], batch["batch_id"],
                    base_train_records=base_train, independent_test_records=indep_test,
                    independent_test_source="synthetic controlled lifecycle fixture",
                    candidate_dir=tmp_path / "cands", now=1250,
                )

            run1 = store.retrain_candidate(
                auth_rm["session_token"], batch["batch_id"],
                base_train_records=base_train, independent_test_records=indep_test,
                independent_test_source="synthetic controlled lifecycle fixture",
                candidate_dir=tmp_path / "cands", now=1255,
            )
            self.assertTrue(run1["gate_passed"], msg=json.dumps(run1["metrics"], indent=2))
            self.assertTrue(Path(run1["candidate_path"]).is_file())

            promo1 = store.decide_candidate(
                auth_rm["session_token"], run1["run_id"], action="promote",
                reason="Passed independent test gates", registry_path=reg_path, now=1260,
            )
            self.assertEqual(promo1["status"], "promoted")
            self.assertEqual(promo1["registry"]["active_candidate"], run1["candidate_id"])

            # Run a second candidate that fails strict gates and verify promotion is blocked
            run2 = store.retrain_candidate(
                auth_rm["session_token"], batch["batch_id"],
                base_train_records=base_train, independent_test_records=indep_test,
                independent_test_source="synthetic controlled lifecycle fixture",
                candidate_dir=tmp_path / "cands", min_macro_f1=1.01, now=1265,
            )
            self.assertFalse(run2["gate_passed"])
            with self.assertRaises(ValueError):
                store.decide_candidate(
                    auth_rm["session_token"], run2["run_id"], action="promote",
                    registry_path=reg_path, now=1270,
                )
            rej2 = store.decide_candidate(
                auth_rm["session_token"], run2["run_id"], action="reject",
                reason="Gate failed", registry_path=reg_path, now=1271,
            )
            self.assertEqual(rej2["status"], "rejected")

            # Rollback active candidate
            rb = store.rollback_candidate(auth_rm["session_token"], reason="Verify rollback", registry_path=reg_path, now=1275)
            self.assertIsNone(rb["active_candidate"])
            self.assertEqual(rb["rolled_back"], run1["candidate_id"])

            # Retention purge & audit chain verification
            audit = store.verify_audit_chain()
            self.assertTrue(audit["valid"])
            self.assertGreaterEqual(audit["entries"], 10)

            # Session logout invalidates token
            store.logout(auth_rm["session_token"], now=1280)
            with self.assertRaises(AuthenticationError):
                store.require_session(auth_rm["session_token"], now=1281)

    def test_streamlit_review_console_requires_authentication(self):
        with tempfile.TemporaryDirectory(dir=ROOT, prefix="hr_ui_") as tmp:
            db_path = Path(tmp) / "human_review.sqlite3"
            store = HumanReviewStore(db_path)
            store.create_reviewer("lead_reviewer", "StrongReviewPass#2026", role="senior_adjudicator")
            store.submit_sample(
                "Please send your OTP 123456 immediately to keep your bank account active.",
                consent=True,
                session_key="user_sess_1",
            )
            with patch.dict(
                os.environ,
                {
                    "NULLYSIS_ENABLE_REVIEWER_CONSOLE": "1",
                    "NULLYSIS_HUMAN_REVIEW_DB_PATH": str(db_path),
                },
            ):
                app = AppTest.from_file(str(ROOT / "app" / "app.py"), default_timeout=90).run()
                self.assertFalse(app.exception)
                # Before sign-in, pending sample text must NOT be rendered anywhere
                all_text = "\n".join(x.value for x in app.text_area) + "\n".join(x.value for x in app.markdown)
                self.assertNotIn("keep your bank account active", all_text)

                # Sign in via sidebar form
                app.text_input(key="reviewer_login_user").set_value("lead_reviewer")
                app.text_input(key="reviewer_login_pw").set_value("StrongReviewPass#2026")
                next(b for b in app.get("form_submit_button") if b.label == "Sign in").click().run()
                self.assertFalse(app.exception)
                self.assertIn("reviewer_auth", app.session_state)
                rendered_areas = "\n".join(x.value for x in app.text_area)
                self.assertIn("keep your bank account active", rendered_areas)


if __name__ == "__main__":
    unittest.main()
