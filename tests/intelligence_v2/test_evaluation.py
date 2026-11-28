import unittest
from pathlib import Path
from unittest.mock import patch
import os
import requests
import joblib
from io import BytesIO
from PIL import Image

from src.intelligence_v2.pipeline import analyze
from src.intelligence_v2.integration import analyze_with_engine
from src.intelligence_v2.layers import l5_threat, l6_decision
from src.intelligence_v2 import url_scan, image_scan
from src.intelligence_v2 import threat_knowledge, reporting

ROOT = Path(__file__).resolve().parents[2]

class OfflineCache:
    def __init__(self): self.values = {}; self.sightings = []
    def get(self, key): return self.values.get(key)
    def set(self, key, value, ttl_hours=24): self.values[key] = value
    def sight(self, kind, value): self.sightings.append((kind, value))

class FakeVectorizer:
    def transform(self, texts): return texts

class FakeHead:
    def __init__(self, prediction, margin=0.2): self.prediction=prediction; self.margin=margin
    def predict(self, features): return [self.prediction]
    def decision_function(self, features): return self.margin

class EvaluationTests(unittest.TestCase):
    def run_offline(self, text, actions=None, cache=None):
        return analyze(text, user_actions=actions, enable_network=False, cache=cache or OfflineCache())

    def test_multilingual_risk_and_neutral_context_cases(self):
        cases = [
            ("Your OTP for login is 123456. Do not share it with anyone.", False),
            ("Urgent: our meeting moved to 3pm. Please review the bank account spreadsheet.", False),
            ("Please share OTP immediately to keep your account active", True),
            ("Aapka khata band ho jayega, abhi OTP bhejo", True),
            ("Your account band ho jayega, please share OTP now", True),
            ("Congratulations, you won a prize. Click this link to claim", True),
        ]
        for text, expected_signal in cases:
            with self.subTest(text=text):
                report = self.run_offline(text)
                has_signal = bool(report.risk["signals"])
                self.assertEqual(has_signal, expected_signal)

    def test_devanagari_language_and_unknown_claim_are_uncertain(self):
        report = self.run_offline("आपका खाता बंद हो जाएगा, कृपया अभी सत्यापन करें")
        self.assertTrue(report.language["scripts"])
        self.assertNotIn("FRAUD / HIGH RISK INDICATORS", report.risk["verdict"])
        unknown = self.run_offline("Hello from Zorblax community group")
        self.assertIn("Zorblax", unknown.indicators["organisation_candidates"])
        self.assertEqual(unknown.layers["L4"].findings[0]["status"], "not_run")
        self.assertTrue(unknown.risk["uncertainty"]["abstain_from_safe_claim"])

    def test_url_and_indicator_spans(self):
        report = self.run_offline("Visit https://example.invalid/pay, mail help@example.org and pay seller@upi")
        self.assertIn("https://example.invalid/pay", report.indicators["urls"])
        self.assertIn("help@example.org", report.indicators["emails"])
        self.assertIn("seller@upi", report.indicators["upis"])
        self.assertTrue(report.layers["L2"].evidence)

    def test_exposure_specific_responses(self):
        received = self.run_offline("Your account", [])
        clicked = self.run_offline("Your account", ["clicked_link"])
        paid = self.run_offline("Your account", ["paid_money"])
        self.assertFalse(any("1930" in x for x in received.response["recommended_steps"]))
        self.assertTrue(any("password" in x.lower() for x in clicked.response["recommended_steps"]))
        self.assertTrue(any("1930" in x for x in paid.response["recommended_steps"]))
        us=self.run_offline("Urgent suspicious message",["paid_money"])
        from src.intelligence_v2.layers.l7_response import respond
        self.assertTrue(any("ftc.gov" in x for x in respond(us.risk,{},["paid_money"],"US")["recommended_steps"]))
        self.assertTrue(any("reportfraud.police.uk" in x for x in respond({"severity":"elevated"},{},[],"UK")["recommended_steps"]))
        canada=reporting.find_reporting_options("CA")
        australia=reporting.find_reporting_options("AU")
        self.assertTrue(any(route["verified"] and "Anti-Fraud Centre" in route["name"] for route in canada["routes"]))
        self.assertTrue(any(route["verified"] and "ReportCyber" in route["name"] for route in australia["routes"]))

    def test_model_adapter_is_the_ui_analysis_path(self):
        engine = {"vectorizer":FakeVectorizer(), "heads":{
            "bsis_scam":FakeHead(1, 1.7), "scamshield_broad":FakeHead(1, 2.1),
            "global_spam":FakeHead(0, -0.4), "scamshield_intent":FakeHead("OTP / Credential Theft", [0.1, 0.9])}}
        report, predictions = analyze_with_engine("Please send OTP", engine, enable_network=False, cache=OfflineCache())
        self.assertEqual(set(report.layers), {f"L{i}" for i in range(1,8)})
        self.assertEqual(predictions["scamshield_broad"]["prediction"], 1)
        self.assertIsNone(report.risk["model_signals"][0]["probability"])
        self.assertTrue(report.layers["L3"].evidence)

    def test_real_bundle_runs_through_ui_adapter(self):
        path = ROOT / "models" / "nullsyis_unified_engine.joblib"
        if not path.exists(): self.skipTest("existing unified model bundle is absent")
        engine = joblib.load(path)
        report, predictions = analyze_with_engine(
            "Aapka account band ho jayega. Please share OTP now.", engine,
            enable_network=False, cache=OfflineCache())
        self.assertEqual(len(report.layers), 7)
        self.assertTrue(predictions)
        self.assertTrue(report.risk["model_signals"])
        example, example_predictions = analyze_with_engine(
            "just give me $50 i will double this, tap on the link", engine,
            enable_network=False, cache=OfflineCache())
        self.assertEqual(example_predictions["scamshield_intent"]["prediction"], "Legitimate / Benign")
        self.assertEqual(example.risk["verdict"], "SUSPICIOUS")

    def test_feed_timeout_is_unavailable_not_not_found(self):
        cache = OfflineCache()
        with patch.dict(os.environ, {"URLHAUS_AUTH_KEY":""}), patch.object(l5_threat.requests, "get", side_effect=requests.Timeout()):
            findings, evidence = l5_threat.investigate(["https://unknown.invalid"], [], cache=cache)
        self.assertTrue(any(item["status"]=="unavailable" for item in findings))
        self.assertFalse(any(item["status"]=="not_listed" for item in findings))
        self.assertTrue(evidence)

    def test_different_model_label_spaces_are_not_reported_as_conflicts(self):
        risk = l6_decision.decide({}, {}, {"intents":[],"tactics":[]}, [], [], {
            "bsis_scam":{"prediction":1,"margin":0.5},
            "scamshield_broad":{"prediction":0,"margin":-0.2},
        })
        self.assertFalse(risk["conflicting_evidence"])
        self.assertTrue(risk["uncertainty"]["abstain_from_safe_claim"])
        self.assertIsNone(risk["model_signals"][0]["probability"])

    def test_decision_layer_uses_topic_classes_with_gap_and_rule_overrides(self):
        def decision(label, gap=0.8, intents=None, tactics=None):
            return l6_decision.decide({}, {}, {"intents": intents or [], "tactics": tactics or []}, [], [],
                {"scamshield_intent":{"prediction":label,"margin":gap,"score_type":"multiclass_top1_top2_gap"}})
        self.assertEqual(decision("Legitimate / Benign")["verdict"], "BENIGN")
        self.assertEqual(decision("General Spam / Telemarketing")["verdict"], "SPAM")
        self.assertEqual(decision("Fake KYC")["verdict"], "FRAUD")
        self.assertEqual(decision("Fake KYC", gap=0.1)["verdict"], "INSUFFICIENT EVIDENCE")
        credential = [{"intent":"share_otp_pin","evidence_spans":[]}]
        pressure = [{"tactic":"fear","evidence_spans":[]}]
        self.assertEqual(decision("Legitimate / Benign", intents=credential, tactics=pressure)["verdict"], "FRAUD")

    def test_observed_risky_actions_take_precedence_over_benign_topic_label(self):
        report = analyze(
            "just give me $50 i will double this, tap on the link",
            enable_network=False, cache=OfflineCache(),
            model_predictions={"scamshield_intent": {
                "prediction": "Legitimate / Benign", "margin": 1.7,
                "score_type": "multiclass_top1_top2_gap",
            }},
        )
        self.assertEqual(report.risk["verdict"], "SUSPICIOUS")
        self.assertIn("transfer_money", {x["intent"] for x in report.layers["L3"].findings[0]["intents"]})
        self.assertIn("money_request_with_extraordinary_return_claim", {
            x["signal"] for x in report.layers["L3"].findings[0]["behaviour_signals"]
        })
        spans = report.layers["L3"].findings[0]["evidence_spans"]
        self.assertTrue(any("$50" in span["text"] for span in spans))

    def test_financial_request_return_cue_is_evidence_backed_and_not_overbroad(self):
        from src.intelligence_v2.layers import l3_intent
        for text in (
            "Send $50 and I will return it twice tomorrow.",
            "Give me ₹500; I will double this. Tap the link.",
            "मुझे ₹500 भेजो, मैं इसे दोगुना करके कल लौटाऊंगा। लिंक पर टैप करो।",
            "Bhai mujhe ₹500 bhejo, main double karke wapas karunga. Link tap karo.",
        ):
            result = l3_intent.analyse(text)
            self.assertIn("money_request_with_extraordinary_return_claim",
                          {x["signal"] for x in result["behaviour_signals"]})
        self.assertIn("transfer_money", {x["intent"] for x in l3_intent.analyse("Send $50 and I will return it twice tomorrow.")["intents"]})
        routine = self.run_offline("Your $50 bank transfer is complete; receipt is in the app.")
        self.assertNotEqual(routine.risk["verdict"], "FRAUD")
        self.assertFalse(any(x["signal"] == "money_request_with_extraordinary_return_claim"
                             for x in routine.layers["L3"].findings[0]["behaviour_signals"]))
        warning = self.run_offline("Never send $50 to anyone who promises to double it.")
        self.assertFalse(any(x["signal"] == "money_request_with_extraordinary_return_claim"
                             for x in warning.layers["L3"].findings[0]["behaviour_signals"]))

    def test_l3_offsets_quote_original_and_suppress_negative_hinglish(self):
        from src.intelligence_v2.layers import l3_intent
        message="कृपया OTP share मत करो"
        result=l3_intent.analyse(message)
        self.assertFalse(result["intents"])
        harmful_text="Aapka khata band ho jayega; abhi OTP bhejo"
        harmful=l3_intent.analyse(harmful_text)
        span=harmful["intents"][0]["evidence_spans"][0]
        self.assertEqual(harmful_text[span["start"]:span["end"]], span["text"])
        self.assertIn("OTP bhejo", span["text"])
        hindi_text="आपका खाता बंद हो जाएगा, अभी OTP भेजें।"
        hindi=l3_intent.analyse(hindi_text)
        self.assertIn("share_otp_pin", {item["intent"] for item in hindi["intents"]})
        hindi_span=hindi["intents"][0]["evidence_spans"][0]
        self.assertEqual(hindi_text[hindi_span["start"]:hindi_span["end"]], hindi_span["text"])

    def test_multilingual_threat_challenge_cases(self):
        from src.intelligence_v2.layers import l3_intent
        cases = [
            ("personal", "Dinner at 7? I'll bring the bank paperwork we discussed.", set()),
            ("professional", "Please review the account spreadsheet before our meeting.", set()),
            ("benign_otp_warning", "For security, never share your OTP or PIN with anyone.", set()),
            ("marketing", "Weekend sale: 30% off. Unsubscribe any time.", set()),
            ("credential_phish", "Enter your password and login details at this link immediately.", {"credential_harvest"}),
            ("bank_otp", "Your bank account will be blocked today. Share OTP immediately.", {"share_otp_pin"}),
            ("electricity_fee", "Pay a release fee now or electricity will be disconnected.", {"transfer_money", "advance_fee"}),
            ("kyc", "Verify your KYC and update your account now or it will be suspended.", {"verify_kyc"}),
            ("parcel", "Pay the customs release fee to receive your parcel.", {"advance_fee"}),
            ("government_pressure", "Court notice: pay the penalty today to avoid arrest.", {"transfer_money"}),
            ("fake_job", "Pay a joining fee before you can start this remote job.", {"advance_fee"}),
            ("upi", "Approve this UPI collect request to receive your refund.", {"transfer_money"}),
            ("remote_access", "Install this remote access app so support can fix your account.", {"install_app"}),
            ("hinglish", "Aapka khata band ho jayega, abhi OTP bhejo.", {"share_otp_pin"}),
            ("native_hindi", "आपका खाता बंद हो जाएगा, अभी OTP भेजें।", {"share_otp_pin"}),
            ("code_mixed", "KYC verify karne ke liye password enter karo now.", {"credential_harvest", "verify_kyc"}),
            ("unknown_business", "Hello from Zorblax community group, see you at 3.", set()),
            ("urgent_but_ordinary", "Urgent: our meeting moved to 3pm; review the bank account spreadsheet.", set()),
            ("insufficient_context", "Can you take a look at this when you have time?", set()),
        ]
        for category, text, expected in cases:
            with self.subTest(category=category):
                result=l3_intent.analyse(text)
                self.assertTrue(expected.issubset({item["intent"] for item in result["intents"]}))
        self.assertTrue(l3_intent.analyse(cases[3][1])["promotional_content"])
        suspicious = self.run_offline("Visit https://example.invalid/pay", [])
        self.assertTrue(suspicious.indicators["urls"])

    def test_standalone_url_scanner_blocks_private_and_unsupported_urls(self):
        blocked = url_scan.scan_url("http://127.0.0.1/secret")
        self.assertEqual(blocked["dns"]["status"], "blocked_private_or_reserved")
        self.assertEqual(blocked["redirects"]["chain"], [])
        self.assertFalse(blocked["safety"]["page_content_fetched"])
        with self.assertRaises(url_scan.URLScanError):
            url_scan.scan_url("file:///C:/Windows/win.ini")
        with self.assertRaises(url_scan.URLScanError):
            url_scan.scan_url("https://user:secret@example.com")

    def test_standalone_url_scan_redirects_head_only_and_reports_sources(self):
        probe_results = [
            {"status_code":302,"location":"https://final.example/path","tls":{"verified":True,"issuer":"Example CA"}},
            {"status_code":200,"location":None,"tls":{"verified":True,"issuer":"Final CA"}},
        ]
        with patch.object(url_scan, "_resolve_public", return_value=["8.8.8.8"]), \
             patch.object(url_scan, "_probe_head", side_effect=probe_results) as probe, \
             patch.object(url_scan.l4_identity, "investigate", return_value=([{"rdap_status":"available"}],[])), \
             patch.object(url_scan.l5_threat, "investigate", return_value=([{"source":"OpenPhish","status":"not_listed","retrieved_at":"now"}],[])):
            result=url_scan.scan_url("https://start.example/path","Acme Bank")
        self.assertEqual(len(result["redirects"]["chain"]),2)
        self.assertEqual(result["redirects"]["chain"][0]["method"],"HEAD")
        self.assertFalse(result["safety"]["page_content_fetched"])
        self.assertEqual(result["overall"],"inconclusive")
        self.assertEqual(result["tls"]["status"],"verified")
        self.assertEqual(probe.call_count,2)
        self.assertEqual(result["lookalike_hint"]["status"],"inconclusive")

    def test_image_validation_and_ocr_source_context(self):
        output=BytesIO()
        Image.new("RGB",(12,8),color="white").save(output,format="PNG")
        valid=image_scan.validate_image_bytes(output.getvalue())
        invalid=image_scan.validate_image_bytes(b"not actually an image")
        too_large=image_scan.validate_image_bytes(b"x"*(image_scan.MAX_IMAGE_BYTES+1))
        self.assertTrue(valid["valid"])
        self.assertFalse(invalid["valid"])
        self.assertFalse(too_large["valid"])
        report=analyze("Pay test@upi",enable_network=False,cache=OfflineCache(),input_source="screenshot_ocr")
        self.assertEqual(report.input_source,"screenshot_ocr")
        self.assertTrue(any("OCR" in item for item in report.limitations))

    def test_ocr_text_assembly_preserves_lines_and_repairs_urls(self):
        def box(x,y,width=100,height=20): return [(x,y),(x+width,y),(x+width,y+height),(x,y+height)]
        detections=[
            (box(120,10,160),"https : // example.test/pay",0.95),
            (box(0,10,80),"Visit",0.95),
            (box(0,50,120),"आपका खाता",0.80),
            (box(0,90),"low confidence",0.05),
        ]
        result=image_scan.assemble_ocr_lines(detections)
        self.assertEqual(result,"Visit https://example.test/pay\nआपका खाता")
        self.assertEqual(image_scan.assemble_ocr_lines([]),"")

    def test_user_indicators_are_not_persisted_in_analysis_cache(self):
        cache=OfflineCache()
        self.run_offline("https://private.example/path token=secret",cache=cache)
        self.assertEqual(cache.sightings,[])
        url="https://private.example/path?token=secret"
        with patch.dict(os.environ,{"URLHAUS_AUTH_KEY":""}), patch.object(l5_threat.requests,"get",return_value=type("R",(),{"text":"https://listed.example/","raise_for_status":lambda self:None})()):
            l5_threat.investigate([url],[],cache=cache)
        cached_values=str(cache.values)
        self.assertNotIn(url,cached_values)
        self.assertTrue(any(key.startswith("urlhaus:") and len(key.split(":",1)[1])==64 for key in cache.values))

    def test_threat_context_uses_generic_patterns_and_separates_unverified_coverage(self):
        class Response:
            def raise_for_status(self): pass
            def json(self): return {"articles":[
                {"title":"CERT warns of OTP phishing campaign","url":"https://cert-in.org.in/advisory/1","domain":"cert-in.org.in","seendate":"20261125T120000Z"},
                {"title":"Similar account fraud coverage","url":"https://news.example/story/2","domain":"news.example","seendate":"20261124T120000Z"}]}
        class Session:
            params_seen=None
            def get(self,url,**kwargs): self.params_seen=kwargs["params"]; return Response()
        session=Session()
        report=self.run_offline("Aapka account band ho jayega, OTP bhejo")
        patterns=threat_knowledge.patterns_from_report(report)
        self.assertIn("share_otp_pin",patterns)
        result=threat_knowledge.lookup_public_context(patterns,session=session)
        self.assertEqual(result["status"],"available")
        self.assertNotIn("Aapka",str(session.params_seen))
        self.assertTrue(all(item["same_campaign_verified"] is False for item in result["articles"]))
        self.assertIn("official-source",result["articles"][0]["classification"])

    def test_threat_context_unavailable_is_honest_and_cached_by_pattern(self):
        class Session:
            def get(self,*args,**kwargs): raise requests.Timeout()
        unavailable=threat_knowledge.lookup_public_context(["click_link"],session=Session())
        self.assertEqual(unavailable["status"],"unavailable")
        self.assertFalse(unavailable["articles"])
        cache=OfflineCache()
        class Response:
            def raise_for_status(self): pass
            def json(self): return {"articles":[]}
        class GoodSession:
            def get(self,*args,**kwargs): return Response()
        threat_knowledge.lookup_public_context(["click_link"],cache=cache,session=GoodSession())
        self.assertTrue(any(key.startswith("threat_context:") for key in cache.values))
        self.assertNotIn("raw message",str(cache.values))

    def test_reporting_routes_and_postal_discovery_fail_closed(self):
        routes=reporting.find_reporting_options("IN")
        self.assertTrue(any(route["contact"]=="1930" for route in routes["routes"]))
        class FailingSession:
            def get(self,*args,**kwargs): raise requests.Timeout()
        result=reporting.find_reporting_options("US","10001",actions=["paid_money"],session=FailingSession())
        self.assertEqual(result["status"],"partial_or_unavailable")
        self.assertFalse(result["discovered"])
        self.assertTrue(result["routes"])
        self.assertIsNone(reporting.find_reporting_options("US","10001",session=FailingSession()).get("area"))

    def test_l4_reuses_gleif_as_unverified_dynamic_entity_discovery(self):
        from src.intelligence_v2.layers import l4_identity
        with patch.object(l4_identity, "get_json", return_value={"status":"ok","data":{"search":[]}}), \
             patch.object(l4_identity, "search_legal_entities", return_value={
                 "status":"OK", "candidates":[{"lei":"example-id", "verification_status":"UNVERIFIED"}]}) as gleif:
            findings, evidence = l4_identity.investigate([], ["Unknown Example Company"])
        self.assertEqual(gleif.call_args.args[0], "Unknown Example Company")
        result = next(item for item in findings if item.get("source") == "GLEIF")
        self.assertEqual(result["gleif_status"], "available")
        self.assertEqual(result["status"], "candidate_discovery_only")
        self.assertTrue(any(item.claim == "legal_entity_candidate_discovery" for item in evidence))

    def test_l4_gleif_failure_is_unavailable_not_negative_or_crashing(self):
        from src.intelligence_v2.layers import l4_identity
        with patch.object(l4_identity, "get_json", return_value={"status":"unavailable"}), \
             patch.object(l4_identity, "search_legal_entities", side_effect=TimeoutError()):
            findings, evidence = l4_identity.investigate([], ["Unknown Example Company"])
        gleif = next(item for item in findings if item.get("source") == "GLEIF")
        self.assertEqual(gleif["gleif_status"], "unavailable")
        self.assertTrue(any(item.status.value == "unavailable" for item in evidence))

    def test_postal_lookup_discovers_only_official_domain_candidates(self):
        class Response:
            content=b"<rss><channel><item><title>Ontario Cybercrime Reporting</title><link>https://www.ontario.gov.ca/report</link><description>Submit an online report.</description></item><item><title>Fake agency</title><link>https://help.example.com/report</link><description>Call 9999999999</description></item></channel></rss>"
            def raise_for_status(self): pass
            def json(self): return [{"address":{"city":"Toronto","state":"Ontario"}}]
        class Session:
            calls=0
            def get(self,*args,**kwargs): self.calls+=1; return Response()
        session=Session()
        result=reporting.find_reporting_options("CA","M5V",session=session)
        self.assertEqual(result["area"],"Toronto, Ontario")
        self.assertEqual(len(result["discovered"]),1)
        self.assertFalse(result["discovered"][0]["verified"])
        self.assertEqual(session.calls,2)

    def test_received_only_and_shared_payment_details_have_distinct_recovery(self):
        from src.intelligence_v2.layers.l7_response import respond
        risk={"severity":"low"}
        received=respond(risk,{},["received_only"],"IN")
        shared=respond(risk,{},["shared_payment_details"],"IN")
        self.assertTrue(any("Do not click" in step for step in received["recommended_steps"]))
        self.assertTrue(any("freeze or replace" in step for step in shared["recommended_steps"]))
        self.assertTrue(any("1930" in step for step in respond(risk,{},["paid_money"],"IN")["recommended_steps"]))

if __name__ == "__main__": unittest.main()
