import uuid
from .core.schemas import AnalysisReport, LayerResult, Evidence, Status
from .core.cache import Cache
from .layers import l1_language,l2_entities,l3_intent,l4_identity,l5_threat,l6_decision,l7_response

def analyze(text, user_actions=None, country="IN", enable_network=True, cache=None, model_predictions=None, input_source="pasted_text"):
    cache = cache or Cache()
    model_predictions = model_predictions or {}
    report=AnalysisReport(analysis_id=str(uuid.uuid4()))
    report.input_source=input_source
    if input_source == "screenshot_ocr":
        report.limitations.append("Text was extracted by OCR; characters, punctuation, links and numbers may be misread. Compare indicators with the original screenshot.")
    l1=l1_language.analyse(text); report.language=l1
    l1ev=[Evidence(layer="L1",claim="language_or_script_signal",value={"language":l1.get("language"),"status":l1.get("language_status"),"scripts":l1.get("scripts")},source="submitted_message",method="Unicode/script and optional language identification",status=Status.OK if l1.get("language") else Status.ABSTAINED)]
    report.layers["L1"]=LayerResult(layer="L1",summary="Language, script, normalization and obfuscation signals",findings=[l1],evidence=l1ev)
    # L2 evidence spans also point into the exact submitted text. Unicode
    # normalization and invisible-character removal are kept in L1 signals.
    l2=l2_entities.analyse(text); report.indicators=l2
    l2ev=[Evidence(layer="L2",claim="indicator_extracted",value=x,source="submitted_message",method="pattern extraction",status=Status.OK) for x in l2.get("evidence_spans",[])]
    report.layers["L2"]=LayerResult(layer="L2",summary="Extracted indicators and unverified organisation claims",findings=[l2],evidence=l2ev)
    # L3 owns offset-preserving normalization and must receive the exact
    # submitted text so evidence spans quote the user's original characters.
    l3=l3_intent.analyse(text,model_predictions=model_predictions)
    l3ev=[Evidence(layer="L3",claim="behaviour_signal",value=x,source="submitted_message",method=l3["method"],status=Status.OK,details={"epistemic_status":"inferred"}) for x in l3.get("evidence_spans",[])]
    if l3.get("model_signal"):
        l3ev.append(Evidence(layer="L3",claim="source_specific_model_prediction",value=l3["model_signal"],source="existing_unified_model",method="LinearSVC decision margin",status=Status.OK,details={"epistemic_status":"model_prediction","probability":None}))
    report.layers["L3"]=LayerResult(layer="L3",summary="Behavioural intent rules and source-specific model signal",findings=[l3],evidence=l3ev)
    l4f=[]; l4e=[]
    if enable_network:
        try: l4f,l4e=l4_identity.investigate(l2["domains"],l2["organisation_candidates"])
        except Exception as exc:
            l4f=[{"status":"unavailable","source":"identity_lookup","error":type(exc).__name__}]
            l4e=[Evidence(layer="L4",claim="identity_lookup",value=None,source="external registry lookup",method="network lookup",status=Status.UNAVAILABLE)]
    else: l4f=[{"status":"not_run","reason":"network disabled"}]
    # Record only co-occurrence links from the submitted message. They are
    # observable context, never proof that a contact or domain belongs to the
    # named organisation.
    related_indicators = [("domain", v) for v in l2.get("domains", [])] + [("email", v) for v in l2.get("emails", [])] + [("phone", v) for v in l2.get("phone_candidates", [])] + [("payment_id", v) for v in l2.get("upis", [])]
    for org in l2.get("organisation_spans", []):
        for kind, value in related_indicators:
            relation={"relationship":"co_mentioned_with","organisation_claim":org["value"],"indicator_type":kind,"indicator":value,"verification":"unverified","source":"submitted_message"}
            l4f.append(relation)
            l4e.append(Evidence(layer="L4",claim="unverified_cooccurrence_relationship",value=relation,source="submitted_message",method="same-message co-occurrence",status=Status.OK,details={"epistemic_status":"observed_cooccurrence","not_verified_as_official":True}))
    report.layers["L4"]=LayerResult(layer="L4",summary="External identity discovery; candidate matches are not verification",findings=l4f,evidence=l4e,status=Status.PARTIAL if any(x.get("status") in {"unavailable","not_run"} for x in l4f) else Status.OK)
    l5f=[]; l5e=[]
    if enable_network and l2.get("urls"):
        try: l5f,l5e=l5_threat.investigate(l2["urls"],l2["domains"],cache=cache)
        except Exception as exc:
            l5f=[{"source":"threat_feeds","status":"unavailable","error":type(exc).__name__}]
            l5e=[Evidence(layer="L5",claim="threat_feed_lookup",value=None,source="external feeds",method="network lookup",status=Status.UNAVAILABLE)]
    elif not enable_network: l5f=[{"status":"not_run","reason":"network disabled"}]
    else: l5f=[{"status":"not_applicable","reason":"no URL indicators"}]
    report.layers["L5"]=LayerResult(layer="L5",summary="Exact threat-feed checks; not-listed is not safe",findings=l5f,evidence=l5e,status=Status.PARTIAL if any(x.get("status") in {"unavailable","not_run"} for x in l5f) else Status.OK)
    risk=l6_decision.decide(l1,l2,l3,l4f,l5f,model_predictions=model_predictions); report.risk=risk
    report.layers["L6"]=LayerResult(layer="L6",summary="Explainable policy triage with explicit uncertainty",findings=[risk])
    response=l7_response.respond(risk,l3,user_actions,country); report.response=response
    report.layers["L7"]=LayerResult(layer="L7",summary="Exposure-aware safety guidance",findings=[response])
    report.evidence=[e for layer in report.layers.values() for e in layer.evidence]
    return report
