from urllib.parse import urlparse
from .schemas import LayerResult, Entity
from .evidence import add_evidence, add_finding
from .entities import extract_indicators
from .cache import IntelligenceCache
from .sources.wikidata import search_entities, get_entity_details
from .sources.gleif import search_legal_entities
from .sources.rdap import lookup_domain
from .sources.phishtank import check_url as phishtank_check
from .sources.urlhaus import check_url as urlhaus_check

def run_l2(case, claimed_brand=None, cache=None, enable_threat_feeds=True):
    """Run L2. Brand is supplied by an upstream extractor; never guessed here."""
    cache = cache or IntelligenceCache()
    text = case.normalized_text or case.original_text or ""
    result = LayerResult(layer_id="L2_ENTITY_BRAND_INTELLIGENCE", status="running")
    indicators = extract_indicators(text)
    result.metadata["extracted_indicators"] = indicators
    source_results = {}
    result.metadata["source_results"] = source_results

    for kind, items in indicators.items():
        for item in items:
            value = item["value"]
            ev = add_evidence(case, f"Extracted {kind} from submitted text.",
                f"ENTITY_{kind.upper()}", value, "submitted_message", "EXTRACTED",
                item.get("start"), item.get("end"))
            entity = Entity(entity_type=kind.upper(), value=value,
                normalized_value=(item.get("hostname") or value).lower(),
                verification_status="UNVERIFIED", evidence_ids=[ev.evidence_id])
            result.entities.append(entity)
            case.entities.append(entity)

    if claimed_brand and claimed_brand.strip():
        brand = claimed_brand.strip()
        wk = f"wikidata:{brand.casefold()}"
        wikidata = cache.get(wk) or search_entities(brand)
        if wikidata.get("status") == "OK":
            cache.set(wk, "WIKIDATA", wikidata, 7 * 86400)
        source_results["wikidata"] = wikidata
        candidates = wikidata.get("candidates", [])
        if candidates:
            source_results["wikidata_details"] = get_entity_details(
                [x["entity_id"] for x in candidates[:5] if x.get("entity_id")])
            ev = add_evidence(case, "Wikidata returned candidate records; entity identity is not authenticated.",
                "BRAND_DISCOVERY", brand, "WIKIDATA", "UNVERIFIED",
                reference="https://www.wikidata.org/")
            add_finding(case, "ENTITY_DISCOVERY", "BRAND_CANDIDATES_FOUND",
                f"{len(candidates)} candidate record(s) found. Disambiguation is required.",
                [ev.evidence_id], status="UNVERIFIED")
        gk = f"gleif:{brand.casefold()}"
        gleif = cache.get(gk) or search_legal_entities(brand)
        if gleif.get("status") == "OK":
            cache.set(gk, "GLEIF", gleif, 7 * 86400)
        source_results["gleif"] = gleif

    for item in indicators["urls"]:
        domain = item.get("hostname")
        if domain:
            key = f"rdap:{domain.casefold()}"
            rdap = cache.get(key) or lookup_domain(domain)
            if rdap.get("status") == "OK":
                cache.set(key, "RDAP", rdap, 86400)
            source_results.setdefault("rdap", {})[domain] = rdap
        if enable_threat_feeds:
            source_results.setdefault("phishtank", {})[item["value"]] = phishtank_check(item["value"])
            source_results.setdefault("urlhaus", {})[item["value"]] = urlhaus_check(item["value"])

    for item in indicators["domains"]:
        domain = item["value"]
        key = f"rdap:{domain.casefold()}"
        rdap = cache.get(key) or lookup_domain(domain)
        if rdap.get("status") == "OK":
            cache.set(key, "RDAP", rdap, 86400)
        source_results.setdefault("rdap", {})[domain] = rdap

    result.metadata["source_status_summary"] = {
        name: ("AVAILABLE" if (
            value.get("status") == "OK" if isinstance(value, dict) and "status" in value
            else any(isinstance(v, dict) and v.get("status") == "OK" for v in value.values())
        ) else "PARTIAL_OR_UNAVAILABLE")
        for name, value in source_results.items()
    }
    result.status = "completed"
    case.layer_results.append(result)
    return result
