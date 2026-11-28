from .http_utils import get_json

API = "https://www.wikidata.org/w/api.php"

def search_entities(name, language="en", limit=8):
    if not name or not name.strip():
        return {"status": "SKIPPED", "source": "WIKIDATA", "candidates": []}
    try:
        data, code = get_json(API, params={
            "action": "wbsearchentities", "search": name.strip(),
            "language": language, "format": "json", "limit": max(1, min(limit, 20))
        })
        candidates = []
        for item in data.get("search", []):
            candidates.append({
                "entity_id": item.get("id"), "label": item.get("label"),
                "description": item.get("description"),
                "match_type": (item.get("match") or {}).get("type"),
                "matched_text": (item.get("match") or {}).get("text"),
                "url": item.get("url"), "source": "WIKIDATA",
                "verification_status": "UNVERIFIED"
            })
        return {"status": "OK", "http_status": code, "source": "WIKIDATA",
                "query": name, "candidates": candidates}
    except Exception as exc:
        return {"status": "SOURCE_UNAVAILABLE", "source": "WIKIDATA",
                "query": name, "candidates": [], "error": str(exc)}

def get_entity_details(entity_ids):
    ids = [x for x in entity_ids if isinstance(x, str) and x.startswith("Q")]
    if not ids:
        return {"status": "SKIPPED", "source": "WIKIDATA", "entities": {}}
    try:
        data, code = get_json(API, params={
            "action": "wbgetentities", "ids": "|".join(ids[:20]),
            "props": "labels|descriptions|aliases|claims",
            "languages": "en", "format": "json"
        })
        output = {}
        for qid, entity in data.get("entities", {}).items():
            websites = []
            for claim in entity.get("claims", {}).get("P856", []):
                value = (claim.get("mainsnak", {}).get("datavalue") or {}).get("value")
                if isinstance(value, str):
                    websites.append(value)
            output[qid] = {
                "label": (entity.get("labels", {}).get("en") or {}).get("value"),
                "description": (entity.get("descriptions", {}).get("en") or {}).get("value"),
                "aliases": [x.get("value") for x in entity.get("aliases", {}).get("en", [])],
                "official_website_candidates": websites,
                "source": "WIKIDATA", "verification_status": "UNVERIFIED"
            }
        return {"status": "OK", "http_status": code, "source": "WIKIDATA", "entities": output}
    except Exception as exc:
        return {"status": "SOURCE_UNAVAILABLE", "source": "WIKIDATA",
                "entities": {}, "error": str(exc)}
