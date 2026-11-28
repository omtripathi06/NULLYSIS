from .http_utils import get_json

API = "https://api.gleif.org/api/v1/lei-records"

def search_legal_entities(name, limit=10, timeout=4):
    if not name or not name.strip():
        return {"status": "SKIPPED", "source": "GLEIF", "candidates": []}
    try:
        data, code = get_json(API, params={
            "filter[entity.legalName]": name.strip(),
            "page[size]": max(1, min(limit, 20))
        }, timeout=timeout)
        candidates = []
        for item in data.get("data", []):
            entity = (item.get("attributes") or {}).get("entity") or {}
            legal_name = entity.get("legalName") or {}
            address = entity.get("legalAddress") or {}
            candidates.append({
                "lei": item.get("id"), "legal_name": legal_name.get("name"),
                "legal_name_language": legal_name.get("lang"),
                "entity_status": entity.get("status"),
                "jurisdiction": entity.get("jurisdiction"),
                "legal_form": (entity.get("legalForm") or {}).get("id"),
                "country": address.get("country"),
                "source": "GLEIF", "verification_status": "UNVERIFIED"
            })
        return {"status": "OK", "http_status": code, "source": "GLEIF",
                "query": name, "candidates": candidates}
    except Exception as exc:
        return {"status": "SOURCE_UNAVAILABLE", "source": "GLEIF",
                "query": name, "candidates": [], "error": str(exc)}
