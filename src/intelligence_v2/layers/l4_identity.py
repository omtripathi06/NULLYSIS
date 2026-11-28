from urllib.parse import urlparse
from ..core.http import get_json
from ..core.schemas import Evidence, Status
from src.intelligence.sources.gleif import search_legal_entities

def host(value):
    try: return (urlparse(value if "://" in value else "https://"+value).hostname or "").lower().strip(".")
    except Exception: return ""
def registered_domain(hostname):
    # Conservative approximation; use publicsuffix-aware tldextract when installed.
    try:
        import tldextract
        x=tldextract.extract(hostname)
        return ".".join(p for p in (x.domain,x.suffix) if p)
    except Exception:
        parts=hostname.split(".")
        return ".".join(parts[-2:]) if len(parts)>=2 else hostname
def investigate(domains, org_candidates, timeout=4):
    findings=[]; evidence=[]
    for d in domains[:5]:
        r=get_json("https://rdap.org/domain/"+d, timeout=timeout)
        if r["status"]=="ok":
            data=r["data"]
            events=data.get("events",[])
            created=next((e.get("eventDate") for e in events if e.get("eventAction")=="registration"),None)
            findings.append({"domain":d,"rdap_status":"available","registration_date":created,"registrar":data.get("entities",[{}])[0].get("vcardArray") if data.get("entities") else None})
            evidence.append(Evidence(layer="L4",claim="domain_registration_data",value={"domain":d,"registration_date":created},source="https://rdap.org/domain/"+d,method="RDAP",status=Status.OK))
        else:
            findings.append({"domain":d,"rdap_status":"unavailable","error":r.get("error")})
            evidence.append(Evidence(layer="L4",claim="rdap_lookup",value=d,source="https://rdap.org",method="RDAP",status=Status.UNAVAILABLE))
    # Candidate domains are not asserted as official; Wikidata claims must be inspected separately.
    for org in org_candidates[:3]:
        r=get_json("https://www.wikidata.org/w/api.php",params={"action":"wbsearchentities","search":org,"language":"en","format":"json","limit":3},timeout=timeout)
        if r["status"]=="ok":
            hits=r["data"].get("search",[])
            findings.append({"entity_candidate":org,"wikidata_candidates":[{"id":h.get("id"),"label":h.get("label"),"description":h.get("description")} for h in hits],"status":"candidate_discovery_only"})
            evidence.append(Evidence(layer="L4",claim="entity_candidate_discovery",value={"query":org,"candidate_count":len(hits)},source="https://www.wikidata.org/w/api.php",method="Wikidata search",status=Status.OK))
        else:
            findings.append({"entity_candidate":org,"status":"unavailable"})
        # Reuse the existing GLEIF connector as a second legal-entity
        # discovery source. Candidates never authenticate a sender, brand,
        # or claimed affiliation.
        try:
            legal=search_legal_entities(org, limit=3, timeout=timeout)
        except Exception as exc:
            legal={"status":"SOURCE_UNAVAILABLE","candidates":[],"error":type(exc).__name__}
        legal_status="available" if legal.get("status")=="OK" else "unavailable" if legal.get("status")=="SOURCE_UNAVAILABLE" else "not_found"
        findings.append({"entity_candidate":org,"source":"GLEIF","gleif_candidates":legal.get("candidates",[]),
                         "gleif_status":legal_status,"status":"candidate_discovery_only"})
        evidence.append(Evidence(layer="L4",claim="legal_entity_candidate_discovery",
                                 value={"query":org,"status":legal_status,
                                        "candidate_count":len(legal.get("candidates",[]))},
                                 source="https://api.gleif.org/api/v1/lei-records",
                                 method="GLEIF Legal Entity search",
                                 status=Status.UNAVAILABLE if legal_status=="unavailable" else Status.OK))
    return findings,evidence
