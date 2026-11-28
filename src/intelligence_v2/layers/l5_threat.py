import os
import hashlib
from datetime import datetime, timezone
import requests
from ..core.schemas import Evidence, Status

def _now():
    return datetime.now(timezone.utc).isoformat()

def investigate(urls, domains, timeout=4, cache=None):
    findings, evidence = [], []
    urls = list(dict.fromkeys(urls or []))[:5]
    retrieved = _now()
    key = os.environ.get("URLHAUS_AUTH_KEY")
    for url in urls:
        cache_key = "urlhaus:" + hashlib.sha256(url.encode("utf-8")).hexdigest()
        cached = cache.get(cache_key) if cache else None
        if cached is not None:
            record = {**cached, "indicator":url, "source":"URLhaus", "cache":"hit"}
            findings.append(record)
            evidence.append(Evidence(layer="L5",claim="urlhaus_reputation",value={"url":url,"status":record["status"]},source="https://urlhaus-api.abuse.ch/v1/url/",method="URLhaus API cached result",status=Status.OK if record["status"]=="listed" else Status.NOT_FOUND if record["status"]=="not_listed" else Status.UNAVAILABLE,retrieved_at=record.get("retrieved_at",retrieved)))
            continue
        if not key:
            record={"indicator":url,"source":"URLhaus","status":"unavailable","reason":"URLHAUS_AUTH_KEY not configured","retrieved_at":retrieved}
        else:
            try:
                response=requests.post("https://urlhaus-api.abuse.ch/v1/url/",data={"url":url},headers={"Auth-Key":key},timeout=timeout)
                response.raise_for_status(); state=response.json().get("query_status","unknown")
                status="listed" if state=="ok" else "not_listed" if state in {"no_results","not_found"} else "unavailable"
                record={"indicator":url,"source":"URLhaus","status":status,"retrieved_at":retrieved,"raw_status":state}
            except Exception as exc:
                record={"indicator":url,"source":"URLhaus","status":"unavailable","retrieved_at":retrieved,"error":type(exc).__name__}
        if cache:
            # Persist only the verdict metadata under a one-way indicator key;
            # never store the submitted URL/path in the shared on-disk cache.
            safe_record={k:v for k,v in record.items() if k not in {"indicator","source","reason","error"}}
            if "reason" in record: safe_record["reason"] = record["reason"]
            if "error" in record: safe_record["error"] = record["error"]
            try: cache.set(cache_key,safe_record,ttl_hours=1 if record["status"]=="unavailable" else 6)
            except Exception: pass
        findings.append(record)
        evidence.append(Evidence(layer="L5",claim="urlhaus_reputation",value={"url":url,"status":record["status"]},source="https://urlhaus-api.abuse.ch/v1/url/",method="URLhaus API",status=Status.OK if record["status"]=="listed" else Status.NOT_FOUND if record["status"]=="not_listed" else Status.UNAVAILABLE,retrieved_at=retrieved))

    # Feed download is cached as a response snapshot, with short expiry. Exact
    # matching is explicit; absence from this community feed is not a safe verdict.
    feed_key="openphish:feed"
    cached=cache.get(feed_key) if cache else None
    feed_age=None
    if cached is not None:
        lines=set(cached.get("lines",[])); fetched=cached.get("retrieved_at",retrieved); feed_age="cached"
    else:
        try:
            response=requests.get("https://openphish.com/feed.txt",timeout=timeout,headers={"User-Agent":"NULLYSIS/2.0"})
            response.raise_for_status(); lines={line.strip() for line in response.text.splitlines() if line.strip()}; fetched=retrieved
            if cache:
                try: cache.set(feed_key,{"lines":list(lines),"retrieved_at":fetched},ttl_hours=1)
                except Exception: pass
        except Exception as exc:
            lines=None; fetched=retrieved
            findings.append({"source":"OpenPhish community feed","status":"unavailable","retrieved_at":retrieved,"error":type(exc).__name__})
            evidence.append(Evidence(layer="L5",claim="openphish_feed_fetch",value=None,source="https://openphish.com/feed.txt",method="Feed download",status=Status.UNAVAILABLE,retrieved_at=retrieved))
    if lines is not None:
        for url in urls:
            matched=url in lines
            status="listed" if matched else "not_listed"
            findings.append({"indicator":url,"source":"OpenPhish community feed","status":status,"match_type":"exact_url","retrieved_at":fetched,"freshness":feed_age or "fresh"})
            evidence.append(Evidence(layer="L5",claim="openphish_exact_url_match",value={"url":url,"listed":matched,"match_type":"exact_url"},source="https://openphish.com/feed.txt",method="Community feed exact match",status=Status.OK if matched else Status.NOT_FOUND,retrieved_at=fetched))
    return findings,evidence
