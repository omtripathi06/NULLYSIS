import re
from urllib.parse import urlparse
try:
    import phonenumbers
except Exception: phonenumbers = None

URL_RE = re.compile(r"(?i)\b(?:https?://|www\.)[^\s<>\]\[(){}\"']+")
DOMAIN_RE = re.compile(r"(?i)(?<![@\w.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}(?![\w.-])")
EMAIL_RE = re.compile(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b")
UPI_RE = re.compile(r"(?i)\b[a-z0-9._-]{2,}@[a-z][a-z0-9.-]{1,}\b")
PHONE_RE = re.compile(r"(?<!\w)(?:\+?\d[\d\s().-]{7,}\d)(?!\w)")
MONEY_RE = re.compile(r"(?i)(?:₹|rs\.?|inr|usd|\$)\s?\d[\d,]*(?:\.\d{1,2})?")
def analyse(text):
    t = text or ""
    urls = [x.rstrip(".,;:!?") for x in URL_RE.findall(t)]
    emails = list(dict.fromkeys(EMAIL_RE.findall(t)))
    upis = [x for x in dict.fromkeys(UPI_RE.findall(t)) if x.lower() not in {e.lower() for e in emails}]
    phones = []
    for raw in PHONE_RE.findall(t):
        digits = re.sub(r"\D","",raw)
        if len(digits) >= 8: phones.append(raw.strip())
    org_candidates = []
    org_spans = []
    # Only surface a named span when the surrounding text actually claims an
    # affiliation. This avoids treating sentence-initial words as brands.
    claim_context = re.compile(r"(?i)\b(?:from|at|on behalf of|representing|calling from|official (?:team|account) of)\s+$")
    for m in re.finditer(r"(?<![\w@])(?:[A-Z][\w&.'-]*(?:\s+[A-Z][\w&.'-]*){0,3})", t):
        prefix = t[max(0, m.start()-36):m.start()]
        phrase = m.group(0).strip()
        if claim_context.search(prefix) and phrase.casefold() not in {x.casefold() for x in org_candidates}:
            org_candidates.append(phrase)
            org_spans.append({"value":phrase,"start":m.start(),"end":m.end(),"status":"unverified_claim"})
    domains=[]
    for u in urls:
        p=urlparse(u if "://" in u else "https://"+u)
        if p.hostname: domains.append(p.hostname.lower())
    email_hosts={value.rsplit("@",1)[-1].lower() for value in emails}
    bare_domains=[m.group(0).lower() for m in DOMAIN_RE.finditer(t) if m.group(0).lower() not in email_hosts]
    domains.extend(bare_domains)
    domains=list(dict.fromkeys(domains))
    return {"urls":urls,"domains":list(dict.fromkeys(domains)),"emails":emails,"upis":upis,
            "phone_candidates":list(dict.fromkeys(phones)),"amounts":MONEY_RE.findall(t),
            "organisation_candidates":org_candidates[:12],"organisation_spans":org_spans[:12],
            "evidence_spans":[{"type":kind,"value":m.group(0).rstrip(".,;:!?"),"start":m.start(),"end":m.start()+len(m.group(0).rstrip(".,;:!?")),"coordinate_space":"normalized_text"} for kind,rx in (("url",URL_RE),("domain",DOMAIN_RE),("email",EMAIL_RE),("upi",UPI_RE),("phone",PHONE_RE),("amount",MONEY_RE)) for m in rx.finditer(t) if kind!="domain" or m.group(0).lower() not in email_hosts],
            "note":"Organisation candidates are unverified text spans, not authenticated brands."}
