"""Conservative standalone URL checks. Never fetches page content or executes it."""
from datetime import datetime, timezone
from difflib import SequenceMatcher
import http.client
import ipaddress
import socket
import ssl
from urllib.parse import urljoin, urlsplit, urlunsplit

from .core.schemas import Status
from .layers import l4_identity, l5_threat

MAX_URL_LENGTH = 2048
MAX_REDIRECTS = 5
USER_AGENT = "NULLYSIS URL metadata checker/1.0"

class URLScanError(ValueError):
    pass

def _normalize_url(value):
    raw=(value or "").strip()
    if not raw:
        raise URLScanError("Enter a URL to scan.")
    if len(raw)>MAX_URL_LENGTH:
        raise URLScanError("This URL is too long to scan safely.")
    if "://" not in raw:
        raw="https://"+raw
    try: parts=urlsplit(raw)
    except Exception as exc: raise URLScanError("The URL could not be parsed.") from exc
    if parts.scheme.lower() not in {"http","https"}:
        raise URLScanError("Only http and https URLs can be checked.")
    if not parts.hostname or parts.username is not None or parts.password is not None:
        raise URLScanError("Enter a URL with a hostname and no embedded username or password.")
    raw_host=parts.hostname.rstrip(".")
    try:
        try:
            literal=ipaddress.ip_address(raw_host)
            host=str(literal)
        except ValueError:
            host=raw_host.encode("idna").decode("ascii").lower()
        explicit_port=parts.port
        port=explicit_port or (443 if parts.scheme.lower()=="https" else 80)
    except (UnicodeError, ValueError) as exc:
        raise URLScanError("The URL hostname or port is invalid.") from exc
    if not 1 <= port <= 65535:
        raise URLScanError("The URL port is invalid.")
    host_display=f"[{host}]" if ":" in host else host
    netloc=host_display+(f":{explicit_port}" if explicit_port else "")
    path=parts.path or "/"
    return urlunsplit((parts.scheme.lower(), netloc, path, parts.query, "")), host, port

def _resolve_public(host, port):
    try:
        literal=ipaddress.ip_address(host)
        addresses=[str(literal)]
    except ValueError:
        records=socket.getaddrinfo(host,port,type=socket.SOCK_STREAM)
        addresses=list(dict.fromkeys(item[4][0].split("%",1)[0] for item in records))
    if not addresses:
        raise OSError("No address records returned")
    parsed=[ipaddress.ip_address(address) for address in addresses]
    if any(not address.is_global for address in parsed):
        raise PermissionError("Hostname resolves to a private, local, or reserved address")
    return addresses

class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host, port, address, timeout):
        super().__init__(host,port,timeout=timeout)
        self._address=address
    def connect(self):
        self.sock=socket.create_connection((self._address,self.port),self.timeout)

class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host, port, address, timeout, context):
        super().__init__(host,port,timeout=timeout,context=context)
        self._address=address
    def connect(self):
        raw=socket.create_connection((self._address,self.port),self.timeout)
        self.sock=self._context.wrap_socket(raw,server_hostname=self.host)

def _probe_head(url, host, port, addresses, timeout=3):
    parts=urlsplit(url)
    connection_cls=_PinnedHTTPSConnection if parts.scheme=="https" else _PinnedHTTPConnection
    kwargs={"context":ssl.create_default_context()} if parts.scheme=="https" else {}
    connection=connection_cls(host,port,addresses[0],timeout,**kwargs) if kwargs else connection_cls(host,port,addresses[0],timeout)
    path=parts.path or "/"
    if parts.query: path += "?"+parts.query
    netloc=parts.netloc
    try:
        connection.request("HEAD",path,headers={"Host":netloc,"User-Agent":USER_AGENT,"Accept":"*/*","Connection":"close"})
        response=connection.getresponse()
        status=response.status
        location=response.getheader("Location")
        tls_info=None
        if parts.scheme=="https" and connection.sock:
            cert=connection.sock.getpeercert()
            issuer=cert.get("issuer",())
            tls_info={"verified":True,"not_after":cert.get("notAfter"),"issuer":" / ".join("=".join(pair) for group in issuer for pair in group if isinstance(pair,tuple)) or None}
        response.close()
        return {"status_code":status,"location":location,"tls":tls_info}
    finally:
        connection.close()

def _lookalike_hint(host, claimed_organisation):
    if "xn--" in host:
        return {"type":"internationalized_domain","assessment":"punycode label present; inspect the displayed domain carefully. This is not proof of abuse","status":"inconclusive"}
    if not claimed_organisation:
        return None
    try:
        ipaddress.ip_address(host)
        return {"type":"claimed_name_domain_comparison","assessment":"URL uses an IP address rather than a domain name; claimed organisation ownership is not established","status":"inconclusive"}
    except ValueError:
        pass
    labels=[part for part in host.split(".")[:-1] if part]
    claimed="".join(ch for ch in claimed_organisation.casefold() if ch.isalnum())
    candidates=["".join(ch for ch in label.casefold() if ch.isalnum()) for label in labels]
    candidates=[x for x in candidates if x]
    if not claimed or not candidates: return None
    best=max(((SequenceMatcher(None,claimed,candidate).ratio(),candidate) for candidate in candidates),default=(0.0,""))
    similarity, label=best
    if similarity>=0.55:
        exact=similarity==1.0
        return {"type":"claimed_name_domain_similarity","claimed_organisation":claimed_organisation,
                "domain_label":label,"similarity":round(similarity,3),
                "assessment":"name resembles a domain label; official ownership is not established" if not exact else "domain label matches the claim text; official ownership is not established",
                "status":"inconclusive"}
    return {"type":"claimed_name_domain_comparison","claimed_organisation":claimed_organisation,
            "assessment":"no strong lexical similarity detected; this does not establish legitimacy","status":"inconclusive"}

def scan_url(value, claimed_organisation="", cache=None, timeout=3, max_redirects=MAX_REDIRECTS):
    """Resolve public DNS, issue bounded HEAD-only redirects, and query existing feeds/RDAP."""
    normalized, host, port=_normalize_url(value)
    retrieved=datetime.now(timezone.utc).isoformat()
    report={"submitted_url":normalized,"initial_host":host,"retrieved_at":retrieved,
            "safety":{"page_content_fetched":False,"javascript_executed":False,"method":"HEAD only; redirect hosts revalidated and connections pinned to checked public IPs"},
            "dns":{"status":"unavailable","addresses":[]},"redirects":{"status":"not_run","chain":[]},
            "tls":{"status":"not_applicable" if urlsplit(normalized).scheme=="http" else "unavailable"},
            "identity":{"status":"not_run","findings":[]},"reputation":{"status":"not_run","findings":[]},
            "lookalike_hint":_lookalike_hint(host,claimed_organisation),"overall":"inconclusive","limitations":[]}
    try:
        addresses=_resolve_public(host,port)
        report["dns"]={"status":"ok","addresses":addresses,"checked_host":host}
    except PermissionError as exc:
        report["dns"]={"status":"blocked_private_or_reserved","addresses":[],"detail":str(exc)}
        report["redirects"]={"status":"blocked","chain":[]}
        report["limitations"].append("No connection was made because the host resolved to a non-public address.")
        return report
    except Exception as exc:
        report["dns"]={"status":"unavailable","addresses":[],"error":type(exc).__name__}
        report["redirects"]={"status":"unavailable","chain":[]}
        report["limitations"].append("DNS resolution failed; no HTTP request or reputation conclusion was made.")
        return report

    current=normalized; chain=[]; tls_info=None; redirect_status="complete"
    for hop in range(max(0,min(int(max_redirects),MAX_REDIRECTS))+1):
        parts=urlsplit(current)
        try: current_host=str(ipaddress.ip_address(parts.hostname))
        except ValueError: current_host=parts.hostname.encode("idna").decode("ascii").lower()
        current_port=parts.port or (443 if parts.scheme=="https" else 80)
        try:
            hop_addresses=_resolve_public(current_host,current_port)
        except PermissionError:
            chain.append({"url":current,"status":"blocked_private_or_reserved"}); redirect_status="blocked"; break
        except Exception as exc:
            chain.append({"url":current,"status":"unavailable","error":type(exc).__name__}); redirect_status="partial"; break
        try:
            result=_probe_head(current,current_host,current_port,hop_addresses,timeout=timeout)
        except Exception as exc:
            chain.append({"url":current,"status":"unavailable","error":type(exc).__name__}); redirect_status="partial"; break
        chain.append({"url":current,"status_code":result["status_code"],"method":"HEAD"})
        if result.get("tls"):
            tls_info=result["tls"]
        location=result.get("location")
        if result["status_code"] not in {301,302,303,307,308} or not location:
            break
        if hop>=max(0,min(int(max_redirects),MAX_REDIRECTS)):
            redirect_status="limit_reached"; break
        next_url=urljoin(current,location)
        try: next_url,next_host,next_port=_normalize_url(next_url)
        except URLScanError:
            redirect_status="blocked"; chain.append({"url":str(location)[:MAX_URL_LENGTH],"status":"invalid_redirect"}); break
        current=next_url
    report["redirects"]={"status":redirect_status,"chain":chain,"final_url":current}
    if urlsplit(normalized).scheme=="https":
        report["tls"]={"status":"verified" if tls_info else "unavailable","certificate":tls_info}
    report["identity"]={"status":"unavailable","findings":[]}
    try:
        ipaddress.ip_address(host)
        report["identity"]={"status":"not_applicable","findings":[]}
    except ValueError:
        try:
            identity_findings, _ = l4_identity.investigate([host],[],timeout=timeout)
            report["identity"]={"status":"available" if identity_findings and identity_findings[0].get("rdap_status")=="available" else "unavailable","findings":identity_findings}
        except Exception as exc:
            report["identity"]={"status":"unavailable","findings":[],"error":type(exc).__name__}
    try:
        reputation_findings,_=l5_threat.investigate([normalized], [host], timeout=timeout, cache=cache)
        report["reputation"]={"status":"available" if any(x.get("status") in {"listed","not_listed"} for x in reputation_findings) else "partial_or_unavailable","findings":reputation_findings}
    except Exception as exc:
        report["reputation"]={"status":"unavailable","findings":[],"error":type(exc).__name__}
    listed=[item for item in report["reputation"]["findings"] if item.get("status")=="listed"]
    report["overall"]="source_listed_match" if listed else "inconclusive"
    report["limitations"].extend([
        "A clean feed lookup, TLS certificate, or public DNS response does not prove a site is legitimate.",
        "RDAP registration details do not prove the domain belongs to the claimed organisation.",
        "The claimed-name comparison is a lexical hint, not brand verification.",
        "Network providers may observe DNS and HEAD requests. The URL path/query may contain private data; scan only URLs you are comfortable checking.",
    ])
    return report
