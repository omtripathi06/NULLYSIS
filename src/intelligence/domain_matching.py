from urllib.parse import urlparse

def get_hostname(value):
    if not value:
        return None

    parsed = urlparse(
        value if "://" in value else "https://" + value
    )
    return (parsed.hostname or "").lower().rstrip(".")

def domain_matches(hostname, candidate_hostname):
    if not hostname or not candidate_hostname:
        return False

    hostname = hostname.lower().rstrip(".")
    candidate_hostname = candidate_hostname.lower().rstrip(".")

    return (
        hostname == candidate_hostname
        or hostname.endswith("." + candidate_hostname)
    )

def compare_domain(submitted_url, candidate_websites):
    submitted_host = get_hostname(submitted_url)

    if not submitted_host:
        return {
            "status": "INVALID_DOMAIN",
            "submitted_host": None,
            "matched_candidates": []
        }

    matches = []

    for website in candidate_websites:
        candidate_host = get_hostname(website)

        if candidate_host and domain_matches(
            submitted_host, candidate_host
        ):
            matches.append(candidate_host)

    if matches:
        status = "MATCHES_CANDIDATE_DOMAIN"
    else:
        status = "MISMATCHES_CANDIDATE_DOMAIN"

    return {
        "status": status,
        "submitted_host": submitted_host,
        "matched_candidates": matches,
        "verification_status": "UNVERIFIED"
    }
