"""HTTP Strict Transport Security checks."""
from ._utils import make_finding, page_url, response_headers
from urllib.parse import urlsplit


def check_hsts(page):
    url = page_url(page)
    headers = response_headers(page)
    if not url or headers is None:
        return []
    try:
        if urlsplit(url).scheme.lower() != "https":
            return []
    except ValueError:
        return []

    value = headers.get("strict-transport-security")
    if value is None:
        return [make_finding(
            "P2-HSTS-001", "HSTS header is missing", "medium", url,
            "Strict-Transport-Security was not present in the collected HTTPS response headers.",
            "Configure Strict-Transport-Security with a positive max-age. Consider includeSubDomains "
            "only after confirming every subdomain supports HTTPS.",
        )]

    directives = {}
    for item in value.split(";"):
        key, sep, val = item.strip().partition("=")
        directives[key.lower()] = val.strip().strip('"') if sep else None

    raw_age = directives.get("max-age")
    try:
        age = int(raw_age) if raw_age is not None else -1
    except ValueError:
        age = -1

    if age <= 0:
        return [make_finding(
            "P2-HSTS-002", "HSTS max-age is missing or non-positive", "medium", url,
            f"Collected Strict-Transport-Security value: {value}",
            "Set max-age to a positive number of seconds. A common production starting point is 31536000 "
            "seconds, after validating HTTPS readiness.",
        )]
    return []
