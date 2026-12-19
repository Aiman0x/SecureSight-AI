"""Clickjacking protection check."""
from ._utils import make_finding, page_url, response_headers


def check_xfo(page):
    url = page_url(page)
    headers = response_headers(page)
    if not url or headers is None:
        return []
    # CSP frame-ancestors is the modern control and supersedes X-Frame-Options.
    csp = headers.get("content-security-policy", "").lower()
    if "frame-ancestors" in csp:
        return []
    value = headers.get("x-frame-options")
    if value is None:
        return [make_finding(
            "P2-XFO-001", "Clickjacking protection is missing", "medium", url,
            "Neither X-Frame-Options nor a CSP frame-ancestors directive was collected.",
            "Set Content-Security-Policy frame-ancestors to the permitted embedding origins, "
            "or use X-Frame-Options: DENY / SAMEORIGIN for legacy browser coverage.",
        )]
    if value.strip().upper() not in {"DENY", "SAMEORIGIN"}:
        return [make_finding(
            "P2-XFO-002", "X-Frame-Options has an invalid or obsolete value", "low", url,
            f"Collected X-Frame-Options value: {value}",
            "Use DENY or SAMEORIGIN, or configure CSP frame-ancestors.",
        )]
    return []
