"""Referrer-Policy configuration check."""
from ._utils import make_finding, page_url, response_headers

_SAFE_POLICIES = {
    "no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin",
    "no-referrer-when-downgrade", "origin", "origin-when-cross-origin",
}


def check_referrer_policy(page):
    url = page_url(page)
    headers = response_headers(page)
    if not url or headers is None:
        return []
    value = headers.get("referrer-policy")
    if value is None:
        return [make_finding(
            "P2-REFERRER-001", "Referrer-Policy header is missing", "low", url,
            "Referrer-Policy was not present in the collected response headers.",
            "Set an explicit Referrer-Policy. strict-origin-when-cross-origin is a common balanced default.",
        )]
    # Multiple policies are allowed; browsers use the last recognized token.
    recognized = [token.strip().lower() for token in value.split(",")
                  if token.strip().lower() in _SAFE_POLICIES]
    if not recognized:
        return [make_finding(
            "P2-REFERRER-002", "Referrer-Policy value is unrecognized or unsafe", "low", url,
            f"Collected Referrer-Policy value: {value}",
            "Use a recognized policy such as strict-origin-when-cross-origin or no-referrer.",
        )]
    return []
