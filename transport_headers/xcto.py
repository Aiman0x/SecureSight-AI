"""MIME-sniffing protection check."""
from ._utils import make_finding, page_url, response_headers


def check_xcto(page):
    url = page_url(page)
    headers = response_headers(page)
    if not url or headers is None:
        return []
    value = headers.get("x-content-type-options")
    if value is None:
        return [make_finding(
            "P2 XCTO-001".replace(" ", "-"), "X-Content-Type-Options is missing", "low", url,
            "X-Content-Type-Options was not present in the collected response headers.",
            "Send X-Content-Type-Options: nosniff and ensure Content-Type is correct for each resource.",
        )]
    if value.strip().lower() != "nosniff":
        return [make_finding(
            "P2-XCTO-002", "X-Content-Type-Options has an unexpected value", "low", url,
            f"Collected X-Content-Type-Options value: {value}",
            "Set X-Content-Type-Options to nosniff.",
        )]
    return []
