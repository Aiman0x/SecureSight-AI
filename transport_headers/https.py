"""HTTPS transport check based on the crawler's observed page URL."""
from urllib.parse import urlsplit

from ._utils import make_finding, page_url


def check_https(page):
    url = page_url(page)
    if not url:
        return []
    try:
        scheme = urlsplit(url).scheme.lower()
    except ValueError:
        return []
    if scheme == "https":
        return []
    if scheme != "http":
        return []
    return [make_finding(
        "P2-HTTPS-001", "Page is served over HTTP", "high", url,
        f"The crawler's page URL uses the '{scheme}' scheme.",
        "Serve the page over HTTPS with a valid certificate and redirect HTTP requests to HTTPS. "
        "This check evaluates the observed URL; it does not independently inspect TLS versions or certificates.",
    )]
