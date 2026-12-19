"""Subresource Integrity (SRI) check. (P3)

Flags a CROSS-ORIGIN <script src> or <link rel="stylesheet"> that has no integrity attribute.
Not flagged: same-origin files, files with integrity, and font stylesheets whose content changes per
browser (Google Fonts, Typekit), where SRI cannot work in practice.
Plain http:// resources are reported by the mixed-content check instead.
"""
from urllib.parse import urljoin, urlsplit

from bs4 import BeautifulSoup

from scanner.finding_factory import is_evaluable, make_finding

_DYNAMIC_HOSTS = {"fonts.googleapis.com", "fonts.gstatic.com", "use.typekit.net", "p.typekit.net"}


def _cross_origin_https(page_url: str, ref):
    """Absolute https URL of `ref` if it points to another host, else None."""
    if not isinstance(ref, str) or not ref.strip():
        return None
    absolute = urljoin(page_url, ref.strip())
    parts = urlsplit(absolute)
    if parts.scheme != "https" or not parts.hostname:
        return None
    host = parts.hostname.lower()
    if host == (urlsplit(page_url).hostname or "").lower() or host in _DYNAMIC_HOSTS:
        return None
    return absolute


def check(pages):
    findings = []
    for page in pages:
        if not is_evaluable(page) or not page.html:
            continue
        soup = BeautifulSoup(page.html, "html.parser")
        items = [("script", el, el.get("src")) for el in soup.find_all("script")]
        items += [("stylesheet", el, el.get("href")) for el in soup.find_all("link")
                  if "stylesheet" in " ".join(el.get("rel") or []).lower()]
        for kind, el, ref in items:
            url = _cross_origin_https(page.final_url, ref)
            if url and not (el.get("integrity") or "").strip():
                findings.append(make_finding(
                    "SRI_MISSING", page.final_url,
                    f"External {kind} loaded without an integrity attribute: {url[:200]}", detail=url))
    return findings
