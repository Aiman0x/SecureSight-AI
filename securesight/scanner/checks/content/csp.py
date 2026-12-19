# csp.py - CSP delivered via <meta http-equiv="Content-Security-Policy"> inside the page
# (the CSP *header* is checked by P2 in transport_headers).
import re

try:
    from securesight.scanner.finding_factory import make_finding
except ImportError:
    from ...finding_factory import make_finding

_META = re.compile(r"<meta\b[^>]*>", re.IGNORECASE)
_HTTP_EQUIV = re.compile(r"http-equiv\s*=\s*[\"']?\s*content-security-policy", re.IGNORECASE)
# The value is read up to the SAME quote that opened it, so CSP values that contain
# single quotes ('self', 'unsafe-inline') are not cut short.
_CONTENT = re.compile(r"content\s*=\s*([\"'])(.*?)\1", re.IGNORECASE | re.DOTALL)
_BARE_WILDCARD = re.compile(r"(^|[\s;])\*(?=[\s;]|$)")


def check(pages):
    findings = []

    for page in pages:
        url = page.final_url or page.url or ""
        html = page.html or ""
        if not html:
            continue

        for tag in _META.findall(html):
            if not _HTTP_EQUIV.search(tag):
                continue
            m = _CONTENT.search(tag)
            if not m:
                continue
            csp_value = m.group(2)

            if "unsafe-inline" in csp_value:
                findings.append(
                    make_finding(
                        "HDR_CSP_WEAK",
                        url,
                        f"Meta CSP allows 'unsafe-inline': {csp_value[:200]}",
                        detail="meta-unsafe-inline",
                    )
                )
            elif _BARE_WILDCARD.search(csp_value):
                findings.append(
                    make_finding(
                        "HDR_CSP_WEAK",
                        url,
                        f"Meta CSP uses a bare * wildcard source: {csp_value[:200]}",
                        detail="meta-wildcard",
                    )
                )

    return findings
