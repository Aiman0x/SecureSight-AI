"""Referrer-Policy checks, including HTML meta fallback."""
import re
from html import unescape
from ._common import valid_page, is_html, header, finding

_META = re.compile(r"""<meta\b(?=[^>]*\bname\s*=\s*['"]referrer['"])[^>]*\bcontent\s*=\s*['"]([^'"]+)['"][^>]*>""", re.I)

def _meta_policy(html):
    match = _META.search(html or "")
    return unescape(match.group(1)).strip().lower() if match else None

def check(pages):
    out = []
    weak = {"unsafe-url", "no-referrer-when-downgrade"}
    for page in pages:
        if not valid_page(page) or not is_html(page):
            continue
        value = header(page, "referrer-policy")
        if value is None:
            meta = _meta_policy(page.html)
            if meta:
                value = meta
            else:
                out.append(finding("HDR_REFERRER_MISSING", page,
                    "Referrer-Policy response header and HTML meta name=referrer directive were not observed."))
                continue
        policies = [item.strip().lower() for item in value.split(",") if item.strip()]
        if any(item in weak for item in policies):
            out.append(finding("HDR_REFERRER_WEAK", page,
                f"Observed referrer policy: {value!r}."))
    return out
