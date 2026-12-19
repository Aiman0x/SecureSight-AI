"""Strict-Transport-Security checks for HTTPS responses."""
import re
from ._common import valid_page, is_https, header, finding

MIN_AGE = 15552000  # 180 days

def check(pages):
    out = []
    for page in pages:
        if not valid_page(page) or not is_https(page):
            continue
        if "text/html" not in (header(page, "content-type") or "").lower():
            continue
        value = header(page, "strict-transport-security")
        if value is None:
            seen = ", ".join(sorted(page.headers)) or "none"
            out.append(finding("HDR_HSTS_MISSING", page,
                f"Strict-Transport-Security header absent on HTTPS response. Observed headers: {seen}"))
            continue
        match = re.search(r"(?:^|;)\s*max-age\s*=\s*\"?(\d+)\"?", value, re.I)
        if not match or int(match.group(1)) < MIN_AGE:
            out.append(finding("HDR_HSTS_WEAK", page,
                f"Observed Strict-Transport-Security: {value!r}; max-age is below {MIN_AGE} seconds or unparsable."))
    return out