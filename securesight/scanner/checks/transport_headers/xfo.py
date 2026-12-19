"""X-Frame-Options and CSP frame-ancestors checks."""
from ._common import valid_page, is_html, header, finding
from .csp import parse_csp

def check(pages):
    out = []
    for page in pages:
        if not valid_page(page) or not is_html(page):
            continue
        value = header(page, "x-frame-options")
        csp = parse_csp(header(page, "content-security-policy") or "")
        if value is None:
            if "frame-ancestors" not in csp:
                out.append(finding("HDR_XFO_MISSING", page,
                    "X-Frame-Options header absent and enforced CSP has no frame-ancestors directive.",
                    {"has_login_form": any(getattr(f, "has_password", False) for f in page.forms)}))
        elif value.strip().upper() not in {"DENY", "SAMEORIGIN"}:
            out.append(finding("HDR_XFO_WEAK", page,
                f"Observed X-Frame-Options: {value!r}; expected DENY or SAMEORIGIN."))
    return out
