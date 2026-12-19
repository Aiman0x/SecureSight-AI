"""Content-Security-Policy checks with directive-aware parsing."""
from ._common import valid_page, is_html, header, finding

def parse_csp(value):
    directives = {}
    for part in (value or "").split(";"):
        tokens = part.strip().split()
        if tokens:
            directives[tokens[0].lower()] = [token.lower() for token in tokens[1:]]
    return directives

def check(pages):
    out = []
    for page in pages:
        if not valid_page(page) or not is_html(page):
            continue
        enforced = header(page, "content-security-policy")
        report_only = header(page, "content-security-policy-report-only")
        if not enforced:
            if report_only:
                out.append(finding("HDR_CSP_REPORT_ONLY", page,
                    f"Only Content-Security-Policy-Report-Only was observed: {report_only}"))
            else:
                out.append(finding("HDR_CSP_MISSING", page,
                    "Content-Security-Policy header absent from HTML response."))
            continue
        directives = parse_csp(enforced)
        weak_reasons = []
        if "default-src" not in directives and "script-src" not in directives:
            weak_reasons.append("both default-src and script-src are absent")
        for directive in ("default-src", "script-src"):
            sources = directives.get(directive, [])
            if "*" in sources:
                weak_reasons.append(f"wildcard source in {directive}")
            if "'unsafe-inline'" in sources:
                weak_reasons.append(f"unsafe-inline in {directive}")
            if "'unsafe-eval'" in sources:
                weak_reasons.append(f"unsafe-eval in {directive}")
        if weak_reasons:
            out.append(finding("HDR_CSP_WEAK", page,
                f"Observed Content-Security-Policy: {enforced}; concerns: {', '.join(weak_reasons)}"))
    return out
