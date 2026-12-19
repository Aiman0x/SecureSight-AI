# forms.py - Form checks, Finding return karta hai
from scanner.finding_factory import make_finding

def _get(obj, name, default=None):
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)

def check(pages):
    findings = []
    for page in pages:
        url = _get(page, "final_url", "") or _get(page, "url", "")
        is_http_page = url.startswith("http://")
        for f in _get(page, "forms", []) or []:
            action = _get(f, "action", "") or ""
            method = (_get(f, "method", "") or "get").lower()
            fields = _get(f, "fields", []) or []
            has_password = any("password" in str(x).lower() for x in fields)
            has_sensitive = has_password or any(
                x in str(fields).lower() for x in ["card", "ssn", "email", "phone"]
            )

            if is_http_page and has_sensitive:
                findings.append(make_finding("FORM_SENSITIVE_OVER_HTTP", url, f"Form http:// pe sensitive data bhej raha hai: action={action}"))
            elif method == "get" and has_password:
                findings.append(make_finding("FORM_PASSWORD_GET", url, f"Password form GET method use kar raha hai: action={action}"))
    return findings
