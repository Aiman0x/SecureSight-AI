"""Form checks. (P3)

Uses the crawler's FormData objects (page.forms): action, method, input_types, has_password.
  FORM_PASSWORD_OVER_HTTP  - password field on an HTTP page, or a form whose action is http://
  FORM_SENSITIVE_OVER_HTTP - email / phone field submitted over HTTP (potential risk)
  FORM_PASSWORD_GET        - password field in a form that uses the GET method
"""
from scanner.finding_factory import make_finding

_SENSITIVE_TYPES = {"email", "tel"}


def check(pages):
    findings = []
    for page in pages:
        http_page = page.final_url.lower().startswith("http://")
        for form in page.forms:
            action = (form.action or "").strip()
            method = (form.method or "GET").upper()
            types = [t.lower() for t in form.input_types]
            submits_over_http = http_page or action.lower().startswith("http://")
            evidence = (f"Form on {page.final_url}: method={method}, action={action or '(same page)'}, "
                        f"fields={', '.join(types) or 'n/a'}")
            detail = f"{method}|{action}"

            if form.has_password and submits_over_http:
                findings.append(make_finding("FORM_PASSWORD_OVER_HTTP", page.final_url, evidence, detail=detail))
            elif submits_over_http and _SENSITIVE_TYPES & set(types):
                findings.append(make_finding("FORM_SENSITIVE_OVER_HTTP", page.final_url, evidence, detail=detail))

            if form.has_password and method == "GET":
                findings.append(make_finding("FORM_PASSWORD_GET", page.final_url, evidence, detail=detail))
    return findings
