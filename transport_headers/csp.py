"""Content Security Policy presence and high-risk directive checks."""
from ._utils import make_finding, page_url, response_headers


def check_csp(page):
    url = page_url(page)
    headers = response_headers(page)
    if not url or headers is None:
        return []
    value = headers.get("content-security-policy")
    if value is None:
        # Report-Only is useful during rollout but does not enforce a policy.
        report_only = headers.get("content-security-policy-report-only")
        evidence = ("Only Content-Security-Policy-Report-Only was present; it does not enforce "
                    f"restrictions. Value: {report_only}") if report_only else (
                    "Content-Security-Policy was not present in the collected response headers.")
        return [make_finding(
            "P2-CSP-001", "Enforcing Content Security Policy is missing", "medium", url,
            evidence,
            "Define and enforce a Content-Security-Policy tailored to the application. "
            "Use Report-Only first when safely testing a new policy.",
        )]

    findings = []
    directives = {}
    for part in value.split(";"):
        tokens = part.strip().split()
        if tokens:
            directives[tokens[0].lower()] = [token.lower() for token in tokens[1:]]

    for directive, token, check_id, title in (
        ("script-src", "'unsafe-inline'", "P2-CSP-002", "CSP permits unsafe inline scripts"),
        ("script-src", "'unsafe-eval'", "P2-CSP-003", "CSP permits unsafe script evaluation"),
        ("default-src", "'unsafe-inline'", "P2-CSP-004", "CSP default-src permits unsafe inline content"),
        ("default-src", "'unsafe-eval'", "P2-CSP-005", "CSP default-src permits unsafe evaluation"),
    ):
        if token in directives.get(directive, []):
            findings.append(make_finding(
                check_id, title, "medium", url,
                f"{directive} contains {token} in: {value}",
                "Avoid unsafe-inline and unsafe-eval where possible. Prefer nonces or hashes for inline "
                "scripts and remove dynamic evaluation.",
            ))

    return findings
