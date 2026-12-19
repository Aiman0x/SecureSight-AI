"""CSP delivered through a <meta http-equiv="Content-Security-Policy"> tag. (P3)

The real CSP header is checked by P2 (transport_headers/csp.py). This module only looks at the meta tag
and reports HDR_CSP_WEAK when default-src / script-src allow 'unsafe-inline', 'unsafe-eval' or a '*' source.
"""
import re

from bs4 import BeautifulSoup

from scanner.finding_factory import is_evaluable, make_finding

_RISKY = ("'unsafe-inline'", "'unsafe-eval'", "*")
_SCRIPT_DIRECTIVES = {"default-src", "script-src", "script-src-elem"}


def _concerns(policy: str) -> list[str]:
    found = []
    for directive in policy.split(";"):
        tokens = directive.strip().split()
        if tokens and tokens[0].lower() in _SCRIPT_DIRECTIVES:
            for tok in tokens[1:]:
                if tok.lower() in _RISKY and tok.lower() not in found:
                    found.append(tok.lower())
    return found


def check(pages):
    findings = []
    for page in pages:
        if not is_evaluable(page) or not page.html:
            continue
        soup = BeautifulSoup(page.html, "html.parser")
        for meta in soup.find_all("meta", attrs={"http-equiv": re.compile(r"^content-security-policy$", re.I)}):
            policy = (meta.get("content") or "").strip()
            concerns = _concerns(policy)
            if concerns:
                findings.append(make_finding(
                    "HDR_CSP_WEAK", page.final_url,
                    f"Meta CSP allows {', '.join(concerns)}: {policy[:200]}", detail="meta|" + policy))
    return findings
