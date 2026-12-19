# csp.py - Page ke andar wali CSP (meta tag) check
import re

try:
    from securesight.scanner.finding_factory import make_finding
except ImportError:
    from ...finding_factory import make_finding

def check(pages):
    findings = []
    # <meta http-equiv="Content-Security-Policy" content="...">
    pattern = re.compile(
        r'<meta[^>]+http-equiv=["\']Content-Security-Policy["\'][^>]+content=["\']([^"\']+)["\']',
        re.IGNORECASE,
    )

    for page in pages:
        url = page.get("final_url") or page.get("url")
        html = page.get("html") or ""
        if not html:
            continue

        for match in pattern.finditer(html):
            csp_value = match.group(1)

            # Weak CSP = unsafe-inline ya * hai
            if "unsafe-inline" in csp_value or "'unsafe-inline'" in csp_value:
                findings.append(
                    make_finding(
                        "HDR_CSP_WEAK",
                        url,
                        f"Meta CSP me unsafe-inline hai: {csp_value[:200]}",
                    )
                )
            elif "*" in csp_value:
                findings.append(
                    make_finding(
                        "HDR_CSP_WEAK",
                        url,
                        f"Meta CSP me * (wildcard) hai: {csp_value[:200]}",
                    )
                )

    return findings
