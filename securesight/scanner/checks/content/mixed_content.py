# mixed_content.py - HTTP content on HTTPS page check
import re

try:
    from securesight.scanner.finding_factory import make_finding
except ImportError:
    from ...finding_factory import make_finding

def check(pages):
    findings = []
    pattern = re.compile(r'(?:src|href)=["\'](http://[^"\']+)["\']', re.IGNORECASE)

    for page in pages:
        url = page.final_url or page.url or ""
        html = page.html or ""
        if not html:
            continue

        # Sirf HTTPS page pe check karo
        if not url.startswith("https://"):
            continue

        for match in pattern.finditer(html):
            mixed_url = match.group(1)
            findings.append(
                make_finding(
                    "MIXED_CONTENT",
                    url,
                    f"HTTPS page pe HTTP content hai: {mixed_url[:200]}",
                )
            )

    return findings
