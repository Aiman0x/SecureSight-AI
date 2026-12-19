# sri.py - Subresource Integrity (SRI) check
import re

try:
    from securesight.scanner.finding_factory import make_finding
except ImportError:
    from ...finding_factory import make_finding

def check(pages):
    findings = []
    # <script src="https://..."> ya <link rel="stylesheet" href="https://...">
    # jo doosri website (cross-origin) se aa raha hai
    script_pattern = re.compile(
        r'<script[^>]+src=["\'](https://[^"\']+)["\'][^>]*>',
        re.IGNORECASE,
    )
    link_pattern = re.compile(
        r'<link[^>]+rel=["\']stylesheet["\'][^>]+href=["\'](https://[^"\']+)["\'][^>]*>',
        re.IGNORECASE,
    )

    for page in pages:
        url = page.get("final_url") or page.get("url")
        html = page.get("html") or ""
        if not html:
            continue

        # <script> wale check karo
        for match in script_pattern.finditer(html):
            full_tag = match.group(0)
            src = match.group(1)
            # Agar integrity attribute nahi hai to SRI missing hai
            if "integrity" not in full_tag.lower():
                findings.append(
                    make_finding(
                        "SRI_MISSING",
                        url,
                        f"External script me integrity nahi hai: {src[:200]}",
                    )
                )

        # <link stylesheet> wale check karo
        for match in link_pattern.finditer(html):
            full_tag = match.group(0)
            href = match.group(1)
            if "integrity" not in full_tag.lower():
                findings.append(
                    make_finding(
                        "SRI_MISSING",
                        url,
                        f"External stylesheet me integrity nahi hai: {href[:200]}",
                    )
                )

    return findings
