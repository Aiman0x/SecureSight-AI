# sri.py - Subresource Integrity check
import re

try:
    from securesight.scanner.finding_factory import make_finding
except ImportError:
    from ...finding_factory import make_finding

def check(pages):
    findings = []

    # <script src="..."> aur <link rel="stylesheet" href="...">
    script_pattern = re.compile(r'<script[^>]+src=["\']([^"\']+)["\'][^>]*>', re.IGNORECASE)
    link_pattern = re.compile(r'<link[^>]+href=["\']([^"\']+)["\'][^>]*>', re.IGNORECASE)

    for page in pages:
        url = page.final_url or page.url or ""
        html = page.html or ""
        if not html:
            continue

        for match in script_pattern.finditer(html):
            tag = match.group(0)
            src = match.group(1)
            # Agar external hai aur integrity nahi hai
            if src.startswith("http") and "integrity=" not in tag.lower():
                findings.append(
                    make_finding(
                        "SRI_MISSING",
                        url,
                        f"External script me SRI missing hai: {src[:200]}",
                    )
                )

        for match in link_pattern.finditer(html):
            tag = match.group(0)
            href = match.group(1)
            if href.startswith("http") and "stylesheet" in tag.lower() and "integrity=" not in tag.lower():
                findings.append(
                    make_finding(
                        "SRI_MISSING",
                        url,
                        f"External stylesheet me SRI missing hai: {href[:200]}",
                    )
                )

    return findings
