# server_info.py - Server / technology VERSION disclosure check
# PRD: report "excessive server and technology version disclosure".
# A bare "Server: nginx" (no version) is NOT reported.
import re

try:
    from securesight.scanner.finding_factory import make_finding
except ImportError:
    from ...finding_factory import make_finding

_VERSION = re.compile(r"\d+(\.\d+)+|/\d+")  # 2.4.41, 8.1, Apache/2


def check(pages):
    findings = []

    for page in pages:
        url = page.final_url or page.url or ""
        headers = page.headers or {}
        html = page.html or ""

        lower_headers = {str(k).lower(): str(v) for k, v in headers.items()}

        for header, label in (("server", "Server"), ("x-powered-by", "X-Powered-By")):
            value = lower_headers.get(header, "")
            if value and _VERSION.search(value):
                findings.append(
                    make_finding(
                        "INFO_SERVER_VERSION",
                        url,
                        f"{label} header discloses version information: {value[:200]}",
                        detail=header,
                    )
                )

        # Generator meta tag (WordPress etc.) - only when a version is exposed
        if "generator" in html.lower():
            m = re.search(
                r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']',
                html,
                re.IGNORECASE,
            )
            if m and _VERSION.search(m.group(1)):
                findings.append(
                    make_finding(
                        "INFO_GENERATOR",
                        url,
                        f"Generator meta tag exposes version information: {m.group(1)[:200]}",
                        detail="generator",
                    )
                )

    return findings
