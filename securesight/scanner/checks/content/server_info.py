# server_info.py - Server / Generator info leak check
try:
    from securesight.scanner.finding_factory import make_finding
except ImportError:
    from ...finding_factory import make_finding

def check(pages):
    findings = []

    for page in pages:
        url = page.final_url or page.url or ""
        headers = page.headers or {}
        html = page.html or ""

        # Headers ko lower case me kar lo taake Server / server dono mil jaye
        lower_headers = {str(k).lower(): str(v) for k, v in headers.items()}

        server = lower_headers.get("server", "")
        powered_by = lower_headers.get("x-powered-by", "")

        if server:
            findings.append(
                make_finding(
                    "INFO_SERVER",
                    url,
                    f"Server header leak ho raha hai: {server[:200]}",
                )
            )

        if powered_by:
            findings.append(
                make_finding(
                    "INFO_SERVER",
                    url,
                    f"X-Powered-By header leak ho raha hai: {powered_by[:200]}",
                )
            )

        # Generator meta tag - WordPress waghera
        if "generator" in html.lower():
            import re
            m = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']', html, re.IGNORECASE)
            if m:
                findings.append(
                    make_finding(
                        "INFO_GENERATOR",
                        url,
                        f"Generator meta tag leak ho raha hai: {m.group(1)[:200]}",
                    )
                )

    return findings
