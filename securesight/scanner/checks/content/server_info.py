# server_info.py - Server info check, Finding return karta hai
import re
from scanner.finding_factory import make_finding

def _get(obj, name, default=None):
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)

_VER = re.compile(r"\d+\.\d+")

def check(pages):
    findings = []
    for page in pages:
        url = _get(page, "final_url", "") or _get(page, "url", "")
        headers = _get(page, "headers", {}) or {}
        low = {str(k).lower(): v for k, v in headers.items()}
        html = _get(page, "html", "") or ""

        server = low.get("server", "")
        if server and _VER.search(str(server)):
            findings.append(make_finding("INFO_SERVER_VERSION", url, f"Server header: {server}"))

        for k in ["x-powered-by", "x-aspnet-version", "x-generator"]:
            if k in low:
                findings.append(make_finding("INFO_POWERED_BY", url, f"{k}: {low[k]}"))

        m = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']', html, re.IGNORECASE)
        if m:
            findings.append(make_finding("INFO_GENERATOR", url, f"Meta generator: {m.group(1)}"))

    return findings
