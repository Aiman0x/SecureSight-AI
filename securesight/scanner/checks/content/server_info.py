import re
from scanner.severity_rules import rate

_VER = re.compile(r"\d+\.\d+")

def check(pages):
    findings = []
    for page in pages:
        url = getattr(page, "final_url", "") or getattr(page, "url", "")
        headers = getattr(page, "headers", {}) or {}
        low = {str(k).lower(): v for k, v in headers.items()}
        server = low.get("server", "")
        if server and _VER.search(str(server)):
            sev, conf, ver = rate("INFO_SERVER_VERSION", {})
            findings.append({"check_id": "INFO_SERVER_VERSION", "url": url, "evidence": f"Server header: {server}", "severity": sev, "confidence": conf, "verification": ver})
        for h in ["x-powered-by", "x-aspnet-version", "x-generator"]:
            v = low.get(h, "")
            if v:
                sev, conf, ver = rate("INFO_POWERED_BY", {})
                findings.append({"check_id": "INFO_POWERED_BY", "url": url, "evidence": f"{h}: {v}", "severity": sev, "confidence": conf, "verification": ver})
        html = getattr(page, "html", "") or ""
        m = re.search(r'<meta[^>]*name=["\']generator["\'][^>]*content=["\']([^"\']+)', html, re.I)
        if m and _VER.search(m.group(1)):
            sev, conf, ver = rate("INFO_POWERED_BY", {})
            findings.append({"check_id": "INFO_POWERED_BY", "url": url, "evidence": f'<meta name="generator" content="{m.group(1)}">', "severity": sev, "confidence": conf, "verification": ver})
    return findings
