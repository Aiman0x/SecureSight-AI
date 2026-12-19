import re
from scanner.severity_rules import rate

_SESSION_RE = re.compile(r"(sess|sid|token|auth|jwt|login|session)", re.I)
_LOW_RE = re.compile(r"(_ga|_gid|lang|theme|pref|consent)", re.I)

def check(pages):
    findings = []
    for page in pages:
        url = getattr(page, "final_url", "") or getattr(page, "url", "")
        is_https = url.startswith("https://")
        for c in getattr(page, "cookies", []) or []:
            if hasattr(c, "name"):
                name = c.name
                secure = getattr(c, "secure", False)
                httponly = getattr(c, "httponly", False)
                samesite = getattr(c, "samesite", None)
                likely = bool(getattr(c, "likely_session", False) or _SESSION_RE.search(name))
            else:
                name = c.get("name", "")
                secure = c.get("secure", False)
                httponly = c.get("httponly", False)
                samesite = c.get("samesite")
                likely = bool(_SESSION_RE.search(name))
            if not name:
                continue
            if _LOW_RE.search(name) and not likely:
                continue
            ev = f"Set-Cookie: {name}=******; Path=/; (Secure: {'yes' if secure else 'no'}, HttpOnly: {'yes' if httponly else 'no'}, SameSite: {samesite or 'not set'})"
            if is_https and not secure:
                sev, conf, ver = rate("COOKIE_NO_SECURE", {"likely_session": likely, "is_https": True})
                findings.append({"check_id": "COOKIE_NO_SECURE", "url": url, "evidence": ev, "severity": sev, "confidence": conf, "verification": ver})
            if likely and not httponly:
                sev, conf, ver = rate("COOKIE_NO_HTTPONLY", {"likely_session": likely})
                findings.append({"check_id": "COOKIE_NO_HTTPONLY", "url": url, "evidence": ev, "severity": sev, "confidence": conf, "verification": ver})
            if not samesite:
                sev, conf, ver = rate("COOKIE_NO_SAMESITE", {"likely_session": likely})
                findings.append({"check_id": "COOKIE_NO_SAMESITE", "url": url, "evidence": ev, "severity": sev, "confidence": conf, "verification": ver})
    return findings