# cookies.py - Cookie Security checks
try:
    from severity_rules import rate
except ImportError:
    try:
        from scanners.severity_rules import rate
    except ImportError:
        from scanner.severity_rules import rate

SESSION_PATTERNS = ["sess", "sid", "token", "auth", "jwt", "login"]
SKIP_PATTERNS = ["_ga", "lang", "theme", "pref"]

def _get(c, key, default=None):
    if isinstance(c, dict):
        return c.get(key, default)
    return getattr(c, key, default)

def _is_session(name):
    n = (name or "").lower()
    return any(p in n for p in SESSION_PATTERNS)

def _is_skip(name):
    n = (name or "").lower()
    return any(p in n for p in SKIP_PATTERNS)

def check(pages):
    findings = []
    for page in pages:
        url = page.final_url if hasattr(page, "final_url") else page.get("final_url", "")
        is_https = str(url).startswith("https://")
        cookies = page.cookies if hasattr(page, "cookies") else page.get("cookies", [])
        for cookie in cookies or []:
            name = _get(cookie, "name", "cookie")
            secure = _get(cookie, "secure", False)
            httponly = _get(cookie, "httponly", False)
            samesite = _get(cookie, "samesite", None)
            likely_session = _is_session(name)
            # analytics / preference cookies -> skip HttpOnly, lower priority
            is_skip = _is_skip(name)

            ctx = {"likely_session": likely_session, "is_https": is_https}

            # COOKIE_NO_SECURE - only for HTTPS pages
            if is_https and not secure:
                sev, conf, ver = rate("COOKIE_NO_SECURE", ctx)
                findings.append({
                    "check_id": "COOKIE_NO_SECURE",
                    "severity": sev, "confidence": conf, "verification": ver,
                    "url": url, "evidence": f"Set-Cookie: {name}=******; Path=/; (Secure: no, HttpOnly: {'yes' if httponly else 'no'}, SameSite: {samesite or 'not set'})",
                    "cookie_name": name,
                })

            # COOKIE_NO_HTTPONLY - skip for analytics / preference cookies
            if not httponly and not is_skip:
                sev, conf, ver = rate("COOKIE_NO_HTTPONLY", ctx)
                findings.append({
                    "check_id": "COOKIE_NO_HTTPONLY",
                    "severity": sev, "confidence": conf, "verification": ver,
                    "url": url, "evidence": f"Set-Cookie: {name}=******; Path=/; (Secure: {'yes' if secure else 'no'}, HttpOnly: no, SameSite: {samesite or 'not set'})",
                    "cookie_name": name,
                })

            # COOKIE_NO_SAMESITE - skip for analytics / preference cookies
            if not samesite and not is_skip:
                sev, conf, ver = rate("COOKIE_NO_SAMESITE", ctx)
                findings.append({
                    "check_id": "COOKIE_NO_SAMESITE",
                    "severity": sev, "confidence": conf, "verification": ver,
                    "url": url, "evidence": f"Set-Cookie: {name}=******; Path=/; (Secure: {'yes' if secure else 'no'}, HttpOnly: {'yes' if httponly else 'no'}, SameSite: not set)",
                    "cookie_name": name,
                })
    return findings