# severity_rules.py - single source of truth for severity

_RULES = {
    "COOKIE_NO_SECURE": ("Medium", "High", "Check Set-Cookie header"),
    "COOKIE_NO_HTTPONLY": ("Low", "High", "Check Set-Cookie header"),
    "COOKIE_SAMESITE": ("Low", "Medium", "Check Set-Cookie header"),
    "MIXED_ACTIVE": ("High", "High", "Check page source for http:// resource"),
    "MIXED_PASSIVE": ("Low", "High", "Check page source for http:// resource"),
    "FORM_PASSWORD_OVER_HTTP": ("High", "High", "Check form action and page URL"),
    "FORM_SENSITIVE_OVER_HTTP": ("Medium", "High", "Check form action and page URL"),
    "FORM_PASSWORD_GET": ("Medium", "High", "Check form method"),
    "INFO_SERVER_VERSION": ("Informational", "High", "Check Server header"),
    "INFO_POWERED_BY": ("Informational", "High", "Check headers / meta generator"),
    # Transport wale - agar leader ne banaye hon to
    "HSTS_MISSING": ("Medium", "High", "Check Strict-Transport-Security header"),
    "CSP_MISSING": ("Medium", "High", "Check Content-Security-Policy header"),
    "X_FRAME_OPTIONS_MISSING": ("Low", "High", "Check X-Frame-Options header"),
}

def rate(check_id, context=None):
    sev, conf, ver = _RULES.get(check_id, ("Low", "Low", "Manual review"))
    return sev, conf, ver