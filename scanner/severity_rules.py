# severity_rules.py - single source of truth for severity
# Hard rule: nothing is ever Critical in passive MVP

def rate(check_id, context=None):
    ctx = context or {}
    sev, conf, ver = "Low", "Low", "Manual review"

    # --- TLS ---
    if check_id == "TLS_NOT_USED":
        if not ctx.get("has_sensitive_forms") and not ctx.get("has_cookies"):
            sev, conf, ver = "Informational", "High", "Confirmed"
        else:
            sev, conf, ver = "High", "High", "Confirmed"
    elif check_id == "TLS_HTTP_NO_REDIRECT":
        sev, conf, ver = "Medium", "High", "Confirmed"
    elif check_id == "TLS_CERT_INVALID":
        sev, conf, ver = "High", "High", "Confirmed"
    elif check_id == "TLS_CERT_UNVERIFIABLE":
        sev, conf, ver = "Low", "Low", "Needs manual verification"
    elif check_id == "TLS_CERT_EXPIRING_SOON":
        sev, conf, ver = "Low", "High", "Confirmed"

    # --- Headers ---
    elif check_id == "HDR_HSTS_MISSING":
        sev, conf, ver = "Medium", "High", "Confirmed"
    elif check_id == "HDR_HSTS_WEAK":
        sev, conf, ver = "Low", "High", "Confirmed"
    elif check_id == "HDR_CSP_MISSING":
        if not ctx.get("has_forms") and not ctx.get("has_inline_scripts"):
            sev, conf, ver = "Low", "High", "Confirmed"
        else:
            sev, conf, ver = "Medium", "High", "Confirmed"
    elif check_id == "HDR_CSP_WEAK":
        sev, conf, ver = "Low", "Medium", "Potential"
    elif check_id == "HDR_CSP_REPORT_ONLY":
        sev, conf, ver = "Informational", "High", "Confirmed"
    elif check_id == "HDR_XFO_MISSING":
        if ctx.get("has_login_form"):
            sev, conf, ver = "Medium", "High", "Confirmed"
        else:
            sev, conf, ver = "Low", "High", "Confirmed"
    elif check_id == "HDR_XFO_WEAK":
        sev, conf, ver = "Low", "Medium", "Potential"
    elif check_id in ("HDR_XCTO_MISSING", "HDR_XCTO_INVALID"):
        sev, conf, ver = "Low", "High", "Confirmed"
    elif check_id == "HDR_REFERRER_MISSING":
        sev, conf, ver = "Informational", "High", "Confirmed"
    elif check_id == "HDR_REFERRER_WEAK":
        sev, conf, ver = "Low", "Medium", "Potential"

    # --- Cookies ---
    elif check_id == "COOKIE_NO_SECURE":
        if ctx.get("likely_session") and ctx.get("is_https"):
            sev, conf, ver = "High", "High", "Confirmed"
        else:
            sev, conf, ver = "Medium", "High", "Confirmed"
    elif check_id == "COOKIE_NO_HTTPONLY":
        if not ctx.get("likely_session"):
            sev, conf, ver = "Informational", "High", "Confirmed"
        else:
            sev, conf, ver = "Medium", "High", "Confirmed"
    elif check_id == "COOKIE_NO_SAMESITE":
        if ctx.get("likely_session"):
            sev, conf, ver = "Medium", "High", "Confirmed"
        else:
            sev, conf, ver = "Low", "High", "Confirmed"

    # --- Mixed Content ---
    elif check_id == "MIXED_ACTIVE":
        sev, conf, ver = "High", "High", "Confirmed"
    elif check_id == "MIXED_PASSIVE":
        sev, conf, ver = "Low", "High", "Confirmed"

    # --- Forms ---
    elif check_id == "FORM_PASSWORD_OVER_HTTP":
        sev, conf, ver = "High", "High", "Confirmed"
    elif check_id == "FORM_SENSITIVE_OVER_HTTP":
        sev, conf, ver = "Medium", "Medium", "Potential"
    elif check_id == "FORM_PASSWORD_GET":
        sev, conf, ver = "Low", "High", "Confirmed"

    # --- Info ---
    elif check_id == "INFO_SERVER_VERSION":
        sev, conf, ver = "Low", "High", "Confirmed"
    elif check_id == "INFO_POWERED_BY":
        sev, conf, ver = "Informational", "High", "Confirmed"

    return sev, conf, ver