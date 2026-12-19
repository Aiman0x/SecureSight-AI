"""Central rulebook: severity / confidence / verification. Plain code, no LLM. (P3 owns)"""
from models import Severity as S, Confidence as C, Verification as V

CONF, POT, MAN = V.CONFIRMED, V.POTENTIAL, V.MANUAL

BASE = {
    # check_id:                 (severity, confidence, verification)
    "TLS_NOT_USED":             (S.HIGH,   C.HIGH,   CONF),
    "TLS_HTTP_NO_REDIRECT":     (S.MEDIUM, C.HIGH,   CONF),
    "TLS_CERT_INVALID":         (S.HIGH,   C.HIGH,   CONF),
    "TLS_CERT_UNVERIFIABLE":    (S.LOW,    C.LOW,    MAN),
    "TLS_CERT_EXPIRING_SOON":   (S.LOW,    C.HIGH,   CONF),
    "HDR_HSTS_MISSING":         (S.MEDIUM, C.HIGH,   CONF),
    "HDR_HSTS_WEAK":            (S.LOW,    C.HIGH,   CONF),
    "HDR_CSP_MISSING":          (S.MEDIUM, C.HIGH,   CONF),
    "HDR_CSP_WEAK":             (S.LOW,    C.MEDIUM, POT),
    "HDR_CSP_REPORT_ONLY":      (S.INFO,   C.HIGH,   CONF),
    "HDR_XFO_MISSING":          (S.LOW,    C.HIGH,   CONF),
    "HDR_XFO_WEAK":             (S.LOW,    C.MEDIUM, POT),
    "HDR_XCTO_MISSING":         (S.LOW,    C.HIGH,   CONF),
    "HDR_XCTO_INVALID":         (S.LOW,    C.HIGH,   CONF),
    "HDR_REFERRER_MISSING":     (S.INFO,   C.HIGH,   CONF),
    "HDR_REFERRER_WEAK":        (S.LOW,    C.MEDIUM, POT),
    "COOKIE_NO_SECURE":         (S.MEDIUM, C.HIGH,   CONF),
    "COOKIE_NO_HTTPONLY":       (S.MEDIUM, C.HIGH,   CONF),
    "COOKIE_NO_SAMESITE":       (S.LOW,    C.HIGH,   CONF),
    "COOKIE_SAMESITE_NONE_INSECURE": (S.MEDIUM, C.HIGH, CONF),
    "MIXED_ACTIVE":             (S.HIGH,   C.HIGH,   CONF),
    "MIXED_PASSIVE":            (S.LOW,    C.HIGH,   CONF),
    "MIXED_CONTENT":            (S.MEDIUM, C.HIGH,   CONF),
    "FORM_PASSWORD_OVER_HTTP":  (S.HIGH,   C.HIGH,   CONF),
    "FORM_SENSITIVE_OVER_HTTP": (S.MEDIUM, C.MEDIUM, POT),
    "FORM_PASSWORD_GET":        (S.LOW,    C.HIGH,   CONF),
    "FORM_INSECURE":            (S.HIGH,   C.HIGH,   CONF),
    "INFO_SERVER_VERSION":      (S.LOW,    C.HIGH,   CONF),
    "INFO_POWERED_BY":          (S.INFO,   C.HIGH,   CONF),
    "INFO_GENERATOR":           (S.INFO,   C.HIGH,   CONF),
    "INFO_SERVER":              (S.INFO,   C.HIGH,   CONF),
    "SRI_MISSING":              (S.MEDIUM, C.HIGH,   CONF),
}

def rate(check_id: str, context: dict | None = None):
    """Returns (Severity, Confidence, Verification). Unknown id -> KeyError (engine drops it)."""
    ctx = context or {}
    sev, conf, ver = BASE[check_id]

    if check_id == "TLS_NOT_USED" and not ctx.get("has_sensitive_forms", True):
        sev = S.INFO
    if check_id == "HDR_CSP_MISSING" and not ctx.get("has_forms_or_inline_scripts", True):
        sev = S.LOW
    if check_id == "HDR_XFO_MISSING" and ctx.get("has_login_form"):
        sev = S.MEDIUM
    if check_id == "COOKIE_NO_SECURE" and ctx.get("likely_session") and ctx.get("site_is_https"):
        sev = S.HIGH
    if check_id == "COOKIE_NO_HTTPONLY" and not ctx.get("likely_session"):
        sev = S.INFO
    if check_id == "COOKIE_NO_SAMESITE" and ctx.get("likely_session"):
        sev = S.MEDIUM

    if check_id == "TLS_CERT_UNVERIFIABLE":      # hard rule: never above Low
        sev = S.LOW
    if sev == S.CRITICAL:                        # hard rule: nothing Critical in passive MVP
        sev = S.HIGH
    return sev, conf, ver
