# transport.py - TLS + Security Headers checks
try:
    from severity_rules import rate
except ImportError:
    try:
        from scanners.severity_rules import rate
    except ImportError:
        from scanner.severity_rules import rate

def _get(obj, key, default=None):
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)

def _headers_of(page):
    h = _get(page, "headers", {}) or {}
    if isinstance(h, dict):
        return {str(k).lower(): str(v) for k, v in h.items()}
    return {}

def _mk(check_id, url, evidence, ctx=None):
    try:
        sev, conf, ver = rate(check_id, ctx or {})
    except Exception:
        sev, conf, ver = "Medium", "Medium", "header"
    return {"check_id": check_id, "severity": sev, "confidence": conf, "verification": ver, "url": url, "evidence": evidence}

def run_transport_header_checks(pages):
    findings = []
    for page in pages or []:
        url = _get(page, "final_url", "") or _get(page, "url", "") or ""
        is_https = str(url).lower().startswith("https://")
        h = _headers_of(page)

        # --- TLS checks (only if tls info is present) ---
        tls = _get(page, "tls", None) or _get(page, "tls_info", None) or {}
        if isinstance(tls, dict) and tls:
            if tls.get("cert_expired"):
                findings.append(_mk("TLS_CERT_EXPIRED", url, "TLS certificate is expired."))
            if tls.get("cert_invalid") or tls.get("cert_error"):
                findings.append(_mk("TLS_CERT_INVALID", url, f"TLS certificate invalid: {tls.get('cert_error', '')}"))
            if tls.get("self_signed"):
                findings.append(_mk("TLS_CERT_SELF_SIGNED", url, "TLS certificate is self-signed."))
            ver = str(tls.get("version", "") or tls.get("tls_version", ""))
            if ver and ver.replace(".", "") in ("10", "11", "SSL30", "SSLv3"):
                findings.append(_mk("TLS_VERSION_OLD", url, f"Old TLS version in use: {ver}"))
            if tls.get("cipher_weak") or tls.get("weak_cipher"):
                findings.append(_mk("TLS_CIPHER_WEAK", url, "Weak TLS cipher in use."))

        if not is_https:
            continue

        # --- HSTS ---
        hsts = h.get("strict-transport-security", "")
        if not hsts:
            findings.append(_mk("HDR_HSTS_MISSING", url, "Strict-Transport-Security header missing."))
        elif "max-age=" not in hsts.lower() or "includesubdomains" not in hsts.lower():
            findings.append(_mk("HDR_HSTS_WEAK", url, f"Strict-Transport-Security weak: {hsts}"))

        # --- CSP ---
        csp = h.get("content-security-policy", "")
        if not csp:
            findings.append(_mk("HDR_CSP_MISSING", url, "Content-Security-Policy header missing."))
        elif "unsafe-inline" in csp or "unsafe-eval" in csp or "*" in csp:
            findings.append(_mk("HDR_CSP_UNSAFE", url, f"Content-Security-Policy unsafe: {csp}"))
        elif "default-src" not in csp:
            findings.append(_mk("HDR_CSP_WEAK", url, f"Content-Security-Policy weak (no default-src): {csp}"))

        # --- X-Frame-Options ---
        xfo = h.get("x-frame-options", "")
        has_frame_ancestors = "frame-ancestors" in csp
        if not xfo and not has_frame_ancestors:
            findings.append(_mk("HDR_XFO_MISSING", url, "X-Frame-Options header missing (and no frame-ancestors in CSP)."))
        elif xfo and xfo.strip().upper() not in ("DENY", "SAMEORIGIN"):
            findings.append(_mk("HDR_XFO_INVALID", url, f"X-Frame-Options invalid: {xfo}"))

        # --- X-Content-Type-Options ---
        xcto = h.get("x-content-type-options", "")
        if not xcto:
            findings.append(_mk("HDR_XCTO_MISSING", url, "X-Content-Type-Options header missing."))
        elif xcto.strip().lower() != "nosniff":
            findings.append(_mk("HDR_XCTO_INVALID", url, f"X-Content-Type-Options invalid: {xcto}"))

        # --- Referrer-Policy ---
        ref = h.get("referrer-policy", "")
        if not ref:
            findings.append(_mk("HDR_REFERRER_MISSING", url, "Referrer-Policy header missing."))
        elif ref.strip().lower() in ("unsafe-url", "no-referrer-when-downgrade"):
            findings.append(_mk("HDR_REFERRER_UNSAFE", url, f"Referrer-Policy unsafe: {ref}"))
    return findings
