"""Passive HTTPS and TLS metadata checks. No network requests are made."""
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit
from ._common import valid_page, finding

def _expiry(value):
    if not value:
        return None
    try:
        text = str(value).strip().replace("Z", "+00:00")
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except (TypeError, ValueError):
        return None

def check(pages):
    out = []
    now = datetime.now(timezone.utc)
    for page in pages:
        if not valid_page(page):
            continue
        final = urlsplit(page.final_url)
        requested = urlsplit(page.url)
        if final.scheme.lower() == "http":
            out.append(finding("TLS_NOT_USED", page,
                f"Final URL uses HTTP: {page.final_url}",
                {"has_sensitive_forms": any(getattr(form, "has_password", False) for form in page.forms)}))
        if requested.scheme.lower() == "http" and final.scheme.lower() == "http":
            out.append(finding("TLS_HTTP_NO_REDIRECT", page,
                f"Requested URL {page.url} remained on HTTP at {page.final_url}; observed status: {page.status_code}"))
        # TLS certificate metadata is meaningful only for an HTTPS final URL.
        if final.scheme.lower() != "https":
            continue
        info = page.tls_info or {}
        kind = info.get("error_kind")
        if kind == "invalid_certificate":
            evidence = f"TLS certificate verification failed: {info.get('error') or 'invalid certificate'}"
            if info.get("expires"):
                evidence += f"; reported expiry: {info['expires']}"
            out.append(finding("TLS_CERT_INVALID", page, evidence))
        elif kind == "unverifiable":
            out.append(finding("TLS_CERT_UNVERIFIABLE", page,
                f"TLS certificate could not be verified: {info.get('error') or 'verification result unavailable'}"))
        elif info.get("verified") is True:
            expiry = _expiry(info.get("expires"))
            if expiry and now <= expiry <= now + timedelta(days=14):
                out.append(finding("TLS_CERT_EXPIRING_SOON", page,
                    f"Verified TLS certificate expires at {expiry.isoformat()} (within 14 days)."))
    return out
