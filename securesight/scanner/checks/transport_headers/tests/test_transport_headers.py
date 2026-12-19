from datetime import datetime, timedelta, timezone
from models import PageData

from scanner.checks.transport_headers import run_transport_header_checks
from scanner.checks.transport_headers.csp import parse_csp

def page(**kwargs):
    data = dict(url="https://example.test/", final_url="https://example.test/",
                status_code=200, headers={"content-type":"text/html"}, html="<html></html>")
    data.update(kwargs)
    return PageData(**data)

def ids(pages):
    return {f.check_id for f in run_transport_header_checks(pages)}

def test_safe_headers_produce_no_header_findings():
    p = page(headers={
        "content-type":"text/html",
        "strict-transport-security":"max-age=31536000; includeSubDomains",
        "content-security-policy":"default-src 'self'; script-src 'self'",
        "x-frame-options":"DENY",
        "x-content-type-options":"nosniff",
        "referrer-policy":"strict-origin-when-cross-origin",
    }, tls_info={"verified":True, "expires":(datetime.now(timezone.utc)+timedelta(days=60)).isoformat()})
    assert ids([p]) == set()

def test_missing_and_weak_headers_are_reported_with_evidence():
    p = page(headers={"content-type":"text/html",
                      "strict-transport-security":"max-age=0",
                      "content-security-policy":"default-src *; script-src 'unsafe-inline'",
                      "x-frame-options":"ALLOW-FROM https://other.test",
                      "x-content-type-options":"invalid",
                      "referrer-policy":"unsafe-url"})
    findings = run_transport_header_checks([p])
    found = {f.check_id:f for f in findings}
    expected = {"HDR_HSTS_WEAK","HDR_CSP_WEAK","HDR_XFO_WEAK","HDR_XCTO_INVALID","HDR_REFERRER_WEAK"}
    assert expected <= set(found)
    assert all(found[key].evidence.strip() for key in expected)

def test_unknown_error_redirect_and_non_html_pages_are_skipped():
    unknown = page(status_code=None)
    errored = page(error="request failed")
    redirect = page(status_code=302)
    non_html = page(headers={"content-type":"application/json"})
    assert ids([unknown, errored, redirect, non_html]) == set()

def test_csp_directives_are_parsed_by_semicolon_and_whitespace():
    parsed = parse_csp("default-src 'self'; script-src 'self' 'unsafe-inline'; img-src *")
    assert parsed["script-src"] == ["'self'", "'unsafe-inline'"]
    assert parsed["img-src"] == ["*"]

def test_meta_referrer_prevents_missing_finding():
    p = page(html='<html><head><meta name="referrer" content="strict-origin"></head></html>')
    assert "HDR_REFERRER_MISSING" not in ids([p])

def test_tls_metadata_checks():
    invalid = page(tls_info={"error_kind":"invalid_certificate","error":"hostname mismatch"})
    unverifiable = page(tls_info={"error_kind":"unverifiable","error":"probe unavailable"})
    expiring = page(tls_info={"verified":True,"expires":(datetime.now(timezone.utc)+timedelta(days=5)).isoformat()})
    found = {f.check_id for f in run_transport_header_checks([invalid, unverifiable, expiring])}
    assert {"TLS_CERT_INVALID","TLS_CERT_UNVERIFIABLE","TLS_CERT_EXPIRING_SOON"} <= found
