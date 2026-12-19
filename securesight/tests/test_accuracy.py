"""Scanner accuracy tests (PRD Section 6 "Validation Strategy"). Owner: P5.

For every supported check we test four things:
  1. a correctly configured example     -> NO finding
  2. a misconfigured example            -> the expected finding
  3. an unknown / incomplete response   -> NO finding (missing info is not proof of a problem)
  4. nothing unsupported is ever reported (evidence, knowledge-base entry, no 'Critical', ...)

Failing tests here point at a bug in the SCANNER (P2 = headers/TLS, P3 = content checks + engine),
not at the tests. See docs/qa_report.md for who owns what.
"""
import pytest

from models import (Confidence, CookieData, FormData, PageData, Severity, Verification)
from scanner import knowledge_base
from scanner.engine import ENGINE_ERRORS
from tests.helpers import ALL_FIXTURES, check_ids, good_https_page, load_pages, scan_pages


def run(name):
    return scan_pages(load_pages(name))


def only(findings, check_id):
    return [f for f in findings if f.check_id == check_id]


# ---------------------------------------------------------------- 1. fixtures: good / bad / unknown
def test_good_site_has_no_findings():
    assert run("good") == []


# check_id -> text that must appear in the finding's url or affected_urls (proves the RIGHT page was flagged)
BAD_EXPECTED = {
    "TLS_NOT_USED": "http://bad.test/",
    "TLS_CERT_INVALID": "secure-bad.test",
    "HDR_CSP_MISSING": "http://bad.test/",
    "HDR_CSP_WEAK": "secure-bad.test",
    "HDR_HSTS_WEAK": "secure-bad.test",
    "HDR_XFO_MISSING": "http://bad.test/login",
    "HDR_XFO_WEAK": "http://bad.test/",
    "HDR_XCTO_MISSING": "http://bad.test/login",
    "HDR_XCTO_INVALID": "http://bad.test/",
    "HDR_REFERRER_MISSING": "http://bad.test/",
    "HDR_REFERRER_WEAK": "secure-bad.test",
    "COOKIE_NO_SECURE": "secure-bad.test",
    "COOKIE_NO_HTTPONLY": "bad.test",
    "COOKIE_NO_SAMESITE": "bad.test",
    "INFO_SERVER_VERSION": "http://bad.test/",
    "INFO_POWERED_BY": "http://bad.test/",
    "INFO_GENERATOR": "http://bad.test/",
    "FORM_PASSWORD_GET": "http://bad.test/login",
    "MIXED_ACTIVE": "secure-bad.test",
    "MIXED_PASSIVE": "secure-bad.test",
}


@pytest.mark.parametrize("check_id", sorted(BAD_EXPECTED))
def test_bad_site_reports(check_id):
    hits = only(run("bad"), check_id)
    assert hits, f"{check_id} was NOT reported on tests/fixtures/pages/bad.json (ENGINE_ERRORS={ENGINE_ERRORS})"
    where = BAD_EXPECTED[check_id]
    assert any(where in f.url or any(where in u for u in f.affected_urls) for f in hits), \
        f"{check_id} reported, but not on a page containing '{where}': {[f.url for f in hits]}"


def test_bad_site_password_form_over_http_is_reported():
    """PRD 'Insecure Forms': a password form on a plain-HTTP page."""
    ids = check_ids(run("bad"))
    assert ids & {"FORM_PASSWORD_OVER_HTTP", "FORM_SENSITIVE_OVER_HTTP"}, "no 'form over HTTP' finding"


def test_unknown_responses_do_not_create_findings():
    """Timeouts, redirects, 404s and JSON responses must not produce header findings."""
    findings = run("unknown")
    flagged = {f.url for f in findings}
    for page_name in ("down", "old", "missing", "api"):
        assert not any(page_name in u for u in flagged), f"finding on /{page_name}: {flagged}"
    assert check_ids(findings) == {"TLS_CERT_UNVERIFIABLE"}


def test_unverifiable_certificate_is_not_called_invalid():
    """PRD FR-3: invalid certificate and 'cannot be verified' must be different findings."""
    (f,) = run("unknown")
    assert f.check_id == "TLS_CERT_UNVERIFIABLE"
    assert f.verification == Verification.MANUAL
    assert f.severity in (Severity.LOW, Severity.INFO)


def test_https_content_fixture_exact():
    """Mixed content + SRI: flags exactly the bad resources, nothing else (no false positives)."""
    findings = run("https_content")
    assert check_ids(findings) == {"MIXED_ACTIVE", "MIXED_PASSIVE", "SRI_MISSING"}, ENGINE_ERRORS
    sri = only(findings, "SRI_MISSING")
    assert "x.js" in sri[0].evidence and not any("y.js" in f.evidence for f in sri)
    for f in findings:
        assert "content.test/clean" not in f.url  # the clean page is not flagged


# ---------------------------------------------------------------- 2. invariants over every fixture
@pytest.mark.parametrize("name", ALL_FIXTURES)
def test_no_check_module_crashed(name):
    """A crashing check is silently skipped by the engine; this test makes it loud."""
    scan_pages(load_pages(name))
    assert ENGINE_ERRORS == [], f"check modules failed: {ENGINE_ERRORS}"


@pytest.mark.parametrize("name", ALL_FIXTURES)
def test_every_finding_is_supported(name):
    pages = load_pages(name)
    page_urls = {p.url for p in pages} | {p.final_url for p in pages}
    findings = scan_pages(pages)
    assert len({f.id for f in findings}) == len(findings), "duplicate finding ids"
    for f in findings:
        assert f.evidence.strip(), f"{f.check_id}: empty evidence"
        assert f.check_id in knowledge_base.all_ids(), f"{f.check_id}: not in knowledge base"
        assert f.url in page_urls, f"{f.check_id}: url {f.url} was never crawled"
        assert f.url in f.affected_urls or not f.affected_urls
        assert f.title and f.explanation and f.impact and f.remediation
        assert f.severity != Severity.CRITICAL, "passive MVP must never produce Critical"
        if f.confidence == Confidence.LOW:
            assert f.verification != Verification.CONFIRMED, f"{f.check_id}: low confidence shown as confirmed"


@pytest.mark.parametrize("name", ALL_FIXTURES)
def test_missing_header_is_not_called_a_vulnerability(name):
    """PRD FR-3: missing headers must not automatically be described as exploitable vulnerabilities."""
    for f in scan_pages(load_pages(name)):
        if f.check_id.endswith("_MISSING"):
            text = f"{f.title} {f.explanation} {f.impact}".lower()
            assert "vulnerable" not in text and "exploitable" not in text, f.check_id


@pytest.mark.parametrize("name", ALL_FIXTURES)
def test_results_are_reproducible(name):
    pages = load_pages(name)
    first = [(f.id, f.check_id, f.severity) for f in scan_pages(pages)]
    second = [(f.id, f.check_id, f.severity) for f in scan_pages(pages)]
    assert first == second


def test_findings_are_deduplicated():
    pages = load_pages("bad")
    once = scan_pages(pages)
    twice = scan_pages(pages + load_pages("bad"))
    assert sorted(f.check_id for f in once) == sorted(f.check_id for f in twice)
    csp = only(once, "HDR_CSP_MISSING")
    assert len(csp) == 1 and len(csp[0].affected_urls) >= 2, "same issue on 2 pages must merge into ONE finding"


# ---------------------------------------------------------------- 3. header checks: good / bad / unknown
HEADER_CASES = [
    # id, header changes (None = remove), expected set of check ids on the page
    ("all_good", {}, set()),
    ("hsts_missing", {"strict-transport-security": None}, {"HDR_HSTS_MISSING"}),
    ("hsts_weak", {"strict-transport-security": "max-age=300"}, {"HDR_HSTS_WEAK"}),
    ("csp_missing", {"content-security-policy": None, "x-frame-options": "DENY"}, {"HDR_CSP_MISSING"}),
    ("csp_weak", {"content-security-policy": "default-src * 'unsafe-inline'"}, {"HDR_CSP_WEAK"}),
    ("xfo_missing", {"x-frame-options": None, "content-security-policy": "default-src 'self'"}, {"HDR_XFO_MISSING"}),
    ("xfo_covered_by_csp", {"x-frame-options": None}, set()),  # CSP has frame-ancestors 'none'
    ("xfo_weak", {"x-frame-options": "ALLOW-FROM https://x.com"}, {"HDR_XFO_WEAK"}),
    ("xcto_missing", {"x-content-type-options": None}, {"HDR_XCTO_MISSING"}),
    ("xcto_invalid", {"x-content-type-options": "sniff"}, {"HDR_XCTO_INVALID"}),
    ("referrer_missing", {"referrer-policy": None}, {"HDR_REFERRER_MISSING"}),
    ("referrer_weak", {"referrer-policy": "unsafe-url"}, {"HDR_REFERRER_WEAK"}),
]


@pytest.mark.parametrize("case_id,changes,expected", HEADER_CASES, ids=[c[0] for c in HEADER_CASES])
def test_header_check(case_id, changes, expected):
    assert check_ids(scan_pages([good_https_page(headers=changes)])) == expected


def test_csp_report_only_is_not_enforced():
    page = good_https_page(headers={"content-security-policy": None, "x-frame-options": "DENY",
                                    "content-security-policy-report-only": "default-src 'self'"})
    ids = check_ids(scan_pages([page]))
    assert ids & {"HDR_CSP_REPORT_ONLY", "HDR_CSP_MISSING"}, "report-only CSP must not be treated as enforced"


@pytest.mark.parametrize("status,headers", [
    (None, {}),                                  # request failed
    (404, {"content-type": "text/html"}),        # error page
    (301, {"location": "https://shop.test/x"}),  # redirect
    (200, {"content-type": "application/json"}), # not HTML
])
def test_header_checks_ignore_unusable_pages(status, headers):
    page = PageData(url="https://shop.test/z", final_url="https://shop.test/z", status_code=status,
                    headers=headers, html="{}" if status == 200 else "")
    assert scan_pages([page]) == []


# ---------------------------------------------------------------- 4. TLS
def test_http_page_is_flagged():
    page = good_https_page(url="http://shop.test/", final_url="http://shop.test/", tls_info=None)
    assert "TLS_NOT_USED" in check_ids(scan_pages([page]))


def test_certificate_expiring_soon_and_not_expiring():
    from datetime import datetime, timedelta, timezone
    soon = (datetime.now(timezone.utc) + timedelta(days=5)).isoformat()
    later = (datetime.now(timezone.utc) + timedelta(days=200)).isoformat()
    tls = {"verified": True, "error": None, "error_kind": None, "issuer": "x", "protocol": "TLSv1.3"}
    assert "TLS_CERT_EXPIRING_SOON" in check_ids(scan_pages([good_https_page(tls_info={**tls, "expires": soon})]))
    assert "TLS_CERT_EXPIRING_SOON" not in check_ids(scan_pages([good_https_page(tls_info={**tls, "expires": later})]))


# ---------------------------------------------------------------- 5. cookies (context aware)
def cookie(**kw):
    base = dict(name="sessionid", value_masked="ab**********", secure=True, httponly=True, samesite="Lax",
                url="https://shop.test/", likely_session=True)
    base.update(kw)
    return CookieData(**base)


def severities(findings, check_id):
    return {f.severity for f in only(findings, check_id)}


def test_cookie_all_flags_set_is_clean():
    assert scan_pages([good_https_page(cookies=[cookie()])]) == []


def test_session_cookie_without_secure_on_https():
    findings = scan_pages([good_https_page(cookies=[cookie(secure=False)])])
    assert check_ids(findings) == {"COOKIE_NO_SECURE"}
    assert severities(findings, "COOKIE_NO_SECURE") == {Severity.HIGH}


def test_cookie_flags_depend_on_purpose():
    """PRD: cookie flags must be evaluated according to cookie purpose and context."""
    session = scan_pages([good_https_page(cookies=[cookie(httponly=False)])])
    tracker = scan_pages([good_https_page(cookies=[cookie(name="_ga", likely_session=False, httponly=False)])])
    assert severities(session, "COOKIE_NO_HTTPONLY") == {Severity.MEDIUM}
    assert severities(tracker, "COOKIE_NO_HTTPONLY") == {Severity.INFO}


def test_secure_flag_is_not_demanded_on_plain_http():
    page = good_https_page(url="http://shop.test/", final_url="http://shop.test/", tls_info=None,
                           cookies=[cookie(secure=False, url="http://shop.test/")])
    assert "COOKIE_NO_SECURE" not in check_ids(scan_pages([page]))


def test_samesite_none_without_secure():
    findings = scan_pages([good_https_page(cookies=[cookie(samesite="None", secure=False)])])
    assert "COOKIE_SAMESITE_NONE_INSECURE" in check_ids(findings)


def test_cookie_value_is_never_in_evidence():
    page = good_https_page(cookies=[cookie(secure=False, value_masked="ab**********")])
    for f in scan_pages([page]):
        assert "ab**********" in f.evidence or "sessionid" in f.evidence
        assert "SUPERSECRET" not in f.evidence


# ---------------------------------------------------------------- 6. forms, mixed content, server info, SRI
def https_page_with(html="", forms=None, **kw):
    return good_https_page(html=f"<html><body>{html}</body></html>", forms=forms or [], **kw)


def form(**kw):
    base = dict(page_url="https://shop.test/", action="https://shop.test/login", method="POST",
                input_types=["email", "password"], has_password=True)
    base.update(kw)
    return FormData(**base)


def test_form_good_and_bad():
    assert scan_pages([https_page_with(forms=[form()])]) == []                       # POST over HTTPS
    http = good_https_page(url="http://shop.test/", final_url="http://shop.test/", tls_info=None,
                           forms=[form(page_url="http://shop.test/", action="http://shop.test/login")],
                           cookies=[])
    assert check_ids(scan_pages([http])) & {"FORM_PASSWORD_OVER_HTTP", "FORM_SENSITIVE_OVER_HTTP"}


def test_form_password_in_get():
    findings = scan_pages([https_page_with(forms=[form(method="GET")])])
    assert "FORM_PASSWORD_GET" in check_ids(findings)


def test_search_form_is_not_sensitive():
    http = good_https_page(url="http://shop.test/", final_url="http://shop.test/", tls_info=None,
                           forms=[form(page_url="http://shop.test/", action="http://shop.test/s", method="GET",
                                       input_types=["text"], has_password=False)])
    assert not (check_ids(scan_pages([http])) & {"FORM_PASSWORD_OVER_HTTP", "FORM_SENSITIVE_OVER_HTTP", "FORM_PASSWORD_GET"})


@pytest.mark.parametrize("html,expected", [
    ("<script src='http://c.test/a.js'></script>", {"MIXED_ACTIVE"}),
    ("<iframe src='http://c.test/f'></iframe>", {"MIXED_ACTIVE"}),
    ("<img src='http://c.test/a.png'>", {"MIXED_PASSIVE"}),
    ("<a href='http://other.test/'>link</a>", set()),            # a link is navigation, not a loaded resource
    ("<img src='https://c.test/a.png'>", set()),
])
def test_mixed_content(html, expected):
    assert check_ids(scan_pages([https_page_with(html)])) == expected


def test_mixed_content_not_reported_on_plain_http_pages():
    page = good_https_page(url="http://shop.test/", final_url="http://shop.test/", tls_info=None,
                           html="<img src='http://c.test/a.png'>", headers={})
    assert not (check_ids(scan_pages([page])) & {"MIXED_ACTIVE", "MIXED_PASSIVE"})


@pytest.mark.parametrize("headers,html,expected", [
    ({"server": "nginx"}, "", set()),                                    # no version -> nothing to report
    ({"server": "nginx/1.18.0"}, "", {"INFO_SERVER_VERSION"}),
    ({"x-powered-by": "Express"}, "", {"INFO_POWERED_BY"}),
    ({}, "<meta name='generator' content='WordPress 6.4'>", {"INFO_GENERATOR"}),
])
def test_server_information(headers, html, expected):
    page = good_https_page(headers=headers, html=f"<html><head>{html}</head></html>")
    assert check_ids(scan_pages([page])) == expected


def test_sri_missing_only_for_cross_origin_scripts_without_integrity():
    bad = https_page_with("<script src='https://cdn.test/x.js'></script>")
    ok = https_page_with("<script src='https://cdn.test/x.js' integrity='sha384-abc' crossorigin='anonymous'></script>")
    same = https_page_with("<script src='/static/app.js'></script>")
    assert check_ids(scan_pages([bad])) == {"SRI_MISSING"}
    assert scan_pages([ok]) == []
    assert scan_pages([same]) == []


def test_sri_ignores_google_fonts_and_same_host():
    """Google Fonts CSS differs per browser, so SRI cannot be applied: it must not be reported."""
    page = https_page_with("<link rel='stylesheet' href='https://fonts.googleapis.com/css2?family=Inter:wght@400'>"
                           "<script src='https://shop.test/own.js'></script>")
    assert scan_pages([page]) == []


@pytest.mark.parametrize("policy,expected", [
    ("default-src 'self'", set()),
    ("default-src 'self'; script-src 'self' 'unsafe-inline'", {"HDR_CSP_WEAK"}),
    ("script-src * ", {"HDR_CSP_WEAK"}),
    ("default-src 'self'; style-src 'self' 'unsafe-inline'", set()),   # inline STYLES are a much smaller risk
])
def test_meta_csp(policy, expected):
    page = good_https_page(headers={"content-security-policy": None, "x-frame-options": "DENY"},
                           html=f"<html><head><meta http-equiv='Content-Security-Policy' content=\"{policy}\"></head></html>")
    assert check_ids(scan_pages([page])) - {"HDR_CSP_MISSING"} == expected
