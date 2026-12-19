"""Complete scan-to-report demo against the local lab site (PRD Section 12, items 1 and 10). Owner: P5.

Starts local_lab/lab_site.py on a free 127.0.0.1 port, runs the REAL pipeline (validate -> crawl ->
scan -> AI/fallback analysis) and builds the REAL report. Nothing outside localhost is contacted.
"""
import pytest

from core import pipeline
from local_lab.lab_site import DUMMY_SESSION_VALUE
from models import ScanConfig
from report.generator import build_report
from tests.helpers import check_ids, make_scan, mk


@pytest.fixture(autouse=True)
def no_api(monkeypatch):
    monkeypatch.delenv("LLM_API_KEY", raising=False)  # the demo must work with the AI API disabled
    monkeypatch.setenv("ALLOW_LOCAL_LAB", "true")


@pytest.fixture
def bad_run(lab_site):
    url = lab_site("bad")
    return pipeline.run_full_scan(ScanConfig(target_url=url, authorized=True, max_pages=10))


def test_authorized_lab_site_is_scanned_successfully(bad_run):
    scan, assessment = bad_run
    assert scan.status == "completed", scan.errors
    assert len(scan.pages) >= 3                         # /, /login, /about (+ /search)
    assert scan.findings, "the deliberately bad site produced no findings"
    assert assessment is not None and assessment.summary


def test_lab_bad_site_header_cookie_and_tls_findings(bad_run):
    ids = check_ids(bad_run[0].findings)
    expected = {"TLS_NOT_USED", "HDR_CSP_MISSING", "HDR_XFO_WEAK", "HDR_XCTO_INVALID", "HDR_REFERRER_MISSING",
                "COOKIE_NO_HTTPONLY", "COOKIE_NO_SAMESITE"}
    assert expected <= ids, f"missing: {sorted(expected - ids)}"


def test_lab_bad_site_content_findings(bad_run):
    """Server info + forms. (These need P3's content checks to work.)"""
    ids = check_ids(bad_run[0].findings)
    expected = {"INFO_SERVER_VERSION", "INFO_POWERED_BY", "INFO_GENERATOR", "FORM_PASSWORD_GET"}
    assert expected <= ids, f"missing: {sorted(expected - ids)}"
    assert ids & {"FORM_PASSWORD_OVER_HTTP", "FORM_SENSITIVE_OVER_HTTP"}


def test_lab_good_site_reports_nothing_except_plain_http(lab_site):
    scan, _ = pipeline.run_full_scan(ScanConfig(target_url=lab_site("good"), authorized=True, max_pages=10))
    assert scan.status == "completed", scan.errors
    assert check_ids(scan.findings) <= {"TLS_NOT_USED"}, check_ids(scan.findings)


def test_every_lab_finding_has_real_evidence(bad_run):
    scan, _ = bad_run
    for f in scan.findings:
        assert f.evidence.strip() and f.url.startswith("http://127.0.0.1")


def test_secret_cookie_value_never_appears_anywhere(bad_run):
    """PRD Section 7: mask sensitive information in logs and reports."""
    scan, assessment = bad_run
    html, md = build_report(scan, assessment)
    for blob in (scan.model_dump_json(), assessment.model_dump_json(), html, md):
        assert DUMMY_SESSION_VALUE not in blob


def test_report_exports_html_and_markdown(bad_run):
    scan, assessment = bad_run
    html, md = build_report(scan, assessment)
    assert html.lstrip().lower().startswith("<!doctype html") and "</html>" in html.lower()
    assert md.startswith("# ")
    for section in ("Executive Summary", "Findings by Severity", "Evidence", "Recommended Remediation",
                    "Risk Priorities", "Limitations"):
        assert section.lower() in md.lower(), f"report section missing: {section}"
    for f in scan.findings:
        assert f.title in md and f.title in html.replace("&amp;", "&")


def test_report_states_limitations_and_never_claims_security(bad_run):
    scan, assessment = bad_run
    html, md = build_report(scan, assessment)
    assert "not a complete penetration test" in md.lower()
    assert "completely secure" not in md.lower() and "no vulnerabilities" not in md.lower()


def test_report_for_clean_scan_still_builds():
    html, md = build_report(make_scan([], url="https://shop.test/"), None)
    assert html and md and "penetration test" in md.lower()


def test_report_escapes_hostile_evidence():
    evil = "<script>alert(1)</script>"
    scan = make_scan([mk("INFO_SERVER_VERSION", "http://evil.test/", f"Server: {evil}")], url="http://evil.test/")
    html, md = build_report(scan, None)
    assert evil not in html, "evidence must be HTML-escaped in the HTML report"
    assert "&lt;script&gt;" in html


def test_scan_blocked_status_is_reported_not_crashed(no_api):
    scan, assessment = pipeline.run_full_scan(ScanConfig(target_url="http://169.254.169.254/", authorized=True))
    assert scan.status == "blocked" and assessment is None and scan.errors
