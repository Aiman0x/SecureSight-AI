"""Shared test helpers (P5). Plain functions, no pytest magic, so beginners can read them."""
from __future__ import annotations

import copy
import json
from pathlib import Path

from models import Finding, PageData, ScanConfig, ScanResult
from scanner.finding_factory import make_finding

FIXTURE_DIR = Path(__file__).parent / "fixtures" / "pages"
ALL_FIXTURES = ["good", "bad", "unknown", "https_content", "injection"]


def load_pages(name: str) -> list[PageData]:
    with open(FIXTURE_DIR / f"{name}.json", encoding="utf-8") as fh:
        return [PageData(**x) for x in json.load(fh)]


def good_https_page(**changes) -> PageData:
    """A perfectly configured HTTPS page (copy of good.json page 1) with optional changes.
    `headers` in `changes` is MERGED into the good headers; a header set to None is removed."""
    page = load_pages("good")[0]
    page = page.model_copy(deep=True)
    headers = dict(page.headers)
    for k, v in (changes.pop("headers", None) or {}).items():
        if v is None:
            headers.pop(k.lower(), None)
        else:
            headers[k.lower()] = v
    page.headers = headers
    for k, v in changes.items():
        setattr(page, k, v)
    return page


def scan_pages(pages):
    """Run the real scanner engine. Returns the list of findings."""
    from scanner.engine import run_scan
    return run_scan(copy.deepcopy(list(pages)))


def check_ids(findings) -> set[str]:
    return {f.check_id for f in findings}


def mk(check_id: str, url: str = "https://shop.test/", evidence: str | None = None, ctx: dict | None = None,
       detail: str = "") -> Finding:
    """Build a real Finding through the real factory (so severity/KB text are the real ones)."""
    return make_finding(check_id, url, evidence or f"Observed evidence for {check_id}", ctx or {}, detail)


def make_scan(findings=None, pages=None, status="completed", limitations=None,
              url: str = "https://shop.test/") -> ScanResult:
    return ScanResult(
        config=ScanConfig(target_url=url, max_pages=10, authorized=True),
        status=status,
        pages=list(pages or []),
        findings=list(findings or []),
        limitations=list(limitations or []),
    )


def sample_scan() -> ScanResult:
    """A small, realistic scan used by the copilot tests."""
    findings = [
        mk("TLS_NOT_USED", "http://shop.test/", "Final URL uses HTTP: http://shop.test/"),
        mk("COOKIE_NO_HTTPONLY", "http://shop.test/", "Set-Cookie: PHPSESSID=ab**********; Path=/; (Secure: no, HttpOnly: no, SameSite: not set)",
           {"likely_session": True}, detail="PHPSESSID"),
        mk("HDR_CSP_MISSING", "http://shop.test/", "Content-Security-Policy header absent from HTML response."),
        mk("HDR_XCTO_MISSING", "http://shop.test/", "X-Content-Type-Options header absent from HTML response."),
        mk("INFO_SERVER_VERSION", "http://shop.test/", "Server header: Apache/2.4.29 (Ubuntu)"),
    ]
    pages = [PageData(url="http://shop.test/", final_url="http://shop.test/", status_code=200,
                      html="<html>RAW_HTML_MARKER_12345</html>")]
    scan = make_scan(findings, pages, url="http://shop.test/",
                     limitations=["Passive checks only: no XSS/SQLi or other active testing was performed"])
    return scan
