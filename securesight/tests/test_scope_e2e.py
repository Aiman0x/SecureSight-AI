"""Authorization and scope enforcement, end to end through the real pipeline (PRD FR-1, Section 7). Owner: P5.

P1 already unit-tests the validator and scope helpers (core/tests). These tests check the WHOLE flow:
a blocked request must stop before any network traffic, and the crawler must stay inside the origin.
"""
import pytest

from core import pipeline
from models import ScanConfig
from tests.conftest import page


def scan(url, authorized=True, max_pages=10, **kw):
    return pipeline.run_full_scan(ScanConfig(target_url=url, authorized=authorized, max_pages=max_pages),
                                  scan_fn=lambda pages: [], analyze_fn=lambda s: None, **kw)


@pytest.fixture
def forbid_crawl(monkeypatch):
    def boom(config):
        raise AssertionError("crawl() must not be called for a blocked request")
    monkeypatch.setattr(pipeline, "crawl", boom)


# ---------------------------------------------------------------- authorization
def test_scan_does_not_start_without_authorization(lab, forbid_crawl, make_site):
    site = make_site(lambda p: page("hi"))
    result, assessment = scan(site.url, authorized=False)
    assert result.status == "blocked" and assessment is None
    assert any("Authorization" in e for e in result.errors)
    assert site.hits == []


@pytest.mark.parametrize("url", [
    "file:///etc/passwd", "ftp://example.com/", "javascript:alert(1)", "gopher://example.com/", "data:text/html,hi",
    "http://user:pass@example.com/", "not a url", "", "http://", "//example.com",
])
def test_bad_schemes_and_malformed_urls_are_blocked(lab, forbid_crawl, url):
    result, _ = scan(url)
    assert result.status == "blocked" and result.pages == []


# ---------------------------------------------------------------- private / loopback / metadata
def test_loopback_is_blocked_without_lab_mode(no_lab, forbid_crawl, make_site):
    site = make_site(lambda p: page("hi"))
    result, _ = scan(site.url)
    assert result.status == "blocked"
    assert any("loopback" in e.lower() or "blocked" in e.lower() for e in result.errors)
    assert site.hits == [], "the blocked target was contacted anyway"


@pytest.mark.parametrize("url", [
    "http://169.254.169.254/latest/meta-data/",   # cloud metadata
    "http://10.0.0.1/", "http://192.168.1.1/", "http://172.16.0.1/",   # private ranges
    "http://0.0.0.0/", "http://224.0.0.1/", "http://[fe80::1]/",
])
def test_private_and_metadata_addresses_are_blocked_even_in_lab_mode(lab, forbid_crawl, url):
    result, _ = scan(url)
    assert result.status == "blocked"


def test_ipv6_loopback_is_blocked_without_lab_mode(no_lab, forbid_crawl):
    assert scan("http://[::1]:8080/")[0].status == "blocked"


def test_lab_mode_allows_loopback(lab, make_site):
    site = make_site(lambda p: page("hello"))
    result, _ = scan(site.url)
    assert result.status == "completed" and len(result.pages) == 1


# ---------------------------------------------------------------- crawler stays in scope
def test_redirect_to_another_origin_is_not_followed(lab, make_site):
    outside = make_site(lambda p: page("OUTSIDE"))
    inside = make_site(lambda p: (302, {"Location": outside.url + "/secret"}, ""))
    result, _ = scan(inside.url)
    assert outside.hits == [], "the crawler followed a redirect to another origin"
    assert any("out-of-scope" in l.lower() for l in result.limitations)


def test_links_to_other_origins_are_not_crawled(lab, make_site):
    outside = make_site(lambda p: page("OUTSIDE"))
    inside = make_site(lambda p: page(f"<a href='{outside.url}/x'>ext</a><a href='/b'>b</a>") if p == "/" else page("b"))
    result, _ = scan(inside.url)
    assert outside.hits == []
    assert all(pg.final_url.startswith(inside.url) for pg in result.pages)
    assert len(result.pages) == 2


def test_hard_page_limit_is_20(lab, make_site):
    links = "".join(f"<a href='/p{i}'>x</a>" for i in range(60))
    site = make_site(lambda p: page(links) if p == "/" else page("leaf"))
    result, _ = scan(site.url, max_pages=500)
    assert len(result.pages) <= 20
    assert len(site.hits) <= 20 + 1  # pages (+ no hidden extra requests)


def test_hard_depth_limit_is_2(lab, make_site):
    # '/' links to /d1, /d1 links to /d2, ... an endless chain
    site = make_site(lambda p: page("<a href='/d1'>n</a>") if p == "/" else page(f"<a href='/d{int(p[2:]) + 1}'>n</a>"))
    result, _ = scan(site.url, max_pages=20)
    assert max(pg.depth for pg in result.pages) <= 2 and len(result.pages) <= 3


def test_forms_are_never_submitted_and_only_get_is_used(lab, make_site):
    site = make_site(lambda p: page("<form method='post' action='/delete'><input type='password' name='p'></form>"
                                    "<form method='get' action='/search'><input name='q'></form>"))
    scan(site.url)
    assert site.methods() == {"GET"}
    assert not any(path.startswith("/delete") for _, path in site.hits)
