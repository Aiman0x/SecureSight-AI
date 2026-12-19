import itertools
import shutil
import socket
import ssl
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from models import ScanConfig, ScopeError
from core.crawler import crawl
from core.http_client import SafeHttpClient, mask_secret, tls_probe
from core.pipeline import run_full_scan


def page(body="", head=""):
    return 200, {"Content-Type": "text/html; charset=utf-8"}, f"<html><head>{head}</head><body>{body}</body></html>"


def redirect(to, code=302):
    return code, {"Location": to}, ""


def cfg(url, **kw):
    return ScanConfig(target_url=url, authorized=True, **kw)


# ---------------- helpers ---------------- #
def test_mask_secret():
    assert mask_secret("abcdef") == "ab****"
    assert mask_secret("a") == "*"
    assert mask_secret("") == ""
    assert mask_secret(None) == ""


# ---------------- crawl gate ---------------- #
def test_unauthorized_crawl_blocked(lab):
    with pytest.raises(ScopeError):
        crawl(ScanConfig(target_url="http://127.0.0.1:1/", authorized=False))


@pytest.mark.parametrize(
    "url", ["http://127.0.0.1/", "http://localhost/", "http://10.1.2.3/", "http://169.254.169.254/latest/meta-data/"]
)
def test_crawl_blocks_internal_targets(url, monkeypatch):
    monkeypatch.delenv("ALLOW_LOCAL_LAB", raising=False)
    with pytest.raises(ScopeError):
        crawl(cfg(url))
    result, assessment = run_full_scan(cfg(url))
    assert result.status == "blocked" and assessment is None and result.errors


def test_lab_flag_cannot_reach_metadata(lab):
    with pytest.raises(ScopeError):
        crawl(cfg("http://169.254.169.254/"))


# ---------------- redirects ---------------- #
def test_external_redirect_not_followed(lab, make_site):
    other = make_site(lambda p: page("secret"))
    site = make_site(lambda p: redirect(f"{other.url}/secret") if p == "/" else page("x"))
    pages = crawl(cfg(site.url))
    assert other.hits == []  # never contacted
    assert pages[0].status_code == 302
    assert any("out-of-scope" in l for l in pages[0].limitations)


def test_redirect_to_localhost_hostname_not_followed(lab, make_site):
    site = make_site(lambda p: redirect(f"http://localhost:{site.port}/admin"))
    pages = crawl(cfg(site.url))
    assert site.paths() == ["/"]
    assert any("out-of-scope" in l for l in pages[0].limitations)


def test_in_scope_redirect_followed(lab, make_site):
    def route(p):
        if p == "/":
            return page('<a href="/old">old</a>')
        if p == "/old":
            return redirect("/new")
        return page("<title>New</title>")
    site = make_site(route)
    pages = crawl(cfg(site.url))
    urls = [p.final_url for p in pages]
    assert f"{site.url}/new" in urls
    assert [p for p in pages if p.final_url.endswith("/new")][0].title == "New"


def test_redirect_loop_stops(lab, make_site):
    site = make_site(lambda p: redirect("/loop"))
    res = SafeHttpClient(site.url).get(site.url + "/loop")
    assert any("Too many redirects" in l for l in res.limitations)
    assert len(site.hits) == 4  # initial + 3 redirects


# ---------------- caps ---------------- #
def test_page_cap_20(lab, make_site):
    links = "".join(f'<a href="/p{i}">p{i}</a>' for i in range(50))
    site = make_site(lambda p: page(links) if p == "/" else page(f"<title>{p}</title>"))
    pages = crawl(cfg(site.url, max_pages=500))
    assert len(pages) == 20


def test_depth_cap_2(lab, make_site):
    def route(p):
        n = int(p.strip("/").lstrip("d") or 0) if p.strip("/").startswith("d") else 0
        return page(f'<a href="/d{n + 1}">next</a>')
    site = make_site(route)
    pages = crawl(cfg(site.url + "/d0", max_depth=10))
    assert [p.depth for p in pages] == [0, 1, 2]
    assert "/d3" not in site.paths()


def test_user_lower_limits_respected(lab, make_site):
    links = "".join(f'<a href="/p{i}">p{i}</a>' for i in range(10))
    site = make_site(lambda p: page(links))
    assert len(crawl(cfg(site.url, max_pages=3))) == 3
    assert len(crawl(cfg(site.url, max_depth=0))) == 1


def test_dedup_and_query_limit(lab, make_site):
    body = (
        '<a href="/a">1</a><a href="/a/">2</a><a href="/a#frag">3</a>'
        + "".join(f'<a href="/q?id={i}">q</a>' for i in range(10))
    )
    site = make_site(lambda p: page(body) if p == "/" else page("leaf"))
    pages = crawl(cfg(site.url))
    paths = [p.url.replace(site.url, "") for p in pages]
    assert sum(1 for p in paths if p.startswith("/a")) == 1
    assert sum(1 for p in paths if p.startswith("/q")) == 3  # MAX_QUERY_VARIANTS


def test_non_html_links_skipped_but_resources_kept(lab, make_site):
    body = (
        '<a href="/file.pdf">pdf</a><a href="/img.png">img</a><a href="/ok">ok</a>'
        '<img src="/logo.png"><script src="/static/jquery-3.4.1.min.js"></script>'
        '<link rel="stylesheet" href="/s.css"><iframe src="http://other.example/frame"></iframe>'
    )
    site = make_site(lambda p: page(body) if p == "/" else page("leaf"))
    pages = crawl(cfg(site.url))
    assert "/file.pdf" not in site.paths() and "/img.png" not in site.paths()
    root = pages[0]
    for expected in ("/logo.png", "/static/jquery-3.4.1.min.js", "/s.css", "http://other.example/frame"):
        assert any(expected in r for r in root.resource_urls)
    assert "jQuery 3.4.1" in root.technologies


# ---------------- extraction ---------------- #
def test_extraction_forms_cookies_tech(lab, make_site):
    body = (
        '<title>Login</title><form action="/login" method="post">'
        '<input name="user"><input type="password" name="pw">'
        '<input type="hidden" name="csrf_token" value="x"></form>'
        '<form action="http://evil.example/steal"><input name="q"></form>'
    )
    headers = {
        "Content-Type": "text/html",
        "Server": "nginx/1.18.0",
        "X-Powered-By": "Express",
        "Set-Cookie": ["sessionid=abcdef123456; HttpOnly; Path=/", "theme=dark; Secure; SameSite=Lax"],
    }
    head = '<meta name="generator" content="WordPress 6.2">'
    site = make_site(lambda p: (200, headers, f"<html><head>{head}</head><body>{body}</body></html>"))
    root = crawl(cfg(site.url))[0]
    assert root.title == "Login"
    assert "nginx/1.18.0" in root.headers["server"]
    login, ext = root.forms
    assert login.action == f"{site.url}/login" and login.method == "POST"
    assert login.has_password and login.has_csrf_token and not login.is_external_action
    assert ext.is_external_action and not ext.has_password
    sess = next(c for c in root.cookies if c.name == "sessionid")
    theme = next(c for c in root.cookies if c.name == "theme")
    assert sess.value_masked == "ab" + "*" * 10 and sess.likely_session and sess.httponly and not sess.secure
    assert theme.value_masked == "da**" and theme.secure and theme.samesite == "Lax" and not theme.likely_session
    assert "abcdef123456" not in root.model_dump_json()
    techs = root.technologies
    assert any(t.startswith("Server:") and "nginx/1.18.0" in t for t in techs) and "X-Powered-By: Express" in techs
    assert "Generator: WordPress 6.2" in techs


def test_malformed_html_and_non_html_do_not_crash(lab, make_site):
    def route(p):
        if p == "/":
            return page('<a href="/bad">b</a><a href="/json">j</a><a href="/empty">e</a>')
        if p == "/bad":
            return 200, {"Content-Type": "text/html"}, "<html><div><a href='/x'<<<form><input"
        if p == "/json":
            return 200, {"Content-Type": "application/json"}, '{"a":1}'
        return 200, {"Content-Type": "text/html"}, ""
    site = make_site(route)
    pages = crawl(cfg(site.url))
    assert len(pages) >= 4  # lenient parser may even recover the broken link
    assert next(p for p in pages if p.url.endswith("/json")).html == ""


def test_html_truncated_to_500kb(lab, make_site):
    big = "<html><body>" + "a" * 900_000 + "</body></html>"
    site = make_site(lambda p: (200, {"Content-Type": "text/html"}, big))
    assert len(crawl(cfg(site.url))[0].html) == 500_000


# ---------------- client limits ---------------- #
def test_timeout_handled_gracefully(lab, make_site):
    def route(p):
        time.sleep(1.5)
        return page("late")
    site = make_site(route)
    res = SafeHttpClient(site.url, read_timeout=0.4).get(site.url)
    assert not res.ok and res.error_kind == "timeout"


def test_crawl_survives_timeout(lab, make_site):
    def route(p):
        if p == "/":
            return page('<a href="/slow">s</a><a href="/fine">f</a>')
        if p == "/slow":
            time.sleep(1.5)
        return page("ok")
    site = make_site(route)
    # patch default timeout via monkeypatched constructor default
    import core.crawler as crawler_mod
    orig = crawler_mod.SafeHttpClient
    crawler_mod.SafeHttpClient = lambda origin: orig(origin, read_timeout=0.4)
    try:
        pages = crawl(cfg(site.url))
    finally:
        crawler_mod.SafeHttpClient = orig
    by = {p.url.replace(site.url, ""): p for p in pages}
    assert by["/slow"].error_kind == "timeout" and by["/slow"].status_code is None
    assert by["/fine"].status_code == 200


def test_connection_refused_handled(lab):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    res = SafeHttpClient(f"http://127.0.0.1:{port}").get(f"http://127.0.0.1:{port}/")
    assert not res.ok and res.error_kind == "connection_error"
    pages = crawl(cfg(f"http://127.0.0.1:{port}/"))
    assert len(pages) == 1 and pages[0].error_kind == "connection_error"


def test_garbage_response_handled(lab):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def serve():
        c, _ = srv.accept()
        c.recv(4096)
        c.sendall(b"NOT HTTP AT ALL\r\n\r\n")
        c.close()
    threading.Thread(target=serve, daemon=True).start()
    res = SafeHttpClient(f"http://127.0.0.1:{port}").get(f"http://127.0.0.1:{port}/")
    srv.close()
    assert not res.ok and res.error_kind in {"invalid_response", "connection_error"}


def test_max_body_size(lab, make_site):
    site = make_site(lambda p: (200, {"Content-Type": "text/html"}, b"x" * 3_000_000))
    res = SafeHttpClient(site.url).get(site.url)
    assert res.ok and res.truncated and len(res.body) == 1_000_000


def test_rate_limit(lab, make_site):
    site = make_site(lambda p: page("ok"))
    client = SafeHttpClient(site.url, max_rps=5)
    t0 = time.monotonic()
    for _ in range(5):
        client.get(site.url)
    assert time.monotonic() - t0 >= 0.75  # 4 gaps * 0.2s (minus slack)


def test_user_agent_header(lab, make_site):
    seen = {}

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_GET(self):
            seen["ua"] = self.headers.get("User-Agent")
            self.send_response(200); self.send_header("Content-Length", "0"); self.end_headers()
    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_address[1]}"
    SafeHttpClient(url).get(url)
    srv.shutdown()
    assert seen["ua"] == "SecureSightAI/2.0 (authorized-audit)"


# ---------------- DNS pinning / rebinding ---------------- #
def _fake_resolver(mapping):
    real = socket.getaddrinfo

    def fake(host, *a, **k):
        if host in mapping:
            ips = mapping[host]() if callable(mapping[host]) else mapping[host]
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0)) for ip in ips]
        return real(host, *a, **k)
    return fake


def test_connects_to_pinned_ip_with_host_header(lab, make_site, monkeypatch):
    site = make_site(lambda p: page("hello"))
    monkeypatch.setattr(socket, "getaddrinfo", _fake_resolver({"app.test": ["127.0.0.1"]}))
    origin = f"http://app.test:{site.port}"
    res = SafeHttpClient(origin).get(origin + "/")
    assert res.ok and res.status_code == 200
    assert site.hits[0][1] == f"app.test:{site.port}"


def test_dns_rebinding_blocked_at_connection_time(make_site, monkeypatch):
    monkeypatch.delenv("ALLOW_LOCAL_LAB", raising=False)
    site = make_site(lambda p: page("internal admin"))
    answers = itertools.chain([["93.184.216.34"]], itertools.repeat(["127.0.0.1"]))
    monkeypatch.setattr(socket, "getaddrinfo", _fake_resolver({"rebind.test": lambda: next(answers)}))
    origin = f"http://rebind.test:{site.port}"
    pages = crawl(cfg(origin + "/"))  # 1st lookup (up-front check) -> public IP
    assert pages[0].error_kind == "blocked"  # 2nd lookup (connect time) -> loopback
    assert site.hits == []


# ---------------- tls_probe ---------------- #
def test_tls_probe_plain_http_server_is_unverifiable(lab, make_site):
    site = make_site(lambda p: page("plain"))
    info = tls_probe("127.0.0.1", site.port, timeout=2)
    assert info["verified"] is False and info["error_kind"] == "unverifiable"


def test_tls_probe_closed_port_is_unverifiable(lab):
    s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
    info = tls_probe("127.0.0.1", port, timeout=2)
    assert info["error_kind"] == "unverifiable"


def test_tls_probe_blocked_host(monkeypatch):
    monkeypatch.delenv("ALLOW_LOCAL_LAB", raising=False)
    info = tls_probe("127.0.0.1", 443)
    assert info["verified"] is False and info["error_kind"] == "unverifiable"


@pytest.mark.skipif(not shutil.which("openssl"), reason="openssl CLI needed")
def test_tls_probe_self_signed_is_invalid_certificate(lab, tmp_path):
    key, crt = tmp_path / "k.pem", tmp_path / "c.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(crt),
         "-days", "1", "-subj", "/CN=localhost"],
        check=True, capture_output=True,
    )
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(crt), str(key))
    srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(5)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def serve():
        srv.settimeout(0.5)
        while not stop.is_set():
            try:
                c, _ = srv.accept()
            except OSError:
                continue
            try:
                ctx.wrap_socket(c, server_side=True).close()
            except Exception:
                c.close()
    threading.Thread(target=serve, daemon=True).start()
    try:
        info = tls_probe("127.0.0.1", port, timeout=3)
    finally:
        stop.set(); srv.close()
    assert info["verified"] is False and info["error_kind"] == "invalid_certificate"


# ---------------- pipeline ---------------- #
def _finding():
    from models import Confidence, Finding, Severity, Verification
    return Finding(id="f1", check_id="HDR_CSP_MISSING", title="demo", severity=Severity.LOW,
                   confidence=Confidence.HIGH, url="u", category="Security Headers", evidence="e",
                   explanation="x", impact="i", remediation="r", verification=Verification.CONFIRMED)


def _assessment():
    from models import Assessment
    return Assessment(mode="ai", overall_rating="Needs Attention", summary="s")


def test_pipeline_stages_and_plug_in_points(lab, make_site):
    site = make_site(lambda p: page("<title>Hi</title>"))
    stages = []
    result, assessment = run_full_scan(
        cfg(site.url),
        progress_cb=lambda s, p: stages.append((s, p)),
        scan_fn=lambda pages: [_finding()],
        analyze_fn=lambda scan: _assessment(),
        limitations_fn=lambda pages: ["scanner limitation"],
    )
    assert stages == [("Validating", 5), ("Crawling", 20), ("Scanning", 50), ("AI Analysis", 80), ("Done", 100)]
    assert result.status == "completed" and result.finished_at and result.started_at
    assert len(result.pages) == 1 and result.findings[0].title == "demo"
    assert "scanner limitation" in result.limitations
    assert assessment.mode == "ai"


def test_pipeline_works_without_p3_p4_modules(lab, make_site):
    site = make_site(lambda p: page("x"))
    result, assessment = run_full_scan(cfg(site.url))
    assert result.status == "completed" and assessment.mode == "fallback"


def test_pipeline_crawler_limitations_propagate(lab, make_site):
    other = make_site(lambda p: page("x"))
    site = make_site(lambda p: redirect(other.url))
    result, _ = run_full_scan(cfg(site.url), scan_fn=lambda p: [], analyze_fn=lambda s: _assessment())
    assert any("out-of-scope" in l for l in result.limitations)


def test_pipeline_progress_callback_errors_ignored(lab, make_site):
    site = make_site(lambda p: page("x"))

    def bad(*a):
        raise RuntimeError("ui died")
    result, _ = run_full_scan(cfg(site.url), progress_cb=bad, scan_fn=lambda p: [], analyze_fn=lambda s: _assessment())
    assert result.status == "completed"


def test_pipeline_unauthorized_is_blocked(lab):
    result, assessment = run_full_scan(ScanConfig(target_url="http://127.0.0.1:1/", authorized=False))
    assert result.status == "blocked" and assessment is None
    assert "Authorization required" in result.errors[0]


def test_pipeline_scan_crash_marks_failed(lab, make_site):
    site = make_site(lambda p: page("x"))

    def boom(pages):
        raise RuntimeError("bad check")
    result, assessment = run_full_scan(cfg(site.url), scan_fn=boom)
    assert result.status == "failed" and assessment is None and "bad check" in result.errors[0]


def test_pipeline_analyze_crash_still_completes(lab, make_site):
    site = make_site(lambda p: page("x"))

    def boom(scan):
        raise RuntimeError("llm down")
    result, assessment = run_full_scan(cfg(site.url), scan_fn=lambda p: [], analyze_fn=boom)
    assert result.status == "completed" and assessment.mode == "fallback"


def test_pipeline_preserves_start_path(lab, make_site):
    site = make_site(lambda p: page("x"))
    result, _ = run_full_scan(cfg(site.url + "/bad#frag"), scan_fn=lambda p: [], analyze_fn=lambda s: _assessment())
    assert result.config.target_url == site.url + "/bad"
    assert site.paths()[0] == "/bad"
