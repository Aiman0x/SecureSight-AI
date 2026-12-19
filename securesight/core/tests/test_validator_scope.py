import socket

import pytest

from models import ScopeError
from core.scope import check_redirect, is_in_scope, resolve_and_check
from core.validator import normalize_url, validate_target


# ---------------- validator ---------------- #
def test_unauthorized_blocked():
    with pytest.raises(ScopeError, match="Authorization required"):
        validate_target("https://example.com", False)


@pytest.mark.parametrize(
    "url",
    [
        "file:///etc/passwd",
        "ftp://example.com",
        "javascript:alert(1)",
        "gopher://example.com",
        "data:text/html,hi",
        "example.com",
        "//example.com",
        "",
        "http://",
        "http://user:pass@example.com",
        "http://user@example.com",
        "http://exa mple.com",
        "https://example.com:99999",
        "https://example.com/" + "a" * 2100,
    ],
)
def test_invalid_urls_rejected(url):
    with pytest.raises(ScopeError):
        validate_target(url, True)


def test_normalization():
    assert validate_target("HTTPS://ExAmPle.COM/path#frag", True) == "https://example.com"
    assert validate_target("http://example.com:8080/x", True) == "http://example.com:8080"
    assert validate_target("http://example.com:80", True) == "http://example.com"
    assert validate_target("https://[::1]:3000/", True) == "https://[::1]:3000"
    assert normalize_url("http://Example.com") == "http://example.com/"
    assert normalize_url("http://example.com/a?b=1#x") == "http://example.com/a?b=1"


# ---------------- scope ---------------- #
def test_is_in_scope():
    o = "https://example.com"
    assert is_in_scope("https://example.com/a?b=1", o)
    assert is_in_scope("https://EXAMPLE.com:443/a", o)
    assert not is_in_scope("http://example.com/", o)            # scheme
    assert not is_in_scope("https://www.example.com/", o)       # host
    assert not is_in_scope("https://example.com:8443/", o)      # port
    assert not is_in_scope("https://example.com.evil.com/", o)
    assert not is_in_scope("javascript:alert(1)", o)


@pytest.mark.parametrize(
    "host",
    [
        "127.0.0.1", "127.5.5.5", "::1", "localhost", "10.0.0.1", "10.255.255.255",
        "172.16.0.1", "172.31.255.255", "192.168.1.1", "169.254.169.254",
        "169.254.1.1", "fe80::1", "224.0.0.1", "ff02::1", "0.0.0.0", "240.0.0.1",
        "::ffff:127.0.0.1", "::ffff:10.0.0.1", "100.64.0.1",
    ],
)
def test_blocked_hosts(host, monkeypatch):
    monkeypatch.delenv("ALLOW_LOCAL_LAB", raising=False)
    with pytest.raises(ScopeError):
        resolve_and_check(host)


def test_public_ip_allowed():
    assert resolve_and_check("93.184.216.34") == ["93.184.216.34"]


def test_blocked_if_any_resolved_ip_is_private(monkeypatch):
    def fake(host, *a, **k):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 0))]
    monkeypatch.setattr(socket, "getaddrinfo", fake)
    with pytest.raises(ScopeError):
        resolve_and_check("mixed.example")


def test_lab_flag_allows_only_loopback(monkeypatch):
    monkeypatch.setenv("ALLOW_LOCAL_LAB", "true")
    assert resolve_and_check("127.0.0.1") == ["127.0.0.1"]
    assert "127.0.0.1" in resolve_and_check("localhost")
    for bad in ("10.0.0.1", "192.168.0.1", "169.254.169.254", "fe80::1"):
        with pytest.raises(ScopeError):
            resolve_and_check(bad)


def test_lab_flag_default_off(monkeypatch):
    monkeypatch.delenv("ALLOW_LOCAL_LAB", raising=False)
    with pytest.raises(ScopeError):
        resolve_and_check("127.0.0.1")


def test_unresolvable_host_blocked(monkeypatch):
    def boom(*a, **k):
        raise socket.gaierror("nope")
    monkeypatch.setattr(socket, "getaddrinfo", boom)
    with pytest.raises(ScopeError):
        resolve_and_check("does-not-exist.invalid")


def test_check_redirect():
    o = "https://example.com"
    nxt, lim = check_redirect("https://example.com/a", "/b#x", o)
    assert nxt == "https://example.com/b" and lim is None
    nxt, lim = check_redirect("https://example.com/a", "https://evil.com/", o)
    assert nxt is None and "out-of-scope" in lim
    nxt, lim = check_redirect("https://example.com/a", "http://127.0.0.1/", o)
    assert nxt is None and lim
