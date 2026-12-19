"""Target validation (FR-1). Pure syntax/policy checks, no network."""
from __future__ import annotations

import re
from urllib.parse import urlsplit, urlunsplit

from models import ScopeError

MAX_URL_LENGTH = 2048
ALLOWED_SCHEMES = {"http": 80, "https": 443}
_BAD_CHARS = re.compile(r"[\x00-\x20\x7f\\]")


def parse_url(url: str):
    """Validate and split a URL. Returns (scheme, host, port|None, path, query)."""
    if not isinstance(url, str):
        raise ScopeError("URL must be a string")
    url = url.strip()
    if not url:
        raise ScopeError("URL is empty")
    if len(url) > MAX_URL_LENGTH:
        raise ScopeError("URL too long")
    if _BAD_CHARS.search(url):
        raise ScopeError("URL contains whitespace, control or backslash characters")

    try:
        parts = urlsplit(url)
    except ValueError as exc:
        raise ScopeError(f"Malformed URL: {exc}") from exc

    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise ScopeError("Only http and https URLs are allowed")
    if "@" in parts.netloc or parts.username is not None or parts.password is not None:
        raise ScopeError("URLs with credentials are not allowed")

    try:
        host = parts.hostname
        port = parts.port
    except ValueError as exc:
        raise ScopeError(f"Invalid host or port: {exc}") from exc
    if not host:
        raise ScopeError("URL has no host")
    host = host.lower().rstrip(".")
    if not host:
        raise ScopeError("URL has no host")
    if ":" not in host:  # not an IPv6 literal
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise ScopeError("Invalid hostname") from exc
    if port == ALLOWED_SCHEMES[scheme]:
        port = None  # default port is implicit
    return scheme, host, port, parts.path or "/", parts.query


def _netloc(host: str, port: int | None) -> str:
    h = f"[{host}]" if ":" in host else host
    return f"{h}:{port}" if port else h


def normalize_url(url: str) -> str:
    """Full normalized URL: lower-case host, no fragment, path defaults to '/'."""
    scheme, host, port, path, query = parse_url(url)
    return urlunsplit((scheme, _netloc(host, port), path, query, ""))


def validate_target(url: str, authorized: bool) -> str:
    """Return the normalized origin (scheme://host[:port]) or raise ScopeError."""
    if authorized is not True:
        raise ScopeError("Authorization required")
    scheme, host, port, _path, _query = parse_url(url)
    return f"{scheme}://{_netloc(host, port)}"
