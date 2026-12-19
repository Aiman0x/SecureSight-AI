"""SafeHttpClient: the single gateway for every outgoing request."""
from __future__ import annotations

import logging
import re
import socket
import ssl
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urlsplit

import requests
from requests.adapters import HTTPAdapter

from models import ScopeError
from core.scope import check_redirect, is_in_scope, resolve_and_check
from core.validator import ALLOWED_SCHEMES, parse_url

log = logging.getLogger("securesight.http")

USER_AGENT = "SecureSightAI/2.0 (authorized-audit)"
CONNECT_TIMEOUT = 5.0
READ_TIMEOUT = 10.0
MAX_BODY_BYTES = 1_000_000
MAX_REDIRECTS = 3
MAX_RPS = 3.0
MAX_TOTAL_SECONDS = 25.0  # overall deadline per request (slow-drip protection)


def mask_secret(value: Optional[str]) -> str:
    """Keep the first 2 characters, replace the rest with '*'."""
    if not value:
        return ""
    if len(value) <= 2:
        return "*" * len(value)
    return value[:2] + "*" * (len(value) - 2)


@dataclass
class FetchResult:
    url: str
    final_url: str = ""
    ok: bool = False
    status_code: int = 0
    headers: dict = field(default_factory=dict)       # lower-cased keys
    set_cookies: list = field(default_factory=list)   # raw Set-Cookie headers
    body: bytes = b""
    text: str = ""
    content_type: str = ""
    truncated: bool = False
    error: Optional[str] = None
    error_kind: Optional[str] = None   # blocked|timeout|ssl_error|connection_error|invalid_response|unexpected
    limitations: list = field(default_factory=list)
    redirects: list = field(default_factory=list)


class _PinnedAdapter(HTTPAdapter):
    """Connect to a pinned IP while using the real hostname for SNI + cert checks."""

    def __init__(self, hostname: str, **kwargs):
        self._hostname = hostname
        super().__init__(**kwargs)

    def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs):
        pool_kwargs["server_hostname"] = self._hostname
        pool_kwargs["assert_hostname"] = self._hostname
        super().init_poolmanager(connections, maxsize, block=block, **pool_kwargs)


def _charset(content_type: str) -> str:
    m = re.search(r"charset=([\w\-]+)", content_type or "", re.I)
    return m.group(1) if m else "utf-8"


def _decode(body: bytes, content_type: str) -> str:
    try:
        return body.decode(_charset(content_type), errors="replace")
    except LookupError:
        return body.decode("utf-8", errors="replace")


class SafeHttpClient:
    def __init__(
        self,
        origin: str,
        connect_timeout: float = CONNECT_TIMEOUT,
        read_timeout: float = READ_TIMEOUT,
        max_body_bytes: int = MAX_BODY_BYTES,
        max_redirects: int = MAX_REDIRECTS,
        max_rps: float = MAX_RPS,
        max_total_seconds: float = MAX_TOTAL_SECONDS,
    ):
        self.origin = origin
        self.connect_timeout = connect_timeout
        self.read_timeout = read_timeout
        self.max_body_bytes = max_body_bytes
        self.max_redirects = max_redirects
        self.max_total_seconds = max_total_seconds
        self._interval = 1.0 / max_rps if max_rps > 0 else 0.0
        self._next_at = 0.0
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ #
    def _throttle(self) -> None:
        if not self._interval:
            return
        with self._lock:
            now = time.monotonic()
            start = max(now, self._next_at)
            self._next_at = start + self._interval
        if start > now:
            time.sleep(start - now)

    def get(self, url: str) -> FetchResult:
        """GET with manual, scope-checked redirects. Never raises."""
        result = FetchResult(url=url, final_url=url)
        current = url
        try:
            for hop in range(self.max_redirects + 1):
                self._throttle()
                self._fetch_one(current, result)
                result.final_url = current
                if result.error:
                    return result
                loc = result.headers.get("location")
                if result.status_code in (301, 302, 303, 307, 308) and loc:
                    nxt, limitation = check_redirect(current, loc, self.origin)
                    if nxt is None:
                        result.limitations.append(limitation)
                        return result
                    if hop >= self.max_redirects:
                        result.limitations.append(
                            f"Too many redirects (>{self.max_redirects}); stopped at {current[:200]}"
                        )
                        return result
                    result.redirects.append(nxt)
                    current = nxt
                    continue
                return result
        except Exception as exc:  # absolute last resort: never raise to the crawler
            log.exception("Unexpected client failure")
            result.ok = False
            result.error, result.error_kind = f"Unexpected error: {type(exc).__name__}", "unexpected"
        return result

    # ------------------------------------------------------------------ #
    def _fetch_one(self, url: str, result: FetchResult) -> None:
        # reset per-hop fields
        result.ok, result.error, result.error_kind = False, None, None
        result.status_code, result.headers, result.set_cookies = 0, {}, []
        result.body, result.text, result.truncated = b"", "", False
        try:
            if not is_in_scope(url, self.origin):
                raise ScopeError("URL is outside the authorized origin")
            scheme, host, port, path, query = parse_url(url)
            # Re-resolve and re-check on EVERY request (DNS rebinding protection)
            ips = resolve_and_check(host)
        except ScopeError as exc:
            result.error, result.error_kind = str(exc), "blocked"
            return

        eff_port = port or ALLOWED_SCHEMES[scheme]
        host_header = f"{host}:{port}" if port else host
        if ":" in host:
            host_header = f"[{host}]" + (f":{port}" if port else "")
        last_exc: Optional[Exception] = None
        for ip in ips:  # pinned IP; try the next one only if connecting fails
            ip_netloc = f"[{ip}]" if ":" in ip else ip
            target = f"{scheme}://{ip_netloc}:{eff_port}{path}" + (f"?{query}" if query else "")
            session = requests.Session()
            session.trust_env = False  # no env proxies: they would bypass IP pinning
            if scheme == "https":
                session.mount("https://", _PinnedAdapter(host))
            try:
                self._do_request(session, target, host_header, result)
                return
            except requests.exceptions.Timeout as exc:
                result.error, result.error_kind = "Request timed out", "timeout"
                return
            except requests.exceptions.SSLError as exc:
                result.error, result.error_kind = f"SSL error: {_short(exc)}", "ssl_error"
                return
            except requests.exceptions.ConnectionError as exc:
                last_exc = exc
                continue
            except requests.exceptions.RequestException as exc:
                result.error, result.error_kind = f"Invalid response: {_short(exc)}", "invalid_response"
                return
            finally:
                session.close()
        result.error = f"Connection error: {_short(last_exc)}" if last_exc else "Connection error"
        result.error_kind = "connection_error"

    def _do_request(self, session, target, host_header, result: FetchResult) -> None:
        deadline = time.monotonic() + self.max_total_seconds
        resp = session.get(
            target,
            headers={
                "Host": host_header,
                "User-Agent": USER_AGENT,
                "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
            },
            timeout=(self.connect_timeout, self.read_timeout),
            allow_redirects=False,
            stream=True,
            verify=True,
        )
        try:
            chunks, size = [], 0
            for chunk in resp.iter_content(chunk_size=16384):
                if not chunk:
                    continue
                size += len(chunk)
                if size > self.max_body_bytes:
                    keep = len(chunk) - (size - self.max_body_bytes)
                    chunks.append(chunk[:keep])
                    result.truncated = True
                    break
                chunks.append(chunk)
                if time.monotonic() > deadline:
                    result.truncated = True
                    result.limitations.append("Response read stopped: overall time limit reached")
                    break
            result.status_code = resp.status_code
            result.headers = {k.lower(): v for k, v in resp.headers.items()}
            raw = getattr(resp.raw, "headers", None)
            if raw is not None and hasattr(raw, "getlist"):
                result.set_cookies = list(raw.getlist("Set-Cookie"))
            elif "set-cookie" in result.headers:
                result.set_cookies = [result.headers["set-cookie"]]
            result.body = b"".join(chunks)
            result.content_type = result.headers.get("content-type", "")
            result.text = _decode(result.body, result.content_type)
            result.ok = True
            if result.truncated and not any("truncated" in l for l in result.limitations):
                result.limitations.append(f"Response truncated at {self.max_body_bytes} bytes")
        finally:
            resp.close()


def _short(exc: Optional[BaseException]) -> str:
    return (str(exc) if exc else "")[:200]


# ---------------------------------------------------------------------- #
# TLS probe
# ---------------------------------------------------------------------- #
# OpenSSL verify codes meaning "we could not build a trust chain" (missing CA)
# rather than "the certificate itself is bad".
_UNVERIFIABLE_CODES = {2, 3, 20, 21}


def _name_to_dict(rdns) -> dict:
    out = {}
    for rdn in rdns or ():
        for k, v in rdn:
            out[k] = v
    return out


def tls_probe(host: str, port: int = 443, timeout: float = CONNECT_TIMEOUT) -> dict:
    """Probe the certificate. error_kind: 'invalid_certificate' | 'unverifiable' | None."""
    info = {
        "verified": False,
        "error": None,
        "error_kind": None,
        "expires": None,
        "issuer": None,
        "protocol": None,
    }
    try:
        ips = resolve_and_check(host)
    except ScopeError as exc:
        info.update(error=str(exc), error_kind="unverifiable")
        return info

    ctx = ssl.create_default_context()
    last_err: Optional[str] = None
    for ip in ips:
        try:
            with socket.create_connection((ip, port), timeout=timeout) as sock:
                sock.settimeout(timeout)
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert() or {}
                    info["protocol"] = ssock.version()
                    info["verified"] = True
                    na = cert.get("notAfter")
                    if na:
                        ts = ssl.cert_time_to_seconds(na)
                        info["expires"] = datetime.fromtimestamp(ts, timezone.utc).isoformat()
                    issuer = _name_to_dict(cert.get("issuer"))
                    info["issuer"] = issuer.get("organizationName") or issuer.get("commonName")
                    return info
        except ssl.SSLCertVerificationError as exc:
            code = getattr(exc, "verify_code", None)
            kind = "unverifiable" if code in _UNVERIFIABLE_CODES else "invalid_certificate"
            info.update(
                verified=False,
                error=getattr(exc, "verify_message", None) or str(exc),
                error_kind=kind,
            )
            return info
        except ssl.SSLError as exc:  # handshake failure, wrong protocol, ...
            info.update(error=f"TLS handshake failed: {_short(exc)}", error_kind="unverifiable")
            return info
        except (socket.timeout, TimeoutError):
            info.update(error="Connection or handshake timed out", error_kind="unverifiable")
            return info
        except OSError as exc:
            last_err = _short(exc)
            continue
    info.update(error=f"Connection failed: {last_err}", error_kind="unverifiable")
    return info
