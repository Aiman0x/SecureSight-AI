"""Scope enforcement: origin matching, IP blocking, redirect validation."""
from __future__ import annotations

import ipaddress
import logging
import os
import socket
from typing import Optional
from urllib.parse import urljoin, urldefrag

from models import ScopeError
from core.validator import ALLOWED_SCHEMES, parse_url

try:  # optional: pick up ALLOW_LOCAL_LAB from a .env file
    from dotenv import load_dotenv

    load_dotenv()
except Exception:  # pragma: no cover
    pass

log = logging.getLogger("securesight.scope")

METADATA_IPS = {
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("fd00:ec2::254"),
    ipaddress.ip_address("100.100.100.200"),  # Alibaba Cloud metadata
}


def lab_mode_enabled() -> bool:
    """Read at call time so tests/UI can toggle it. Default: false."""
    return os.getenv("ALLOW_LOCAL_LAB", "false").strip().lower() in {"1", "true", "yes"}


def _effective_port(scheme: str, port: Optional[int]) -> int:
    return port or ALLOWED_SCHEMES[scheme]


def _key(url: str):
    scheme, host, port, _p, _q = parse_url(url)
    return scheme, host, _effective_port(scheme, port)


def is_in_scope(url: str, origin: str) -> bool:
    """True only for the same scheme + host + port as `origin`."""
    try:
        return _key(url) == _key(origin)
    except (ScopeError, ValueError):
        return False


def blocked_reason(ip_str: str) -> Optional[str]:
    """Return why an IP must not be contacted, or None if it is allowed."""
    try:
        ip = ipaddress.ip_address(ip_str.split("%")[0])
    except ValueError:
        return "invalid IP address"
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if ip in METADATA_IPS:
        return "cloud metadata address"
    if ip.is_loopback:
        return None if lab_mode_enabled() else "loopback address"
    if ip.is_link_local:
        return "link-local address"
    if ip.is_private:
        return "private address"
    if ip.is_multicast:
        return "multicast address"
    if ip.is_unspecified:
        return "unspecified address"
    if ip.is_reserved:
        return "reserved address"
    if not ip.is_global:
        return "non-public address"
    return None


def resolve_and_check(host: str) -> list[str]:
    """Resolve `host` and return its IPs; raise ScopeError if ANY is blocked."""
    host = (host or "").strip().strip("[]")
    if not host:
        raise ScopeError("Empty host")
    try:
        ipaddress.ip_address(host)
        ips = [host]
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        except (socket.gaierror, UnicodeError, OSError) as exc:
            raise ScopeError(f"DNS resolution failed for {host}") from exc
        ips = []
        for info in infos:
            ip = info[4][0].split("%")[0]
            if ip not in ips:
                ips.append(ip)
    if not ips:
        raise ScopeError(f"DNS returned no addresses for {host}")
    for ip in ips:
        reason = blocked_reason(ip)
        if reason:
            raise ScopeError(f"Blocked: {host} resolves to {ip} ({reason})")
    ips.sort(key=lambda a: ":" in a)  # IPv4 first, stable
    return ips


def check_redirect(current_url: str, location: str, origin: str) -> tuple[Optional[str], Optional[str]]:
    """Validate a redirect Location before following it.

    Returns (next_url, None) when it may be followed, or (None, limitation)
    when it is out of scope and must be logged as a limitation.
    """
    try:
        target, _ = urldefrag(urljoin(current_url, location.strip()))
    except ValueError:
        return None, "Redirect with malformed Location header not followed"
    if is_in_scope(target, origin):
        return target, None
    msg = f"Redirect to out-of-scope URL not followed: {target[:200]}"
    log.warning(msg)
    return None, msg
