"""Shared helpers. No network access is performed in this package."""
from collections.abc import Mapping
from typing import Any


def get_value(page: Any, *names: str, default: Any = None) -> Any:
    for name in names:
        if isinstance(page, Mapping) and name in page:
            return page[name]
        if hasattr(page, name):
            return getattr(page, name)
    return default


def page_url(page: Any) -> str:
    value = get_value(page, "final_url", "url", "requested_url", default="")
    return str(value or "")


def response_headers(page: Any) -> dict[str, str] | None:
    raw = get_value(page, "headers", "response_headers", default=None)
    if raw is None or not isinstance(raw, Mapping):
        return None
    return {str(k).strip().lower(): str(v).strip() for k, v in raw.items()}


def page_is_unavailable(page: Any) -> bool:
    error = get_value(page, "error", "fetch_error", "exception", default=None)
    if error:
        return True
    status = get_value(page, "status_code", "status", default=None)
    try:
        return status is not None and int(status) >= 400
    except (TypeError, ValueError):
        return False


def make_finding(check_id: str, title: str, severity: str, url: str,
                 evidence: str, recommendation: str):
    from .models import Finding
    return Finding(
        scanner="transport_headers",
        check_id=check_id,
        title=title,
        severity=severity,
        page_url=url,
        evidence=evidence,
        recommendation=recommendation,
    )
