"""P2 transport and security-header scanner.

Input: iterable of crawler page records (mapping or object) with URL and headers.
Output: list of Finding records. This module never performs network requests.
"""
from .https import check_https
from .hsts import check_hsts
from .csp import check_csp
from .xfo import check_xfo
from .xcto import check_xcto
from .referrer import check_referrer_policy
from ._utils import page_is_unavailable


def run_transport_header_checks(pages):
    """Run P2 checks against already-crawled pages.

    Pages with crawler errors or HTTP error status are skipped. Header checks are
    skipped when no header mapping was collected, avoiding false positives.
    """
    findings = []
    checks = (
        check_https,
        check_hsts,
        check_csp,
        check_xfo,
        check_xcto,
        check_referrer_policy,
    )
    for page in pages or ():
        if page_is_unavailable(page):
            continue
        for check in checks:
            findings.extend(check(page))
    return findings


__all__ = ["run_transport_header_checks"]
