"""P2 passive transport and security-header check group."""
from .https import check as check_https
from .hsts import check as check_hsts
from .csp import check as check_csp
from .xfo import check as check_xfo
from .xcto import check as check_xcto
from .referrer import check as check_referrer

CHECKS = [check_https, check_hsts, check_csp, check_xfo, check_xcto, check_referrer]

def run_transport_header_checks(pages):
    findings = []
    for check in CHECKS:
        findings.extend(check(pages))
    return findings

__all__ = ["run_transport_header_checks"]
