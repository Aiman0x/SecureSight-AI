from scanner.checks.transport_headers import hsts   # add: https, csp, xfo, xcto, referrer

CHECKS = [hsts.check]                               # add the others here as you finish them

def run_transport_header_checks(pages):
    findings = []
    for fn in CHECKS:
        try:
            findings += fn(pages)
        except Exception as e:                      # one broken check must not kill the rest
            print(f"[transport_headers] {fn.__module__} failed: {e}")
    return findings
