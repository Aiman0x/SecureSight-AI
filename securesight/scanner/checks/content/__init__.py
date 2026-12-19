from scanner.checks.content import cookies          # add: mixed_content, forms, server_info

CHECKS = [cookies.check]                            # add the others here as you finish them


def run_content_checks(pages):
    findings = []
    for fn in CHECKS:
        try:
            findings += fn(pages)
        except Exception as e:                      # one broken check must not kill the rest
            print(f"[content] {fn.__module__} failed: {e}")
    return findings
