# forms.py - Insecure form check
try:
    from securesight.scanner.finding_factory import make_finding
except ImportError:
    from ...finding_factory import make_finding

def check(pages):
    findings = []

    for page in pages:
        url = page.final_url or page.url or ""
        forms = page.forms or []
        if not forms:
            continue

        for form in forms:
            # form dict ho sakta hai ya object
            if isinstance(form, dict):
                action = form.get("action", "")
                method = form.get("method", "get").lower()
                inputs = form.get("inputs", [])
                input_types = [str(i.get("type", "")).lower() if isinstance(i, dict) else str(i).lower() for i in inputs]
            else:
                action = getattr(form, "action", "") or ""
                method = (getattr(form, "method", "get") or "get").lower()
                inputs = getattr(form, "inputs", []) or []
                input_types = [str(getattr(i, "type", i)).lower() for i in inputs]

            has_password = "password" in input_types

            # 1. Password form GET pe hai - yehi /login wala case hai
            if has_password and method == "get":
                findings.append(
                    make_finding(
                        "FORM_INSECURE",
                        url,
                        f"Password form GET method use kar raha hai: {action}",
                    )
                )
            # 2. Password form HTTP pe hai
            elif has_password and url.startswith("http://"):
                findings.append(
                    make_finding(
                        "FORM_INSECURE",
                        url,
                        f"Password form HTTP pe hai: {action}",
                    )
                )

    return findings
