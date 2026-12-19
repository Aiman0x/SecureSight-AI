# forms.py - Insecure form check
try:
    from securesight.scanner.finding_factory import make_finding
except ImportError:
    from ...finding_factory import make_finding


def _get(form, name, default=None):
    """form can be a dict or a models.FormData object."""
    if isinstance(form, dict):
        return form.get(name, default)
    return getattr(form, name, default)


def _input_types(form):
    """Contract format: FormData.input_types (list[str]) + has_password.
    Older/dict format: inputs = [{"type": "password"}, ...]. Both are supported."""
    types = [str(t).lower() for t in (_get(form, "input_types", None) or [])]
    for i in (_get(form, "inputs", None) or []):
        if isinstance(i, dict):
            types.append(str(i.get("type", "")).lower())
        else:
            types.append(str(getattr(i, "type", i)).lower())
    return types


def check(pages):
    findings = []

    for page in pages:
        url = page.final_url or page.url or ""
        forms = page.forms or []
        if not forms:
            continue

        for form in forms:
            action = str(_get(form, "action", "") or "")
            method = str(_get(form, "method", "get") or "get").lower()
            has_password = bool(_get(form, "has_password", False)) or "password" in _input_types(form)
            if not has_password:
                continue

            target = action or url  # empty action = same page
            detail = f"{method}|{target}"

            # 1. Password form uses GET: credentials end up in the URL
            if method == "get":
                findings.append(
                    make_finding(
                        "FORM_INSECURE",
                        url,
                        f"Form with a password field uses the GET method (credentials appear in the URL). Action: {target}",
                        detail=detail,
                    )
                )
            # 2. Password form is submitted over plain HTTP
            elif target.lower().startswith("http://") or (
                not target.lower().startswith("https://") and url.lower().startswith("http://")
            ):
                findings.append(
                    make_finding(
                        "FORM_INSECURE",
                        url,
                        f"Form with a password field is submitted over plain HTTP ({method.upper()} {target})",
                        detail=detail,
                    )
                )

    return findings
