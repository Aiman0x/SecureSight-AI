from scanner.severity_rules import rate

def check(pages):
    findings = []
    for page in pages:
        url = getattr(page, "final_url", "") or getattr(page, "url", "")
        is_http_page = url.startswith("http://")
        for f in getattr(page, "forms", []) or []:
            if hasattr(f, "action"):
                action = getattr(f, "action", "") or ""
                method = (getattr(f, "method", "") or "get").lower()
                fields = getattr(f, "fields", []) or []
            else:
                action = f.get("action", "") or ""
                method = (f.get("method", "") or "get").lower()
                fields = f.get("fields", []) or []
            names = []
            for fld in fields:
                if isinstance(fld, dict):
                    names.append(fld.get("name", "") + " " + fld.get("type", ""))
                else:
                    names.append(str(getattr(fld, "name", "")) + " " + str(getattr(fld, "type", "")))
            joined = " ".join(names).lower()
            has_pw = "password" in joined
            has_sensitive = any(x in joined for x in ["email", "tel", "card", "ssn", "phone", "name"])
            is_http_action = action.startswith("http://")
            if has_pw and (is_http_action or is_http_page):
                sev, conf, ver = rate("FORM_PASSWORD_OVER_HTTP", {})
                findings.append({"check_id": "FORM_PASSWORD_OVER_HTTP", "url": url, "evidence": f"Form with password field, action={action or url}, page={url}", "severity": sev, "confidence": conf, "verification": ver})
            elif has_sensitive and (is_http_action or is_http_page):
                sev, conf, ver = rate("FORM_SENSITIVE_OVER_HTTP", {})
                findings.append({"check_id": "FORM_SENSITIVE_OVER_HTTP", "url": url, "evidence": f"Form with sensitive field ({joined.strip()}), action={action or url}", "severity": sev, "confidence": conf, "verification": ver})
            if has_pw and method == "get":
                sev, conf, ver = rate("FORM_PASSWORD_GET", {})
                findings.append({"check_id": "FORM_PASSWORD_GET", "url": url, "evidence": f"Password field in GET form, action={action or url}", "severity": sev, "confidence": conf, "verification": ver})
    return findings
