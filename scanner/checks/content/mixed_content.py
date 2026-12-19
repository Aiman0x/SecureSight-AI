from scanner.severity_rules import rate

_ACTIVE = ("script", "iframe", "stylesheet", "form")

def check(pages):
    findings = []
    for page in pages:
        url = getattr(page, "final_url", "") or getattr(page, "url", "")
        if not url.startswith("https://"):
            continue
        html = getattr(page, "html", "") or ""
        for res in getattr(page, "resource_urls", []) or []:
            if isinstance(res, str):
                rurl = res
                rtype = ""
            else:
                rurl = res.get("url", "")
                rtype = res.get("type", "")
            if not rurl.startswith("http://"):
                continue
            if not rtype:
                if "<script" in html and rurl in html:
                    rtype = "script"
                elif "<img" in html and rurl in html:
                    rtype = "img"
                else:
                    rtype = "resource"
            is_active = rtype in _ACTIVE or rtype in ("script", "iframe", "stylesheet")
            cid = "MIXED_ACTIVE" if is_active else "MIXED_PASSIVE"
            sev, conf, ver = rate(cid, {})
            findings.append({
                "check_id": cid,
                "url": url,
                "evidence": f"Mixed content: <{rtype}> {rurl} loaded on HTTPS page {url}",
                "severity": sev, "confidence": conf, "verification": ver,
                "resource_url": rurl
            })
    return findings