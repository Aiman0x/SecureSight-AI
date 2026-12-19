# mixed_content.py - Mixed Content checks
import re

try:
    from severity_rules import rate
except ImportError:
    try:
        from scanners.severity_rules import rate
    except ImportError:
        from scanner.severity_rules import rate

_ACTIVE_TAGS = {"script", "iframe", "link", "form", "object", "embed"}

def _get(page, key, default=""):
    if isinstance(page, dict):
        return page.get(key, default)
    return getattr(page, key, default)

def check(pages):
    findings = []
    pattern = re.compile(
        r'''<(\w+)[^>]*(?:src|href|action)\s*=\s*["'](http://[^"'\s]+)["']''',
        re.IGNORECASE,
    )
    for page in pages:
        url = _get(page, "final_url") or _get(page, "url")
        html = _get(page, "html")
        if not str(url).lower().startswith("https://"):
            continue
        if not html:
            continue
        seen = set()
        for match in pattern.finditer(html):
            tag = match.group(1).lower()
            rurl = match.group(2)
            if rurl in seen:
                continue
            seen.add(rurl)
            if tag in _ACTIVE_TAGS:
                check_id = "MIXED_ACTIVE"
                evidence = f"Active mixed content: <{tag}> loads {rurl}"
            else:
                check_id = "MIXED_PASSIVE"
                evidence = f"Passive mixed content: <{tag}> loads {rurl}"
            sev, conf, ver = rate(check_id, {})
            findings.append({
                "check_id": check_id,
                "severity": sev,
                "confidence": conf,
                "verification": ver,
                "url": url,
                "evidence": evidence,
                "resource_type": tag,
            })
    return findings
