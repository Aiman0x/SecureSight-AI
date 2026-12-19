from scanner.severity_rules import rate
from scanner.knowledge_base import get as kb_get

def run_content_checks(pages):
    from scanner.checks.content.cookies import check as c1
    from scanner.checks.content.mixed_content import check as c2
    from scanner.checks.content.forms import check as c3
    from scanner.checks.content.server_info import check as c4
    out, errors = [], []
    for fn in [c1, c2, c3, c4]:
        try:
            out.extend(fn(pages))
        except Exception as e:
            errors.append(str(e))
    return out, errors

def run_scan(pages):
    all_findings, errors = [], []
    try:
        from scanner.checks.transport import run_transport_header_checks
        all_findings.extend(run_transport_header_checks(pages))
    except Exception as e:
        errors.append(f"transport: {e}")
    content, c_err = run_content_checks(pages)
    all_findings.extend(content)
    errors.extend(c_err)
    valid_urls = {((p.get("final_url", "") or p.get("url", "")) if isinstance(p, dict) else (getattr(p, "final_url", "") or getattr(p, "url", ""))) for p in pages}
    cleaned = []
    for f in all_findings:
        if not f.get("evidence"):
            continue
        if f.get("url") not in valid_urls:
            continue
        sev, conf, ver = rate(f["check_id"], {})
        f["severity"], f["confidence"], f["verification"] = sev, conf, ver
        cleaned.append(f)
    order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Informational": 4}
    dedup = {}
    for f in cleaned:
        key = (f["check_id"], f.get("evidence", "")[:80])
        if key not in dedup:
            dedup[key] = {**f, "affected_urls": [f["url"]]}
        else:
            if f["url"] not in dedup[key]["affected_urls"]:
                dedup[key]["affected_urls"].append(f["url"])
    result = list(dedup.values())
    for f in result:
        if len(f["affected_urls"]) > 1:
            f["evidence"] += f" | also observed on {len(f['affected_urls'])-1} other pages"
    result.sort(key=lambda x: (order.get(str(x["severity"]), 5), str(x["confidence"])))
    return result, errors

def build_limitations(pages):
    return [
        f"Only {len(pages)} pages were analyzed.",
        "Passive checks only: no XSS/SQLi testing",
        "JavaScript-rendered content was not analyzed",
    ]
