"""One helper so every check builds Findings the same way. (P3 owns; P2 imports it)"""
import hashlib
from models import Finding
from scanner import severity_rules, knowledge_base

def make_finding(check_id: str, url: str, evidence: str, context: dict | None = None, detail: str = "") -> Finding:
    sev, conf, ver = severity_rules.rate(check_id, context)
    kb = knowledge_base.get(check_id)
    fid = hashlib.sha1(f"{check_id}|{url}|{detail}".encode()).hexdigest()[:12]
    return Finding(
        id=fid, check_id=check_id, title=kb["title"], severity=sev, confidence=conf,
        url=url, category=kb["category"], evidence=evidence,
        explanation=kb["explanation"], impact=kb["impact"], remediation=kb["remediation"],
        verification=ver, affected_urls=[url],
    )

def is_evaluable(page) -> bool:
    """Header checks only look at real 2xx final pages. No data = no finding."""
    return page.status_code is not None and 200 <= page.status_code < 300 and not page.error

def is_html(page) -> bool:
    return "text/html" in page.headers.get("content-type", "").lower()
