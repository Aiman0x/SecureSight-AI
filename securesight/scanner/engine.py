"""validate -> dedupe -> sort. (P3 owns)"""
import logging
import re
from collections import OrderedDict
from models import Finding, Severity, Confidence, PageData
from scanner import severity_rules, knowledge_base

log = logging.getLogger("securesight.engine")
SEV_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
CONF_ORDER = [Confidence.HIGH, Confidence.MEDIUM, Confidence.LOW]
ENGINE_ERRORS: list[str] = []          # check failures of the last run (UI/report may show them)

def _collect(pages):
    findings = []
    runners = []
    try:
        from scanner.checks.transport_headers import run_transport_header_checks
        runners.append(run_transport_header_checks)
    except Exception as e:
        ENGINE_ERRORS.append(f"P2 checks unavailable: {e}")
    try:
        from scanner.checks.content import run_content_checks
        runners.append(run_content_checks)
    except Exception as e:
        ENGINE_ERRORS.append(f"P3 checks unavailable: {e}")
    for fn in runners:
        try:
            result = fn(pages)
            if isinstance(result, tuple):
                found, errs = result
                findings += found
                ENGINE_ERRORS.extend(errs)
            else:
                findings += result
        except Exception as e:
            ENGINE_ERRORS.append(f"{fn.__name__} failed: {e}")
            log.exception("check group failed")
    return findings

def _valid(f: Finding, urls: set[str]) -> bool:
    if not f.evidence.strip():
        return False
    try:
        knowledge_base.get(f.check_id)
    except KeyError:
        return False
    return f.url in urls

def _cookie_name(f: Finding) -> str:
    m = re.match(r"Set-Cookie:\s*([^=;\s]+)", f.evidence)
    return m.group(1) if m else f.evidence[:40]

def run_scan(pages: list[PageData]) -> list[Finding]:
    ENGINE_ERRORS.clear()
    urls = {p.final_url for p in pages} | {p.url for p in pages}
    good = []
    for f in _collect(pages):
        if not isinstance(f, Finding):
            ENGINE_ERRORS.append(f"A check returned {type(f).__name__} instead of Finding (ignored)")
            continue
        if not _valid(f, urls):
            log.warning("dropped invalid finding %s", f.check_id)
            continue
        good.append(f)

    # Dedupe: same check on many pages -> ONE finding. Cookie findings are keyed by cookie name too.
    merged: "OrderedDict[tuple, Finding]" = OrderedDict()
    for f in good:
        key = (f.check_id, _cookie_name(f)) if f.check_id.startswith("COOKIE_") else (f.check_id,)
        if key not in merged:
            merged[key] = f
            continue
        m = merged[key]
        for u in f.affected_urls or [f.url]:
            if u not in m.affected_urls:
                m.affected_urls.append(u)
    out = []
    for f in merged.values():
        n = len(f.affected_urls) - 1
        if n > 0:
            f.evidence += f" (also observed on {n} other page{'s' if n > 1 else ''})"
        out.append(f)
    out.sort(key=lambda f: (SEV_ORDER.index(f.severity), CONF_ORDER.index(f.confidence)))
    return out

def build_limitations(pages: list[PageData]) -> list[str]:
    ok = sum(1 for p in pages if p.status_code and p.status_code < 400)
    lim = [f"{ok} of {len(pages)} crawled pages were reachable",
           "Passive checks only: no XSS/SQLi or other active testing was performed",
           "JavaScript-rendered content was not analyzed"]
    lim += [f"Check problem: {e}" for e in ENGINE_ERRORS]
    return lim
if __name__ == "__main__":
    import json, sys
    pgs = [PageData(**x) for x in json.load(open(sys.argv[1]))]
    for f in run_scan(pgs):
        print(f.severity.value, f.check_id, f.url, "|", f.evidence[:90])
    print("ERRORS:", ENGINE_ERRORS)