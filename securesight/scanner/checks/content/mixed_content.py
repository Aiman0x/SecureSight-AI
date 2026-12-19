"""Mixed content check: an HTTPS page that loads resources over plain HTTP. (P3)

Active content (script, iframe, stylesheet, form action, object/embed) -> MIXED_ACTIVE
Passive content (img, audio, video, source, track)                      -> MIXED_PASSIVE
Plain links (<a href="http://...">) are navigation, not loaded resources, so they are ignored.
Pages served over HTTP are skipped: there is nothing "mixed" on them.
"""
from bs4 import BeautifulSoup

from scanner.finding_factory import is_evaluable, make_finding

# (tag, attribute) -> check id
_ACTIVE = [("script", "src"), ("iframe", "src"), ("object", "data"), ("embed", "src"), ("form", "action")]
_PASSIVE = [("img", "src"), ("audio", "src"), ("video", "src"), ("source", "src"), ("track", "src")]


def _is_http(value) -> bool:
    return isinstance(value, str) and value.strip().lower().startswith("http://")


def check(pages):
    findings = []
    for page in pages:
        if not is_evaluable(page) or not page.html:
            continue
        if not page.final_url.lower().startswith("https://"):
            continue
        soup = BeautifulSoup(page.html, "html.parser")
        seen = set()

        def report(check_id, tag, url):
            key = (check_id, tag, url)
            if key in seen:
                return
            seen.add(key)
            findings.append(make_finding(
                check_id, page.final_url,
                f"<{tag}> loads a resource over plain HTTP on an HTTPS page: {url.strip()[:200]}",
                detail=f"{tag}|{url.strip()}"))

        for tag, attr in _ACTIVE:
            for el in soup.find_all(tag):
                if _is_http(el.get(attr)):
                    report("MIXED_ACTIVE", tag, el.get(attr))
        for el in soup.find_all("link"):  # stylesheets are active content; icons/prefetch are ignored
            rel = " ".join(el.get("rel") or []).lower()
            if "stylesheet" in rel and _is_http(el.get("href")):
                report("MIXED_ACTIVE", "link", el.get("href"))
        for tag, attr in _PASSIVE:
            for el in soup.find_all(tag):
                if _is_http(el.get(attr)):
                    report("MIXED_PASSIVE", tag, el.get(attr))
    return findings
