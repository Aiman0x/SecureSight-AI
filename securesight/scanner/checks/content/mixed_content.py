# mixed_content.py - Mixed Content check, Finding return karta hai
import re

try:
    from securesight.scanner.finding_factory import make_finding
except ImportError:
    from ...finding_factory import make_finding

_ACTIVE_TAGS = {"script", "iframe", "link", "form", "object", "embed"}
_PASSIVE_TAGS = {"img", "audio", "video", "source", "track"}

PATTERN = re.compile(
    r'<(script|iframe|img|link|form|audio|video|source|embed|object)[^>]+(?:src|href|action)=["\'](http://[^"\']+)["\']',
    re.IGNORECASE,
)

def check(pages):
    findings = []
    for page in pages:
        url = page.get("final_url") or page.get("url")
        html = page.get("html") or ""
        if not html:
            continue
        for match in PATTERN.finditer(html):
            tag = match.group(1).lower()
            src = match.group(2)
            if tag in _ACTIVE_TAGS:
                findings.append(make_finding("MIXED_CONTENT_ACTIVE", url, f"Active mixed content: <{tag}> se http:// load ho raha hai: {src[:200]}"))
            elif tag in _PASSIVE_TAGS:
                findings.append(make_finding("MIXED_CONTENT_PASSIVE", url, f"Passive mixed content: <{tag}> se http:// load ho raha hai: {src[:200]}"))
    return findings
