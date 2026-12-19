import re
from scanner.finding_factory import make_finding, is_evaluable, is_html

MIN_AGE = 15552000  # 180 days

def check(pages):
    out = []
    for p in pages:
        if not is_evaluable(p) or not is_html(p) or not p.final_url.startswith("https://"):
            continue                       # HSTS over HTTP is ignored
        val = p.headers.get("strict-transport-security")
        if val is None:
            seen = ", ".join(sorted(p.headers)) or "none"
            out.append(make_finding("HDR_HSTS_MISSING", p.final_url,
                f"Response header 'strict-transport-security' not present. Observed headers: {seen} (HTTP {p.status_code} for {p.final_url})"))
            continue
        m = re.search(r"max-age\s*=\s*\"?(\d+)", val, re.I)
        if not m or int(m.group(1)) < MIN_AGE:
            out.append(make_finding("HDR_HSTS_WEAK", p.final_url,
                f"strict-transport-security: {val} (max-age below recommended {MIN_AGE} or unparsable)"))
    return out
