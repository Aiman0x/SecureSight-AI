"""Plain-language text per check_id. (P3 owns) Fill every entry carefully; fallback report + copilot use this."""
from scanner.severity_rules import BASE

# Step 1 (hour 1): placeholders for ALL ids so P2/P4 are unblocked. Step 2: replace with real text.
_PLACEHOLDER = {
    "title": "TODO", "category": "Security Headers",
    "explanation": "TODO", "impact": "TODO", "remediation": "TODO", "references": [],
}
KB = {cid: dict(_PLACEHOLDER, title=cid) for cid in BASE}

KB["HDR_HSTS_MISSING"] = {
    "title": "HSTS header not observed",
    "category": "Transport",
    "explanation": "The HTTPS response did not include a Strict-Transport-Security header, "
                   "which tells browsers to always use HTTPS for this site.",
    "impact": "Without it, a user who types http:// or follows an old link may be exposed to "
              "downgrade or interception on an untrusted network. This is an observation, not proof of an attack.",
    "remediation": "Add the header on all HTTPS responses.\n"
                   "nginx:   add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;\n"
                   "Apache:  Header always set Strict-Transport-Security \"max-age=31536000; includeSubDomains\"\n"
                   "Express: app.use(helmet.hsts({ maxAge: 31536000 }))",
    "references": ["https://developer.mozilla.org/docs/Web/HTTP/Headers/Strict-Transport-Security"],
}

def get(check_id: str) -> dict:
    return KB[check_id]          # KeyError for unknown id -> engine drops that finding
