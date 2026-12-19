# P2 — Transport & Security Headers

This package implements passive checks over crawler-provided `PageData` only. It makes no independent network requests and performs no active exploitation.

Checks:
- HTTPS/TLS metadata: `TLS_NOT_USED`, `TLS_HTTP_NO_REDIRECT`, `TLS_CERT_INVALID`, `TLS_CERT_UNVERIFIABLE`, `TLS_CERT_EXPIRING_SOON`
- HSTS: missing and weak max-age
- CSP: missing, report-only, and weak directives
- X-Frame-Options / frame-ancestors
- X-Content-Type-Options
- Referrer-Policy header or HTML meta directive

Incomplete/error responses are skipped. The P3 finding factory, severity rules, and knowledge base supply shared Finding fields.
Run tests from `securesight/` with: `pytest scanner/checks/transport_headers/tests -q`.
