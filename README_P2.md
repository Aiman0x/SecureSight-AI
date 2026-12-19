# P2 — Transport and Security Headers Scanner

This implementation evaluates **only page data already collected by P1's crawler**.
It makes no HTTP requests, opens no sockets, and performs no active probing.

## Checks
- HTTPS: flags an observed HTTP page URL. It does not claim to inspect TLS versions or certificates.
- HSTS: checks presence and positive max-age on HTTPS pages.
- CSP: checks enforcing-policy presence and common unsafe script directives.
- X-Frame-Options: checks clickjacking protection, respecting CSP frame-ancestors.
- X-Content-Type-Options: checks for nosniff.
- Referrer-Policy: checks for an explicit recognized policy.

## Expected page input

The runner accepts dictionaries or objects exposing:
- URL: final_url, url, or requested_url
- headers: headers or response_headers (mapping)
- optional status: status_code or status
- optional crawler error: error, fetch_error, or exception

Header names are normalized case-insensitively. If the crawler did not collect headers,
header checks are skipped rather than reported as missing. Pages with crawler errors or
HTTP status >= 400 are skipped.

## Run

From the repository root:

```bash
python -m unittest discover -s tests -v
```

## Output

`run_transport_header_checks(pages)` returns a list of `Finding` dataclasses with:
`scanner`, `check_id`, `title`, `severity`, `page_url`, `evidence`,
and `recommendation`. Each finding also provides `to_dict()`.

## Integration note

The repository did not yet contain the shared P1 PageData or P3 Finding models when
this implementation was prepared. The included local Finding dataclass is an adapter
contract, not a claim that it is already identical to the team's shared model.
Before merging into the full team application, map this dataclass to the shared Finding
schema and confirm the crawler field names with P1. The check functions can then remain
unchanged; only the adapter in `models.py` / `_utils.py` should need adjustment.
