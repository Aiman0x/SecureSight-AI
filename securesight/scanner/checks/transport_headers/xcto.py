"""X-Content-Type-Options checks."""
from ._common import valid_page, is_html, header, finding

def check(pages):
    out = []
    for page in pages:
        if not valid_page(page) or not is_html(page):
            continue
        value = header(page, "x-content-type-options")
        if value is None:
            out.append(finding("HDR_XCTO_MISSING", page,
                "X-Content-Type-Options header absent from HTML response."))
        elif value.strip().lower() != "nosniff":
            out.append(finding("HDR_XCTO_INVALID", page,
                f"Observed X-Content-Type-Options: {value!r}; expected nosniff."))
    return out
