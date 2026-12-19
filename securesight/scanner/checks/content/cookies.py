from scanner.finding_factory import make_finding


def _line(c) -> str:
    return (f"Set-Cookie: {c.name}={c.value_masked}; Path={c.path or '/'}; "
            f"(Secure: {'yes' if c.secure else 'no'}, HttpOnly: {'yes' if c.httponly else 'no'}, "
            f"SameSite: {c.samesite or 'not set'})")


def check(pages):
    out = []
    for p in pages:
        for c in p.cookies:
            https = c.url.startswith("https://")          # cookie was set over HTTPS
            ctx = {"likely_session": c.likely_session, "site_is_https": https}
            ev = _line(c)
            if https and not c.secure:
                out.append(make_finding("COOKIE_NO_SECURE", p.final_url, ev, ctx, detail=c.name))
            if not c.httponly:
                out.append(make_finding("COOKIE_NO_HTTPONLY", p.final_url, ev, ctx, detail=c.name))
            if not c.samesite:
                out.append(make_finding("COOKIE_NO_SAMESITE", p.final_url, ev, ctx, detail=c.name))
            elif c.samesite.lower() == "none" and not c.secure:
                out.append(make_finding("COOKIE_SAMESITE_NONE_INSECURE", p.final_url, ev, ctx, detail=c.name))
    return out
