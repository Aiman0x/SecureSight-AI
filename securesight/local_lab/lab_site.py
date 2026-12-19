"""Local lab target for demos and tests (P5). Standard library only.

    py local_lab/lab_site.py bad      # deliberately misconfigured site on http://127.0.0.1:8081
    py local_lab/lab_site.py good     # well configured site (still plain HTTP, so TLS_NOT_USED is expected)
    py local_lab/lab_site.py bad 9000 # custom port

Scan it from the app with:   set ALLOW_LOCAL_LAB=true   then   streamlit run app.py
(the scope guard blocks localhost unless ALLOW_LOCAL_LAB=true, on purpose).

It only listens on 127.0.0.1. 'bad' mode contains NO real secrets: the session cookie value is a dummy
string that tests use to prove cookie values are masked in findings and reports.

What 'bad' mode should make the scanner report:
  server version, X-Powered-By, meta generator, weak X-Frame-Options, invalid X-Content-Type-Options,
  missing CSP / Referrer-Policy, cookies without flags, password form using GET over HTTP, plain HTTP.
Mixed content needs an HTTPS page, so it is covered by tests/fixtures/pages/https_content.json instead.
"""
from __future__ import annotations

import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DUMMY_SESSION_VALUE = "SUPERSECRETSESSIONVALUE123"

PAGES = {
    "bad": {
        "/": ("<html><head><title>Lab Home</title><meta name='generator' content='WordPress 4.9'></head><body>"
              "<h1>Lab</h1><a href='/login'>Login</a> <a href='/about'>About</a> <a href='/search'>Search</a>"
              "<script src='https://cdn.lab.invalid/lib.js'></script></body></html>"),
        "/login": ("<html><head><title>Login</title></head><body><form method='get' action='/login'>"
                   "<input type='text' name='user'><input type='password' name='p'></form></body></html>"),
        "/about": "<html><head><title>About</title></head><body><p>About the lab.</p></body></html>",
        "/search": ("<html><head><title>Search</title></head><body><form method='get' action='/search'>"
                    "<input type='text' name='q'></form></body></html>"),
    },
    "good": {
        "/": ("<html><head><title>Good Home</title></head><body><a href='/about'>About</a> "
              "<a href='/search'>Search</a></body></html>"),
        "/about": "<html><head><title>About</title></head><body><p>About.</p></body></html>",
        "/search": ("<html><head><title>Search</title></head><body><form method='post' action='/search'>"
                    "<input type='text' name='q'></form></body></html>"),
    },
}

BAD_HEADERS = {
    "Content-Type": "text/html; charset=utf-8",
    "X-Powered-By": "PHP/5.6.40",
    "X-Frame-Options": "ALLOW-FROM https://x.com",
    "X-Content-Type-Options": "sniff",
}
GOOD_HEADERS = {
    "Content-Type": "text/html; charset=utf-8",
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
}


def _handler(mode: str):
    pages = PAGES[mode]

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def version_string(self):  # the Server header
            return "Apache/2.4.29 (Ubuntu)" if mode == "bad" else "nginx"

        def log_message(self, *args):
            pass

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            body = pages.get(path)
            status = 200 if body is not None else 404
            body = (body or "<html><body>Not found</body></html>").encode()
            self.send_response(status)
            for k, v in (BAD_HEADERS if mode == "bad" else GOOD_HEADERS).items():
                if mode == "bad" and path != "/" and k in ("X-Powered-By", "X-Frame-Options", "X-Content-Type-Options"):
                    continue  # keep the noisy headers on the home page only
                self.send_header(k, v)
            if path == "/":
                if mode == "bad":
                    self.send_header("Set-Cookie", f"PHPSESSID={DUMMY_SESSION_VALUE}; Path=/")
                    self.send_header("Set-Cookie", "_ga=GA1.2.3456789; Path=/")
                else:
                    self.send_header("Set-Cookie", "sid=goodvalue123456; Path=/; HttpOnly; SameSite=Lax")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

    return Handler


def make_server(mode: str = "bad", port: int = 0) -> ThreadingHTTPServer:
    """Create (not start) the lab server. port=0 picks a free port (used by the tests)."""
    if mode not in PAGES:
        raise ValueError("mode must be 'bad' or 'good'")
    return ThreadingHTTPServer(("127.0.0.1", port), _handler(mode))


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "bad"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 8081
    server = make_server(mode, port)
    print(f"Lab site '{mode}' running at http://127.0.0.1:{port}   (Ctrl+C to stop)")
    print("Scan it with ALLOW_LOCAL_LAB=true and the authorization box ticked.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
