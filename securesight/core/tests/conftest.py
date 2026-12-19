import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def do_GET(self):
        srv = self.server
        srv.hits.append((self.path, self.headers.get("Host")))
        status, headers, body = srv.route(self.path)
        if isinstance(body, str):
            body = body.encode()
        self.send_response(status)
        sent_len = False
        for k, v in headers.items():
            if isinstance(v, list):
                for item in v:
                    self.send_header(k, item)
            else:
                self.send_header(k, v)
            sent_len = sent_len or k.lower() == "content-length"
        if not sent_len:
            self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass


class Site:
    def __init__(self, route):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.server.hits = []
        self.server.route = route
        self.port = self.server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def hits(self):
        return self.server.hits

    def paths(self):
        return [p for p, _ in self.server.hits]

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def lab(monkeypatch):
    monkeypatch.setenv("ALLOW_LOCAL_LAB", "true")


@pytest.fixture
def make_site():
    sites = []

    def _make(route):
        s = Site(route)
        sites.append(s)
        return s

    yield _make
    for s in sites:
        s.close()


def html(body="", head=""):
    return 200, {"Content-Type": "text/html; charset=utf-8"}, f"<html><head>{head}</head><body>{body}</body></html>"
