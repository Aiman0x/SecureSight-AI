"""Shared pytest fixtures for tests/ (P5): tiny local HTTP servers on 127.0.0.1 only."""
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _serve(self, method):
        srv = self.server
        srv.hits.append((method, self.path))
        status, headers, body = srv.route(self.path)
        body = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_GET(self):
        self._serve("GET")

    def do_POST(self):
        self._serve("POST")


class Site:
    """A throw-away web server. `route(path) -> (status, headers, body)`. Records every request in `.hits`."""

    def __init__(self, route):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.server.hits = []
        self.server.route = route
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    @property
    def hits(self):
        return list(self.server.hits)

    def methods(self):
        return {m for m, _ in self.server.hits}

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def page(body="", status=200, headers=None):
    h = {"Content-Type": "text/html; charset=utf-8"}
    h.update(headers or {})
    return status, h, f"<html><head><title>t</title></head><body>{body}</body></html>"


@pytest.fixture
def lab(monkeypatch):
    """Switch the scope guard into lab mode (allows 127.0.0.1), like ALLOW_LOCAL_LAB=true."""
    monkeypatch.setenv("ALLOW_LOCAL_LAB", "true")


@pytest.fixture
def no_lab(monkeypatch):
    monkeypatch.delenv("ALLOW_LOCAL_LAB", raising=False)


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


@pytest.fixture
def lab_site():
    """Start local_lab/lab_site.py ('bad' or 'good') on a free port."""
    from local_lab.lab_site import make_server
    servers = []

    def _start(mode):
        srv = make_server(mode, 0)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)
        return f"http://127.0.0.1:{srv.server_address[1]}/"

    yield _start
    for s in servers:
        s.shutdown()
        s.server_close()
