"""A tiny local web server for the tests, so they never depend on demo_target
being started by hand. It copies the demo target's behaviour."""
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

SECURE = [
    ("Content-Security-Policy", "default-src 'self'"),
    ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
]
WEAK = [
    ("Content-Security-Policy", "default-src 'self' 'unsafe-inline' 'unsafe-eval'"),
    ("X-Content-Type-Options", "sniff"),
    ("X-Frame-Options", "ALLOWALL"),
    ("Referrer-Policy", "unsafe-url"),
]

# path -> (status, [headers])
ROUTES = {
    "/bare": (200, []),
    "/secure": (200, SECURE),
    "/weak": (200, WEAK),
    "/cookies": (200, [("Set-Cookie", "a=1; Secure"), ("Set-Cookie", "b=2; HttpOnly")]),
    "/redirect": (302, [("Location", "/secure")]),
    "/chain": (301, [("Location", "/redirect")]),
    "/loop": (302, [("Location", "/loop")]),
    "/to-metadata": (302, [("Location", "http://169.254.169.254/latest/meta-data/")]),
    "/to-file": (302, [("Location", "file:///etc/passwd")]),
}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/slow":
            time.sleep(2)
        status, headers = ROUTES.get(self.path, (200, []))
        self.send_response(status)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args):
        pass                      # keep the test output quiet


@pytest.fixture(scope="session")
def target():
    """The server's address, for example http://127.0.0.1:54321"""
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield "http://127.0.0.1:" + str(server.server_address[1])
    server.shutdown()