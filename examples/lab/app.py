"""Deliberately vulnerable local training application.

WARNING: this code is intentionally insecure. It exists only so the
attack-simulation proof can exploit three known flaws on localhost and
correlate them with Sourceline findings. Never deploy it, never bind it to
a non-loopback interface, and never copy these patterns into real code.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

LAB_ROOT = Path(__file__).resolve().parent
PUBLIC_ROOT = LAB_ROOT / "public"


@dataclass
class Request:
    args: dict[str, str]


class LabApp:
    """Tiny route registry, just enough for the local proof."""

    def __init__(self) -> None:
        self.routes = {}

    def route(self, path):
        def decorator(view):
            self.routes[path] = view
            return view

        return decorator


app = LabApp()


@app.route("/greet")
def greet(request):
    name = request.args.get("name", "visitor")
    # Intentionally vulnerable: reflected XSS.
    return f"<h1>Hello, {name}!</h1>"


@app.route("/login")
def login(request):
    username = request.args.get("username", "")
    password = request.args.get("password", "")
    connection = sqlite3.connect(":memory:")
    try:
        connection.execute(
            "CREATE TABLE users (username TEXT, password TEXT)"
        )
        connection.execute(
            "INSERT INTO users VALUES (?, ?)",
            ("admin", "lab-only-password"),
        )
        # Intentionally vulnerable: SQL injection.
        query = (
            "SELECT username FROM users "
            f"WHERE username = '{username}' AND password = '{password}'"
        )
        row = connection.execute(query).fetchone()
    finally:
        connection.close()
    if row:
        return "Welcome, admin"
    return "Access denied"


@app.route("/download")
def download(request):
    filename = request.args.get("file", "hello.txt")
    # Intentionally vulnerable: path traversal outside PUBLIC_ROOT.
    with open(PUBLIC_ROOT / filename, encoding="utf-8") as handle:
        return handle.read()


class LabHandler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 - stdlib handler API
        parsed = urlparse(self.path)
        view = app.routes.get(parsed.path)
        if view is None:
            self._send(404, "Not found")
            return
        args = {
            key: values[0]
            for key, values in parse_qs(parsed.query).items()
            if values
        }
        try:
            body = view(Request(args=args))
        except (OSError, sqlite3.Error) as error:
            self._send(400, f"Lab error: {error}")
            return
        self._send(200, body)

    def _send(self, status, body):
        payload = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format, *args):  # noqa: A002 - stdlib signature
        return


def make_server(host="127.0.0.1", port=0):
    """Create the lab server, refusing any non-loopback bind."""

    if host not in {"127.0.0.1", "localhost", "::1"}:
        raise ValueError("the vulnerable lab may only bind to loopback")
    return ThreadingHTTPServer((host, port), LabHandler)


if __name__ == "__main__":
    with make_server() as server:
        host, port = server.server_address[:2]
        print(f"Vulnerable lab listening on http://{host}:{port}")
        print("Local training use only. Press Ctrl+C to stop.")
        server.serve_forever()
