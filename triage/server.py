"""Serve the dashboard and analyze files in memory over loopback."""

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path, PureWindowsPath
from urllib.parse import parse_qs, urlsplit

from .analyzer import MAX_BYTES, analyze

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = {"benign.eml", "suspicious.eml", "unusual-url.eml"}
ASSETS = {
    "/": ("static/index.html", "text/html; charset=utf-8"),
    "/style.css": ("static/style.css", "text/css; charset=utf-8"),
    "/app.js": ("static/app.js", "text/javascript; charset=utf-8"),
    "/favicon.ico": ("assets/icon.svg", "image/svg+xml"),
}


class DashboardHandler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(10)
        super().setup()

    def log_message(self, *args):
        # Request paths can contain sensitive filenames. Keep them out of logs.
        pass

    def respond(self, status, data, content_type):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
            "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        )
        self.end_headers()
        self.wfile.write(data)

    def send_json(self, status, payload):
        self.respond(status, json.dumps(payload).encode("utf-8"), "application/json; charset=utf-8")

    def allowed(self):
        port = self.server.server_port
        host = self.headers.get("Host")
        origin = self.headers.get("Origin")
        if host in {f"127.0.0.1:{port}", f"localhost:{port}"} and (
            origin is None or origin == f"http://{host}"
        ):
            return True
        self.send_json(403, {"error": "Open the dashboard using its local address."})
        return False

    def do_GET(self):
        if not self.allowed():
            return
        if self.path in ASSETS:
            file, content_type = ASSETS[self.path]
            self.respond(200, (ROOT / file).read_bytes(), content_type)
            return
        prefix = "/api/samples/"
        if self.path.startswith(prefix):
            name = self.path[len(prefix):]
            if name in SAMPLES:
                self.send_json(200, analyze((ROOT / "samples" / name).read_bytes(), name))
                return
        self.send_json(404, {"error": "Resource not found."})

    def do_POST(self):
        if not self.allowed():
            return
        try:
            target = urlsplit(self.path)
        except ValueError:
            self.send_json(400, {"error": "Invalid request URL."})
            return
        if target.path != "/api/analyze":
            self.send_json(404, {"error": "Resource not found."})
            return
        if self.headers.get("Content-Type") != "message/rfc822" or self.headers.get("Transfer-Encoding"):
            self.send_json(415, {"error": "Send the file as a message/rfc822 request body."})
            return
        name = PureWindowsPath(parse_qs(target.query).get("filename", [""])[0]).name
        if not name.lower().endswith(".eml"):
            self.send_json(400, {"error": "Choose a saved .eml file."})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self.send_json(400, {"error": "Invalid file length."})
            return
        if length > MAX_BYTES:
            self.send_json(413, {"error": "The email file exceeds the 5 MiB limit."})
            return
        if length <= 0:
            self.send_json(400, {"error": "The email file is empty."})
            return
        try:
            data = self.rfile.read(length)
            if len(data) != length:
                raise ValueError("The request body ended early.")
            report = analyze(data, name)
        except TimeoutError:
            self.send_json(408, {"error": "The file upload timed out."})
        except ValueError as error:
            self.send_json(400, {"error": str(error)})
        else:
            self.send_json(200, report)


def serve(port):
    with ThreadingHTTPServer(("127.0.0.1", port), DashboardHandler) as server:
        print(f"Mail Triage is available at http://127.0.0.1:{server.server_port}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
