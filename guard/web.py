import hmac
import json
import re
import secrets
import sqlite3
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from .archive import MAX_ARCHIVE
from .rules import RULES, REFERENCES
from .report import FORMATS, render
from .service import ROOT, project_name, run_worker

ASSETS = {"/": ("index.html", "text/html; charset=utf-8"),
          "/desk.css": ("desk.css", "text/css"), "/desk.js": ("desk.js", "text/javascript"),
          "/mark.svg": ("mark.svg", "image/svg+xml")}
class Desk(BaseHTTPRequestHandler):
    server_version = "RZGuard"
    def log_message(self, *args):
        pass
    def setup(self):
        super().setup()
        self.connection.settimeout(10)
    def send(self, code, body, kind="application/json"):
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
        self.end_headers()
        self.wfile.write(body)
    def allowed(self, private=True):
        host = "127.0.0.1:" + str(self.server.server_port)
        if self.headers.get("Host") != host or self.headers.get("Origin", "http://" + host) != "http://" + host:
            self.send(403, {"error": "Use the local launcher address."})
            return False
        auth = self.headers.get("Authorization", "")
        if private and not hmac.compare_digest(auth.encode(), ("Bearer " + self.server.token).encode()):
            self.send(401, {"error": "Open the full launch link printed in the terminal."})
            return False
        return True
    def do_GET(self):
        route = urlsplit(self.path)
        if not self.allowed(route.path not in ASSETS):
            return
        if route.path in ASSETS:
            name, kind = ASSETS[route.path]
            return self.send(200, (ROOT / "web" / name).read_bytes(), kind)
        if route.path == "/api/rules":
            return self.send(200, dict(rules=RULES, references=REFERENCES))
        if route.path == "/api/scans":
            offset = parse_qs(route.query).get("offset", ["0"])[0]
            if not re.fullmatch(r"\d{1,7}", offset):
                return self.send(400, {"error":"Invalid history offset."})
            return self.send(200, self.server.history.list(int(offset)))
        match = re.fullmatch(r"/api/scans/([0-9]{1,12})(/export)?", route.path)
        found = self.server.history.get(int(match[1])) if match else None
        if found and match[2]:
            fmt = parse_qs(route.query, keep_blank_values=True).get("format", ["json"])
            if len(fmt) != 1 or fmt[0] not in FORMATS:
                return self.send(400, {"error": "Choose json, sarif or html."})
            return self.send(200, render(found, fmt[0]).encode("utf-8"), FORMATS[fmt[0]])
        self.send(200 if found else 404, found or {"error": "Scan not found."})
    def do_POST(self):
        if not self.allowed():
            return
        if self.path != "/api/scans":
            return self.send(404, {"error": "Unknown route."})
        try:
            if self.headers.get("Content-Type") != "application/zip":
                raise ValueError("Choose a ZIP archive.")
            name = project_name(self.headers.get("X-Project", ""))
            sizes = self.headers.get_all("Content-Length", [])
            if len(sizes) != 1 or not re.fullmatch(r"[0-9]{1,8}", sizes[0]) or self.headers.get("Transfer-Encoding"):
                raise ValueError("Invalid upload length.")
            size = int(sizes[0])
            if size < 1 or size > MAX_ARCHIVE:
                raise ValueError("Choose a ZIP between 1 byte and 8 MiB.")
            raw = self.rfile.read(size)
            if len(raw) != size:
                raise ValueError("Incomplete upload.")
            scan = run_worker(raw, self.headers.get("X-Strip-Root") == "yes")
            self.send(201, self.server.history.save(name, scan))
        except ValueError as exc:
            self.send(400, {"error": str(exc)})
        except (OSError, sqlite3.Error):
            self.send(503, {"error": "Local I/O failed. Check free space and permissions."})

def server(history, port, token=None):
    desk = HTTPServer(("127.0.0.1", port), Desk)
    desk.history = history
    desk.token = token or secrets.token_urlsafe(32)
    return desk
