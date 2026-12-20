"""An isolated test-only Siteverify or backend HTTP service."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from urllib.parse import parse_qs


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def reply(self, status, payload):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/probe":
            self.reply(200, {"status": "ready"})
        else:
            self.reply(404, {})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        if not 0 <= length <= 65536:
            self.reply(413, {})
            return
        body = self.rfile.read(length)
        if self.path == "/turnstile/v0/siteverify":
            values = parse_qs(body.decode())
            if values.get("secret") != ["dev-dummy"] or not values.get("response"):
                self.reply(200, {"success": False})
                return
            self.reply(200, {
                "success": True,
                "hostname": os.getenv("MOCK_HOSTNAME", "localhost"),
                "action": os.getenv("MOCK_ACTION", "submit"),
            })
        elif self.path == "/backend":
            if self.headers.get("X-Attestation-Verified") != "true" or self.headers.get("X-Attestation-Token"):
                self.reply(403, {})
                return
            self.reply(200, {"appId": self.headers.get("X-Attestation-App-ID")})
        else:
            self.reply(404, {})


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
