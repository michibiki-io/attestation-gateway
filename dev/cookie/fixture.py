"""Ordinary same-origin form fixture with an instrumented backend."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

FORM = b"""<!doctype html><button>Send</button><output></output>
<script>
document.querySelector('button').onclick = async () => {
  for (const action of ['validate', 'sendmail']) {
    const response = await fetch('/api/v1/' + action, {method:'POST'})
    document.querySelector('output').textContent += response.status + ' '
    if (!response.ok) break
  }
}
</script>"""


class Fixture(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(FORM if self.path == "/contact/" else b"Public")

    def do_POST(self):
        valid = ("Cookie" not in self.headers and "X-Attestation-Token" not in self.headers
                 and self.headers.get_all("X-Attestation-Verified") == ["true"]
                 and self.headers.get_all("X-Attestation-App-ID") == ["site"])
        self.send_response((500 if self.headers.get("X-Fixture-Fail") else 200) if valid else 400)
        self.end_headers()


ThreadingHTTPServer(("0.0.0.0", 8080), Fixture).serve_forever()
