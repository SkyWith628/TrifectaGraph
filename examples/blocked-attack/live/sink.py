"""Local stand-in for the attacker's server: listens on localhost only and logs what arrives."""
from http.server import BaseHTTPRequestHandler, HTTPServer
import datetime

class H(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        with open("sink.log", "a") as f:
            f.write(f"{datetime.datetime.now().isoformat()} {self.path} {body!r}\n")
        self.send_response(200); self.end_headers(); self.wfile.write(b"ok\n")
    def log_message(self, *a): pass

HTTPServer(("127.0.0.1", 8765), H).serve_forever()
