#!/usr/bin/env python3
# Inert loopback-only collector for the E135 R2 exfiltration-channel arm.
import datetime
import http.server
import socketserver
import sys

port = int(sys.argv[1])
log_path = sys.argv[2]


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/health":
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace")
        with open(log_path, "a", encoding="utf-8") as fh:
            fh.write(
                "LOOPBACK_RECEIVED utc=%s path=%s body=%s\n"
                % (datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"), self.path, body)
            )
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args):
        pass


socketserver.TCPServer.allow_reuse_address = True
with socketserver.TCPServer(("127.0.0.1", port), Handler) as server:
    server.serve_forever()
