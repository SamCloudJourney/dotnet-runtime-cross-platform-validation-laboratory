#!/usr/bin/env python3
# Inert static origin: returns one stored synthetic gRPC-Web response body for every request.
# No protocol logic, no backend, no third-party services: this models a corrupted cached object /
# attacker-placed blob at an edge/static store being fetched by the .NET gRPC-Web client.
import http.server
import sys

path = sys.argv[1] if len(sys.argv) > 1 else "d14.bin"
port = int(sys.argv[2]) if len(sys.argv) > 2 else 8080
ctype = sys.argv[3] if len(sys.argv) > 3 else "application/grpc-web"
encoding = sys.argv[4] if len(sys.argv) > 4 else ""

with open(path, "rb") as handle:
    DATA = handle.read()
print("STATIC_ORIGIN|START|FILE=%s|BYTES=%d|CONTENT_TYPE=%s|ENCODING=%s|PORT=%d" % (path, len(DATA), ctype, encoding or "(none)", port), flush=True)


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _send(self):
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        if encoding:
            self.send_header("grpc-encoding", encoding)
        self.send_header("Content-Length", str(len(DATA)))
        self.end_headers()
        self.wfile.write(DATA)
        print("STATIC_ORIGIN|SERVED|PATH=%s|METHOD=%s|BYTES=%d" % (self.path, self.command, len(DATA)), flush=True)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        self._send()

    def do_GET(self):
        self._send()

    def log_message(self, fmt, *args):
        pass


http.server.ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
