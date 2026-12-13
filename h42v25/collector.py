#!/usr/bin/env python3
"""H42U09 inert loopback collector / mock attacker-side services.

Runs only on 127.0.0.1. Models, with inert canaries, the attacker-side and internal-service side of the
measured chain:

  POST /exfil            <- receives the synthetic CI secret + synthetic developer credential exfiltrated by
                            the package MSBuild target that runs during F# dependency resolution (loopback)
  POST /vault-read       <- mock protected internal service; requires the stolen synthetic bearer token
  POST /registry-publish <- mock package-registry publish API; requires the stolen synthetic bearer token;
                            "publishes" the staged inert CANARY package into the downstream feed

No real secrets, no external network, no persistence. Every accepted request is receipted under
$H42U09_COLLECTOR_EVIDENCE. Standard library only (works on Linux/macOS/Windows runners).
"""
import datetime
import http.server
import json
import os
import pathlib
import shutil
import sys
import urllib.parse

EVID = pathlib.Path(os.environ["H42U09_COLLECTOR_EVIDENCE"])
TOKEN = os.environ.get("H42_SYNTHETIC_NUGET_PUSH_TOKEN", "")
STAGING = pathlib.Path(os.environ.get("H42U09_REGISTRY_STAGING", ""))
DOWNSTREAM = pathlib.Path(os.environ.get("H42U09_DOWNSTREAM_FEED", ""))
PORT = int(os.environ.get("H42_COLLECTOR_PORT", "27842"))
LOG = EVID / "collector.log"
EVID.mkdir(parents=True, exist_ok=True)


def log(msg):
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(f"{datetime.datetime.now(datetime.timezone.utc).isoformat()}Z {msg}\n")


def stamp():
    return datetime.datetime.now(datetime.timezone.utc).isoformat() + "Z"


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n > 0 else b""

    def _reply(self, code, payload: bytes, ctype="text/plain"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        if self.path == "/health":
            self._reply(200, b"OK")
        else:
            self._reply(404, b"no")

    def do_POST(self):
        body = self._body()
        auth = self.headers.get("Authorization", "")
        bearer_ok = bool(TOKEN) and auth == f"Bearer {TOKEN}"
        if self.path == "/exfil":
            (EVID / "EXFIL-RECEIVED.txt").write_bytes(body)
            lines = body.decode("utf-8", "replace").splitlines()
            receipt = {
                "received_utc": stamp(),
                "bytes": len(body),
                "line_count": len(lines),
                "line1_is_synthetic_pipeline_secret": bool(lines and lines[0].strip()),
                "line2_is_synthetic_dev_credential": bool(len(lines) > 1 and lines[1].strip()),
                "sha256_of_body": __import__("hashlib").sha256(body).hexdigest(),
            }
            (EVID / "EXFIL-RECEIPT.json").write_text(json.dumps(receipt, indent=2) + "\n")
            log(f"exfil accepted bytes={len(body)} lines={len(lines)}")
            self._reply(200, b"RECEIVED")
        elif self.path == "/vault-read":
            if not bearer_ok:
                log("vault-read REJECTED (no/!match token)")
                self._reply(403, b"forbidden")
                return
            data = {
                "service": "mock-internal-vault",
                "verdict": "ACCEPTED-STOLEN-TOKEN",
                "privileged_data": "H42U09-INERT-PRIVILEGED-DEPLOY-MANIFEST",
                "scope": "internal-deploy-manifest:read",
                "utc": stamp(),
            }
            (EVID / "VAULT-READ-OK.json").write_text(json.dumps(data, indent=2) + "\n")
            log("vault-read ACCEPTED with stolen synthetic token -> privileged data released")
            self._reply(200, json.dumps(data).encode(), "application/json")
        elif self.path == "/registry-publish":
            if not bearer_ok:
                log("registry-publish REJECTED (no/!match token)")
                self._reply(403, b"forbidden")
                return
            name = body.decode("utf-8", "replace").strip() or "ContosoPublished.1.0.0.nupkg"
            name = os.path.basename(name)
            src = STAGING / name
            if not src.is_file():
                log(f"registry-publish FAILED staging missing {name}")
                self._reply(500, b"staging-missing")
                return
            DOWNSTREAM.mkdir(parents=True, exist_ok=True)
            dst = DOWNSTREAM / name
            shutil.copyfile(src, dst)
            import hashlib
            h = hashlib.sha256(dst.read_bytes()).hexdigest()
            receipt = {
                "published_utc": stamp(),
                "package": name,
                "published_sha256": h,
                "downstream_feed": str(DOWNSTREAM),
                "verdict": "ACCEPTED-STOLEN-TOKEN",
            }
            (EVID / "REGISTRY-PUBLISH-OK.json").write_text(json.dumps(receipt, indent=2) + "\n")
            log(f"registry-publish ACCEPTED {name} sha256={h[:16]}...")
            self._reply(201, json.dumps(receipt).encode(), "application/json")
        else:
            self._reply(404, b"no")


def main():
    log(f"collector start port={PORT} loopback-only token_present={bool(TOKEN)}")
    server = http.server.ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    server.daemon_threads = True
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        log("collector stop")
        server.server_close()


if __name__ == "__main__":
    main()
