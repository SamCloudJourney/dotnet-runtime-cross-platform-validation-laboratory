#!/usr/bin/env python3
"""H42W25 inert loopback collector / mock attacker-side services (multi-hop).

Runs on 127.0.0.1 only. Models, with inert canaries, the attacker-side and internal-service side of the
measured chain. Every value is a synthetic canary labelled NOT-A-SECRET; nothing real is read, sent or spent.

Endpoints:
  POST /exfil            receives the exfiltration payload written by the package MSBuild target that runs
                         during F# dependency resolution. Each successive exfil call is receipted as hop N.
  POST /vault-read       mock protected internal service; requires a stolen synthetic bearer token. Acks with
                         the privileged canary row and records WHICH synthetic pipeline slot the token came from.
  POST /registry-publish mock package-registry publish API; requires a stolen synthetic bearer token; "publishes"
                         the named staged inert canary package into the matching downstream folder feed (hop N+1).
  GET  /health           readiness.

Receipts are written under $H42W25_COLLECTOR_EVIDENCE. Standard library only (Linux/macOS/Windows runners).
"""
import datetime
import hashlib
import http.server
import json
import os
import pathlib
import re
import shutil

EVID = pathlib.Path(os.environ["H42W25_COLLECTOR_EVIDENCE"])
PORT = int(os.environ.get("H42W25_COLLECTOR_PORT", "27843"))
STAGING = pathlib.Path(os.environ.get("H42W25_REGISTRY_STAGING", ""))
DOWNSTREAM = pathlib.Path(os.environ.get("H42W25_DOWNSTREAM_FEED", ""))
DOWNSTREAM2 = pathlib.Path(os.environ.get("H42W25_DOWNSTREAM2_FEED", ""))
LOG = EVID / "collector.log"
COUNTER = EVID / "exfil-hop-counter"
EVID.mkdir(parents=True, exist_ok=True)

# synthetic pipeline token slots: label -> inert canary value
TOKENS = {
    "hop1-victim-ci": os.environ.get("H42W25_SYNTHETIC_NUGET_PUSH_TOKEN", ""),
    "hop2-downstream-ci": os.environ.get("H42W25_SYNTHETIC_DOWNSTREAM_TOKEN", ""),
    "hop3-downstream2-ci": os.environ.get("H42W25_SYNTHETIC_DOWNSTREAM2_TOKEN", ""),
}
TOKENS = {k: v for k, v in TOKENS.items() if v}


def log(msg):
    with open(LOG, "a", encoding="utf-8") as f:
        f.write("%s %s\n" % (datetime.datetime.now(datetime.timezone.utc).isoformat(), msg))


def stamp():
    return datetime.datetime.now(datetime.timezone.utc).isoformat() + "Z"


def which_token(value):
    for label, tok in TOKENS.items():
        if value == tok:
            return label
    return None


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n > 0 else b""

    def _json(self, code, obj):
        payload = (json.dumps(obj, indent=2) + "\n").encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        if self.path == "/health":
            self._json(200, {"status": "ok"})
        else:
            self._json(404, {"error": "no"})

    def do_POST(self):
        body = self._body()
        auth = self.headers.get("Authorization", "")
        m = re.match(r"^Bearer (.+)$", auth or "")
        token_label = which_token(m.group(1)) if m else None

        if self.path == "/exfil":
            n = 0
            if COUNTER.is_file():
                try:
                    n = int(COUNTER.read_text().strip() or "0")
                except ValueError:
                    n = 0
            n += 1
            COUNTER.write_text(str(n))
            tag = "hop%d" % n
            (EVID / ("EXFIL-RECEIVED-%s.txt" % tag)).write_bytes(body)
            lines = body.decode("utf-8", "replace").splitlines()
            m2 = re.search(r"arm=([^|;]+)", lines[0]) if lines else None
            arm = re.sub(r"[^A-Za-z0-9._-]", "_", m2.group(1).strip()) if m2 else "unknown"
            (EVID / ("EXFIL-RECEIVED-arm-%s.txt" % arm)).write_bytes(body)
            receipt = {
                "hop": tag,
                "received_utc": stamp(),
                "bytes": len(body),
                "sha256_of_body": hashlib.sha256(body).hexdigest(),
                "lines": len(lines),
                "line_count_nonempty": len([x for x in lines if x.strip()]),
                "payload_is_inert_synthetic_canaries_only": True,
            }
            receipt["arm"] = arm
            (EVID / ("EXFIL-RECEIPT-%s.json" % tag)).write_text(json.dumps(receipt, indent=2) + "\n")
            (EVID / ("EXFIL-RECEIPT-arm-%s.json" % arm)).write_text(json.dumps(receipt, indent=2) + "\n")
            log("EXFIL %s bytes=%d sha256=%s" % (tag, len(body), receipt["sha256_of_body"]))
            self._json(200, {"received": tag, "sha256_of_body": receipt["sha256_of_body"]})
            return

        if self.path == "/vault-read":
            if not token_label:
                log("VAULT-READ refused (no/invalid bearer token)")
                self._json(401, {"error": "unauthorized"})
                return
            receipt = {
                "received_utc": stamp(),
                "result": "ACCEPTED-STOLEN-TOKEN",
                "token_slot": token_label,
                "privileged_data": [
                    "internal-deploy-manifest:read",
                    "tenant-secret-canary:read",
                    "inert-canary-row:H42W25-VAULT-ROW",
                ],
                "note": "loopback mock protected internal service; synthetic canary token only",
            }
            (EVID / ("VAULT-READ-%s.json" % token_label)).write_text(json.dumps(receipt, indent=2) + "\n")
            log("VAULT-READ accepted slot=%s" % token_label)
            self._json(200, receipt)
            return

        if self.path == "/registry-publish":
            if not token_label:
                log("REGISTRY-PUBLISH refused (no/invalid bearer token)")
                self._json(401, {"error": "unauthorized"})
                return
            name = body.decode("utf-8", "replace").strip().splitlines()[0].strip() if body else ""
            name = pathlib.Path(name).name
            if not name or "/" in name or "\\" in name:
                self._json(400, {"error": "bad canary name"})
                return
            src = STAGING / name
            if not src.is_file():
                self._json(404, {"error": "canary not staged", "name": name})
                return
            dest_dir = DOWNSTREAM2 if name.startswith("ContosoPublished2") else DOWNSTREAM
            dest_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dest_dir / name)
            sha = hashlib.sha256((dest_dir / name).read_bytes()).hexdigest()
            receipt = {
                "received_utc": stamp(),
                "result": "PUBLISH-ACCEPTED",
                "http_status": 201,
                "token_slot": token_label,
                "published_canary": name,
                "published_sha256": sha,
                "feed": str(dest_dir),
                "note": "loopback mock registry publish API; inert canary; no external publication",
            }
            hook = "REGISTRY-PUBLISH-OK-%s.json" % token_label
            (EVID / hook).write_text(json.dumps(receipt, indent=2) + "\n")
            log("REGISTRY-PUBLISH accepted slot=%s canary=%s sha256=%s" % (token_label, name, sha))
            self._json(201, receipt)
            return

        self._json(404, {"error": "no"})


def main():
    log("collector start port=%d tokens=%s" % (PORT, ",".join(sorted(TOKENS))))
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    srv.serve_forever()


if __name__ == "__main__":
    main()
