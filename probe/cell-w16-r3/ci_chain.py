#!/usr/bin/env python3
"""Inert CI / registry / deployer stand-ins for CELL-W16 round-3 (loopback only).

Purpose: measure the LONGEST downstream chain reachable from the framework defect. The
attacker-hosted script that a stock shared cache makes the victim's browser execute in the
application origin mints a role-scoped CI deploy token through the app's own authenticated
endpoint (the app writes it to its state directory). The attacker then replays that token,
from outside the browser, against a CI service process; the CI process pushes a build
artifact to a registry process; a deployer process pulls it and executes the artifact payload.
Every hop is a separate process with its own journal and receipts.

These are representative inert stand-ins (Python, loopback, canary payloads only), not real CI
or registry products; the measured fact is that the framework defect yields in-origin execution
whose minted credential reaches and executes attacker content on a downstream consumer.

Modes:
  ci        CI service               (default 127.0.0.1:5401)
  registry  artifact registry       (default 127.0.0.1:5402)
  deployer  deploy consumer         (default 127.0.0.1:5403)
"""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# Inert service-to-service credential (stands in for a CI service account).
INTERNAL_CRED = "INERT-CI-SERVICE-CRED-7a3c"
ROOT = os.environ.get("R3_ROOT") or os.getcwd()
STATE_DIR = os.environ.get("STATE_DIR") or os.path.join(ROOT, "state")
JOURNAL_FILE = ""
JOURNAL_LOCK = threading.Lock()
MODE = "ci"
PORT = 5401


def journal(line):
    stamped = "%s %s" % (time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()), line)
    with JOURNAL_LOCK:
        with open(JOURNAL_FILE, "a") as f:
            f.write(stamped + "\n")
    print("SERVER_JOURNAL=" + stamped, flush=True)


def journal_text():
    try:
        with open(JOURNAL_FILE) as f:
            return f.read()
    except Exception:
        return ""


def http_json(method, url, obj=None, headers=None, timeout=30):
    data = json.dumps(obj).encode() if obj is not None else None
    h = {"Content-Type": "application/json"}
    h.update(headers or {})
    req = urllib.request.Request(url, data=data, headers=h, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read().decode("utf-8", "replace")
            return r.status, (json.loads(body) if body.strip().startswith("{") else body)
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", "replace")
        try:
            return e.code, json.loads(body)
        except Exception:
            return e.code, body
    except Exception as e:
        return 599, {"error": repr(e)}


def http_bytes(url, headers=None, timeout=30):
    req = urllib.request.Request(url, headers=headers or {})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.status, r.read()


def validate_token(token):
    """Validate an app-minted CI token against the app's state directory."""
    if not token:
        return None
    sha = hashlib.sha256(token.encode()).hexdigest()
    path = os.path.join(STATE_DIR, "citokens", sha + ".json")
    if not os.path.isfile(path):
        return None
    try:
        with open(path) as f:
            rec = json.load(f)
    except Exception:
        return None
    rec["_sha"] = sha
    return rec


def build_ci():
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _send(self, body, ctype="text/plain", status=200, extra=None):
            data = body if isinstance(body, bytes) else body.encode()
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            path = urllib.parse.urlsplit(self.path).path
            if path == "/health":
                self._send("ok")
            elif path == "/journal":
                self._send(journal_text())
            else:
                self._send("CI_OTHER", status=404)

        def do_POST(self):
            path = urllib.parse.urlsplit(self.path).path
            length = int(self.headers.get("Content-Length", "0") or "0")
            raw = self.rfile.read(length) if length else b""

            if path != "/v1/runs":
                self._send("CI_OTHER", status=404)
                return

            try:
                req = json.loads(raw.decode("utf-8", "replace"))
            except Exception:
                req = {kv.split("=", 1)[0]: kv.split("=", 1)[1]
                       for kv in raw.decode("utf-8", "replace").split("&") if "=" in kv}

            token = req.get("token") or self.headers.get("X-Ci-Token") or ""
            if (self.headers.get("Authorization") or "").startswith("Bearer "):
                token = self.headers["Authorization"][7:]
            target = (req.get("target") or "staging").strip()
            payload = req.get("payload") or ""

            rec = validate_token(token)
            if rec is None:
                journal("CI_TOKEN_INVALID token_sha=%s target=%s" % (
                    hashlib.sha256(token.encode()).hexdigest()[:16] if token else "(none)", target))
                self._send(json.dumps({"result": "CI_TOKEN_INVALID"}), "application/json", status=401)
                return

            scopes = [s.strip() for s in (rec.get("Scopes") or "").split(",") if s.strip()]
            if target not in scopes:
                journal("CI_SCOPE_DENIED user=%s role=%s target=%s scopes=%s" % (
                    rec.get("User"), rec.get("Role"), target, ",".join(scopes)))
                self._send(json.dumps({"result": "CI_SCOPE_DENIED", "role": rec.get("Role"),
                                       "target": target, "scopes": scopes}),
                           "application/json", status=403)
                return

            run_id = "run-%d" % int(time.time() * 1000)
            journal("CI_RUN_ACCEPTED run=%s user=%s role=%s tenant=%s target=%s token_sha=%s" % (
                run_id, rec.get("User"), rec.get("Role"), rec.get("Tenant"), target,
                rec.get("_sha", "")[:16]))

            # Build artifact: inert payload the deployer will execute (attacker-supplied body
            # from the replay request; a default canary payload if absent).
            if not payload:
                payload = ("#!/bin/sh\n"
                           'echo "R3_DOWNSTREAM_PAYLOAD_EXECUTED target=$TARGET"\n'
                           'mkdir -p "$CANARY_DIR"\n'
                           'echo "R3_DOWNSTREAM_PAYLOAD_EXECUTED target=$TARGET run=$RUN_ID '
                           'at=$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$CANARY_DIR/downstream.txt"\n')
            artifact = ("# CI BUILD ARTIFACT (inert stand-in) run=%s target=%s\n" % (run_id, target)
                        + payload).encode()
            digest = hashlib.sha256(artifact).hexdigest()
            journal("CI_BUILD_OK run=%s digest=%s bytes=%d" % (run_id, digest, len(artifact)))

            # Push to the registry process (service-to-service credential).
            reg_url = "http://127.0.0.1:5402/v2/blobs"
            req2 = urllib.request.Request(reg_url, data=artifact, method="POST",
                                          headers={"Content-Type": "application/octet-stream",
                                                   "X-Registry-Token": INTERNAL_CRED})
            try:
                with urllib.request.urlopen(req2, timeout=30) as r:
                    reg = json.loads(r.read().decode())
            except Exception as e:
                journal("CI_REGISTRY_PUSH_FAILED run=%s error=%r" % (run_id, e))
                self._send(json.dumps({"result": "CI_REGISTRY_PUSH_FAILED", "error": repr(e)}),
                           "application/json", status=502)
                return
            journal("CI_REGISTRY_PUSH_OK run=%s digest=%s" % (run_id, digest))

            # Trigger the deploy consumer process.
            dep_url = "http://127.0.0.1:5403/v1/deploy"
            deploy_req = {"repo": "inert/app", "digest": digest, "target": target,
                          "run": run_id, "user": rec.get("User")}
            status, deploy = http_json("POST", dep_url, deploy_req,
                                       headers={"X-Deploy-Token": INTERNAL_CRED})
            journal("CI_DEPLOY_TRIGGERED run=%s target=%s deployer_status=%d result=%s" % (
                run_id, target, status, (deploy or {}).get("result") if isinstance(deploy, dict) else deploy))
            out = {"result": "CI_RUN_COMPLETED", "run": run_id, "target": target,
                   "token_user": rec.get("User"), "token_role": rec.get("Role"),
                   "token_tenant": rec.get("Tenant"), "digest": digest,
                   "artifact_bytes": len(artifact), "registry": reg,
                   "deployer_status": status, "deployer": deploy}
            self._send(json.dumps(out), "application/json", status=202)

        def log_message(self, *args):
            pass

    return Handler


def build_registry():
    blobs_dir = os.path.join(ROOT, "registry", "blobs")

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _send(self, body, ctype="text/plain", status=200):
            data = body if isinstance(body, bytes) else body.encode()
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            path = urllib.parse.urlsplit(self.path).path
            if path == "/health":
                self._send("ok")
            elif path == "/journal":
                self._send(journal_text())
            elif path.startswith("/v2/blobs/"):
                if self.headers.get("X-Registry-Token") != INTERNAL_CRED:
                    journal("REGISTRY_AUTH_DENIED op=pull")
                    self._send("REGISTRY_AUTH_DENIED", status=401)
                    return
                sha = path.rsplit("/", 1)[-1]
                blob = os.path.join(blobs_dir, sha)
                if not os.path.isfile(blob):
                    self._send("REGISTRY_BLOB_NOT_FOUND", status=404)
                    return
                journal("REGISTRY_BLOB_PULL sha=%s" % sha)
                with open(blob, "rb") as f:
                    self._send(f.read(), "application/octet-stream")
            else:
                self._send("REGISTRY_OTHER", status=404)

        def do_POST(self):
            path = urllib.parse.urlsplit(self.path).path
            length = int(self.headers.get("Content-Length", "0") or "0")
            data = self.rfile.read(length) if length else b""
            if path != "/v2/blobs":
                self._send("REGISTRY_OTHER", status=404)
                return
            if self.headers.get("X-Registry-Token") != INTERNAL_CRED:
                journal("REGISTRY_AUTH_DENIED op=push")
                self._send("REGISTRY_AUTH_DENIED", status=401)
                return
            sha = hashlib.sha256(data).hexdigest()
            os.makedirs(blobs_dir, exist_ok=True)
            with open(os.path.join(blobs_dir, sha), "wb") as f:
                f.write(data)
            journal("REGISTRY_BLOB_PUSH sha=%s bytes=%d" % (sha, len(data)))
            self._send(json.dumps({"result": "REGISTRY_BLOB_STORED", "digest": sha,
                                   "bytes": len(data)}), "application/json", status=201)

        def log_message(self, *args):
            pass

    return Handler


def build_deployer():
    work_dir = os.path.join(ROOT, "deploy", "work")
    canary_dir = os.path.join(ROOT, "deploy", "canary")

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _send(self, body, ctype="text/plain", status=200):
            data = body if isinstance(body, bytes) else body.encode()
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            path = urllib.parse.urlsplit(self.path).path
            if path == "/health":
                self._send("ok")
            elif path == "/journal":
                self._send(journal_text())
            elif path == "/canary":
                out = []
                for f in sorted(os.listdir(canary_dir)) if os.path.isdir(canary_dir) else []:
                    with open(os.path.join(canary_dir, f)) as fh:
                        out.append(fh.read().strip())
                self._send("\n".join(out) + "\n")
            else:
                self._send("DEPLOYER_OTHER", status=404)

        def do_POST(self):
            path = urllib.parse.urlsplit(self.path).path
            length = int(self.headers.get("Content-Length", "0") or "0")
            raw = self.rfile.read(length) if length else b""
            if path != "/v1/deploy":
                self._send("DEPLOYER_OTHER", status=404)
                return
            if self.headers.get("X-Deploy-Token") != INTERNAL_CRED:
                journal("DEPLOYER_AUTH_DENIED")
                self._send(json.dumps({"result": "DEPLOYER_AUTH_DENIED"}),
                           "application/json", status=401)
                return
            req = json.loads(raw.decode("utf-8", "replace") or "{}")
            digest = req.get("digest") or ""
            target = req.get("target") or "staging"
            run_id = req.get("run") or ""
            journal("DEPLOYER_PULL_REQUEST run=%s digest=%s target=%s" % (run_id, digest, target))

            # Pull the artifact from the registry process (separate service hop).
            try:
                status, blob = http_bytes("http://127.0.0.1:5402/v2/blobs/" + digest,
                                          headers={"X-Registry-Token": INTERNAL_CRED})
            except Exception as e:
                journal("DEPLOYER_PULL_FAILED run=%s error=%r" % (run_id, e))
                self._send(json.dumps({"result": "DEPLOYER_PULL_FAILED", "error": repr(e)}),
                           "application/json", status=502)
                return
            actual = hashlib.sha256(blob).hexdigest()
            if actual != digest:
                journal("DEPLOYER_DIGEST_MISMATCH run=%s expected=%s actual=%s" % (run_id, digest, actual))
                self._send(json.dumps({"result": "DEPLOYER_DIGEST_MISMATCH"}),
                           "application/json", status=409)
                return

            os.makedirs(work_dir, exist_ok=True)
            os.makedirs(canary_dir, exist_ok=True)
            script = os.path.join(work_dir, digest[:16] + ".sh")
            with open(script, "wb") as f:
                f.write(blob)
            os.chmod(script, 0o755)
            env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "TARGET": target,
                   "CANARY_DIR": canary_dir, "RUN_ID": run_id, "DIGEST": digest,
                   "HOME": tempfile.gettempdir()}
            try:
                proc = subprocess.run(["bash", script], env=env, cwd=work_dir,
                                      capture_output=True, text=True, timeout=60)
                out = (proc.stdout or "") + (proc.stderr or "")
                rc = proc.returncode
            except Exception as e:
                out = "DEPLOYER_EXEC_ERROR=%r" % (e,)
                rc = 99
            marker = [ln for ln in out.splitlines() if "R3_DOWNSTREAM_PAYLOAD_EXECUTED" in ln]
            canary = ""
            cfile = os.path.join(canary_dir, "downstream.txt")
            if os.path.isfile(cfile):
                with open(cfile) as f:
                    canary = f.read().strip()
            journal("DEPLOYER_EXECUTED run=%s target=%s digest=%s exit=%d executed=%s" % (
                run_id, target, digest, rc, "yes" if marker else "no"))
            self._send(json.dumps({"result": "DOWNSTREAM_DEPLOYED" if marker else "DEPLOYER_EXECUTED_NO_MARKER",
                                   "target": target, "digest": digest, "run": run_id,
                                   "exit": rc, "marker": marker[:2],
                                   "canary_path": cfile, "canary": canary,
                                   "stdout_head": out[:600]}), "application/json", status=200)

        def log_message(self, *args):
            pass

    return Handler


def main():
    global JOURNAL_FILE, MODE, PORT
    MODE = sys.argv[1] if len(sys.argv) > 1 else "ci"
    if len(sys.argv) > 2:
        PORT = int(sys.argv[2])
    JOURNAL_FILE = os.path.join(ROOT, "%s-journal.log" % MODE)
    os.makedirs(ROOT, exist_ok=True)
    os.makedirs(STATE_DIR, exist_ok=True)
    handler = {"ci": build_ci, "registry": build_registry, "deployer": build_deployer}[MODE]()
    server = ThreadingHTTPServer(("127.0.0.1", PORT), handler)
    print("%s_LISTENING port=%d root=%s" % (MODE.upper(), PORT, ROOT), flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
