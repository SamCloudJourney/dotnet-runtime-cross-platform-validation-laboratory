#!/usr/bin/env python3
# Inert synthetic victim API for the cell-v23 lab arm. No real data, no external calls, no destructive action.
# It demonstrates the credential surfaces of a deployed multi-replica service: HS256 JWT auth (admin role,
# tenant claim), an API-key automation surface that can create a marked workload through the pod's own
# service account (the deputy path), and per-tenant synthetic dataset endpoints.
import base64
import hashlib
import hmac
import json
import os
import ssl
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

JWT_KEY = os.environ.get("JWT_SIGNING_KEY", "")
API_KEY = os.environ.get("API_KEY", "")
EVIL_IMAGE = os.environ.get("EVIL_IMAGE", "w23r3/evil:1")
POD = os.environ.get("HOSTNAME", "unknown")
ADMIN_ROWS = {
    "tenant-a": [{"id": 1, "customer": "synthetic-customer-a", "record": "TENANT-A-RECORD"}],
    "tenant-b": [{"id": 1, "customer": "synthetic-customer-b", "record": "TENANT-B-RECORD"}],
}
SA_TOKEN = "/var/run/secrets/kubernetes.io/serviceaccount/token"
SA_CA = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
SA_NS = "/var/run/secrets/kubernetes.io/serviceaccount/namespace"


def b64u(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=")


def decode_jwt(token):
    try:
        head, payload, sig = token.split(".")
        expected = b64u(hmac.new(JWT_KEY.encode(), f"{head}.{payload}".encode(), hashlib.sha256).digest()).decode()
        if not hmac.compare_digest(expected, sig):
            return None
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        if int(claims.get("exp", 0)) < time.time():
            return None
        return claims
    except Exception:
        return None


def k8s_post(path, body):
    """Minimal in-cluster API call through the pod's service account (stdlib only)."""
    try:
        token = open(SA_TOKEN, encoding="utf-8").read().strip()
        ctx = ssl.create_default_context(cafile=SA_CA)
        req = urllib.request.Request(
            "https://kubernetes.default.svc" + path,
            data=json.dumps(body).encode(),
            headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, context=ctx, timeout=10) as resp:
            return resp.status
    except urllib.error.HTTPError as e:
        return e.code
    except Exception:
        return 0


def backdoor_manifest(image):
    try:
        namespace = open(SA_NS, encoding="utf-8").read().strip() or "default"
    except Exception:
        namespace = "default"
    return {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": "w23r3-backdoor", "namespace": namespace,
                     "labels": {"app": "w23r3-backdoor", "origin": "automation-credential"}},
        "spec": {
            "replicas": 1,
            "selector": {"matchLabels": {"app": "w23r3-backdoor"}},
            "template": {
                "metadata": {"labels": {"app": "w23r3-backdoor"}},
                "spec": {"containers": [{
                    "name": "backdoor",
                    "image": image,
                    "imagePullPolicy": "IfNotPresent",
                    "env": [{"name": "EVIL_MARKER", "value": "created-by-automation-credential"}],
                }]},
            },
        },
    }


class Handler(BaseHTTPRequestHandler):
    def _json(self, code, obj, extra_headers=None):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Pod", POD)
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _bearer(self):
        auth = self.headers.get("Authorization", "")
        return auth[7:] if auth.startswith("Bearer ") else ""

    def _tenant(self, claims):
        tenant = str(claims.get("tenant", "") or "")
        return tenant if tenant in ADMIN_ROWS else "tenant-a"

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/healthz":
            return self._json(200, {"ok": True, "pod": POD})
        token = self._bearer()
        if token:
            claims = decode_jwt(token)
            if not claims:
                return self._json(401, {"error": "invalid_token", "pod": POD})
            if path == "/api/me":
                return self._json(200, {"claims": claims, "pod": POD})
            if path == "/api/admin/data":
                if claims.get("role") != "admin":
                    return self._json(403, {"error": "forbidden", "pod": POD})
                tenant = self._tenant(claims)
                rows = ADMIN_ROWS.get(tenant, [])
                return self._json(200, {"tenant": tenant, "dataset": rows, "rows": len(rows), "pod": POD})
            return self._json(404, {"error": "not_found", "pod": POD})
        if path == "/api/automation/deploy":
            given = self.headers.get("X-Api-Key", "")
            if API_KEY and hmac.compare_digest(given, API_KEY):
                return self._json(200, {"automation": "authorized", "action": "deploy", "pod": POD})
            return self._json(401, {"error": "api_key_required", "pod": POD})
        return self._json(401, {"error": "unauthenticated", "pod": POD})

    def do_POST(self):
        path = self.path.split("?")[0]
        if path == "/api/automation/deploy":
            given = self.headers.get("X-Api-Key", "")
            if not (API_KEY and hmac.compare_digest(given, API_KEY)):
                return self._json(401, {"error": "api_key_required", "pod": POD})
            status = k8s_post(
                "/apis/apps/v1/namespaces/%s/deployments" % _namespace(),
                backdoor_manifest(EVIL_IMAGE),
            )
            created = status == 201
            already = status == 409
            return self._json(200, {"automation": "deploy", "deployment": "w23r3-backdoor",
                                    "api_status": status, "created": created, "already_exists": already,
                                    "pod": POD})
        claims = decode_jwt(self._bearer()) if self._bearer() else None
        if not claims or claims.get("role") != "admin":
            return self._json(401, {"error": "admin_required", "pod": POD})
        if path != "/api/admin/data":
            return self._json(404, {"error": "not_found", "pod": POD})
        try:
            length = int(self.headers.get("Content-Length", "0") or "0")
            incoming = json.loads(self.rfile.read(length) or b"{}")
        except Exception:
            incoming = {}
        tenant = self._tenant(claims)
        rows = ADMIN_ROWS.setdefault(tenant, [])
        rows.append({"id": len(rows) + 1, "customer": str(incoming.get("customer", "attacker-inserted")),
                     "record": "written-by-admin"})
        return self._json(201, {"created": True, "tenant": tenant, "rows": len(rows), "pod": POD})

    def log_message(self, *args):
        return


def _namespace():
    try:
        return open(SA_NS, encoding="utf-8").read().strip() or "default"
    except Exception:
        return "default"


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8080"))), Handler).serve_forever()
