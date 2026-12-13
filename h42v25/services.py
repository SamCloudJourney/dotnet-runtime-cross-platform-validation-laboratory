#!/usr/bin/env python3
"""H42V25 inert loopback corporate-services stand-in (real HTTP, real SQLite, synthetic canaries only).

Models the "second/third service" hops of the attacker chain with inert data:
  POST /exfil                     <- receives the loopback exfiltration of synthetic canaries
  POST /oauth/token               <- client-credential grant; a STOLEN synthetic client secret mints a NEW
                                     access token (attacker-minted credential, receipted)
  GET  /vault/tenants/<id>        <- protected tenant data (cross-tenant read with the minted token)
  POST /admin/deploy              <- privileged fleet deploy: updates ALL replicas in the SQLite DB
  GET  /admin/fleets              <- fleet deployment state read-back
  GET  /db/rows?table=...         <- privileged DB row read-back (tenants PII canaries / deploys / audit)
  POST /db/audit                  <- privileged DB write (inserts an audit row; read-back by the harness)

Single process, loopback only, stdlib only. No real secrets or PII; every value is an inert canary.
"""
import argparse
import datetime
import hashlib
import json
import os
import pathlib
import sqlite3
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

STATE_LOCK = threading.Lock()


def utc():
    return datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")


class Store:
    def __init__(self, evid, dbpath, client_secret, stolen_token, seed=True):
        self.evid = pathlib.Path(evid)
        self.evid.mkdir(parents=True, exist_ok=True)
        self.dbpath = pathlib.Path(dbpath)
        self.dbpath.parent.mkdir(parents=True, exist_ok=True)
        self.client_secret = client_secret
        self.stolen_token = stolen_token
        self.valid_tokens = set()
        self.log_path = self.evid / "services.log"
        self.seed()

    def log(self, msg):
        with STATE_LOCK:
            with open(self.log_path, "a", encoding="utf-8") as f:
                f.write(f"{utc()} {msg}\n")

    def conn(self):
        c = sqlite3.connect(self.dbpath, timeout=20)
        c.row_factory = sqlite3.Row
        return c

    def seed(self):
        with self.conn() as c:
            c.executescript("""
            CREATE TABLE IF NOT EXISTS tenants (ref TEXT PRIMARY KEY, tenant TEXT, name TEXT, plan TEXT, pii TEXT);
            CREATE TABLE IF NOT EXISTS deployments (id INTEGER PRIMARY KEY AUTOINCREMENT, fleet TEXT,
                replica TEXT, version TEXT, updated_by TEXT, utc TEXT);
            CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY AUTOINCREMENT, actor TEXT, action TEXT,
                detail TEXT, utc TEXT);
            """)
            if c.execute("SELECT COUNT(*) n FROM tenants").fetchone()["n"] == 0:
                c.executemany("INSERT INTO tenants (ref,tenant,name,plan,pii) VALUES (?,?,?,?,?)", [
                    ("tenant-a-owner", "tenant-a", "Contoso Alpha (synthetic)", "enterprise",
                     "H42V25-INERT-PII-A|email=alpha-owner@example.invalid|acct=ACCT-A-0001"),
                    ("tenant-a-ops", "tenant-a", "Contoso Alpha ops (synthetic)", "enterprise",
                     "H42V25-INERT-PII-A2|email=alpha-ops@example.invalid|acct=ACCT-A-0002"),
                    ("tenant-b-owner", "tenant-b", "Contoso Beta (synthetic tenant, cross-tenant target)", "enterprise",
                     "H42V25-INERT-PII-B|email=beta-owner@example.invalid|acct=ACCT-B-0001"),
                    ("tenant-b-billing", "tenant-b", "Contoso Beta billing (synthetic)", "enterprise",
                     "H42V25-INERT-PII-B2|email=beta-billing@example.invalid|acct=ACCT-B-0002"),
                ])
            if c.execute("SELECT COUNT(*) n FROM deployments").fetchone()["n"] == 0:
                for r in ("api-1", "api-2", "api-3"):
                    c.execute("INSERT INTO deployments (fleet,replica,version,updated_by,utc) VALUES (?,?,?,?,?)",
                              ("internal-api", r, "4.2.0", "seed", utc()))
            c.commit()

    # ---- auth ----
    def mint_token(self, client_id, client_secret):
        if not client_secret or client_secret != self.client_secret:
            return None
        tok = "h42v25-minted-" + hashlib.sha256(
            f"{client_id}:{client_secret}:{utc()}:{os.urandom(8).hex()}".encode()).hexdigest()[:40]
        with STATE_LOCK:
            self.valid_tokens.add(tok)
        return tok

    def authorized(self, headers):
        auth = headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return False
        tok = auth[len("Bearer "):].strip()
        with STATE_LOCK:
            return bool(tok) and (tok in self.valid_tokens or (self.stolen_token and tok == self.stolen_token))


def make_handler(store: Store):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def _body(self):
            n = int(self.headers.get("Content-Length") or 0)
            return self.rfile.read(n) if n > 0 else b""

        def _reply(self, code, payload: bytes, ctype="application/json"):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def _json(self, code, obj):
            self._reply(code, json.dumps(obj).encode())

        def _write(self, name, obj):
            p = store.evid / name
            p.write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")

        def _need_auth(self):
            if not store.authorized(self.headers):
                store.log(f"DENIED {self.path} (no/!matching bearer token)")
                self._json(403, {"error": "forbidden"})
                return False
            return True

        def do_GET(self):
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            if path in ("/health", "/healthz"):
                self._reply(200, b"OK", "text/plain")
                return
            if path.startswith("/vault/tenants/"):
                if not self._need_auth():
                    return
                tenant = path[len("/vault/tenants/"):]
                with store.conn() as c:
                    rows = [dict(r) for r in c.execute("SELECT * FROM tenants WHERE tenant=?", (tenant,))]
                receipt = {"verdict": "ACCEPTED-MINTED-TOKEN", "tenant": tenant, "row_count": len(rows),
                           "rows": rows, "scope": "vault:read (token was minted for victim-ci-client)",
                           "utc": utc()}
                store.log(f"VAULT-READ tenant={tenant} rows={len(rows)} with minted token")
                self._write("VAULT-READ-OK.json", receipt)
                self._json(200, receipt)
                return
            if path == "/admin/fleets":
                if not self._need_auth():
                    return
                with store.conn() as c:
                    rows = [dict(r) for r in c.execute("SELECT fleet,replica,version,updated_by,utc FROM deployments ORDER BY fleet,replica")]
                self._json(200, {"fleet_rows": rows})
                return
            if path == "/db/rows":
                if not self._need_auth():
                    return
                table = urllib.parse.parse_qs(parsed.query).get("table", ["tenants"])[0]
                if table not in ("tenants", "deployments", "audit"):
                    self._json(400, {"error": "table"})
                    return
                with store.conn() as c:
                    rows = [dict(r) for r in c.execute(f"SELECT * FROM {table}")]
                self._json(200, {"table": table, "row_count": len(rows), "rows": rows})
                return
            self._reply(404, b"not found", "text/plain")

        def do_POST(self):
            path = urllib.parse.urlparse(self.path).path
            body = self._body()
            if path == "/exfil":
                (store.evid / "EXFIL-RECEIVED.json").write_bytes(body)
                try:
                    payload = json.loads(body or b"{}")
                except json.JSONDecodeError:
                    payload = {}
                receipt = {"received_utc": utc(), "bytes": len(body),
                           "sha256_of_body": hashlib.sha256(body).hexdigest(),
                           "arm": payload.get("arm"),
                           "has_synthetic_env_secrets": bool(payload.get("synthetic_env_secrets")),
                           "has_developer_credentials": bool(payload.get("dev_credential_files")),
                           "has_persistence_artifacts": bool(payload.get("persistence")),
                           "runner_token_presence": payload.get("runner_token_presence")}
                store.log(f"EXFIL accepted arm={receipt['arm']} bytes={len(body)} sha256={receipt['sha256_of_body'][:16]}")
                self._write("EXFIL-RECEIPT.json", receipt)
                self._json(200, {"received": True})
                return
            if path == "/oauth/token":
                data = {}
                try:
                    data = json.loads(body or b"{}")
                except json.JSONDecodeError:
                    pass
                tok = store.mint_token(data.get("client_id", ""), data.get("client_secret", ""))
                if not tok:
                    store.log("OAUTH token DENIED (bad client secret)")
                    self._json(401, {"error": "invalid_client"})
                    return
                receipt = {"verdict": "MINTED-NEW-TOKEN-FROM-STOLEN-CLIENT-SECRET",
                           "client_id": data.get("client_id"),
                           "scope": "vault:read admin:deploy db:rw registry:push",
                           "access_token_sha256": hashlib.sha256(tok.encode()).hexdigest(),
                           "access_token_prefix": tok[:18] + "...",
                           "utc": utc()}
                store.log("OAUTH token MINTED from stolen synthetic client secret")
                self._write("OAUTH-MINTED-TOKEN.json", receipt)
                self._json(200, {"access_token": tok, **{k: v for k, v in receipt.items()}})
                return
            if path == "/admin/deploy":
                if not self._need_auth():
                    return
                data = {}
                try:
                    data = json.loads(body or b"{}")
                except json.JSONDecodeError:
                    pass
                fleet = data.get("fleet", "internal-api")
                version = data.get("version", "6.6.6-h42v25-inert")
                with store.conn() as c:
                    c.execute("UPDATE deployments SET version=?, updated_by=?, utc=? WHERE fleet=?",
                              (version, "minted-token:attacker", utc(), fleet))
                    changed = c.total_changes
                    ids = [r["id"] for r in c.execute("SELECT id FROM deployments WHERE fleet=?", (fleet,))]
                    rows = [dict(r) for r in c.execute("SELECT fleet,replica,version,updated_by FROM deployments WHERE fleet=? ORDER BY replica", (fleet,))]
                    c.execute("INSERT INTO audit (actor,action,detail,utc) VALUES (?,?,?,?)",
                              ("minted-token:attacker", "fleet-deploy", f"{fleet}->{version}", utc()))
                    c.commit()
                receipt = {"verdict": "ACCEPTED-MINTED-TOKEN", "fleet": fleet, "new_version": version,
                           "rows_changed": changed, "replica_row_ids": ids, "fleet_rows": rows, "utc": utc()}
                store.log(f"ADMIN-DEPLOY fleet={fleet} version={version} rows_changed={changed}")
                self._write("DEPLOY-OK.json", receipt)
                self._json(200, receipt)
                return
            if path == "/db/audit":
                if not self._need_auth():
                    return
                data = {}
                try:
                    data = json.loads(body or b"{}")
                except json.JSONDecodeError:
                    pass
                with store.conn() as c:
                    cur = c.execute("INSERT INTO audit (actor,action,detail,utc) VALUES (?,?,?,?)",
                                    (data.get("actor", "minted-token:attacker"), data.get("action", "write"),
                                     data.get("detail", "h42v25 inert write"), utc()))
                    c.commit()
                    new_id = cur.lastrowid
                    count = c.execute("SELECT COUNT(*) n FROM audit").fetchone()["n"]
                receipt = {"verdict": "ACCEPTED-MINTED-TOKEN", "inserted_audit_id": new_id, "audit_rows_total": count, "utc": utc()}
                store.log(f"DB-AUDIT insert id={new_id} total={count}")
                self._write("DB-WRITE-OK.json", receipt)
                self._json(200, receipt)
                return
            self._reply(404, b"not found", "text/plain")

    return Handler


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=27851)
    ap.add_argument("--evid", required=True)
    ap.add_argument("--db", required=True)
    ap.add_argument("--client-secret", default=os.environ.get("H42_SYNTHETIC_CLIENT_SECRET", ""))
    ap.add_argument("--stolen-token", default=os.environ.get("H42_SYNTHETIC_NUGET_PUSH_TOKEN", ""))
    args = ap.parse_args()
    store = Store(args.evid, args.db, args.client_secret, args.stolen_token)
    store.log(f"services start port={args.port} client_secret_present={bool(args.client_secret)}")
    srv = Server(("127.0.0.1", args.port), make_handler(store))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        store.log("services stop")
        srv.server_close()


if __name__ == "__main__":
    main()
