#!/usr/bin/env python3
"""H21 inert static-asset served-bits probe (loopback only, no external traffic).

One published app per (train, mode); the only variable between arms is the pinned
ASP.NET Core shared framework the app runs on (10.0.16 vs 11.0.1) and the serving
engine (MapStaticAssets vs UseStaticFiles).

Prints normalized REQ| receipts; the workflow step diffs them.
"""
import argparse
import base64
import hashlib
import http.client
import json
import os
import socket
import subprocess
import sys
import time

SELECTED = (
    "content-type", "etag", "last-modified", "cache-control", "content-range",
    "content-encoding", "content-length", "vary", "accept-ranges", "allow",
)

SHARDS = []


def manifest_lookup(pubdir):
    cands = [f for f in os.listdir(pubdir) if f.endswith(".staticwebassets.endpoints.json")]
    if not cands:
        return None
    path = os.path.join(pubdir, cands[0])
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    endpoints = data.get("Endpoints") or []
    by_route = {}
    for ep in endpoints:
        route = ep.get("Route")
        if route is None:
            continue
        by_route.setdefault(route, []).append(ep)
    return {"path": path, "manifest_type": data.get("ManifestType"), "endpoints": endpoints, "by_route": by_route}


def identity_headers(manifest, route, asset=None, selectors_empty=True):
    for ep in manifest["by_route"].get(route, []):
        if selectors_empty and ep.get("Selectors"):
            continue
        if asset is not None and ep.get("AssetFile") != asset:
            continue
        return {h["Name"].lower(): h["Value"] for h in ep.get("ResponseHeaders", [])}
    return {}


def find_fingerprinted(manifest, asset):
    for ep in manifest["endpoints"]:
        route = ep.get("Route") or ""
        if ep.get("AssetFile") == asset and not ep.get("Selectors") and route != asset and route.startswith("."):
            return route
    return None


def read_file(path):
    with open(path, "rb") as fh:
        return fh.read()


def sha256_b64(data):
    return base64.b64encode(hashlib.sha256(data).digest()).decode()


def start_app(dotnet, pubdir, mode, port, logpath):
    appname = None
    for f in os.listdir(pubdir):
        if f.endswith(".runtimeconfig.json"):
            appname = f[: -len(".runtimeconfig.json")] + ".dll"
            break
    if appname is None:
        raise SystemExit("no runtimeconfig in " + pubdir)
    env = dict(os.environ)
    env.update({
        "H21MODE": mode,
        "ASPNETCORE_URLS": f"http://127.0.0.1:{port}",
        "ASPNETCORE_ENVIRONMENT": "Production",
        "DOTNET_NOLOGO": "1",
        "DOTNET_CLI_TELEMETRY_OPTOUT": "1",
    })
    log = open(logpath, "wb")
    proc = subprocess.Popen(
        [dotnet, appname],
        cwd=pubdir,
        env=env,
        stdout=log,
        stderr=subprocess.STDOUT,
    )
    deadline = time.time() + 90
    while time.time() < deadline:
        if proc.poll() is not None:
            break
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return proc, log
        except OSError:
            time.sleep(0.25)
    proc.kill()
    log.close()
    raise SystemExit(f"app did not start on port {port}; log={logpath}")


def request(port, method, path, headers):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    try:
        conn.putrequest(method, path, skip_accept_encoding=True)
        for k, v in headers.items():
            conn.putheader(k, v)
        conn.putheader("Connection", "close")
        conn.endheaders()
        resp = conn.getresponse()
        body = resp.read() if method != "HEAD" else b""
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, hdrs, body
    finally:
        conn.close()


def emit(kind, train, mode, **fields):
    parts = [f"train={train}", f"mode={mode}"]
    parts += [f"{k}={v}" for k, v in fields.items()]
    print(kind + "|" + "|".join(parts))
    sys.stdout.flush()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dotnet", required=True)
    ap.add_argument("--pub", required=True)
    ap.add_argument("--train", required=True)
    ap.add_argument("--mode", required=True)
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--log", required=True)
    args = ap.parse_args()

    manifest = manifest_lookup(args.pub)
    if manifest is None:
        raise SystemExit("no endpoints manifest in " + args.pub)

    env_route = ".env"
    env_headers = identity_headers(manifest, env_route)
    env_fp = find_fingerprinted(manifest, ".env")
    desktop_headers = identity_headers(manifest, "desktop.ini")
    desktop_fp = find_fingerprinted(manifest, "desktop.ini")
    webroot = os.path.join(args.pub, "wwwroot")

    known_routes = []
    for route in (env_route, env_fp, "desktop.ini", desktop_fp):
        if route:
            known_routes.append(route)
    emit("MANIFEST", args.train, args.mode,
         manifest=os.path.basename(manifest["path"]),
         manifest_type=manifest.get("manifest_type"),
         endpoint_count=len(manifest["endpoints"]),
         known_routes=",".join(known_routes),
         env_etag=env_headers.get("etag", ""),
         env_lm=env_headers.get("last-modified", ""),
         env_len=env_headers.get("content-length", ""),
         env_ct=env_headers.get("content-type", ""),
         desktop_etag=desktop_headers.get("etag", ""),
         desktop_lm=desktop_headers.get("last-modified", ""),
         desktop_ct=desktop_headers.get("content-type", ""))

    # Fixture receipts: content hash of the inert files (for the hash-oracle check).
    for name in (".env", "desktop.ini"):
        p = os.path.join(webroot, name)
        if os.path.exists(p):
            data = read_file(p)
            emit("FIXTURE", args.train, args.mode, name=name, size=len(data), sha256_b64=sha256_b64(data))
    nested = os.path.join(webroot, ".git", "secret.txt")
    if os.path.exists(nested):
        data = read_file(nested)
        emit("FIXTURE", args.train, args.mode, name=".git/secret.txt", size=len(data), sha256_b64=sha256_b64(data))

    proc, log = start_app(args.dotnet, args.pub, args.mode, args.port, args.log)
    try:
        time.sleep(1.0)
        with open(args.log, "r", errors="replace") as fh:
            for line in fh:
                if "H21_BANNER" in line or "Now listening" in line or "Application started" in line:
                    emit("APPLOG", args.train, args.mode, line=line.strip().replace("|", "/"))
        with open(args.log, "a", encoding="utf-8") as fh:
            fh.write("\n===REQUEST PHASE===\n")
        shapes = [
            ("benign_get", "GET", "/inside.txt", {}),
            ("benign_head", "HEAD", "/inside.txt", {}),
            ("deep_get", "GET", "/sub/deep.txt", {}),
            ("missing_get", "GET", "/missing.txt", {}),
            ("enc_q0_get", "GET", "/inside.txt", {"Accept-Encoding": "gzip;q=0"}),
            ("dotenv_head", "HEAD", "/.env", {}),
            ("dotenv_get", "GET", "/.env", {}),
            ("dotenv_304", "GET", "/.env", {"If-Modified-Since": env_headers.get("last-modified", "")}),
            ("dotenv_inm", "GET", "/.env", {"If-None-Match": env_headers.get("etag", "")}),
            ("dotenv_412", "GET", "/.env", {"If-Match": '"different"'}), 
            ("dotenv_416", "GET", "/.env", {"Range": "bytes=999999-"}),
            ("dotenv_range", "GET", "/.env", {"Range": "bytes=0-0"}),
            ("desktopini_head", "HEAD", "/desktop.ini", {}),
            ("desktopini_get", "GET", "/desktop.ini", {}),
            ("nested_dotdir_get", "GET", "/.git/secret.txt", {}),
        ]
        if env_fp:
            shapes.append(("dotenv_fp_head", "HEAD", "/" + env_fp, {}))
            shapes.append(("dotenv_fp_get", "GET", "/" + env_fp, {}))
        if desktop_fp:
            shapes.append(("desktopini_fp_head", "HEAD", "/" + desktop_fp, {}))
        for name, method, path, headers in shapes:
            try:
                status, hdrs, body = request(args.port, method, path, headers)
            except Exception as exc:  # noqa: BLE001 - receipt must record failures
                emit("REQ", args.train, args.mode, shape=name, method=method, path=path,
                     status="EXC", bodylen="0", hdr=f"exc={type(exc).__name__}:{exc}",
                     body_sha12="")
                continue
            selected = ";".join(f"{k}={v}" for k, v in hdrs.items() if k in SELECTED)
            emit("REQ", args.train, args.mode, shape=name, method=method, path=path,
                 status=status, bodylen=len(body), hdr=selected,
                 body_sha12=hashlib.sha256(body).hexdigest()[:12])
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=15)
        except Exception:  # noqa: BLE001
            try:
                proc.kill()
            except Exception:  # noqa: BLE001
                pass
        log.close()


if __name__ == "__main__":
    main()
