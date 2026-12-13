#!/usr/bin/env python3
"""H42V25 inert NuGet v3 HTTP feed stand-in (real HTTP feed, real .nupkg bytes, no external network).

Serves a standard v3 service index plus PackageBaseAddress (flat-container) endpoints from one or more local
package directories, and (when enabled) a PackagePublish/2.0.0 endpoint that accepts `dotnet nuget push`
with a synthetic API key. This replaces the folder-feed stand-in used earlier: the victim's F# resolution
performs a REAL NuGet restore over HTTP (service index -> version list -> nupkg download), and the
attacker-side replay performs a REAL package publish through a NuGet client against a loopback feed.

Loopback only. Every package is an inert synthetic canary built by this harness. No real registry is touched.
"""
import argparse
import hashlib
import io
import json
import re
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

VERSION_RE = re.compile(r"^(?P<id>[^.].*?)\.(?P<ver>\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-+]+)?)$")


def utc():
    import datetime
    return datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")


def nuspec_identity(nupkg: Path):
    """Read id/version straight from the package's .nuspec (authoritative)."""
    try:
        with zipfile.ZipFile(nupkg) as z:
            for n in z.namelist():
                if n.lower().endswith(".nuspec") and "/" not in n:
                    raw = z.read(n).decode("utf-8", "replace")
                    m_id = re.search(r"<id>\s*([^<]+?)\s*</id>", raw)
                    m_ver = re.search(r"<version>\s*([^<]+?)\s*</version>", raw)
                    if m_id and m_ver:
                        return m_id.group(1), m_ver.group(1)
    except (zipfile.BadZipFile, OSError, KeyError):
        pass
    m = VERSION_RE.match(nupkg.name[: -len(".nupkg")])
    if m:
        return m.group("id"), m.group("ver")
    return None, None


class Feed:
    def __init__(self, package_dirs, publish_dir, api_key, port, log_path):
        self.package_dirs = [Path(p) for p in package_dirs if p]
        self.publish_dir = Path(publish_dir) if publish_dir else None
        self.api_key = api_key
        self.port = port
        self.log_path = Path(log_path)
        self.lock = threading.Lock()

    def log(self, msg):
        with self.lock:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.log_path, "a", encoding="utf-8") as f:
                f.write(f"{utc()} {msg}\n")

    def all_packages(self):
        seen = {}
        dirs = list(self.package_dirs)
        if self.publish_dir:
            dirs.append(self.publish_dir)
        for d in dirs:
            if not d.is_dir():
                continue
            for p in sorted(d.glob("*.nupkg")):
                pid, ver = nuspec_identity(p)
                if pid and ver:
                    seen[(pid.lower(), ver.lower())] = p
        return seen

    def find(self, pid, ver, kind="nupkg"):
        pkgs = self.all_packages()
        path = pkgs.get((pid.lower(), ver.lower()))
        if path is None:
            return None
        if kind == "nupkg":
            return path
        # serve the .nuspec embedded in the package
        try:
            with zipfile.ZipFile(path) as z:
                for n in z.namelist():
                    if n.lower().endswith(".nuspec") and "/" not in n:
                        return z.read(n), n
        except (zipfile.BadZipFile, OSError):
            return None
        return None

    def versions(self, pid):
        out = []
        for (i, v) in self.all_packages():
            if i == pid.lower():
                out.append(v)
        return sorted(out)

    def publish(self, body: bytes, content_type: str = ""):
        if self.publish_dir is None:
            return 403, b"publish-disabled"
        self.publish_dir.mkdir(parents=True, exist_ok=True)
        tmp = self.publish_dir / ("_incoming-%d.nupkg" % threading.get_ident())
        tmp.write_bytes(body)
        pid, ver = nuspec_identity(tmp)
        if not pid or not ver:
            self.log(f"PUBLISH rejected invalid nupkg bytes={len(body)} content_type={content_type} head={body[:120]!r}")
            tmp.unlink(missing_ok=True)
            return 400, b"invalid-nupkg"
        dst = self.publish_dir / f"{pid}.{ver}.nupkg"
        tmp.replace(dst)
        digest = hashlib.sha256(body).hexdigest()
        self.log(f"PUBLISH accepted id={pid} version={ver} bytes={len(body)} sha256={digest}")
        return 201, json.dumps({"published": True, "id": pid, "version": ver, "bytes": len(body),
                                "sha256": digest, "utc": utc()}).encode()


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def make_handler(feed: Feed):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def _reply(self, code, payload: bytes, ctype="application/json"):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def _base(self):
            return f"http://127.0.0.1:{feed.port}"

        def do_GET(self):
            path = self.path.split("?")[0]
            if path in ("/health", "/healthz"):
                self._reply(200, b"OK", "text/plain")
                return
            if path in ("/v3/index.json", "/v3/index"):
                idx = {"version": "3.0.0", "resources": [
                    {"@id": self._base() + "/v3/flatcontainer/", "@type": "PackageBaseAddress/3.0.0"},
                    {"@id": self._base() + "/v3/publish", "@type": "PackagePublish/2.0.0"},
                    {"@id": self._base() + "/v3/query", "@type": "SearchQueryService"},
                ]}
                self._reply(200, json.dumps(idx).encode())
                return
            if path.startswith("/v3/flatcontainer/"):
                rest = path[len("/v3/flatcontainer/"):].strip("/").split("/")
                if len(rest) == 2 and rest[1] == "index.json":
                    pid = rest[0]
                    vers = feed.versions(pid)
                    if not vers:
                        self._reply(404, b"no versions")
                        return
                    self._reply(200, json.dumps({"versions": vers}).encode())
                    return
                if len(rest) == 3:
                    pid, ver, name = rest
                    if name.endswith(".nupkg"):
                        p = feed.find(pid, ver, "nupkg")
                        if p is None:
                            self._reply(404, b"no package")
                            return
                        data = p.read_bytes()
                        feed.log(f"DOWNLOAD id={pid} version={ver} bytes={len(data)} sha256={hashlib.sha256(data).hexdigest()}")
                        self._reply(200, data, "application/octet-stream")
                        return
                    if name.endswith(".nuspec"):
                        got = feed.find(pid, ver, "nuspec")
                        if got is None:
                            self._reply(404, b"no nuspec")
                            return
                        self._reply(200, got[0], "application/xml")
                        return
            self._reply(404, b"not found", "text/plain")

        def do_PUT(self):
            path = self.path.split("?")[0]
            n = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(n) if n > 0 else b""
            if path.rstrip("/") == "/v3/publish":
                self.log(f"PUBLISH request content_type={self.headers.get('Content-Type')} bytes={len(body)}")
                key = self.headers.get("X-NuGet-ApiKey") or ""
                auth = self.headers.get("Authorization") or ""
                ok = (feed.api_key and (key == feed.api_key or auth in (f"Bearer {feed.api_key}",
                                                                       f"Basic {feed.api_key}")))
                if not ok:
                    feed.log(f"PUBLISH rejected (no/!matching api key) bytes={len(body)}")
                    self._reply(403, b"forbidden")
                    return
                code, payload = feed.publish(body, self.headers.get("Content-Type") or "")
                self._reply(code, payload)
                return
            self._reply(404, b"not found", "text/plain")
    return Handler


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--packages", action="append", default=[])
    ap.add_argument("--publish", default="")
    ap.add_argument("--api-key", default="")
    ap.add_argument("--log", required=True)
    args = ap.parse_args()
    feed = Feed(args.packages, args.publish, args.api_key, args.port, args.log)
    feed.log(f"feed start port={args.port} packages={args.packages} publish={args.publish} "
             f"publish_enabled={bool(args.publish)}")
    srv = Server(("127.0.0.1", args.port), make_handler(feed))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        feed.log("feed stop")
        srv.server_close()


if __name__ == "__main__":
    main()
