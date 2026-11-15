#!/usr/bin/env python3
"""A local stand-in for the part of Cabinet the dashboard talks to, so it can be tried without Cabinet.

Cabinet serves every file in a cabinet at /api/assets/<path> and lets the page save a file with PUT.
This does the same for the dashboard, on 127.0.0.1 only, using nothing but the standard library.

It is deliberately stricter than Cabinet: it only accepts PUT for sentinel/approvals/FND-*.json, only
JSON, only from its own origin, and it never serves hidden files. Cabinet itself writes anywhere in the
cabinet for any caller that can reach it, which is why a real deployment keeps it behind sign-in.

    python3 engine/dev_server.py                 serve on http://127.0.0.1:8765
    python3 engine/dev_server.py --auto-apply    also run "apply" after each saved decision, to see the full loop
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parent.parent
ENGINE = ROOT / "engine" / "sentinel.py"
MIME = {".html": "text/html; charset=utf-8", ".json": "application/json", ".md": "text/markdown; charset=utf-8",
        ".txt": "text/plain; charset=utf-8", ".jsonl": "application/x-ndjson", ".css": "text/css", ".js": "application/javascript",
        ".woff2": "font/woff2"}
CACHEABLE = {".woff2"}  # fonts never change between page loads; everything else is always re-read
APPROVAL_PATH = re.compile(r"^sentinel/approvals/FND-[A-Za-z0-9-]+\.json$")
MAX_BODY = 64 * 1024
ENGINE_LOCK = threading.Lock()


def run_engine(root, *args):
    with ENGINE_LOCK:
        return subprocess.run([sys.executable, "-I", str(ENGINE), "--root", str(root), *args],
                              cwd=str(root), capture_output=True, text=True)


class Handler(BaseHTTPRequestHandler):
    server_version = "SentinelDev/1"

    def log_message(self, fmt, *args):
        self.server.log(fmt % args)

    # ---- helpers
    def send(self, status, body=b"", ctype="application/json", headers=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        headers = dict({"Cache-Control": "no-cache, must-revalidate"}, **(headers or {}))
        for key, value in headers.items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def host_ok(self):
        # Refuses requests whose Host header is not ours, which is how DNS rebinding is blocked.
        return self.headers.get("Host", "") in self.server.allowed_hosts

    def origin_ok(self):
        origin = self.headers.get("Origin")
        return origin is None or urlsplit(origin).netloc in self.server.allowed_hosts

    def target(self):
        path = unquote(urlsplit(self.path).path)
        if not path.startswith("/api/assets/"):
            return None, None
        rel = path[len("/api/assets/"):]
        parts = rel.split("/")
        if not rel or "\\" in rel or "\x00" in rel or any(p in ("", ".", "..") or p.startswith(".") for p in parts):
            return None, None
        root = self.server.root
        target = (root / rel).resolve()
        if root not in target.parents:
            return None, None
        return rel, target

    # ---- verbs
    def do_GET(self):
        if not self.host_ok():
            return self.send(403, {"error": "Unexpected Host header"})
        if urlsplit(self.path).path == "/":
            return self.send(302, b"", headers={"Location": "/api/assets/sentinel-dashboard/index.html"})
        rel, target = self.target()
        if target is None or not target.is_file():
            return self.send(404, {"error": "File not found"})
        suffix = target.suffix.lower()
        cache = {"Cache-Control": "public, max-age=86400"} if suffix in CACHEABLE else None
        self.send(200, target.read_bytes(), MIME.get(suffix, "application/octet-stream"), headers=cache)

    do_HEAD = do_GET

    def do_PUT(self):
        if not self.host_ok() or not self.origin_ok():
            return self.send(403, {"error": "Unexpected origin"})
        rel, target = self.target()
        if target is None or not APPROVAL_PATH.match(rel):
            return self.send(403, {"error": "This server only saves sentinel/approvals/FND-*.json"})
        if "application/json" not in self.headers.get("Content-Type", ""):
            return self.send(415, {"error": "Content-Type must be application/json"})
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return self.send(400, {"error": "Content-Length must be a number"})
        if length <= 0 or length > MAX_BODY:
            return self.send(413, {"error": "Body must be between 1 byte and %d bytes" % MAX_BODY})
        raw = self.rfile.read(length)
        try:
            body = json.loads(raw.decode("utf-8"))
            if not isinstance(body, dict):
                raise ValueError("not an object")
        except ValueError:
            return self.send(400, {"error": "Body must be a JSON object"})
        if not target.parent.is_dir():
            return self.send(500, {"error": "ENOENT: the approvals folder does not exist"})
        # Write beside the target and swap it in, so the engine never reads half a decision.
        fd, tmp = tempfile.mkstemp(dir=str(target.parent), prefix=".tmp-", suffix=".json")
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(raw)
            os.replace(tmp, str(target))
        except OSError as exc:
            if os.path.exists(tmp):
                os.unlink(tmp)
            return self.send(500, {"error": "Could not save the file: %s" % exc})
        if self.server.auto_apply:
            worker = threading.Thread(target=self.server.apply_and_rebuild, daemon=True)
            self.server.workers = [w for w in self.server.workers if w.is_alive()] + [worker]
            worker.start()
        self.send(200, {"ok": True})


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, port, auto_apply, root=ROOT):
        super().__init__(("127.0.0.1", port), Handler)
        port = self.server_address[1]  # the real port when 0 was asked for
        self.auto_apply = auto_apply
        self.root = Path(root).resolve()
        self.allowed_hosts = {"127.0.0.1:%d" % port, "localhost:%d" % port}
        self.workers = []  # engine runs started by --auto-apply that may still be going

    @staticmethod
    def log(message):
        sys.stderr.write("[dev] " + message + "\n")

    def apply_and_rebuild(self):
        for step in (("apply",), ("regression",)):  # regression also rebuilds the dashboard data
            result = run_engine(self.root, *step)
            self.log("engine %s -> exit %d" % (step[0], result.returncode))
            if result.returncode not in (0, 2, 3) and result.stderr.strip():  # 2 and 3 are verdicts, not faults
                self.log(result.stderr.strip().splitlines()[-1])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--auto-apply", action="store_true", help="run 'apply' and rebuild the board after each saved decision")
    args = parser.parse_args(argv)
    try:
        server = Server(args.port, args.auto_apply)
    except OSError as exc:
        print("Could not start on port %d: %s.\nIs the dashboard already running? Open http://127.0.0.1:%d/ or pick "
              "another port, for example: make serve PORT=%d" % (args.port, exc.strerror or exc, args.port, args.port + 1), file=sys.stderr)
        return 1
    # flush, so the address shows at once even when the output goes to a file or another program
    print("Cabinet Sentinel dashboard: http://127.0.0.1:%d/" % args.port, flush=True)
    print("Serving %s%s. Press Ctrl+C to stop." % (ROOT, " (auto-apply on)" if args.auto_apply else ""), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print()
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
