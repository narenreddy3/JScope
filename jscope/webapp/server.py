"""Localhost web backend (§9.3) — pure Python, no Node.

ThreadingHTTPServer bound to 127.0.0.1 only. JSON API (all POST).
Fetch mode (/api/fetch) is opt-in and gated: 403 unless authorized:true.
The static frontend is served from webapp/public/.
"""
from __future__ import annotations

import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from jscope import diff as diffmod
from jscope import endpoints, export, report, routes, secrets, taint
from jscope.core.model import ReconstructedProject
from jscope.core.graph import build_graph
from jscope.core.pipeline import AnalyzeOptions, analyze

_PUBLIC = os.path.join(os.path.dirname(__file__), "public")
_MAX_FETCH_BYTES = 5_000_000


def run_scan(inputs: list[dict]) -> dict:
    """Aggregate all analyzers into one result. inputs: [{name, code}]."""
    modules = []
    warnings = []
    used_map = False
    bundlers = set()
    for item in inputs:
        code = item.get("code", "")
        name = item.get("name", "input.js")
        proj = analyze(code, AnalyzeOptions(name=name))
        bundlers.add(proj.bundler)
        used_map = used_map or proj.used_source_map
        warnings.extend(proj.warnings)
        for m in proj.modules:
            if len(inputs) > 1 and m.id != name:
                m.id = f"{name}:{m.id}"
            modules.append(m)
    bundler = next(iter(bundlers)) if len(bundlers) == 1 else "mixed"
    proj = ReconstructedProject(
        source=inputs[0].get("name", "input") if inputs else "input",
        bundler=bundler, modules=modules, graph=build_graph(modules),
        used_source_map=used_map, warnings=warnings)
    return report.build_results(proj)


class Handler(BaseHTTPRequestHandler):
    server_version = "JScope/0.1"

    def log_message(self, fmt, *args):  # quieter
        pass

    def _json(self, obj, status=200):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self) -> dict:
        length = int(self.headers.get("Content-Length", 0))
        if not length:
            return {}
        raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception:
            return {}

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/" or path == "/index.html":
            return self._serve_static("index.html")
        if path.startswith("/static/"):
            return self._serve_static(path[len("/static/"):])
        return self._json({"error": "not found"}, 404)

    def _serve_static(self, rel):
        rel = rel.lstrip("/").replace("..", "")
        full = os.path.join(_PUBLIC, rel)
        if not os.path.isfile(full):
            return self._json({"error": "not found"}, 404)
        ctype = "text/html" if full.endswith(".html") else (
            "application/javascript" if full.endswith(".js") else "text/css")
        with open(full, "rb") as fh:
            data = fh.read()
        self.send_response(200)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        body = self._body()
        try:
            if path == "/api/scan":
                inputs = body.get("inputs", [])
                return self._json(run_scan(inputs))
            if path == "/api/ingest":
                local = body.get("path", "")
                from jscope.cli import load_inputs
                inputs = [{"name": n, "code": c} for n, c in load_inputs(local)]
                return self._json(run_scan(inputs))
            if path == "/api/report":
                inputs = body.get("inputs", [])
                results = run_scan(inputs)
                return self._json({"html": report.render_html(results)})
            if path == "/api/export":
                inputs = body.get("inputs", [])
                results = run_scan(inputs)
                eps = results["endpoints"]
                return self._json({
                    "postman": export.to_postman(eps),
                    "openapi": export.to_openapi(eps),
                    "wordlists": export.to_wordlists(eps, results["routes"]),
                })
            if path == "/api/snapshot":
                inputs = body.get("inputs", [])
                return self._json(diffmod.snapshot(run_scan(inputs)))
            if path == "/api/diff":
                old = body.get("old", {})
                new = diffmod.snapshot(run_scan(body.get("inputs", [])))
                return self._json(diffmod.diff(old, new))
            if path == "/api/fetch":
                return self._handle_fetch(body)
            if path == "/api/capture":
                return self._json({"error": "capture not enabled"}, 501)
        except Exception as e:
            return self._json({"error": str(e)}, 500)
        return self._json({"error": "not found"}, 404)

    def _handle_fetch(self, body):
        # GATED: must carry explicit authorized:true (§9.3).
        if not body.get("authorized") is True:
            return self._json(
                {"error": "fetch mode requires explicit authorization"}, 403)
        url = body.get("url", "")
        if not url.startswith(("http://", "https://")):
            return self._json({"error": "invalid url"}, 400)
        from jscope.fetch import fetch_scripts
        from jscope.netguard import BlockedTarget
        # SSRF guard: block internal/metadata unless explicitly allowed.
        allow_internal = body.get("allow_internal") is True
        try:
            scripts = fetch_scripts(url, max_bytes=_MAX_FETCH_BYTES,
                                    allow_internal=allow_internal)
        except BlockedTarget as e:
            return self._json({"error": str(e)}, 403)
        inputs = [{"name": s["name"], "code": s["code"]} for s in scripts]
        return self._json(run_scan(inputs))


def serve(host="127.0.0.1", port=8787):
    if host not in ("127.0.0.1", "localhost"):
        # bind to loopback only, regardless of request (§9.3)
        host = "127.0.0.1"
    httpd = ThreadingHTTPServer((host, port), Handler)
    print(f"JScope web UI on http://{host}:{port}  (loopback only, Ctrl-C to stop)")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
        httpd.shutdown()
