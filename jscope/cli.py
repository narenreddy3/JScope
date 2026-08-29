"""Command-line interface (§9.1)."""
from __future__ import annotations

import argparse
import glob
import json
import os
import sys

from jscope import diff as diffmod
from jscope import endpoints, export, libraries, report, routes, secrets, taint
from jscope.core.model import ReconstructedProject
from jscope.core.pipeline import AnalyzeOptions, analyze

_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_CONF_ORDER = {"high": 0, "medium": 1, "low": 2}


# ---------------------------------------------------------------------------
# Input loading
# ---------------------------------------------------------------------------

def load_inputs(path: str) -> list[tuple[str, str]]:
    """Return list of (name, code). Supports .js file, directory, or .har."""
    if os.path.isdir(path):
        out = []
        for f in sorted(glob.glob(os.path.join(path, "**", "*.js"), recursive=True)):
            out.append((os.path.relpath(f, path), _read(f)))
        return out
    if path.endswith(".har"):
        return _load_har(path)
    return [(os.path.basename(path), _read(path))]


def _read(path: str) -> str:
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return fh.read()


def _load_har(path: str) -> list[tuple[str, str]]:
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        har = json.load(fh)
    out = []
    entries = har.get("log", {}).get("entries", [])
    for i, e in enumerate(entries):
        resp = e.get("response", {})
        content = resp.get("content", {})
        mime = content.get("mimeType", "")
        if "javascript" in mime or "ecmascript" in mime:
            text = content.get("text")
            if text:
                url = e.get("request", {}).get("url", f"entry{i}.js")
                name = os.path.basename(url.split("?", 1)[0]) or f"entry{i}.js"
                out.append((name, text))
    return out


def build_project(path: str, opts_kw: dict) -> ReconstructedProject:
    """Analyze all inputs and merge into one project."""
    inputs = load_inputs(path)
    if not inputs:
        raise SystemExit(f"no JavaScript found in {path}")
    all_modules = []
    warnings = []
    bundlers = set()
    used_map = False
    source_name = os.path.basename(path)
    for name, code in inputs:
        opts = AnalyzeOptions(name=name, **opts_kw)
        proj = analyze(code, opts)
        bundlers.add(proj.bundler)
        used_map = used_map or proj.used_source_map
        warnings.extend(proj.warnings)
        for m in proj.modules:
            # namespace module ids by input file when multiple inputs
            # (skip when the id is already the filename, to avoid "a.js:a.js")
            if len(inputs) > 1 and m.id != name:
                m.id = f"{name}:{m.id}"
            all_modules.append(m)
    bundler = next(iter(bundlers)) if len(bundlers) == 1 else "mixed"
    from jscope.core.graph import build_graph
    return ReconstructedProject(
        source=source_name, bundler=bundler, modules=all_modules,
        graph=build_graph(all_modules), used_source_map=used_map,
        warnings=warnings)


# ---------------------------------------------------------------------------
# Filtering helpers
# ---------------------------------------------------------------------------

def _filter_sev(items, min_sev):
    if not min_sev:
        return items
    thr = _SEV_ORDER.get(min_sev, 9)
    return [f for f in items if _SEV_ORDER.get(f.get("severity", "info"), 9) <= thr]


def _filter_conf(items, min_conf):
    if not min_conf:
        return items
    thr = _CONF_ORDER.get(min_conf, 9)
    return [f for f in items if _CONF_ORDER.get(f.get("confidence", "low"), 9) <= thr]


# ---------------------------------------------------------------------------
# Output helpers
# ---------------------------------------------------------------------------

def _emit(items, as_json, printer):
    if as_json:
        print(json.dumps(items, indent=2, ensure_ascii=False))
    else:
        printer(items)


def _print_endpoints(items):
    if not items:
        print("  (none)")
        return
    for f in items:
        params = ("  params=" + ",".join(f["params"])) if f["params"] else ""
        print(f"  [{f['confidence']:6}] {f['method']:6} {f['url']}  ({f['kind']}){params}")


def _print_routes(items):
    if not items:
        print("  (none)")
        return
    for f in items:
        flags = (" [" + ",".join(f["flags"]) + "]") if f["flags"] else ""
        detail = ("  " + f["detail"]) if f["detail"] else ""
        print(f"  {f['path']:40} {f['framework']}{flags}{detail}")


def _print_secrets(items):
    if not items:
        print("  (none)")
        return
    for f in items:
        print(f"  [{f['severity']:8}] {f['classification']:9} {f['type']:24} "
              f"{f['preview']}  — {f['reason']}")


def _print_taint(items):
    if not items:
        print("  (none)")
        return
    for f in items:
        print(f"  [{f['severity']:8}] {f['vuln']:20} {f['source']} -> {f['sink']}  "
              f"({f['module']}:{f['line']}, {f['confidence']})")


def _print_libraries(items):
    if not items:
        print("  (none)")
        return
    for f in items:
        cves = (" " + ",".join(f["cves"])) if f["cves"] else ""
        print(f"  [{f['severity']:8}] {f['library']:12} {f['version']:10}"
              f"{cves}  {f['summary']}  ({f['module']})")


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def _opts_kw(args) -> dict:
    kw = {"deobfuscate": not getattr(args, "no_deobfuscate", False)}
    if getattr(args, "map", None):
        with open(args.map, "r", encoding="utf-8") as fh:
            kw["external_map"] = json.load(fh)
    return kw


def cmd_analyze(args):
    proj = build_project(args.input, _opts_kw(args))
    outdir = args.out or "jscope-out"
    os.makedirs(os.path.join(outdir, "reconstructed"), exist_ok=True)
    manifest = []
    for m in proj.modules:
        safe = m.path.replace("/", "__")
        with open(os.path.join(outdir, "reconstructed", safe), "w",
                  encoding="utf-8") as fh:
            fh.write(m.code)
        manifest.append({"id": m.id, "name": m.name, "path": m.path,
                         "size": m.size, "requires": m.requires,
                         "bundler": m.bundler, "file": f"reconstructed/{safe}"})
    _write_json(os.path.join(outdir, "manifest.json"), manifest)
    _write_json(os.path.join(outdir, "graph.json"), proj.graph)
    _write_json(os.path.join(outdir, "index.json"), {
        "source": proj.source, "bundler": proj.bundler,
        "used_source_map": proj.used_source_map,
        "module_count": len(proj.modules), "warnings": proj.warnings})
    if args.json:
        print(json.dumps({"bundler": proj.bundler,
                          "modules": [m.id for m in proj.modules],
                          "graph": proj.graph}, indent=2))
    else:
        print(f"bundler: {proj.bundler}  modules: {len(proj.modules)}  "
              f"edges: {len(proj.graph['edges'])}")
        print(f"wrote {outdir}/ (manifest.json, graph.json, index.json, reconstructed/)")


def cmd_endpoints(args):
    proj = build_project(args.input, _opts_kw(args))
    items = endpoints.extract_endpoints(proj)
    hidden = 0
    if not getattr(args, "all", False):  # first-party by default
        first = endpoints.filter_first_party(items)
        hidden = len(items) - len(first)
        items = first
    items = _filter_conf(items, args.min_confidence)
    if not args.json:
        note = f"  (+{hidden} third-party hidden; --all to show)" if hidden else ""
        print(f"endpoints ({len(items)}):{note}")
    _emit(items, args.json, _print_endpoints)


def cmd_routes(args):
    proj = build_project(args.input, _opts_kw(args))
    items = _filter_conf(routes.extract_routes(proj), args.min_confidence)
    if not args.json:
        print(f"routes ({len(items)}):")
    _emit(items, args.json, _print_routes)


def cmd_secrets(args):
    proj = build_project(args.input, _opts_kw(args))
    items = _filter_sev(secrets.extract_secrets(proj, show_values=args.show_values),
                        args.min_severity)
    if not args.json:
        print(f"secrets ({len(items)}):")
    _emit(items, args.json, _print_secrets)


def cmd_taint(args):
    proj = build_project(args.input, _opts_kw(args))
    items = _filter_sev(taint.extract_taint(proj), args.min_severity)
    if not args.json:
        print(f"taint findings ({len(items)}):")
    _emit(items, args.json, _print_taint)


def cmd_libraries(args):
    proj = build_project(args.input, _opts_kw(args))
    items = _filter_sev(libraries.extract_libraries(proj), args.min_severity)
    if not args.json:
        vuln = sum(1 for f in items if f.get("vulnerable"))
        print(f"libraries ({len(items)} detected, {vuln} vulnerable):")
    _emit(items, args.json, _print_libraries)


def _write_export_bundle(outdir: str, results: dict, source: str) -> None:
    """Write Postman + OpenAPI + SARIF + wordlists from an already-computed
    results dict (shared by `export` and `report --export`)."""
    os.makedirs(outdir, exist_ok=True)
    eps = results.get("endpoints", [])
    rts = results.get("routes", [])
    _write_json(os.path.join(outdir, "postman_collection.json"),
                export.to_postman(eps, name=source))
    _write_json(os.path.join(outdir, "openapi.json"),
                export.to_openapi(eps, title=source))
    for fname, content in export.to_wordlists(eps, rts).items():
        with open(os.path.join(outdir, fname), "w", encoding="utf-8") as fh:
            fh.write(content)
    _write_json(os.path.join(outdir, "sarif.json"), export.to_sarif(
        results.get("taint", []), results.get("secrets", []),
        results.get("libraries", [])))


def _maybe_first_party(args, results):
    # First-party by default; --all keeps third-party analytics/ads endpoints.
    if not getattr(args, "all", False):
        results["endpoints"] = endpoints.filter_first_party(results["endpoints"])
    return results


def cmd_export(args):
    proj = build_project(args.input, _opts_kw(args))
    results = _maybe_first_party(args, report.build_results(proj))
    outdir = args.out or "jscope-export"
    _write_export_bundle(outdir, results, proj.source)
    print(f"exported to {outdir}/ (postman_collection.json, openapi.json, "
          f"sarif.json, paths.txt, params.txt, urls.txt)")


def cmd_report(args):
    proj = build_project(args.input, _opts_kw(args))
    results = _maybe_first_party(args, report.build_results(proj))
    outdir = args.out or "jscope-report"
    os.makedirs(outdir, exist_ok=True)
    html = report.render_html(results)
    with open(os.path.join(outdir, "report.html"), "w", encoding="utf-8") as fh:
        fh.write(html)
    _write_json(os.path.join(outdir, "report.json"), results)
    n = {k: len(results.get(k, [])) for k in ("endpoints", "routes", "secrets", "taint")}
    vuln_libs = sum(1 for f in results.get("libraries", []) if f.get("vulnerable"))
    print(f"report: {len(proj.modules)} files, {n['endpoints']} endpoints, "
          f"{n['secrets']} secrets, {n['taint']} taint findings, "
          f"{vuln_libs} vulnerable libs")
    for w in results.get("warnings", []):
        print(f"  ! {w}", file=sys.stderr)
    wrote = "report.html and report.json"
    # --export: also write the attack-tooling bundle, reusing these results
    if getattr(args, "export", False):
        _write_export_bundle(outdir, results, proj.source)
        wrote += ", postman/openapi/sarif + wordlists"
    print(f"wrote {outdir}/ ({wrote})")


def cmd_snapshot(args):
    proj = build_project(args.input, _opts_kw(args))
    results = _maybe_first_party(args, report.build_results(proj))
    snap = diffmod.snapshot(results)
    out = args.out or "jscope-snapshot.json"
    _write_json(out, snap)
    print(f"snapshot written to {out}")


def cmd_diff(args):
    with open(args.old, "r", encoding="utf-8") as fh:
        old = json.load(fh)
    proj = build_project(args.input, _opts_kw(args))
    new = diffmod.snapshot(_maybe_first_party(args, report.build_results(proj)))
    d = diffmod.diff(old, new)
    if args.json:
        print(json.dumps(d, indent=2, ensure_ascii=False))
    else:
        if not diffmod.has_changes(d):
            print("no changes")
        else:
            for cat, items in d.get("added", {}).items():
                for it in items:
                    print(f"  + [{cat}] {it}")
            for cat, items in d.get("removed", {}).items():
                for it in items:
                    print(f"  - [{cat}] {it}")


def cmd_web(args):
    from jscope.webapp.server import serve
    serve(host=args.host, port=args.port)


def cmd_watch(args):
    from jscope.watch import watch
    watch(args.input, interval=args.interval, state=args.state,
          webhook=args.webhook, opts_kw=_opts_kw(args))


def cmd_fetch(args):
    # Gated: reaching out to a target requires explicit authorization (§9.3).
    if not args.authorized:
        print("refusing to fetch: pass --authorized to confirm you are permitted "
              "to pull scripts from this target.", file=sys.stderr)
        raise SystemExit(3)
    from jscope.fetch import fetch_scripts, write_scripts
    from jscope.netguard import BlockedTarget
    try:
        scripts = fetch_scripts(args.url, timeout=args.timeout,
                                recover_maps=not args.no_maps,
                                allow_internal=getattr(args, "allow_internal", False))
    except BlockedTarget as e:
        print(f"blocked: {e}", file=sys.stderr)
        raise SystemExit(4)
    if not scripts:
        print("no scripts found on page", file=sys.stderr)
        raise SystemExit(1)
    outdir = args.out or "jscope-scripts"
    written = write_scripts(scripts, outdir)
    print(f"fetched {len(written)} script(s) to {outdir}/")
    for s, path in zip(scripts, written):
        print(f"  {os.path.basename(path):40} <- {s['url']}")
    if args.report:
        # analyze what we just pulled
        args.input = outdir
        cmd_report(args)


def cmd_crawl(args):
    from jscope import crawl as crawler
    from jscope.netguard import BlockedTarget
    if not args.authorized:
        print("refusing to crawl: pass --authorized to confirm you are permitted "
              "to walk this target's pages.", file=sys.stderr)
        raise SystemExit(3)
    outdir = args.out or "jscope-crawl"
    try:
        inputs = crawler.crawl(
            args.url, out=outdir, port=args.port, host=args.host,
            max_pages=args.max_pages, max_depth=args.max_depth,
            settle=args.settle, headless=not args.no_headless,
            launch=not args.no_launch,
            allow_internal=getattr(args, "allow_internal", False))
    except BlockedTarget as e:
        print(f"blocked: {e}", file=sys.stderr)
        raise SystemExit(4)
    except (RuntimeError, ValueError) as e:
        print(f"crawl failed: {e}", file=sys.stderr)
        raise SystemExit(2)
    if not inputs:
        print("no scripts captured", file=sys.stderr)
        raise SystemExit(1)
    if args.report:
        args.input = outdir
        cmd_report(args)


def cmd_capture(args):
    from jscope import capture as cdp
    outdir = args.out or "jscope-capture"
    try:
        inputs = cdp.capture(port=args.port, out=outdir, host=args.host,
                             duration=args.duration)
    except (RuntimeError, cdp.WSClosed) as e:
        print(f"capture failed: {e}", file=sys.stderr)
        raise SystemExit(2)
    if not inputs:
        print("no scripts captured", file=sys.stderr)
        raise SystemExit(1)
    if args.report:
        args.input = outdir
        cmd_report(args)


def _write_json(path, obj):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=2, ensure_ascii=False)


# ---------------------------------------------------------------------------
# Argparse wiring
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="jscope",
        description="JScope — offline, AST-based JavaScript analysis for "
                    "bug-bounty / pentest. Reconstructs minified/bundled/"
                    "obfuscated JS, then runs analyzers over it.",
        epilog="input is a .js file, a directory (globs *.js), or a .har. "
               "Run 'jscope <command> --help' for command-specific options.")
    sub = p.add_subparsers(dest="command", required=True, metavar="<command>")

    def common(sp, need_input=True):
        if need_input:
            sp.add_argument("input", help="file | directory | .har")
        sp.add_argument("-o", "--out")
        sp.add_argument("--json", action="store_true")
        sp.add_argument("--min-severity", choices=list(_SEV_ORDER))
        sp.add_argument("--min-confidence", choices=list(_CONF_ORDER))
        sp.add_argument("--show-values", action="store_true")
        sp.add_argument("--no-deobfuscate", action="store_true")
        sp.add_argument("--map", help="external source map JSON")
        sp.add_argument("--name")
        # Third-party analytics/ads/social endpoints are hidden by default;
        # --all brings them back. (--first-party kept as a no-op for compat.)
        sp.add_argument("--all", action="store_true",
                        help="include third-party analytics/ads/social endpoints")
        sp.add_argument("--first-party", action="store_true",
                        help=argparse.SUPPRESS)

    _HELP = {
        "analyze": "reconstruct modules + dependency graph (no analysis)",
        "endpoints": "API URLs, methods, params, GraphQL, WebSockets",
        "routes": "client-side SPA routes (React/Vue/Angular/Next)",
        "secrets": "API keys/tokens, public-vs-sensitive classification",
        "taint": "source->sink data flow (XSS, redirect, injection…)",
        "libs": "detect libraries + version, flag known CVEs",
        "export": "Postman + OpenAPI + SARIF + fuzzing wordlists",
        "report": "run all analyzers -> self-contained HTML + JSON",
        "snapshot": "reduce findings to build-stable fingerprints",
    }
    for name, fn in [("analyze", cmd_analyze), ("endpoints", cmd_endpoints),
                     ("routes", cmd_routes), ("secrets", cmd_secrets),
                     ("taint", cmd_taint), ("libs", cmd_libraries),
                     ("export", cmd_export), ("snapshot", cmd_snapshot)]:
        sp = sub.add_parser(name, help=_HELP.get(name))
        common(sp)
        sp.set_defaults(func=fn)

    # report also accepts --export to emit the attack-tooling bundle alongside
    sp = sub.add_parser("report", help=_HELP.get("report"))
    common(sp)
    sp.add_argument("--export", action="store_true",
                    help="also write Postman/OpenAPI/SARIF + wordlists")
    sp.set_defaults(func=cmd_report)

    sp = sub.add_parser("diff", help="compare a scan against a baseline snapshot")
    common(sp)
    sp.add_argument("--old", required=True, help="baseline snapshot json")
    sp.set_defaults(func=cmd_diff)

    sp = sub.add_parser("watch",
                        help="re-scan on an interval, alert on new findings")
    common(sp)
    sp.add_argument("--interval", type=int, default=60)
    sp.add_argument("--state", default="jscope-watch-state.json")
    sp.add_argument("--webhook")
    sp.set_defaults(func=cmd_watch)

    sp = sub.add_parser("web", help="localhost web UI (loopback only)")
    sp.add_argument("--host", default="127.0.0.1")
    sp.add_argument("--port", type=int, default=8787)
    sp.set_defaults(func=cmd_web)

    sp = sub.add_parser("fetch", help="pull a page's scripts to a folder (gated)")
    common(sp, need_input=False)
    sp.add_argument("url", help="http(s) URL of the page to pull scripts from")
    sp.add_argument("--authorized", action="store_true",
                    help="confirm you are permitted to fetch from this target")
    sp.add_argument("--no-maps", action="store_true",
                    help="do not recover external source maps")
    sp.add_argument("--allow-internal", action="store_true",
                    help="allow fetching internal/loopback/metadata addresses")
    sp.add_argument("--timeout", type=int, default=10)
    sp.add_argument("--report", action="store_true",
                    help="also run a full report over the fetched scripts")
    sp.set_defaults(func=cmd_fetch)

    sp = sub.add_parser("crawl",
                        help="headless-crawl same-origin pages, capture all JS (gated)")
    common(sp, need_input=False)
    sp.add_argument("url", help="start URL (http/https)")
    sp.add_argument("--authorized", action="store_true",
                    help="confirm you are permitted to crawl this target")
    sp.add_argument("--port", type=int, default=9222)
    sp.add_argument("--host", default="127.0.0.1")
    sp.add_argument("--max-pages", type=int, default=20)
    sp.add_argument("--max-depth", type=int, default=2)
    sp.add_argument("--settle", type=float, default=2.0,
                    help="seconds to collect scripts per page")
    sp.add_argument("--no-headless", action="store_true",
                    help="show the browser window")
    sp.add_argument("--no-launch", action="store_true",
                    help="attach to an already-running Chrome instead of launching")
    sp.add_argument("--allow-internal", action="store_true",
                    help="allow crawling internal/loopback/metadata addresses")
    sp.add_argument("--report", action="store_true",
                    help="also run a full report over the crawled scripts")
    sp.set_defaults(func=cmd_crawl)

    sp = sub.add_parser("capture",
                        help="collect scripts from a running Chrome via CDP")
    common(sp, need_input=False)
    sp.add_argument("--port", type=int, default=9222,
                    help="Chrome --remote-debugging-port (default 9222)")
    sp.add_argument("--host", default="127.0.0.1")
    sp.add_argument("--duration", type=float, default=None,
                    help="auto-stop after N seconds (default: until Ctrl-C)")
    sp.add_argument("--report", action="store_true",
                    help="also run a full report over the captured scripts")
    sp.set_defaults(func=cmd_capture)

    return p


def main(argv=None):
    # Analyzed code (URLs, secrets, evidence) can contain non-ASCII bytes;
    # avoid UnicodeEncodeError on legacy consoles (e.g. Windows cp1252).
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    main()
