"""Export (§9.4): Postman / OpenAPI / wordlists.

Pure functions over endpoints + routes. Filter out non-HTTP "endpoints"
(GraphQL ops, ws://) so wordlists stay clean.
"""
from __future__ import annotations

import json
import re
from urllib.parse import urlsplit

_TEMPLATE_RE = re.compile(r"\$\{([^}]*)\}|:(\w+)|\[(\w+)\]")


def _is_http(ep: dict) -> bool:
    if ep.get("kind") in ("graphql", "websocket"):
        return False
    url = ep.get("url", "")
    if url.startswith(("ws://", "wss://")):
        return False
    return bool(url)


def _templatize(url: str) -> str:
    """`${x}` / `:x` / `[x]` -> `{x}` for OpenAPI paths."""
    def repl(m):
        name = m.group(1) or m.group(2) or m.group(3) or "param"
        name = re.sub(r"\W", "_", name).strip("_") or "param"
        return "{" + name + "}"
    return _TEMPLATE_RE.sub(repl, url)


def _split_url(url: str):
    parts = urlsplit(url)
    if parts.scheme:
        base = f"{parts.scheme}://{parts.netloc}"
        path = parts.path or "/"
    else:
        base = ""
        path = url.split("?", 1)[0]
    return base, path


# ---------------------------------------------------------------------------
# Postman Collection v2.1
# ---------------------------------------------------------------------------

def to_postman(endpoints: list[dict], name: str = "JScope Export") -> dict:
    items = []
    for ep in endpoints:
        if not _is_http(ep):
            continue
        base, path = _split_url(ep["url"])
        raw = ep["url"].split("?", 1)[0]
        query = [{"key": p, "value": ""} for p in ep.get("params", [])]
        url_obj = {
            "raw": ep["url"],
            "host": [base] if base else [],
            "path": [seg for seg in path.split("/") if seg],
        }
        if query:
            url_obj["query"] = query
        items.append({
            "name": f"{ep['method']} {path}",
            "request": {
                "method": ep["method"],
                "header": [],
                "url": url_obj,
            },
        })
    return {
        "info": {
            "name": name,
            "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json",
        },
        "item": items,
    }


# ---------------------------------------------------------------------------
# OpenAPI 3.0
# ---------------------------------------------------------------------------

def to_openapi(endpoints: list[dict], title: str = "JScope API", version: str = "0.1.0") -> dict:
    paths: dict = {}
    servers: set[str] = set()
    for ep in endpoints:
        if not _is_http(ep):
            continue
        base, path = _split_url(ep["url"])
        if base:
            servers.add(base)
        tpath = _templatize(path)
        method = ep["method"].lower()
        op = {
            "summary": f"{ep['method']} {tpath}",
            "responses": {"200": {"description": "OK"}},
        }
        params = []
        for name in re.findall(r"\{(\w+)\}", tpath):
            params.append({"name": name, "in": "path", "required": True,
                           "schema": {"type": "string"}})
        for q in ep.get("params", []):
            qn = re.sub(r"\W", "_", q).strip("_")
            if qn and qn not in [p["name"] for p in params]:
                params.append({"name": qn, "in": "query", "required": False,
                               "schema": {"type": "string"}})
        if params:
            op["parameters"] = params
        paths.setdefault(tpath, {})[method] = op

    doc = {
        "openapi": "3.0.0",
        "info": {"title": title, "version": version},
        "paths": paths,
    }
    if servers:
        doc["servers"] = [{"url": s} for s in sorted(servers)]
    return doc


# ---------------------------------------------------------------------------
# Wordlists
# ---------------------------------------------------------------------------

def to_wordlists(endpoints: list[dict], routes: list[dict] | None = None) -> dict[str, str]:
    paths: set[str] = set()
    params: set[str] = set()
    urls: set[str] = set()
    for ep in endpoints:
        if not _is_http(ep):
            continue
        urls.add(ep["url"])
        _, path = _split_url(ep["url"])
        if path and path != "/":
            paths.add(path)
        for p in ep.get("params", []):
            pn = re.sub(r"\$\{[^}]*\}", "", p).strip()
            if pn:
                params.add(pn)
    for r in (routes or []):
        p = r.get("path")
        if p and p != "/":
            paths.add(p)
    return {
        "paths.txt": "\n".join(sorted(paths)) + "\n" if paths else "",
        "params.txt": "\n".join(sorted(params)) + "\n" if params else "",
        "urls.txt": "\n".join(sorted(urls)) + "\n" if urls else "",
    }


# ---------------------------------------------------------------------------
# SARIF 2.1.0 (GitHub code-scanning / CI ingestible)
# ---------------------------------------------------------------------------

_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning",
                "low": "note", "info": "note"}

_TAINT_HELP = {
    "dom-xss": "Untrusted input reaches an HTML/DOM sink without sanitization.",
    "code-injection": "Untrusted input reaches a code-execution sink (eval/Function).",
    "open-redirect": "Untrusted input controls a navigation target.",
    "prototype-pollution": "Untrusted key used in a dynamic property assignment.",
    "postmessage": "postMessage handler does not verify event.origin.",
}


def to_sarif(taint_findings: list[dict], secret_findings: list[dict] | None = None,
             library_findings: list[dict] | None = None,
             version: str = "0.1.0") -> dict:
    """Build a SARIF 2.1.0 document from taint, secret, and library findings."""
    secret_findings = secret_findings or []
    library_findings = library_findings or []
    rules: dict[str, dict] = {}
    results: list[dict] = []

    def rule(rule_id, name, desc, level):
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": name,
                "shortDescription": {"text": desc},
                "defaultConfiguration": {"level": level},
            }

    for f in taint_findings:
        vuln = f.get("vuln", "taint")
        rid = f"jscope/taint/{vuln}"
        level = _SARIF_LEVEL.get(f.get("severity", "medium"), "warning")
        rule(rid, vuln, _TAINT_HELP.get(vuln, "Tainted data flow."), level)
        results.append(_result(
            rid, level,
            f"{f.get('source')} -> {f.get('sink')} ({vuln})",
            f.get("module", ""), f.get("line", 1), f.get("column"),
            {"source": f.get("source"), "sink": f.get("sink"),
             "confidence": f.get("confidence")}))

    for f in secret_findings:
        # Public/echo-only keys are not vulnerabilities — skip them in SARIF.
        if f.get("classification") == "public":
            continue
        typ = f.get("type", "secret")
        rid = f"jscope/secret/{typ}"
        level = _SARIF_LEVEL.get(f.get("severity", "medium"), "warning")
        rule(rid, typ, f.get("reason", "Exposed secret."), level)
        results.append(_result(
            rid, level,
            f"{typ}: {f.get('reason', 'exposed secret')} ({f.get('preview','')})",
            f.get("module", ""), f.get("line", 1), None,
            {"type": typ, "classification": f.get("classification")}))

    for f in library_findings:
        # Only vulnerable libraries are SARIF results (inventory is not a finding).
        if not f.get("vulnerable"):
            continue
        lib = f.get("library", "library")
        rid = f"jscope/library/{lib}"
        level = _SARIF_LEVEL.get(f.get("severity", "medium"), "warning")
        cves = ", ".join(f.get("cves", []))
        rule(rid, lib, f.get("summary", "Vulnerable library."), level)
        results.append(_result(
            rid, level,
            f"{lib} {f.get('version')} — {f.get('summary','')} [{cves}]",
            f.get("module", ""), f.get("line", 1), None,
            {"version": f.get("version"), "cves": f.get("cves"),
             "vulnerable_below": f.get("vulnerable_below")}))

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "JScope",
                "informationUri": "https://example.invalid/jscope",
                "version": version,
                "rules": list(rules.values()),
            }},
            "results": results,
        }],
    }


def _result(rule_id, level, message, uri, line, column, props):
    region = {"startLine": max(int(line or 1), 1)}
    if column:
        region["startColumn"] = max(int(column), 1)
    return {
        "ruleId": rule_id,
        "level": level,
        "message": {"text": message},
        "locations": [{
            "physicalLocation": {
                "artifactLocation": {"uri": _uri(uri)},
                "region": region,
            }
        }],
        "properties": {k: v for k, v in props.items() if v is not None},
    }


def _uri(module_id: str) -> str:
    # SARIF artifact URIs should look like relative paths.
    m = str(module_id).replace(":", "/")
    return m if m.endswith((".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs")) else m + ".js"


def dumps(obj) -> str:
    return json.dumps(obj, indent=2, ensure_ascii=False)
