"""Endpoints analyzer (§8.1).

Reconstruct request targets via const-propagation instead of grepping. Resolve
each call's URL argument to a (possibly partial) string by following bindings.
"""
from __future__ import annotations

import re

from jscope.core.model import ReconstructedProject
from jscope.core.parse import (
    field, line_of, node_text, parse, string_value, unit, walk,
)
from jscope.core.scope import build_scopes

_URLISH = re.compile(r"^(https?://|wss?://|/)")
_METHODS = {"get", "post", "put", "delete", "patch", "head", "options"}

# Third-party analytics / ads / social / tag-manager / font hosts — noise when
# hunting a first-party API. Matched as a substring of the URL host.
_THIRD_PARTY_HOSTS = re.compile(
    r"google-analytics\.com|analytics\.google\.com|merchant-center-analytics|"
    r"\.goog(\b|/)|googletagmanager\.com|googlesyndication\.com|"
    r"googleadservices\.com|doubleclick\.net|google\.com/(ads|pagead)|gstatic\.com|"
    r"fonts\.googleapis\.com|fonts\.gstatic\.com|facebook\.(com|net)|fbcdn\.net|"
    r"connect\.facebook|youtube\.com|ytimg\.com|typekit\.net|fontdeck\.com|"
    r"hotjar\.com|segment\.(com|io)|mixpanel\.com|amplitude\.com|"
    r"sentry\.io|intercom\.(io|com)|drift\.com|hubspot\.com|hs-scripts\.com|"
    r"fullstory\.com|mouseflow\.com|clarity\.ms|bing\.com|bat\.bing\.com|"
    r"quantserve\.com|scorecardresearch\.com|criteo\.(com|net)|taboola\.com|"
    r"outbrain\.com|adroll\.com|adsrvr\.org|licdn\.com|snapchat\.com|"
    r"cookielaw\.org|onetrust\.com|newrelic\.com|nr-data\.net", re.IGNORECASE)

# Known third-party script module names (endpoints found inside these are noise).
_THIRD_PARTY_MODULES = re.compile(
    r"gtm\.js|gtag|analytics\.js|\bga\.js|fbevents|fbq|hotjar|insight\.min|"
    r"clarity\.js|recaptcha|adsbygoogle|doubleclick|segment|mixpanel|amplitude|"
    r"intercom|onetrust|otSDKStub|cookie", re.IGNORECASE)

# Analytics beacon paths (relative URLs collected from third-party scripts).
# Matched anywhere in the path (some come as /g/d/ccm/collect, /mc/collect, …).
_THIRD_PARTY_PATHS = re.compile(
    r"/collect(/|$|\?)|/ccm/|/ddm/|/pagead/|/gtag/|ga-audiences|/ads/|/adsct|"
    r"^/tr/?$|^/td\?|^/mc/|/activity(;|\b)|/conversion(\b|/)|/audiences|/adsct",
    re.IGNORECASE)


def _host_of(url: str) -> str:
    m = re.match(r"[a-z]+://([^/]+)", url, re.IGNORECASE)
    if m:
        return m.group(1)
    m = re.match(r"//([^/]+)", url)
    return m.group(1) if m else ""


def is_third_party(ep: dict) -> bool:
    """True if an endpoint is third-party analytics/ads/social/font noise."""
    url = ep.get("url", "")
    host = _host_of(url)
    if host and _THIRD_PARTY_HOSTS.search(host):
        return True
    if _THIRD_PARTY_MODULES.search(str(ep.get("module", ""))):
        return True
    if _THIRD_PARTY_PATHS.search(url):  # analytics beacon path (relative or absolute)
        return True
    return False


def filter_first_party(endpoints: list[dict]) -> list[dict]:
    return [e for e in endpoints if not is_third_party(e)]


# Junk from minified template strings: stray code punctuation, malformed hosts,
# scheme-only fragments. Applied ONLY to bare `string` endpoints — resolved
# calls (fetch/axios/xhr/jquery/websocket/graphql) are always trusted.
_HOST_OK = re.compile(r"^[A-Za-z0-9._~-]+(:\d+)?$")
_SCHEME_ONLY = {"//", "/", "http://", "https://", "ws://", "wss://",
                "http://.", "https://.", "//.", "http://,", "https://,"}


def is_valid_endpoint(ep: dict) -> bool:
    if ep.get("kind") != "string":
        return True  # resolved calls are trusted regardless of shape
    url = ep.get("url", "")
    if not url or url in _SCHEME_ONLY:
        return False
    probe = re.sub(r"\$\{[^}]*\}", "X", url)      # keep valid ${…} templates
    if re.search(r"""["'`\]\[<>\\{}]""", probe):   # stray code punctuation
        return False
    if any(c.isspace() for c in probe):
        return False
    m = re.match(r"(?:[A-Za-z][A-Za-z0-9+.-]*:)?//([^/]*)", probe)
    if m:  # absolute or protocol-relative → validate the host
        host = m.group(1)
        if not host or not _HOST_OK.match(host):
            return False
        if host.startswith(".") or host.endswith(".") or ".." in host:
            return False
        if "." not in host and host != "localhost":
            return False
    elif probe.startswith("/"):
        if not probe.strip("/"):
            return False
    else:
        return False
    return True


def filter_valid(endpoints: list[dict]) -> list[dict]:
    return [e for e in endpoints if is_valid_endpoint(e)]


def extract_from_code(code: str, module_id: str) -> list[dict]:
    u = unit(code)
    tree = u.tree
    src = u.src
    scopes = u.scopes  # cached scope tree (shared with taint)
    findings: list[dict] = []
    seen: set[tuple] = set()

    def add(method, url, kind, params, confidence, node):
        if not url:
            return
        key = (method, url, kind)
        if key in seen:
            return
        seen.add(key)
        findings.append({
            "method": method, "url": url, "kind": kind, "params": params,
            "confidence": confidence, "module": module_id,
            "line": line_of(node), "evidence": _evidence(node, src),
        })

    for node in walk(tree.root_node):
        if node.type == "call_expression":
            _handle_call(node, src, scopes, add)
        elif node.type == "new_expression":
            _handle_new(node, src, scopes, add)

    # Lower-confidence bare URL strings
    call_urls = {f["url"] for f in findings}
    for node in walk(tree.root_node):
        if node.type != "string":
            continue
        val = string_value(node, src)
        if not val or not _URLISH.match(val) or val in call_urls:
            continue
        if len(val) < 2 or val == "/":
            continue
        # Skip fragments already const-propagated into a resolved endpoint
        # (e.g. BASE "https://api.acme.dev" and "/v3" are substrings of the
        # real orders/users/sessions URLs).
        if any(val != u and val in u for u in call_urls):
            continue
        kind = "websocket" if val.startswith("ws") else "string"
        method = "GET"
        params = _query_params(val)
        add(method, val, "string" if kind == "string" else "websocket",
            params, "medium", node)

    return findings


def _handle_call(node, src, scopes, add):
    callee = field(node, "function")
    args = field(node, "arguments")
    if callee is None or args is None:
        return
    arg_nodes = list(args.named_children)
    ctxt = node_text(callee, src)

    # fetch(url, {method, ...})
    if callee.type == "identifier" and ctxt == "fetch":
        if arg_nodes:
            url = _resolve_string(arg_nodes[0], src, scopes)
            method, body_params = _fetch_options(arg_nodes[1] if len(arg_nodes) > 1 else None, src, scopes)
            add(method, url, "fetch", _merge_params(url, body_params), _conf(url), node)
        return

    # axios(url) / axios.get/post(url, ...)
    if _base_is(callee, src, "axios"):
        method = "GET"
        url_arg = arg_nodes[0] if arg_nodes else None
        if callee.type == "member_expression":
            prop = node_text(field(callee, "property"), src).lower()
            if prop in _METHODS:
                method = prop.upper()
            elif prop == "request":
                # axios.request({url, method})
                cfg = _config_obj(arg_nodes[0], src, scopes) if arg_nodes else {}
                url = cfg.get("url")
                method = (cfg.get("method") or "GET").upper()
                add(method, url, "axios", _merge_params(url, []), _conf(url), node)
                return
        url = _resolve_string(url_arg, src, scopes) if url_arg else None
        add(method, url, "axios", _merge_params(url, []), _conf(url), node)
        return

    # jQuery: $.ajax({url,type}) / $.get / $.post
    if _base_is(callee, src, "$") or _base_is(callee, src, "jQuery"):
        if callee.type == "member_expression":
            prop = node_text(field(callee, "property"), src).lower()
            if prop == "ajax":
                cfg = _config_obj(arg_nodes[0], src, scopes) if arg_nodes else {}
                url = cfg.get("url")
                method = (cfg.get("type") or cfg.get("method") or "GET").upper()
                add(method, url, "jquery", _merge_params(url, []), _conf(url), node)
                return
            if prop in ("get", "post"):
                url = _resolve_string(arg_nodes[0], src, scopes) if arg_nodes else None
                add(prop.upper(), url, "jquery", _merge_params(url, []), _conf(url), node)
                return

    # xhr.open(method, url)
    if callee.type == "member_expression":
        prop = node_text(field(callee, "property"), src)
        if prop == "open" and len(arg_nodes) >= 2:
            method = (_resolve_string(arg_nodes[0], src, scopes) or "GET").upper()
            url = _resolve_string(arg_nodes[1], src, scopes)
            if url:
                add(method, url, "xhr", _merge_params(url, []), _conf(url), node)
            return

    # tagged template gql/graphql handled at template level below
    if callee.type == "identifier" and ctxt in ("gql", "graphql"):
        return  # handled by _handle_tagged


def _handle_new(node, src, scopes, add):
    ctor = field(node, "constructor")
    args = field(node, "arguments")
    if ctor is None:
        return
    name = node_text(ctor, src)
    arg_nodes = list(args.named_children) if args else []
    if name == "WebSocket" and arg_nodes:
        url = _resolve_string(arg_nodes[0], src, scopes)
        add("GET", url, "websocket", [], _conf(url), node)
    elif name == "XMLHttpRequest":
        pass  # open() handled separately


def _base_is(callee, src, base_name) -> bool:
    if callee.type == "identifier":
        return node_text(callee, src) == base_name
    if callee.type == "member_expression":
        obj = field(callee, "object")
        return obj is not None and node_text(obj, src) == base_name
    if callee.type == "call_expression":
        inner = field(callee, "function")
        return inner is not None and node_text(inner, src) == base_name
    return False


def _fetch_options(opts_node, src, scopes):
    method = "GET"
    body_params: list[str] = []
    if opts_node is None or opts_node.type != "object":
        return method, body_params
    for pair in opts_node.named_children:
        if pair.type != "pair":
            continue
        key = node_text(field(pair, "key"), src).strip("'\"")
        val = field(pair, "value")
        if key == "method":
            m = _resolve_string(val, src, scopes)
            if m:
                method = m.upper()
        elif key == "body":
            body_params.extend(_body_params(val, src))
    return method, body_params


def _config_obj(node, src, scopes) -> dict:
    out: dict[str, str] = {}
    if node is None or node.type != "object":
        return out
    for pair in node.named_children:
        if pair.type != "pair":
            continue
        key = node_text(field(pair, "key"), src).strip("'\"")
        val = _resolve_string(field(pair, "value"), src, scopes)
        if val is not None:
            out[key] = val
    return out


def _body_params(node, src) -> list[str]:
    params: list[str] = []
    if node is None:
        return params
    if node.type == "object":
        for pair in node.named_children:
            if pair.type == "pair":
                key = node_text(field(pair, "key"), src).strip("'\"")
                if key:
                    params.append(key)
    return params


# ---------------------------------------------------------------------------
# String resolution via const-propagation (§8.1)
# ---------------------------------------------------------------------------

def _resolve_string(node, src, scopes, depth=0):
    if node is None or depth > 24:
        return None
    t = node.type
    if t == "string":
        return string_value(node, src)
    if t == "template_string":
        return _resolve_template(node, src, scopes, depth)
    if t == "identifier":
        binding = scopes.get_binding(node, node_text(node, src))
        if binding is not None:
            init = field(binding, "value")
            if init is not None and init is not node:
                return _resolve_string(init, src, scopes, depth + 1)
        return None
    if t == "binary_expression":
        op = field(node, "operator")
        if op is not None and node_text(op, src) == "+":
            left = _resolve_string(field(node, "left"), src, scopes, depth + 1)
            right = _resolve_string(field(node, "right"), src, scopes, depth + 1)
            if left is not None and right is not None:
                return left + right
        return None
    if t == "parenthesized_expression":
        inner = node.named_children[0] if node.named_children else None
        return _resolve_string(inner, src, scopes, depth + 1)
    return None


def _resolve_template(node, src, scopes, depth):
    out: list[str] = []
    for child in node.children:
        if child.type == "string_fragment":
            out.append(node_text(child, src))
        elif child.type == "template_substitution":
            inner = child.named_children[0] if child.named_children else None
            resolved = _resolve_string(inner, src, scopes, depth + 1)
            if resolved is not None:
                out.append(resolved)
            else:
                out.append("${" + node_text(inner, src) + "}")
        elif child.type == "escape_sequence":
            out.append(node_text(child, src))
    return "".join(out)


def _query_params(url: str) -> list[str]:
    params: list[str] = []
    if "?" in url:
        q = url.split("?", 1)[1]
        for pair in re.split(r"[&]", q):
            if not pair:
                continue
            k = pair.split("=", 1)[0]
            k = re.sub(r"\$\{.*\}", "", k).strip()
            if k and k not in params:
                params.append(k)
    return params


def _merge_params(url, body_params):
    params = _query_params(url) if url else []
    for p in body_params:
        if p not in params:
            params.append(p)
    return params


def _conf(url):
    if not url:
        return "low"
    if "${" in url:
        return "high" if _URLISH.match(url) else "low"
    if _URLISH.match(url):
        return "high"
    return "medium"


def _evidence(node, src, limit=120):
    txt = node_text(node, src).replace("\n", " ")
    return txt[:limit]


# ---------------------------------------------------------------------------
# GraphQL tagged templates (handled by a separate scan for reliability)
# ---------------------------------------------------------------------------

def _extract_graphql(code: str, module_id: str) -> list[dict]:
    u = unit(code)
    tree = u.tree
    src = u.src
    findings = []
    seen = set()
    for node in walk(tree.root_node):
        if node.type not in ("call_expression",):
            continue
        # tagged template appears as `call_expression`? In ts-js it's
        # 'template_string' preceded by identifier -> parent is
        # 'call_expression' with function=identifier, arguments=template.
    # tagged templates: look for identifier immediately followed by template_string
    for node in walk(tree.root_node):
        if node.type == "template_string":
            prev = node.prev_named_sibling
            tag = None
            parent = node.parent
            if parent is not None and parent.type == "call_expression":
                fn = field(parent, "function")
                if fn is not None:
                    tag = node_text(fn, src)
            # ts-js: tagged_template as `identifier` `template_string` under
            # 'call_expression' -> template as arguments? Use text heuristic:
            text = node_text(node, src)
            op = _graphql_op(text)
            if op:
                m = re.match(r"\s*(query|mutation|subscription)\s+(\w+)?", op)
                # only if tag looks graphql-ish or op keyword present
                content = _graphql_first(text)
                if content:
                    key = (content[0], content[1])
                    if key in seen:
                        continue
                    seen.add(key)
                    findings.append({
                        "method": "POST", "url": f"{content[0]} {content[1]}",
                        "kind": "graphql", "params": [], "confidence": "high",
                        "module": module_id, "line": line_of(node),
                        "evidence": text[:120].replace("\n", " "),
                    })
    return findings


def _graphql_op(text):
    if re.search(r"\b(query|mutation|subscription)\b", text):
        return text
    return None


def _graphql_first(text):
    m = re.search(r"\b(query|mutation|subscription)\s+(\w+)", text)
    if m:
        return (m.group(1), m.group(2))
    return None


def extract_endpoints(project: ReconstructedProject) -> list[dict]:
    findings: list[dict] = []
    seen: set[tuple] = set()
    for m in project.modules:
        for f in extract_from_code(m.code, m.id) + _extract_graphql(m.code, m.id):
            if not is_valid_endpoint(f):  # drop malformed bare-string junk
                continue
            key = (f["method"], f["url"], f["kind"])
            if key in seen:
                continue
            seen.add(key)
            f["third_party"] = is_third_party(f)  # tag, never drop
            findings.append(f)
    order = {"high": 0, "medium": 1, "low": 2}
    findings.sort(key=lambda f: (order.get(f["confidence"], 3), f["module"], f["line"]))
    return findings
