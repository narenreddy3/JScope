"""Routes analyzer (§8.4).

Find SPA route configs and reconstruct full nested paths by climbing parent
children/routes arrays to prepend ancestor paths.
"""
from __future__ import annotations

import re

from jscope.core.model import ReconstructedProject
from jscope.core.parse import field, line_of, node_text, parse, string_value, unit, walk

_DYNAMIC = re.compile(r":\w+|\[[^\]]+\]|\*")


def extract_from_code(code: str, module_id: str) -> list[dict]:
    u = unit(code)
    tree = u.tree
    src = u.src
    findings: list[dict] = []
    seen: set[str] = set()

    for node in walk(tree.root_node):
        if node.type != "object":
            continue
        path_val, path_node = _string_prop(node, src, "path")
        if path_val is None:
            continue
        full = _full_path(node, src)
        framework = _framework_of(node, src)
        flags, detail = _flags(node, src)
        confidence = "high" if _has_route_siblings(node, src) else "medium"
        key = f"{full}|{framework}"
        if key in seen:
            continue
        seen.add(key)
        findings.append({
            "path": full, "framework": framework, "flags": flags,
            "detail": detail, "confidence": confidence,
            "module": module_id, "line": line_of(node),
        })

    # Next.js: __BUILD_MANIFEST / sortedPages string arrays
    findings.extend(_next_routes(tree.root_node, src, module_id, seen))
    return findings


def _string_prop(obj, src, key_name):
    for pair in obj.named_children:
        if pair.type != "pair":
            continue
        key = field(pair, "key")
        if key is None:
            continue
        if node_text(key, src).strip("'\"") == key_name:
            val = field(pair, "value")
            if val is not None:
                sv = string_value(val, src)
                return sv, val
    return None, None


def _full_path(node, src):
    """Climb parent children/routes arrays to prepend ancestor paths."""
    segments: list[str] = []
    cur = node
    guard = 0
    while cur is not None and guard < 40:
        guard += 1
        pval, _ = _string_prop(cur, src, "path") if cur.type == "object" else (None, None)
        if pval is not None:
            segments.append(pval)
        parent_obj = _enclosing_route_parent(cur)
        cur = parent_obj
    segments.reverse()
    joined = "/".join(s.strip("/") for s in segments if s not in ("",))
    result = "/" + joined if not joined.startswith("/") else joined
    result = re.sub(r"/{2,}", "/", result)
    if result != "/" and result.endswith("/"):
        result = result[:-1]
    return result or "/"


def _enclosing_route_parent(obj):
    """Find the ancestor route object whose children/routes array contains obj."""
    p = obj.parent
    guard = 0
    while p is not None and guard < 10:
        guard += 1
        if p.type == "pair":
            key = field(p, "key")
            if key is not None:
                kn = node_text(key, key.tree.text if hasattr(key, "tree") else b"")
        if p.type == "object":
            # is this object a route object (has a path)? if so it's our parent
            for pair in p.named_children:
                if pair.type == "pair":
                    k = field(pair, "key")
                    if k is not None and _key_text(k) in ("children", "routes"):
                        # ensure our obj is within this array
                        return p
            return None
        p = p.parent
    return None


def _key_text(node):
    txt = node.text.decode("utf-8", "replace") if node.text else ""
    return txt.strip("'\"")


def _framework_of(node, src):
    keys = _keys(node, src)
    if "loadChildren" in keys or "canActivate" in keys:
        return "angular"
    if "element" in keys or "Component" in keys or "lazy" in keys:
        return "react"
    if "component" in keys and "children" in keys:
        return "vue"
    if "component" in keys:
        return "react"
    return "spa"


def _keys(node, src):
    out = set()
    for pair in node.named_children:
        if pair.type == "pair":
            key = field(pair, "key")
            if key is not None:
                out.add(node_text(key, src).strip("'\""))
    return out


def _flags(node, src):
    keys = _keys(node, src)
    flags = []
    detail = ""
    if keys & {"loadChildren", "lazy"}:
        flags.append("lazy")
    # dynamic import in element/component
    body = node_text(node, src)
    if re.search(r"import\s*\(", body) and "lazy" not in flags:
        flags.append("lazy")
    redirect, rnode = _string_prop(node, src, "redirectTo")
    if redirect is not None:
        flags.append("redirect")
        detail = f"-> /{redirect.lstrip('/')}"
    path_val, _ = _string_prop(node, src, "path")
    if path_val and _DYNAMIC.search(path_val):
        flags.append("dynamic")
    return flags, detail


def _has_route_siblings(node, src):
    keys = _keys(node, src)
    return bool(keys & {"element", "component", "children", "loadChildren",
                        "redirectTo", "lazy", "Component"})


def _next_routes(root, src, module_id, seen):
    findings = []
    for node in walk(root):
        if node.type != "array":
            continue
        # array of path-like strings assigned to sortedPages/pages
        parent = node.parent
        ctx = ""
        if parent is not None and parent.type == "pair":
            key = field(parent, "key")
            ctx = node_text(key, src) if key else ""
        if "sortedPages" not in ctx and "pages" not in ctx.lower():
            continue
        for el in node.named_children:
            v = string_value(el, src)
            if v and v.startswith("/"):
                if v in seen:
                    continue
                seen.add(v)
                flags = ["dynamic"] if _DYNAMIC.search(v) else []
                findings.append({
                    "path": v, "framework": "next", "flags": flags,
                    "detail": "", "confidence": "high",
                    "module": module_id, "line": line_of(el),
                })
    return findings


def extract_routes(project: ReconstructedProject) -> list[dict]:
    findings = []
    seen_global = set()
    for m in project.modules:
        for f in extract_from_code(m.code, m.id):
            key = (f["path"], f["framework"])
            if key in seen_global:
                continue
            seen_global.add(key)
            findings.append(f)
    findings.sort(key=lambda f: (f["module"], f["path"]))
    return findings
