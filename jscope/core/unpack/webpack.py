"""webpack unpacker (§7.3).

Extract {id: fn} / [fn] module registries. Handles chunk-push, legacy jsonp,
named __webpack_modules__, bootstrap IIFE, and (guarded) minified registry.
"""
from __future__ import annotations

from typing import Optional

from tree_sitter import Node

from jscope.core.model import JScopeModule, sanitize_path
from jscope.core.parse import (
    field, node_text, number_value, parse, string_value, walk,
)

_REGISTRY_DOMINATE_FRAC = 0.20
_REGISTRY_MIN_BYTES = 2000


def unpack(code: str) -> Optional[list[JScopeModule]]:
    tree = parse(code)
    src = code.encode("utf-8")
    root = tree.root_node
    total = len(src)

    registries: list[tuple[Node, str]] = []  # (registry_node, param3 name or "")

    # 1) chunk-push & legacy jsonp
    for node in walk(root):
        if node.type != "call_expression":
            continue
        reg = _from_chunk_push(node, src) or _from_legacy_jsonp(node, src)
        if reg is not None:
            registries.append((reg, ""))

    # 2) named registry: var __webpack_modules__ = {...}  /  x.__webpack_modules__ = {...}
    for node in walk(root):
        if node.type == "variable_declarator":
            name = field(node, "name")
            value = field(node, "value")
            if (name is not None and value is not None
                    and node_text(name, src) == "__webpack_modules__"
                    and value.type in ("object", "array")):
                registries.append((value, ""))
        elif node.type == "assignment_expression":
            left = field(node, "left")
            right = field(node, "right")
            if (left is not None and right is not None
                    and "__webpack_modules__" in node_text(left, src)
                    and right.type in ("object", "array")):
                registries.append((right, ""))

    modules: list[JScopeModule] = []
    seen: set[str] = set()

    for reg, _ in registries:
        for m in _modules_from_registry(reg, src):
            if m.id not in seen:
                seen.add(m.id)
                modules.append(m)

    if modules:
        return modules

    # 3) bootstrap IIFE fallback
    reg = _bootstrap_registry(root, src)
    if reg is not None:
        for m in _modules_from_registry(reg, src):
            if m.id not in seen:
                seen.add(m.id)
                modules.append(m)
        if modules:
            return modules

    # 4) minified registry fallback (GUARDED — must dominate the file)
    reg = _largest_function_object(root, src)
    if reg is not None:
        span = reg.end_byte - reg.start_byte
        if span >= _REGISTRY_DOMINATE_FRAC * total or span >= _REGISTRY_MIN_BYTES:
            for m in _modules_from_registry(reg, src):
                if m.id not in seen:
                    seen.add(m.id)
                    modules.append(m)
            if len(modules) >= 2:
                return modules

    return None


def _from_chunk_push(call: Node, src: bytes) -> Optional[Node]:
    """(self.webpackChunkX = ...).push([[ids], {id:fn}, runtime?])"""
    fn = field(call, "function")
    if fn is None or fn.type != "member_expression":
        return None
    prop = field(fn, "property")
    if prop is None or node_text(prop, src) != "push":
        return None
    obj = field(fn, "object")
    if obj is None or "webpackChunk" not in node_text(obj, src):
        return None
    args = field(call, "arguments")
    if args is None or not args.named_children:
        return None
    first = args.named_children[0]
    if first.type != "array":
        return None
    # elements: [ids], {id:fn}, runtime?
    for el in first.named_children:
        if el.type == "object":
            return el
    return None


def _from_legacy_jsonp(call: Node, src: bytes) -> Optional[Node]:
    """webpackJsonp([ids], {id:fn}, ...)"""
    fn = field(call, "function")
    if fn is None:
        return None
    name = node_text(fn, src)
    if "webpackJsonp" not in name:
        return None
    args = field(call, "arguments")
    if args is None:
        return None
    for a in args.named_children:
        if a.type in ("object", "array"):
            return a
    return None


def _bootstrap_registry(root: Node, src: bytes) -> Optional[Node]:
    """First (function(modules){...})(ARG) — collect from ARG."""
    for node in walk(root):
        if node.type != "call_expression":
            continue
        fn = field(node, "function")
        if fn is None:
            continue
        inner = fn
        if inner.type == "parenthesized_expression" and inner.named_children:
            inner = inner.named_children[0]
        if inner.type not in ("function_expression", "arrow_function"):
            continue
        args = field(node, "arguments")
        if args is None:
            continue
        for a in args.named_children:
            if a.type in ("object", "array"):
                if _function_valued_count(a, src) >= 2:
                    return a
    return None


def _largest_function_object(root: Node, src: bytes) -> Optional[Node]:
    best = None
    best_score = 0
    for node in walk(root):
        if node.type != "object":
            continue
        score = _function_valued_count(node, src, require_all=True)
        if score >= 2 and score > best_score:
            best = node
            best_score = score
    return best


def _function_valued_count(node: Node, src: bytes, require_all: bool = False) -> int:
    if node.type == "array":
        count = 0
        for el in node.named_children:
            if el.type in ("function_expression", "arrow_function",
                           "generator_function"):
                count += 1
            elif require_all and el.type not in ("function_expression",
                                                 "arrow_function"):
                return 0
        return count
    if node.type != "object":
        return 0
    count = 0
    total = 0
    for pair in node.named_children:
        if pair.type != "pair":
            if require_all:
                return 0
            continue
        total += 1
        val = field(pair, "value")
        if val is not None and val.type in ("function_expression",
                                            "arrow_function", "generator_function"):
            count += 1
        elif require_all:
            return 0
    return count


def _modules_from_registry(reg: Node, src: bytes) -> list[JScopeModule]:
    modules: list[JScopeModule] = []
    if reg.type == "object":
        for pair in reg.named_children:
            if pair.type != "pair":
                continue
            key = field(pair, "key")
            val = field(pair, "value")
            if key is None or val is None:
                continue
            mid = _key_name(key, src)
            if mid is None or val.type not in ("function_expression",
                                               "arrow_function",
                                               "generator_function"):
                continue
            modules.append(_make_module(mid, val, src))
    elif reg.type == "array":
        for i, val in enumerate(reg.named_children):
            if val.type not in ("function_expression", "arrow_function",
                                "generator_function"):
                continue
            modules.append(_make_module(str(i), val, src))
    return modules


def _key_name(key: Node, src: bytes) -> Optional[str]:
    if key.type in ("string",):
        return string_value(key, src)
    if key.type == "number":
        n = number_value(key, src)
        return str(int(n)) if n is not None else None
    if key.type in ("property_identifier", "identifier"):
        return node_text(key, src)
    return None


def _make_module(mid: str, fn: Node, src: bytes) -> JScopeModule:
    body = field(fn, "body")
    code_node = body if body is not None else fn
    code = node_text(code_node, src)
    if code.startswith("{") and code.endswith("}"):
        code = code[1:-1].strip()

    # require local = 3rd param name
    require_local = None
    params = field(fn, "parameters")
    if params is not None:
        pnames = [node_text(p, src) for p in params.named_children]
        if len(pnames) >= 3:
            require_local = pnames[2]

    requires = _collect_requires(fn, src, require_local)
    return JScopeModule(
        id=mid, name=mid, path=sanitize_path(f"{mid}.js"),
        code=code, size=len(code), requires=requires, bundler="webpack",
    )


def _collect_requires(fn: Node, src: bytes, require_local: Optional[str]) -> list[str]:
    requires: list[str] = []
    if not require_local:
        return requires
    for node in walk(fn):
        if node.type != "call_expression":
            continue
        callee = field(node, "function")
        args = field(node, "arguments")
        if callee is None or args is None:
            continue
        ctxt = node_text(callee, src)
        # req(id)
        if ctxt == require_local:
            dep = _first_id_arg(args, src)
            if dep is not None:
                requires.append(dep)
        # req.bind(req, id) / req.t(id)
        elif callee.type == "member_expression":
            obj = field(callee, "object")
            prop = field(callee, "property")
            if obj is not None and node_text(obj, src) == require_local and prop is not None:
                pn = node_text(prop, src)
                if pn == "bind":
                    ids = [c for c in args.named_children]
                    if len(ids) >= 2:
                        dep = _lit_arg(ids[1], src)
                        if dep is not None:
                            requires.append(dep)
                elif pn == "t":
                    dep = _first_id_arg(args, src)
                    if dep is not None:
                        requires.append(dep)
    # dedupe, preserve order
    seen = set()
    out = []
    for r in requires:
        if r not in seen:
            seen.add(r)
            out.append(r)
    return out


def _first_id_arg(args: Node, src: bytes) -> Optional[str]:
    for a in args.named_children:
        v = _lit_arg(a, src)
        if v is not None:
            return v
    return None


def _lit_arg(node: Node, src: bytes) -> Optional[str]:
    if node.type == "string":
        return string_value(node, src)
    if node.type == "number":
        n = number_value(node, src)
        return str(int(n)) if n is not None else None
    return None
