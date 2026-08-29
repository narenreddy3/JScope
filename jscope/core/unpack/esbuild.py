"""esbuild unpacker (§7.4).

Two signals, prefer banner segmentation (non-minified); fall back to structural
wrappers (survive minification). Need >=2 modules, else return None.
"""
from __future__ import annotations

import re
from typing import Optional

from tree_sitter import Node

from jscope.core.model import JScopeModule, sanitize_path
from jscope.core.parse import field, node_text, parse, string_value, walk
from jscope.core.unpack.segment import banner_regions, is_path_like, merge_region_code

_PATH_KEY = re.compile(r"^[^\s]+\.(?:c|m)?[jt]sx?$")


def unpack(code: str) -> Optional[list[JScopeModule]]:
    tree = parse(code)
    src = code.encode("utf-8")
    root = tree.root_node

    # 1) banner segmentation
    mods = _from_banners(root, src)
    if mods and len(mods) >= 2:
        return mods

    # 2) structural wrappers
    mods = _from_wrappers(root, src, code)
    if mods and len(mods) >= 2:
        return mods

    return None


def _from_banners(root: Node, src: bytes) -> Optional[list[JScopeModule]]:
    regions = banner_regions(root, src)
    if not regions:
        return None
    code_by_path = merge_region_code(regions, src)
    paths = [p for p in code_by_path if code_by_path[p]]
    if len(paths) < 2:
        return None

    # helper-local -> path map for requires (init_x / require_x)
    modules = []
    for path, mcode in code_by_path.items():
        if not mcode:
            continue
        requires = _collect_esbuild_requires(mcode)
        modules.append(JScopeModule(
            id=path, name=path, path=sanitize_path(path),
            code=mcode, size=len(mcode), requires=requires, bundler="esbuild",
        ))
    return modules if len(modules) >= 2 else None


def _from_wrappers(root: Node, src: bytes, code: str) -> Optional[list[JScopeModule]]:
    """X({ "src/foo.js"(exports, module){...} }) — object with single string-keyed
    method/function whose key is path-like. Also build helperLocal->path map."""
    helper_map: dict[str, str] = {}
    modules: list[JScopeModule] = []
    seen: set[str] = set()

    for node in walk(root):
        if node.type != "call_expression":
            continue
        args = field(node, "arguments")
        if args is None or not args.named_children:
            continue
        first = args.named_children[0]
        if first.type != "object":
            continue
        entry = _single_path_entry(first, src)
        if entry is None:
            continue
        path, body = entry
        # record helper local: var <local> = X({ "path"(){} })
        local = _declared_local(node, src)
        if local:
            helper_map[local] = path
        if path not in seen:
            seen.add(path)
            modules.append(JScopeModule(
                id=path, name=path, path=sanitize_path(path),
                code=body, size=len(body), requires=[], bundler="esbuild",
            ))

    if len(modules) < 2:
        return None

    # second pass: requires from helper locals + surviving import/require
    for m in modules:
        m.requires = _collect_wrapper_requires(m.code, helper_map)
    return modules


def _single_path_entry(obj: Node, src: bytes):
    """Object with a single string-keyed method whose key is path-like."""
    entries = []
    for child in obj.named_children:
        if child.type == "method_definition":
            key = field(child, "name")
            body = field(child, "body")
            if key is not None and key.type == "string" and body is not None:
                kval = string_value(key, src)
                if kval and _PATH_KEY.match(kval):
                    entries.append((kval, _strip_braces(node_text(body, src))))
        elif child.type == "pair":
            key = field(child, "key")
            val = field(child, "value")
            if (key is not None and key.type == "string" and val is not None
                    and val.type in ("function_expression", "arrow_function")):
                kval = string_value(key, src)
                if kval and _PATH_KEY.match(kval):
                    body = field(val, "body")
                    entries.append((kval, _strip_braces(node_text(body or val, src))))
    if len(entries) == 1:
        return entries[0]
    return None


def _strip_braces(code: str) -> str:
    code = code.strip()
    if code.startswith("{") and code.endswith("}"):
        return code[1:-1].strip()
    return code


def _declared_local(call: Node, src: bytes) -> Optional[str]:
    p = call.parent
    while p is not None and p.type not in ("variable_declarator",
                                           "assignment_expression",
                                           "program", "statement_block"):
        p = p.parent
    if p is None:
        return None
    if p.type == "variable_declarator":
        name = field(p, "name")
        return node_text(name, src) if name is not None else None
    if p.type == "assignment_expression":
        left = field(p, "left")
        return node_text(left, src) if left is not None else None
    return None


_REQUIRE_CALL = re.compile(r"\b(require|import)\s*\(\s*['\"]([^'\"]+)['\"]")
_INIT_CALL = re.compile(r"\b(?:require|init)_([A-Za-z0-9_$]+)\s*\(")


def _collect_esbuild_requires(code: str) -> list[str]:
    reqs = []
    for m in _REQUIRE_CALL.finditer(code):
        reqs.append(m.group(2))
    for m in _INIT_CALL.finditer(code):
        reqs.append(m.group(1))
    return _dedupe(reqs)


def _collect_wrapper_requires(code: str, helper_map: dict[str, str]) -> list[str]:
    reqs = []
    for local, path in helper_map.items():
        if re.search(r"\b" + re.escape(local) + r"\s*\(", code):
            reqs.append(path)
    for m in _REQUIRE_CALL.finditer(code):
        reqs.append(m.group(2))
    return _dedupe(reqs)


def _dedupe(items):
    seen = set()
    out = []
    for i in items:
        if i not in seen:
            seen.add(i)
            out.append(i)
    return out
