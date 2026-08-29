"""rollup unpacker (§7.5) — also Vite production.

Rollup's default output is scope-hoisted with no module boundaries → return None
(single-module fallback) rather than invent splits. Only two real signals:
commonjs wrappers and banner regions. Need >=2 modules, else None.
"""
from __future__ import annotations

import re
from typing import Optional

from tree_sitter import Node

from jscope.core.model import JScopeModule, sanitize_path
from jscope.core.parse import field, node_text, parse, walk
from jscope.core.unpack.segment import banner_regions, merge_region_code

_REQUIRE_NAME = re.compile(r"^require[A-Z_$]")


def unpack(code: str) -> Optional[list[JScopeModule]]:
    tree = parse(code)
    src = code.encode("utf-8")
    root = tree.root_node

    # 1) @rollup/plugin-commonjs wrappers
    mods = _from_cjs_wrappers(root, src)
    if mods and len(mods) >= 2:
        return mods

    # 2) banner regions (shared with esbuild)
    regions = banner_regions(root, src)
    if regions:
        code_by_path = merge_region_code(regions, src)
        modules = [
            JScopeModule(id=p, name=p, path=sanitize_path(p), code=c,
                         size=len(c), bundler="rollup")
            for p, c in code_by_path.items() if c
        ]
        if len(modules) >= 2:
            return modules

    return None


def _from_cjs_wrappers(root: Node, src: bytes) -> Optional[list[JScopeModule]]:
    modules: list[JScopeModule] = []
    seen: set[str] = set()
    for node in walk(root):
        if node.type != "function_declaration":
            continue
        name = field(node, "name")
        body = field(node, "body")
        if name is None or body is None:
            continue
        fname = node_text(name, src)
        if not _REQUIRE_NAME.match(fname):
            continue
        # first statement must be `if (hasRequired...) return ...`
        if not _first_is_hasrequired_guard(body, src):
            continue
        mid = _module_id_from_name(fname)
        if mid in seen:
            continue
        seen.add(mid)
        mcode = _strip_guard_boilerplate(body, src)
        modules.append(JScopeModule(
            id=mid, name=mid, path=sanitize_path(f"{mid}.js"),
            code=mcode, size=len(mcode), bundler="rollup",
        ))
    return modules if modules else None


def _first_is_hasrequired_guard(body: Node, src: bytes) -> bool:
    for stmt in body.named_children:
        if stmt.type == "comment":
            continue
        if stmt.type == "if_statement":
            cond = field(stmt, "condition")
            if cond is not None and "hasRequired" in node_text(cond, src):
                return True
        return False
    return False


def _module_id_from_name(fname: str) -> str:
    base = fname[len("require"):]
    if not base:
        return fname
    return base[0].lower() + base[1:]


def _strip_guard_boilerplate(body: Node, src: bytes) -> str:
    """Drop the leading `if(hasRequired)return`, `hasRequired=1`, trailing return."""
    kept: list[str] = []
    stmts = [s for s in body.named_children if s.type != "comment"]
    for i, stmt in enumerate(stmts):
        txt = node_text(stmt, src)
        if stmt.type == "if_statement" and "hasRequired" in txt:
            continue
        if stmt.type == "expression_statement" and re.match(
                r"hasRequired\w*\s*=\s*1", txt):
            continue
        # trailing `return <v>;`
        if i == len(stmts) - 1 and stmt.type == "return_statement":
            continue
        kept.append(txt)
    return "\n".join(kept).strip()
