"""Shared banner/region segmentation (used by esbuild §7.4 and rollup §7.5).

esbuild emits `// <path>` line comments before each module. We assign each
top-level statement to the nearest preceding banner and merge regions that
share the same path.
"""
from __future__ import annotations

import re

from tree_sitter import Node

from jscope.core.parse import node_text

# path-like: ends in .js/.jsx/.ts/.tsx/.cjs/.mjs, no whitespace, not a URL
_PATH_LIKE = re.compile(r"^[^\s]+\.(?:c|m)?[jt]sx?$")


def is_path_like(text: str) -> bool:
    t = text.strip()
    if not t or " " in t or "\t" in t:
        return False
    if "://" in t or t.startswith("http"):
        return False
    return bool(_PATH_LIKE.match(t))


def banner_regions(root: Node, src: bytes) -> list[tuple[str, int, int]]:
    """Return list of (path, start_byte, end_byte) merged by path.

    A banner is a line comment `// path`. Its region runs from the banner to the
    next banner (or EOF). Regions with the same path are merged.
    """
    program = root
    banners: list[tuple[str, int, int]] = []  # (path, comment_start, region_start)

    top = list(program.children)
    # Collect banner comments at top level
    entries: list[tuple[str, Node]] = []  # (path, node)
    for node in top:
        if node.type == "comment":
            txt = node_text(node, src)
            if txt.startswith("//"):
                body = txt[2:].strip()
                if is_path_like(body):
                    entries.append((body, node))

    if len(entries) < 1:
        return []

    # Build regions: each banner owns statements until the next banner.
    regions: list[tuple[str, int, int]] = []
    for i, (path, cnode) in enumerate(entries):
        start = cnode.end_byte
        if i + 1 < len(entries):
            end = entries[i + 1][1].start_byte
        else:
            end = program.end_byte
        regions.append((path, start, end))

    # Merge same-path regions (concatenate their code slices).
    merged: dict[str, list[tuple[int, int]]] = {}
    order: list[str] = []
    for path, s, e in regions:
        if path not in merged:
            merged[path] = []
            order.append(path)
        merged[path].append((s, e))

    out: list[tuple[str, list[tuple[int, int]]]] = [(p, merged[p]) for p in order]
    # Flatten to (path, spans) — caller slices.
    result: list[tuple[str, int, int]] = []
    for path, spans in out:
        for s, e in spans:
            result.append((path, s, e))
    return result


def merge_region_code(regions: list[tuple[str, int, int]], src: bytes) -> dict[str, str]:
    """Given (path,start,end) regions, return {path: concatenated_code}."""
    acc: dict[str, list[str]] = {}
    order: list[str] = []
    for path, s, e in regions:
        if path not in acc:
            acc[path] = []
            order.append(path)
        acc[path].append(src[s:e].decode("utf-8", "replace").strip())
    return {p: "\n".join(acc[p]).strip() for p in order}
