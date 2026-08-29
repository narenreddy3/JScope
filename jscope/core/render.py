"""Rendering & beautify (§6).

No code generator needed: tree-sitter preserves byte offsets, so "render node N"
is just its source slice. Deobfuscation rewrites via text-edit + reparse.
"""
from __future__ import annotations

from tree_sitter import Node

from jscope.core.parse import node_text

try:  # optional, cosmetic
    import jsbeautifier  # type: ignore
    _HAVE_BEAUTIFY = True
except Exception:  # pragma: no cover
    _HAVE_BEAUTIFY = False


def render(node: Node, src: bytes) -> str:
    return node_text(node, src)


def render_statements(nodes: list[Node], src: bytes) -> str:
    return "\n".join(node_text(n, src) for n in nodes)


def beautify(text: str) -> str:
    """Cosmetic only — must never change semantics."""
    if not _HAVE_BEAUTIFY:
        return text
    try:
        opts = jsbeautifier.default_options()
        opts.indent_size = 2
        opts.max_preserve_newlines = 2
        return jsbeautifier.beautify(text, opts)
    except Exception:  # pragma: no cover
        return text


def apply_edits(src: str, edits: list[tuple[int, int, str]]) -> str:
    """Apply (start_byte, end_byte, replacement) edits right-to-left.

    Edits are byte offsets into the UTF-8 encoding of `src`. Overlapping edits
    are resolved by keeping the earlier-starting one (later dropped).
    """
    if not edits:
        return src
    data = src.encode("utf-8")
    # sort by start; drop overlaps
    edits = sorted(edits, key=lambda e: (e[0], e[1]))
    cleaned: list[tuple[int, int, str]] = []
    last_end = -1
    for s, e, r in edits:
        if s < last_end:
            continue  # overlaps a previous edit — skip (inert)
        if s > e:
            continue
        cleaned.append((s, e, r))
        last_end = e
    for s, e, r in reversed(cleaned):
        data = data[:s] + r.encode("utf-8") + data[e:]
    return data.decode("utf-8", "replace")
