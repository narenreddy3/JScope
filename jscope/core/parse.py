"""Parsing layer (§4): tree-sitter wrapper + AST helper layer.

tree-sitter returns a concrete syntax tree (CST). Node types are snake_case
strings and differ from Babel. This module gives the rest of the code a thin,
clean helper API so analyzers don't touch raw tree-sitter internals.
"""
from __future__ import annotations

from functools import lru_cache
from typing import Iterator, Optional

import tree_sitter_javascript as tsjs
from tree_sitter import Language, Node, Parser, Tree


@lru_cache(maxsize=1)
def _language() -> Language:
    return Language(tsjs.language())


@lru_cache(maxsize=1)
def _parser() -> Parser:
    return Parser(_language())


class Unit:
    """A parsed module: source bytes + tree + (lazily built) scope tree.

    Cached and shared across every analyzer and every taint pass so a module is
    parsed and scoped exactly once, not ~13 times per report.
    """
    __slots__ = ("code", "src", "tree", "_scopes", "_nodes", "ext")

    def __init__(self, code: str):
        self.code = code
        self.src = code.encode("utf-8")
        self.tree = _parser().parse(self.src)
        self._scopes = None
        self._nodes = None
        self.ext = {}  # analyzer-derived caches tied to this unit's lifetime

    @property
    def root(self) -> Node:
        return self.tree.root_node

    @property
    def scopes(self):
        if self._scopes is None:
            from jscope.core.scope import ScopeTree
            self._scopes = ScopeTree(self.tree.root_node, self.src)
        return self._scopes

    @property
    def nodes(self) -> list:
        """Pre-order list of every node, computed once. Analyzers iterate this
        instead of re-walking the tree (walk() was the #1 hot spot)."""
        if self._nodes is None:
            self._nodes = list(walk(self.tree.root_node))
        return self._nodes


@lru_cache(maxsize=1024)
def unit(code: str) -> Unit:
    """Return a cached Unit for this exact source (parse + scope reuse)."""
    return Unit(code)


def parse(code: str) -> Tree:
    """Parse JS/JSX source into a tree-sitter Tree (error-tolerant, cached)."""
    return unit(code).tree


def parse_bytes(code: bytes) -> Tree:
    return _parser().parse(code)


# ---------------------------------------------------------------------------
# Node helpers
# ---------------------------------------------------------------------------

def node_text(node: Optional[Node], src: bytes | str) -> str:
    """Exact source slice for a node."""
    if node is None:
        return ""
    if isinstance(src, str):
        src = src.encode("utf-8")
    return src[node.start_byte:node.end_byte].decode("utf-8", "replace")


def field(node: Optional[Node], name: str) -> Optional[Node]:
    """node.child_by_field_name(name) with None-safety."""
    if node is None:
        return None
    return node.child_by_field_name(name)


def children_by_type(node: Optional[Node], type_: str) -> list[Node]:
    if node is None:
        return []
    return [c for c in node.named_children if c.type == type_]


def named_children(node: Optional[Node]) -> list[Node]:
    if node is None:
        return []
    return list(node.named_children)


def first_child_of_type(node: Optional[Node], type_: str) -> Optional[Node]:
    if node is None:
        return None
    for c in node.named_children:
        if c.type == type_:
            return c
    return None


def walk(node: Node) -> Iterator[Node]:
    """Pre-order iterator over all named + unnamed descendants (incl. node)."""
    cursor = node.walk()
    reached_root = False
    while not reached_root:
        yield cursor.node
        if cursor.goto_first_child():
            continue
        if cursor.goto_next_sibling():
            continue
        retracing = True
        while retracing:
            if not cursor.goto_parent():
                retracing = False
                reached_root = True
            elif cursor.goto_next_sibling():
                retracing = False


def walk_named(node: Node) -> Iterator[Node]:
    """Pre-order over named nodes only."""
    for n in walk(node):
        if n.is_named:
            yield n


def line_of(node: Optional[Node]) -> int:
    if node is None:
        return 0
    return node.start_point[0] + 1


def col_of(node: Optional[Node]) -> int:
    if node is None:
        return 0
    return node.start_point[1] + 1


def node_id(node: Node) -> tuple[int, int]:
    """Stable identity within one parse (§4.2)."""
    return (node.start_byte, node.end_byte)


# ---------------------------------------------------------------------------
# Literal helpers
# ---------------------------------------------------------------------------

def string_value(node: Optional[Node], src: bytes | str) -> Optional[str]:
    """Return the decoded value of a `string` / `template_string` literal, or
    None if node isn't a plain (fully static) string.

    Handles escapes minimally (\\n, \\t, \\", \\', \\\\, \\/, \\uXXXX, \\xXX).
    """
    if node is None:
        return None
    if node.type == "string":
        raw = node_text(node, src)
        if len(raw) >= 2 and raw[0] in "'\"`":
            raw = raw[1:-1]
        return _unescape(raw)
    if node.type == "template_string":
        # Only static if it has no substitutions.
        for c in node.named_children:
            if c.type == "template_substitution":
                return None
        raw = node_text(node, src)
        if raw.startswith("`") and raw.endswith("`"):
            raw = raw[1:-1]
        return _unescape(raw)
    return None


def _unescape(s: str) -> str:
    out: list[str] = []
    i = 0
    n = len(s)
    simple = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f",
              '"': '"', "'": "'", "`": "`", "\\": "\\", "/": "/", "0": "\0"}
    while i < n:
        ch = s[i]
        if ch == "\\" and i + 1 < n:
            nxt = s[i + 1]
            if nxt == "u":
                if i + 2 < n and s[i + 2] == "{":
                    end = s.find("}", i + 3)
                    if end != -1:
                        try:
                            out.append(chr(int(s[i + 3:end], 16)))
                            i = end + 1
                            continue
                        except ValueError:
                            pass
                elif i + 6 <= n:
                    try:
                        out.append(chr(int(s[i + 2:i + 6], 16)))
                        i += 6
                        continue
                    except ValueError:
                        pass
            elif nxt == "x" and i + 4 <= n:
                try:
                    out.append(chr(int(s[i + 2:i + 4], 16)))
                    i += 4
                    continue
                except ValueError:
                    pass
            if nxt in simple:
                out.append(simple[nxt])
                i += 2
                continue
            out.append(nxt)
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def number_value(node: Optional[Node], src: bytes | str) -> Optional[float]:
    if node is None or node.type != "number":
        return None
    txt = node_text(node, src)
    try:
        if txt.lower().startswith(("0x", "0o", "0b")):
            return float(int(txt, 0))
        return float(txt)
    except ValueError:
        return None


def comment_nodes(root: Node) -> list[Node]:
    """All comment nodes in the tree (§4.2)."""
    return [n for n in walk(root) if n.type == "comment"]
