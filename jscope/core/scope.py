"""Scope & binding resolution (§5).

tree-sitter has no scopes. Endpoints (const-propagation) and taint (get_binding)
need to resolve an identifier reference to its declaration. This is a lightweight
lexical resolver — nearest-declaration, not full TDZ/shadowing semantics.
"""
from __future__ import annotations

from typing import Optional

from tree_sitter import Node

from jscope.core.parse import field, node_id, node_text, walk

# node types that open a new scope
_FUNCTIONISH = {
    "function_declaration", "function_expression", "generator_function",
    "generator_function_declaration", "arrow_function", "method_definition",
}
_SCOPE_OPENERS = _FUNCTIONISH | {
    "program", "statement_block", "class_body", "class_declaration", "class",
    "catch_clause",
}
_FUNCTION_OR_MODULE = _FUNCTIONISH | {"program"}


class Scope:
    __slots__ = ("parent", "kind", "bindings", "node")

    def __init__(self, parent: Optional["Scope"], kind: str, node: Node):
        self.parent = parent
        self.kind = kind
        self.bindings: dict[str, Node] = {}
        self.node = node

    def declare(self, name: str, decl: Node) -> None:
        if name and name not in self.bindings:
            self.bindings[name] = decl

    def nearest_function_or_module(self) -> "Scope":
        s: "Scope" = self
        while s.parent is not None and s.node.type not in _FUNCTION_OR_MODULE:
            s = s.parent
        return s

    def get_binding(self, name: str) -> Optional[Node]:
        s: Optional["Scope"] = self
        while s is not None:
            if name in s.bindings:
                return s.bindings[name]
            s = s.parent
        return None


class ScopeTree:
    """Holds the resolved scope for every scope-opening node, and a map from
    every node id to its nearest enclosing scope."""

    def __init__(self, root: Node, src: bytes):
        self.root = root
        self.src = src
        self.by_node: dict[tuple[int, int], Scope] = {}
        self.module_scope = Scope(None, "module", root)
        self._build()

    def _build(self) -> None:
        self._visit(self.root, self.module_scope)

    def _kind_for(self, node: Node) -> str:
        if node.type == "program":
            return "module"
        if node.type in _FUNCTIONISH:
            return "function"
        if node.type in ("class_body", "class_declaration", "class"):
            return "class"
        return "block"

    def _visit(self, node: Node, scope: Scope) -> None:
        self.by_node[node_id(node)] = scope
        # Determine child scope for descendants of this node.
        child_scope = scope
        if node is not self.root and node.type in _SCOPE_OPENERS:
            child_scope = Scope(scope, self._kind_for(node), node)

        # Declare bindings introduced *by* this node. Names visible in the
        # enclosing scope (var/let/function/class/import) go into `scope`;
        # names scoped to this node's body (params, catch param) go into
        # `child_scope`.
        self._declare_for(node, scope, child_scope)

        for c in node.children:
            self._visit(c, child_scope)

    def _declare_for(self, node: Node, scope: Scope, child_scope: Scope) -> None:
        t = node.type
        if t == "variable_declaration":  # var → hoist
            target = scope.nearest_function_or_module()
            self._declare_declarators(node, target)
        elif t == "lexical_declaration":  # let/const → current
            self._declare_declarators(node, scope)
        elif t == "function_declaration":
            name = field(node, "name")
            if name is not None:
                scope.nearest_function_or_module().declare(
                    node_text(name, self.src), node)
            # function name lives in the enclosing scope, but its params live
            # in the function's own (child) scope.
            self._declare_params(node, child_scope)
        elif t in ("class_declaration",):
            name = field(node, "name")
            if name is not None:
                scope.declare(node_text(name, self.src), node)
        elif t in _FUNCTIONISH:
            self._declare_params(node, child_scope)
        elif t == "catch_clause":
            param = field(node, "parameter")
            if param is not None:
                for ident in pattern_identifiers(param, self.src):
                    child_scope.declare(ident[0], ident[1])
        elif t == "import_statement":
            self._declare_imports(node, scope)

    def _declare_declarators(self, decl: Node, target: Scope) -> None:
        for d in decl.named_children:
            if d.type != "variable_declarator":
                continue
            name_node = field(d, "name")
            if name_node is None:
                continue
            for nm, node in pattern_identifiers(name_node, self.src):
                target.declare(nm, d)

    def _declare_params(self, fn: Node, scope: Scope) -> None:
        # arrow with single bare param: field 'parameter'; else 'parameters'
        single = field(fn, "parameter")
        if single is not None:
            for nm, node in pattern_identifiers(single, self.src):
                scope.declare(nm, node)
        params = field(fn, "parameters")
        if params is not None:
            for p in params.named_children:
                for nm, node in pattern_identifiers(p, self.src):
                    scope.declare(nm, node)

    def _declare_imports(self, node: Node, scope: Scope) -> None:
        for imp in walk(node):
            if imp.type == "import_specifier":
                alias = field(imp, "alias") or field(imp, "name")
                if alias is not None:
                    scope.declare(node_text(alias, self.src), imp)
            elif imp.type == "namespace_import":
                for c in imp.named_children:
                    if c.type == "identifier":
                        scope.declare(node_text(c, self.src), imp)
            elif imp.type == "import_clause":
                # default import: identifier child directly under clause
                for c in imp.named_children:
                    if c.type == "identifier":
                        scope.declare(node_text(c, self.src), imp)

    # -- public API --
    def resolve(self, node: Node) -> Scope:
        """Nearest enclosing scope for an arbitrary node."""
        nid = node_id(node)
        if nid in self.by_node:
            return self.by_node[nid]
        # walk up parents until we find a recorded scope
        p = node.parent
        while p is not None:
            pid = node_id(p)
            if pid in self.by_node:
                return self.by_node[pid]
            p = p.parent
        return self.module_scope

    def get_binding(self, node: Node, name: str) -> Optional[Node]:
        return self.resolve(node).get_binding(name)


def pattern_identifiers(node: Node, src: bytes) -> list[tuple[str, Node]]:
    """Every bound identifier in a binding pattern (destructuring-aware)."""
    out: list[tuple[str, Node]] = []
    _collect_pattern(node, src, out)
    return out


def _collect_pattern(node: Node, src: bytes, out: list[tuple[str, Node]]) -> None:
    t = node.type
    if t == "identifier":
        out.append((node_text(node, src), node))
    elif t in ("required_parameter", "optional_parameter"):
        inner = field(node, "pattern") or node.named_children[0] if node.named_children else None
        if inner is not None:
            _collect_pattern(inner, src, out)
    elif t == "object_pattern":
        for c in node.named_children:
            if c.type == "shorthand_property_identifier_pattern":
                out.append((node_text(c, src), c))
            elif c.type == "pair_pattern":
                val = field(c, "value")
                if val is not None:
                    _collect_pattern(val, src, out)
            elif c.type in ("rest_pattern", "object_assignment_pattern",
                            "assignment_pattern"):
                _collect_pattern(c, src, out)
    elif t == "array_pattern":
        for c in node.named_children:
            _collect_pattern(c, src, out)
    elif t == "rest_pattern":
        for c in node.named_children:
            _collect_pattern(c, src, out)
    elif t in ("assignment_pattern", "object_assignment_pattern"):
        left = field(node, "left") or (node.named_children[0] if node.named_children else None)
        if left is not None:
            _collect_pattern(left, src, out)
    elif t == "pair_pattern":
        val = field(node, "value")
        if val is not None:
            _collect_pattern(val, src, out)


def build_scopes(root: Node, src: bytes) -> ScopeTree:
    return ScopeTree(root, src)
