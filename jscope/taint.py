"""Taint analyzer (§8.3) — source -> sink data flow (the core).

Per module, then linked across modules. Implements a lexical taint tracker:
identify sources, propagate taint through assignments / calls / templates /
member paths with a bounded fixpoint, then scan sinks.

Correct-or-inert: sanitizers clean taint; unresolved dynamic segments become '*'.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field as dfield

from jscope.core.model import ReconstructedProject
from jscope.core.parse import (
    field, line_of, col_of, node_id, node_text, parse, unit, walk,
)
from jscope.core.scope import build_scopes

# ---------------------------------------------------------------------------
# Config: sources, sinks, sanitizers
# ---------------------------------------------------------------------------

_LOCATION_PROPS = {"href", "search", "hash", "pathname", "host", "hostname"}
_SANITIZERS = {"encodeURIComponent", "encodeURI", "escape", "btoa"}
# Well-known HTML/URL sanitizer libraries — a call to any of these clears taint.
# Called as a bare function: sanitizeHtml(x), xss(x), escapeHtml(x), purify(x).
_SANITIZER_IDENTS = {"sanitizeHtml", "escapeHtml", "xss", "purify", "clean",
                     "DOMPurify"}
# Called as a method: DOMPurify.sanitize(x), purifier.sanitize(x), _.escape(x),
# he.encode(x), validator.escape(x).
_SANITIZER_METHODS = {"sanitize", "escapeHtml", "purify"}
_PRESERVE = {"decodeURIComponent", "decodeURI", "unescape", "atob", "String"}
_STRING_METHODS = {"slice", "substring", "substr", "replace", "replaceAll",
                   "split", "join", "concat", "toLowerCase", "toUpperCase",
                   "trim", "padStart", "padEnd", "repeat", "at", "charAt"}
# Accessors that return data held by a tainted container (URLSearchParams,
# FormData, Map, Headers) — `params.get('x')` on a tainted `params` is tainted.
_CONTAINER_GETTERS = {"get", "getAll"}

_SEVERITY = {
    "code-injection": ("critical", "high"),
    "dom-xss": ("high", "high"),
    "open-redirect": ("high", "high"),
    "prototype-pollution": ("medium", "medium"),
    "postmessage": ("medium", "low"),
}
_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass
class ModuleTaint:
    findings: list[dict] = dfield(default_factory=list)
    export_taint: dict[str, bool] = dfield(default_factory=dict)


# ===========================================================================
# Per-module analysis
# ===========================================================================

def analyze_module_taint(code: str, module_id: str, ctx: dict | None = None,
                         exports_only: bool = False, u=None) -> ModuleTaint:
    u = u or unit(code)  # cached parse + scope, shared across all passes
    engine = _Engine(u.root, u.src, u.scopes, module_id, ctx or {})
    engine.nodes = u.nodes  # reuse the cached pre-order node list
    engine.unit_ext = u.ext  # cache structural collection across passes
    engine.run(exports_only=exports_only)
    return ModuleTaint(findings=engine.findings, export_taint=engine.export_taint)


class _Engine:
    def __init__(self, root, src, scopes, module_id, ctx):
        self.root = root
        self.src = src
        self.scopes = scopes
        self.module_id = module_id
        self.ctx = ctx  # {module_id: {export_name: bool}} + import resolution

        # State keyed by node identity (start_byte,end_byte)
        self.tainted_decls: set = set()            # declaration node ids
        self.source_labels: dict = {}              # node id -> label
        self.event_params: dict = {}               # param decl id -> True
        self.taint_returning: set = set()          # function node ids
        self.import_bindings: dict = {}            # decl id -> {from, name}
        self.export_specs: dict = {}               # export name -> value node
        self.tainted_props: dict = {}              # root id -> set of dotted paths
        self.this_owner_by_node: dict = {}         # this node id -> owner id

        self.findings: list[dict] = []
        self.export_taint: dict[str, bool] = {}
        self.nodes = None  # set to a cached pre-order list; else built lazily
        self.unit_ext = None  # dict for caching structural collection per unit

        # collected edges
        self.assign_edges: list = []
        self.call_edges: list = []
        self.member_edges: list = []
        self.destructure_edges: list = []
        self.return_edges: list = []
        self.seed_edges: list = []

    # ---- driver ----
    def run(self, exports_only: bool = False):
        if self.nodes is None:
            self.nodes = list(walk(self.root))
        # Collection (imports/exports, source seeds, edges) is purely structural
        # — identical across every fixpoint pass. Compute once per unit, cache
        # it, and on later passes just restore the (mutable) seed state.
        cached = self.unit_ext.get("taint_struct") if self.unit_ext is not None else None
        if cached is None:
            self._collect_imports_exports()
            self._seed_sources()
            self._collect_edges()
            if self.unit_ext is not None:
                self.unit_ext["taint_struct"] = self._snapshot_struct()
        else:
            self._restore_struct(cached)
        self._fixpoint()
        # During the cross-module export-taint fixpoint we only need exports;
        # skip the (expensive) sink scan until the final collection pass.
        if not exports_only:
            self._scan_sinks()
        self._compute_export_taint()

    def _snapshot_struct(self) -> dict:
        # Read-only structures are shared; the three fixpoint-mutated seed
        # containers are stored as originals and copied on restore.
        return {
            "import_bindings": self.import_bindings,
            "export_specs": self.export_specs,
            "event_params": self.event_params,
            "assign_edges": self.assign_edges,
            "call_edges": self.call_edges,
            "member_edges": self.member_edges,
            "destructure_edges": self.destructure_edges,
            "return_edges": self.return_edges,
            "seed_edges": self.seed_edges,
            "seed_source_labels": dict(self.source_labels),
            "seed_tainted_decls": set(self.tainted_decls),
            "seed_tainted_props": {k: set(v) for k, v in self.tainted_props.items()},
        }

    def _restore_struct(self, s: dict) -> None:
        self.import_bindings = s["import_bindings"]
        self.export_specs = s["export_specs"]
        self.event_params = s["event_params"]
        self.assign_edges = s["assign_edges"]
        self.call_edges = s["call_edges"]
        self.member_edges = s["member_edges"]
        self.destructure_edges = s["destructure_edges"]
        self.return_edges = s["return_edges"]
        self.seed_edges = s["seed_edges"]
        # fresh copies of the mutable seed state for this pass
        self.source_labels = dict(s["seed_source_labels"])
        self.tainted_decls = set(s["seed_tainted_decls"])
        self.tainted_props = {k: set(v) for k, v in s["seed_tainted_props"].items()}

    # ---- imports/exports ----
    def _collect_imports_exports(self):
        for node in self.nodes:
            if node.type == "import_statement":
                self._handle_import(node)
            elif node.type == "export_statement":
                self._handle_export(node)
            elif node.type == "assignment_expression":
                left = field(node, "left")
                if left is not None:
                    lt = node_text(left, self.src)
                    if lt.startswith("exports.") or lt == "module.exports":
                        name = lt.split(".", 1)[1] if "." in lt else "default"
                        self.export_specs[name] = field(node, "right")

    def _handle_import(self, node):
        source = None
        for c in node.named_children:
            if c.type == "string":
                source = node_text(c, self.src).strip("'\"")
        if source is None:
            return
        for n in walk(node):
            if n.type == "import_specifier":
                alias = field(n, "alias") or field(n, "name")
                name = field(n, "name")
                if alias is not None:
                    binding = self.scopes.get_binding(alias, node_text(alias, self.src))
                    if binding is not None:
                        self.import_bindings[node_id(binding)] = {
                            "from": source,
                            "name": node_text(name, self.src) if name else node_text(alias, self.src),
                        }
            elif n.type == "namespace_import":
                for c in n.named_children:
                    if c.type == "identifier":
                        binding = self.scopes.get_binding(c, node_text(c, self.src))
                        if binding is not None:
                            self.import_bindings[node_id(binding)] = {
                                "from": source, "name": "*",
                            }

    def _handle_export(self, node):
        for c in node.named_children:
            if c.type in ("lexical_declaration", "variable_declaration"):
                for d in c.named_children:
                    if d.type == "variable_declarator":
                        name = field(d, "name")
                        val = field(d, "value")
                        if name is not None:
                            self.export_specs[node_text(name, self.src)] = val
            elif c.type == "export_clause":
                for spec in c.named_children:
                    if spec.type == "export_specifier":
                        nm = field(spec, "name")
                        if nm is not None:
                            name = node_text(nm, self.src)
                            binding = self.scopes.get_binding(nm, name)
                            self.export_specs[name] = binding
            elif c.type == "function_declaration":
                nm = field(c, "name")
                if nm is not None:
                    self.export_specs[node_text(nm, self.src)] = c

    # ---- source seeding ----
    def _seed_sources(self):
        for node in self.nodes:
            label = self._source_label(node)
            if label:
                self.source_labels[node_id(node)] = label
            # message event handler param -> event object tainted
            if node.type in ("function_declaration", "function_expression",
                             "arrow_function"):
                self._maybe_message_handler(node)

    def _source_label(self, node):
        if node.type == "identifier":
            name = node_text(node, self.src)
            if name == "location":
                # bare `location` used as value
                return "location"
        if node.type == "member_expression":
            txt = node_text(node, self.src)
            obj = field(node, "object")
            prop = field(node, "property")
            pn = node_text(prop, self.src) if prop else ""
            base = node_text(obj, self.src) if obj else ""
            if base in ("location", "window.location", "document.location"):
                if pn in _LOCATION_PROPS:
                    return f"location.{pn}"
                return "location"
            if base == "document" and pn in ("URL", "documentURI", "cookie", "referrer"):
                return f"document.{pn}"
            if base == "window" and pn == "name":
                return "window.name"
            if txt in ("location.href", "location.search", "location.hash"):
                return txt
        return None

    def _maybe_message_handler(self, fn):
        # addEventListener('message', handler) or onmessage = handler
        parent = fn.parent
        is_msg = False
        # pattern: X.addEventListener("message", fn)
        gp = fn
        for _ in range(4):
            gp = gp.parent
            if gp is None:
                break
            if gp.type == "call_expression":
                callee = field(gp, "function")
                args = field(gp, "arguments")
                if callee is not None and callee.type == "member_expression":
                    prop = field(callee, "property")
                    if prop is not None and node_text(prop, self.src) == "addEventListener":
                        if args and args.named_children:
                            first = args.named_children[0]
                            if node_text(first, self.src).strip("'\"") == "message":
                                is_msg = True
                break
        if not is_msg and parent is not None and parent.type == "assignment_expression":
            left = field(parent, "left")
            if left is not None and node_text(left, self.src).endswith("onmessage"):
                is_msg = True
        if not is_msg:
            return
        # taint the first param (event object)
        params = field(fn, "parameters")
        single = field(fn, "parameter")
        pnode = None
        if single is not None:
            pnode = single
        elif params is not None and params.named_children:
            pnode = params.named_children[0]
        if pnode is not None and pnode.type == "identifier":
            self.event_params[node_id(pnode)] = True
            self.tainted_decls.add(node_id(pnode))
            self.source_labels[node_id(pnode)] = "postMessage event.data"
            # mark the whole event object tainted via wildcard prop
            self.tainted_props.setdefault(node_id(pnode), set()).add("*")

    # ---- edge collection ----
    def _collect_edges(self):
        for node in self.nodes:
            t = node.type
            if t == "variable_declarator":
                self._edge_from_declarator(node)
            elif t == "assignment_expression":
                self._edge_from_assignment(node)
            elif t == "call_expression":
                self._edge_from_call(node)
            elif t in ("function_declaration", "function_expression", "arrow_function"):
                self._edge_from_return(node)
            elif t in ("class_declaration", "class"):
                self._edge_from_class_fields(node)

    def _edge_from_declarator(self, node):
        name = field(node, "name")
        value = field(node, "value")
        if name is None or value is None:
            return
        if name.type == "identifier":
            self.assign_edges.append((node_id(node), value))
            # seed object-literal initializer
            if value.type == "object":
                self.seed_edges.append((node_id(node), value))
        elif name.type in ("object_pattern", "array_pattern"):
            self.destructure_edges.append((name, value))

    def _edge_from_assignment(self, node):
        left = field(node, "left")
        right = field(node, "right")
        if left is None or right is None:
            return
        if left.type == "identifier":
            binding = self.scopes.get_binding(left, node_text(left, self.src))
            if binding is not None:
                self.assign_edges.append((node_id(binding), right))
        elif left.type in ("member_expression", "subscript_expression"):
            self.member_edges.append((left, right))

    def _edge_from_call(self, node):
        callee = field(node, "function")
        args = field(node, "arguments")
        if callee is None or args is None:
            return
        # interprocedural: tainted arg -> callee param binding
        if callee.type == "identifier":
            fn_decl = self.scopes.get_binding(callee, node_text(callee, self.src))
            if fn_decl is not None and fn_decl.type in (
                    "function_declaration", "variable_declarator"):
                target_fn = fn_decl
                if fn_decl.type == "variable_declarator":
                    val = field(fn_decl, "value")
                    if val is not None and val.type in ("arrow_function",
                                                        "function_expression"):
                        target_fn = val
                self.call_edges.append((target_fn, list(args.named_children)))

    def _edge_from_return(self, node):
        body = field(node, "body")
        if body is None:
            return
        returns = []
        if body.type != "statement_block":
            returns.append(body)  # arrow expression body
        else:
            for n in walk(body):
                if n.type == "return_statement":
                    # skip nested functions' returns
                    if self._nearest_function(n) is node:
                        for c in n.named_children:
                            returns.append(c)
        self.return_edges.append((node_id(node), returns))

    def _edge_from_class_fields(self, node):
        body = field(node, "body")
        if body is None:
            return
        for member in body.named_children:
            if member.type == "field_definition":
                value = field(member, "value")
                prop = field(member, "property")
                if value is not None and prop is not None:
                    pname = node_text(prop, self.src).lstrip("#")
                    self.seed_edges.append((("class", node_id(node)), (pname, value)))

    def _nearest_function(self, node):
        p = node.parent
        while p is not None:
            if p.type in ("function_declaration", "function_expression",
                          "arrow_function", "method_definition"):
                return p
            p = p.parent
        return None

    # ---- fixpoint ----
    def _fixpoint(self):
        for _ in range(12):
            changed = False
            changed |= self._apply_assign_edges()
            changed |= self._apply_member_edges()
            changed |= self._apply_seed_edges()
            changed |= self._apply_destructure_edges()
            changed |= self._apply_return_edges()
            changed |= self._apply_call_edges()
            if not changed:
                break

    def _apply_assign_edges(self):
        changed = False
        for decl_id, rhs in self.assign_edges:
            if decl_id in self.tainted_decls:
                continue
            r = self._taint_of(rhs)
            if r["tainted"]:
                self.tainted_decls.add(decl_id)
                if r["source"] and decl_id not in self.source_labels:
                    self.source_labels[decl_id] = r["source"]
                changed = True
        return changed

    def _apply_member_edges(self):
        changed = False
        for left, rhs in self.member_edges:
            info = self._resolve_member_path(left)
            if info is None:
                continue
            root_id, path = info
            if self._taint_of(rhs)["tainted"]:
                s = self.tainted_props.setdefault(root_id, set())
                dotted = ".".join(path) if path else "*"
                if dotted not in s:
                    s.add(dotted)
                    changed = True
        return changed

    def _apply_seed_edges(self):
        changed = False
        for target, payload in self.seed_edges:
            if isinstance(target, tuple) and target[0] == "class":
                root_id = target
                pname, value = payload
                if self._taint_of(value)["tainted"]:
                    s = self.tainted_props.setdefault(root_id, set())
                    if pname not in s:
                        s.add(pname)
                        changed = True
                # nested object
                if value.type == "object":
                    changed |= self._seed_object(root_id, pname, value)
            else:
                decl_id = target
                obj = payload
                changed |= self._seed_object(decl_id, "", obj)
        return changed

    def _seed_object(self, root_id, prefix, obj):
        changed = False
        s = self.tainted_props.setdefault(root_id, set())
        for pair in obj.named_children:
            if pair.type != "pair":
                continue
            key = field(pair, "key")
            val = field(pair, "value")
            if key is None or val is None:
                continue
            kname = node_text(key, self.src).strip("'\"")
            path = f"{prefix}.{kname}" if prefix else kname
            if val.type == "object":
                changed |= self._seed_object(root_id, path, val)
            elif self._taint_of(val)["tainted"]:
                if path not in s:
                    s.add(path)
                    changed = True
        return changed

    def _apply_destructure_edges(self):
        changed = False
        for pattern, rhs in self.destructure_edges:
            r = self._taint_of(rhs)
            rhs_tainted = r["tainted"]
            for n in walk(pattern):
                if n.type == "identifier":
                    binding = self.scopes.get_binding(n, node_text(n, self.src))
                    if binding is None:
                        binding = pattern
                    bid = node_id(binding) if binding is not None else node_id(n)
                    if rhs_tainted and bid not in self.tainted_decls:
                        self.tainted_decls.add(bid)
                        if r["source"] and bid not in self.source_labels:
                            self.source_labels[bid] = r["source"]
                        changed = True
        return changed

    def _apply_return_edges(self):
        changed = False
        for fn_id, returns in self.return_edges:
            if fn_id in self.taint_returning:
                continue
            if any(self._taint_of(r)["tainted"] for r in returns):
                self.taint_returning.add(fn_id)
                changed = True
        return changed

    def _apply_call_edges(self):
        changed = False
        for target_fn, arg_nodes in self.call_edges:
            params = field(target_fn, "parameters")
            single = field(target_fn, "parameter")
            param_nodes = []
            if single is not None:
                param_nodes = [single]
            elif params is not None:
                param_nodes = [p for p in params.named_children]
            for i, pnode in enumerate(param_nodes):
                if i >= len(arg_nodes):
                    break
                r = self._taint_of(arg_nodes[i])
                if r["tainted"]:
                    for nm_node in _param_idents(pnode):
                        binding = self.scopes.get_binding(nm_node, node_text(nm_node, self.src))
                        bid = node_id(binding) if binding is not None else node_id(nm_node)
                        if bid not in self.tainted_decls:
                            self.tainted_decls.add(bid)
                            if r["source"] and bid not in self.source_labels:
                                self.source_labels[bid] = r["source"]
                            changed = True
        return changed

    # ---- taint_of ----
    def _taint_of(self, node, depth=0):
        if node is None or depth > 40:
            return {"tainted": False, "source": None}
        nid = node_id(node)
        t = node.type

        if nid in self.source_labels:
            return {"tainted": True, "source": self.source_labels[nid]}

        src_label = self._source_label(node)
        if src_label:
            return {"tainted": True, "source": src_label}

        if t == "identifier":
            binding = self.scopes.get_binding(node, node_text(node, self.src))
            if binding is not None:
                bid = node_id(binding)
                if bid in self.tainted_decls:
                    label = self.source_labels.get(bid, "tainted variable")
                    return {"tainted": True, "source": label}
                if bid in self.import_bindings:
                    info = self.import_bindings[bid]
                    if self._import_export_tainted(info["from"], info["name"]):
                        return {"tainted": True, "source": f"import {info['name']}"}
            return {"tainted": False, "source": None}

        if t == "parenthesized_expression":
            inner = node.named_children[0] if node.named_children else None
            return self._taint_of(inner, depth + 1)

        if t == "template_string":
            for c in node.named_children:
                if c.type == "template_substitution":
                    inner = c.named_children[0] if c.named_children else None
                    r = self._taint_of(inner, depth + 1)
                    if r["tainted"]:
                        return r
            return {"tainted": False, "source": None}

        if t == "binary_expression":
            for side in ("left", "right"):
                r = self._taint_of(field(node, side), depth + 1)
                if r["tainted"]:
                    return r
            return {"tainted": False, "source": None}

        if t == "ternary_expression":
            for side in ("consequence", "alternative"):
                r = self._taint_of(field(node, side), depth + 1)
                if r["tainted"]:
                    return r
            return {"tainted": False, "source": None}

        if t in ("member_expression", "subscript_expression"):
            return self._taint_of_member(node, depth)

        if t == "new_expression":
            ctor = field(node, "constructor")
            args = field(node, "arguments")
            cname = node_text(ctor, self.src) if ctor else ""
            if cname in ("URL", "URLSearchParams") and args:
                for a in args.named_children:
                    r = self._taint_of(a, depth + 1)
                    if r["tainted"]:
                        return r
            return {"tainted": False, "source": None}

        if t == "call_expression":
            return self._taint_of_call(node, depth)

        return {"tainted": False, "source": None}

    def _taint_of_member(self, node, depth):
        # recurse into object first: tainted object/prefix taints the read
        obj = field(node, "object")
        obj_r = self._taint_of(obj, depth + 1) if obj is not None else {"tainted": False}
        # resolve full chain
        info = self._resolve_member_path(node)
        if info is not None:
            root_id, path = info
            props = self.tainted_props.get(root_id)
            if props and _path_tainted(path, props):
                return {"tainted": True, "source": self._root_label(root_id)}
        # namespace import member ns.foo
        if obj is not None and obj.type == "identifier":
            binding = self.scopes.get_binding(obj, node_text(obj, self.src))
            if binding is not None and node_id(binding) in self.import_bindings:
                info2 = self.import_bindings[node_id(binding)]
                if info2["name"] == "*":
                    prop = field(node, "property")
                    pn = node_text(prop, self.src) if prop else ""
                    if self._import_export_tainted(info2["from"], pn):
                        return {"tainted": True, "source": f"import {pn}"}
        if obj_r["tainted"]:
            return obj_r
        return {"tainted": False, "source": None}

    def _taint_of_call(self, node, depth):
        callee = field(node, "function")
        args = field(node, "arguments")
        arg_nodes = list(args.named_children) if args else []
        if callee is None:
            return {"tainted": False, "source": None}

        # sanitizer/preserve/string-method resolution
        if callee.type == "identifier":
            name = node_text(callee, self.src)
            if name in _SANITIZERS or name in _SANITIZER_IDENTS:
                return {"tainted": False, "source": None}
            if name in _PRESERVE:
                return self._any_arg_taint(arg_nodes, depth)
            # locally-defined fn returning tainted
            binding = self.scopes.get_binding(callee, name)
            if binding is not None:
                fn = binding
                if binding.type == "variable_declarator":
                    fn = field(binding, "value") or binding
                if node_id(fn) in self.taint_returning:
                    return {"tainted": True, "source": "returned taint"}
        if callee.type == "member_expression":
            prop = field(callee, "property")
            obj = field(callee, "object")
            pn = node_text(prop, self.src) if prop else ""
            base = node_text(obj, self.src) if obj else ""
            if pn in _SANITIZERS or pn in _SANITIZER_METHODS:
                return {"tainted": False, "source": None}
            # lodash _.escape / he.encode / validator.escape — escaping helpers
            if base in ("_", "he", "validator", "lodash") and pn in ("escape", "encode"):
                return {"tainted": False, "source": None}
            if pn == "parse" and base == "JSON":  # JSON.parse(x)
                return self._any_arg_taint(arg_nodes, depth)
            if pn in _STRING_METHODS or pn in _CONTAINER_GETTERS:
                # result carries the taint of the receiver
                return self._taint_of(obj, depth + 1)
        return {"tainted": False, "source": None}

    def _any_arg_taint(self, arg_nodes, depth):
        for a in arg_nodes:
            r = self._taint_of(a, depth + 1)
            if r["tainted"]:
                return r
        return {"tainted": False, "source": None}

    # ---- member path resolution ----
    def _resolve_member_path(self, node):
        """Resolve a.b.c / a[b] chain to (root_id, [path segments])."""
        path: list[str] = []
        cur = node
        guard = 0
        while cur is not None and guard < 40:
            guard += 1
            if cur.type == "member_expression":
                prop = field(cur, "property")
                path.append(node_text(prop, self.src) if prop else "*")
                cur = field(cur, "object")
            elif cur.type == "subscript_expression":
                index = field(cur, "index")
                if index is not None and index.type in ("string", "number"):
                    from jscope.core.parse import string_value, number_value
                    v = string_value(index, self.src)
                    if v is None:
                        n = number_value(index, self.src)
                        v = str(int(n)) if n is not None else "*"
                    path.append(v)
                else:
                    path.append("*")
                cur = field(cur, "object")
            else:
                break
        path.reverse()
        if cur is None:
            return None
        if cur.type == "this":
            owner = self._nearest_this_owner(cur)
            return (owner, path)
        if cur.type == "identifier":
            binding = self.scopes.get_binding(cur, node_text(cur, self.src))
            if binding is not None:
                return (node_id(binding), path)
            return (("global", node_text(cur, self.src)), path)
        return None

    def _root_label(self, root_id):
        return self.source_labels.get(root_id, "tainted property")

    def _nearest_this_owner(self, node):
        """Class methods/field-arrows share the enclosing class node; plain
        nested functions rebind this; arrows are transparent."""
        p = node.parent
        while p is not None:
            if p.type in ("class_declaration", "class"):
                return ("class", node_id(p))
            if p.type == "method_definition":
                # climb to class
                q = p.parent
                while q is not None and q.type not in ("class_declaration", "class"):
                    q = q.parent
                if q is not None:
                    return ("class", node_id(q))
                return ("this", node_id(p))
            if p.type in ("function_declaration", "function_expression"):
                return ("this", node_id(p))
            # arrow_function is transparent — keep climbing
            p = p.parent
        return ("this", "module")

    def _import_export_tainted(self, from_module, name):
        resolved = _resolve_module_id(from_module, self.ctx.get("_modules", {}))
        table = self.ctx.get(resolved) if resolved else None
        if not table:
            return False
        if name == "*":
            return any(table.values())
        return bool(table.get(name))

    # ---- sink scan ----
    def _scan_sinks(self):
        for node in self.nodes:
            t = node.type
            if t == "assignment_expression":
                self._check_assign_sink(node)
            elif t == "call_expression":
                self._check_call_sink(node)
            elif t == "jsx_attribute":
                self._check_jsx_sink(node)
            elif t == "pair":
                self._check_dangerously(node)
        self._check_postmessage_origin()

    def _check_assign_sink(self, node):
        left = field(node, "left")
        right = field(node, "right")
        if left is None or right is None:
            return
        lt = node_text(left, self.src)
        prop = None
        if left.type == "member_expression":
            p = field(left, "property")
            prop = node_text(p, self.src) if p else None

        # innerHTML / outerHTML
        if prop in ("innerHTML", "outerHTML"):
            r = self._taint_of(right)
            if r["tainted"]:
                self._emit("dom-xss", f".{prop}", r["source"], node)
            return
        # location / location.href  (open redirect)
        if lt in ("location", "location.href", "window.location",
                  "window.location.href", "document.location.href") or \
           (prop == "href" and _is_location(left, self.src)):
            r = self._taint_of(right)
            if r["tainted"]:
                self._emit("open-redirect", "location.href", r["source"], node)
            return
        # .src on script
        if prop == "src":
            r = self._taint_of(right)
            if r["tainted"]:
                self._emit("dom-xss", ".src", r["source"], node)
            return
        # prototype pollution: obj[k] = ... where k tainted
        if left.type == "subscript_expression":
            index = field(left, "index")
            if index is not None:
                r = self._taint_of(index)
                if r["tainted"]:
                    self._emit("prototype-pollution", "obj[tainted]=", r["source"], node)

    def _check_call_sink(self, node):
        callee = field(node, "function")
        args = field(node, "arguments")
        if callee is None:
            return
        arg_nodes = list(args.named_children) if args else []
        name = node_text(callee, self.src)
        prop = None
        obj = None
        if callee.type == "member_expression":
            p = field(callee, "property")
            obj = field(callee, "object")
            prop = node_text(p, self.src) if p else None

        # eval / Function / new Function
        if name == "eval":
            self._sink_if_tainted(arg_nodes[:1], "code-injection", "eval", node)
        elif name in ("Function",):
            self._sink_if_tainted(arg_nodes, "code-injection", "Function", node)
        elif name in ("setTimeout", "setInterval"):
            if arg_nodes and arg_nodes[0].type in ("string", "template_string",
                                                   "identifier", "binary_expression"):
                if arg_nodes[0].type != "arrow_function":
                    self._sink_if_tainted(arg_nodes[:1], "code-injection",
                                          name, node)
        elif prop in ("write", "writeln") and obj is not None and \
                node_text(obj, self.src) in ("document",):
            self._sink_if_tainted(arg_nodes, "dom-xss", f"document.{prop}", node)
        elif prop == "insertAdjacentHTML":
            self._sink_if_tainted(arg_nodes[1:2], "dom-xss", "insertAdjacentHTML", node)
        elif prop in ("assign", "replace") and obj is not None and \
                _is_location(obj, self.src):
            self._sink_if_tainted(arg_nodes[:1], "open-redirect",
                                  f"location.{prop}", node)
        elif prop == "html":  # $(...).html(x)
            self._sink_if_tainted(arg_nodes[:1], "dom-xss", "jQuery.html", node)
        elif prop == "setAttribute" and len(arg_nodes) >= 2:
            attr = node_text(arg_nodes[0], self.src).strip("'\"")
            if attr in ("href", "src"):
                self._sink_if_tainted(arg_nodes[1:2], "dom-xss",
                                      f"setAttribute({attr})", node)

    def _check_call_sink_new(self, node):
        pass

    def _check_jsx_sink(self, node):
        # dangerouslySetInnerHTML handled via pair; jsx_attribute variant
        name_node = field(node, "name") or (node.named_children[0] if node.named_children else None)
        if name_node is None:
            return
        if node_text(name_node, self.src) == "dangerouslySetInnerHTML":
            val = node.named_children[-1] if node.named_children else None
            if val is not None:
                for n in walk(val):
                    r = self._taint_of(n)
                    if r["tainted"]:
                        self._emit("dom-xss", "dangerouslySetInnerHTML",
                                   r["source"], node)
                        break

    def _check_dangerously(self, node):
        key = field(node, "key")
        val = field(node, "value")
        if key is None or val is None:
            return
        if node_text(key, self.src).strip("'\"") == "__html":
            r = self._taint_of(val)
            if r["tainted"]:
                self._emit("dom-xss", "dangerouslySetInnerHTML", r["source"], node)

    def _check_postmessage_origin(self):
        # every message handler that never reads event.origin -> low finding
        for pid, _ in self.event_params.items():
            # find the param node & its function
            pass
        for node in self.nodes:
            if node.type not in ("function_declaration", "function_expression",
                                 "arrow_function"):
                continue
            # is it a message handler?
            params = field(node, "parameters")
            single = field(node, "parameter")
            pnode = single if single is not None else (
                params.named_children[0] if params and params.named_children else None)
            if pnode is None or pnode.type != "identifier":
                continue
            if node_id(pnode) not in self.event_params:
                continue
            body_txt = node_text(node, self.src)
            pname = node_text(pnode, self.src)
            if not re.search(rf"\b{re.escape(pname)}\.origin\b", body_txt):
                self._emit("postmessage", "missing event.origin check",
                           "postMessage event", node)

    def _sink_if_tainted(self, arg_nodes, vuln, sink, node):
        for a in arg_nodes:
            r = self._taint_of(a)
            if r["tainted"]:
                self._emit(vuln, sink, r["source"], node)
                return

    def _emit(self, vuln, sink, source, node):
        severity, confidence = _SEVERITY.get(vuln, ("medium", "medium"))
        self.findings.append({
            "vuln": vuln, "sink": sink, "source": source or "unknown",
            "severity": severity, "confidence": confidence,
            "module": self.module_id, "line": line_of(node),
            "column": col_of(node),
            "evidence": node_text(node, self.src)[:140].replace("\n", " "),
            "reason": f"{source} flows to {sink}",
        })

    def _compute_export_taint(self):
        for name, valnode in self.export_specs.items():
            if valnode is None:
                self.export_taint[name] = False
                continue
            if valnode.type == "variable_declarator":
                v = field(valnode, "value")
                self.export_taint[name] = self._taint_of(v)["tainted"] if v else False
            else:
                self.export_taint[name] = self._taint_of(valnode)["tainted"]


def _param_idents(pnode):
    out = []
    for n in walk(pnode):
        if n.type == "identifier":
            out.append(n)
    return out


def _is_location(node, src):
    txt = node_text(node, src)
    return txt in ("location", "window.location", "document.location")


def _path_tainted(path, tainted_paths):
    """Exact dotted match, wildcard-* at equal depth, or '*' = whole object."""
    if "*" in tainted_paths and len(tainted_paths) == 1:
        return True
    dotted = ".".join(path)
    if dotted in tainted_paths:
        return True
    for tp in tainted_paths:
        if tp == "*":
            return True
        tp_parts = tp.split(".")
        # a tainted prefix taints deeper reads
        if len(tp_parts) <= len(path) and _prefix_match(tp_parts, path[:len(tp_parts)]):
            return True
        # wildcard at equal depth
        if len(tp_parts) == len(path) and _wildcard_match(tp_parts, path):
            return True
    return False


def _prefix_match(tp_parts, path_parts):
    for a, b in zip(tp_parts, path_parts):
        if a != "*" and a != b:
            return False
    return True


def _wildcard_match(tp_parts, path_parts):
    for a, b in zip(tp_parts, path_parts):
        if a != "*" and b != "*" and a != b:
            return False
    return True


def _resolve_module_id(specifier, modules):
    if specifier in modules:
        return specifier
    import os
    base = os.path.basename(specifier)
    stem = base.rsplit(".", 1)[0]
    for mid in modules:
        if os.path.basename(mid) == base:
            return mid
        if os.path.basename(mid).rsplit(".", 1)[0] == stem:
            return mid
        if mid.endswith(stem) or stem in mid:
            return mid
    return None


# ===========================================================================
# Project driver (§8.3 cross-module)
# ===========================================================================

_LINK_TOKENS = re.compile(rb"\b(import|export|exports|require)\b")


def _has_cross_module(u) -> bool:
    """Cheap gate: only modules with import/export/require tokens can link."""
    return bool(_LINK_TOKENS.search(u.src))


def extract_taint(project: ReconstructedProject) -> list[dict]:
    module_ids = {m.id: m.id for m in project.modules}

    # Parse + scope each module exactly once for the entire taint phase.
    units = {m.id: unit(m.code) for m in project.modules}

    # Which modules even participate cross-module? Only those with imports or
    # exports need the fixpoint; the rest are analyzed once at the end.
    linked = [m for m in project.modules if _has_cross_module(units[m.id])]

    # global export-taint fixpoint (only over linked modules)
    global_ctx: dict = {"_modules": module_ids}
    for _ in range(8):
        changed = False
        for m in linked:
            ctx = dict(global_ctx)
            result = analyze_module_taint(m.code, m.id, ctx, exports_only=True,
                                          u=units[m.id])
            new_table = result.export_taint
            old_table = global_ctx.get(m.id, {})
            if new_table != old_table:
                global_ctx[m.id] = new_table
                changed = True
        if not changed:
            break

    # collect findings with final ctx
    findings: list[dict] = []
    seen: set[tuple] = set()
    for m in project.modules:
        ctx = dict(global_ctx)
        result = analyze_module_taint(m.code, m.id, ctx, u=units[m.id])
        for f in result.findings:
            key = (f["vuln"], f["sink"], f["source"], f["module"], f["line"])
            if key in seen:
                continue
            seen.add(key)
            findings.append(f)

    findings.sort(key=lambda f: (_SEV_ORDER.get(f["severity"], 9),
                                 f["module"], f["line"]))
    return findings
