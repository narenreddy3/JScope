"""Deobfuscation (§7.6): constant fold → member normalize → string-array decode.

Rewrite passes use text-edit + reparse loop (§6). Each pass is best-effort and
MUST be inert on failure ("correct-or-inert"). String-array decoding bails on
rotated/RC4 forms rather than emit a guessed value.
"""
from __future__ import annotations

import re

from tree_sitter import Node

from jscope.core.parse import (
    field, node_text, number_value, parse, string_value, walk,
)
from jscope.core.render import apply_edits

_IDENT_SAFE = re.compile(r"^[A-Za-z_$][\w$]*$")
_MAX_PASSES = 6

# cheap "looks obfuscated" gate for the whole-file pre-pass
_OBFS_HINTS = re.compile(r"_0x[0-9a-f]{4,}|\\x[0-9a-f]{2}|\['\\x")


def looks_obfuscated(code: str) -> bool:
    return bool(_OBFS_HINTS.search(code[:200000]))


# Above this size, each reparse is costly — cap passes and skip the (most
# expensive) string-array pass to keep worst-case time bounded on huge modules.
_LARGE_MODULE = 800_000


def deobfuscate(code: str, enable_string_array: bool = True) -> str:
    """Run rewrite passes to a fixpoint (bounded; budget scales with size)."""
    max_passes = _MAX_PASSES
    if len(code) > _LARGE_MODULE:
        max_passes = 2
        enable_string_array = False
    prev = None
    passes = 0
    while code != prev and passes < max_passes:
        prev = code
        passes += 1
        if enable_string_array:
            code = _string_array_pass(code)
        code = _constant_fold_pass(code)
        code = _member_normalize_pass(code)
    return code


# ---------------------------------------------------------------------------
# Constant folding: "ab" + "cd" -> "abcd" (string-literal + chains)
# ---------------------------------------------------------------------------

def _constant_fold_pass(code: str) -> str:
    tree = parse(code)
    src = code.encode("utf-8")
    edits: list[tuple[int, int, str]] = []

    for node in walk(tree.root_node):
        if node.type != "binary_expression":
            continue
        op = field(node, "operator")
        if op is None or node_text(op, src) != "+":
            continue
        # skip if part of a larger string-add chain (handle at top only)
        parent = node.parent
        if parent is not None and parent.type == "binary_expression":
            pop = field(parent, "operator")
            if pop is not None and node_text(pop, src) == "+":
                continue
        val = _fold_string_add(node, src)
        if val is not None:
            edits.append((node.start_byte, node.end_byte, _js_string(val)))

    return apply_edits(code, edits)


def _fold_string_add(node: Node, src: bytes):
    """Return folded python str if node is a pure string-literal + chain."""
    if node.type == "string":
        return string_value(node, src)
    if node.type == "template_string":
        v = string_value(node, src)
        return v  # only returns non-None if no substitutions
    if node.type == "parenthesized_expression":
        inner = node.named_children[0] if node.named_children else None
        return _fold_string_add(inner, src) if inner else None
    if node.type == "binary_expression":
        op = field(node, "operator")
        if op is None or node_text(op, src) != "+":
            return None
        left = field(node, "left")
        right = field(node, "right")
        lv = _fold_string_add(left, src) if left else None
        rv = _fold_string_add(right, src) if right else None
        if lv is None or rv is None:
            return None
        return lv + rv
    return None


def _js_string(s: str) -> str:
    esc = (s.replace("\\", "\\\\").replace('"', '\\"')
            .replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t"))
    return '"' + esc + '"'


# ---------------------------------------------------------------------------
# Member normalization: a["b"] -> a.b (identifier-safe string key)
# ---------------------------------------------------------------------------

def _member_normalize_pass(code: str) -> str:
    tree = parse(code)
    src = code.encode("utf-8")
    edits: list[tuple[int, int, str]] = []

    for node in walk(tree.root_node):
        if node.type != "subscript_expression":
            continue
        index = field(node, "index")
        obj = field(node, "object")
        if index is None or obj is None or index.type != "string":
            continue
        key = string_value(index, src)
        if key is None or not _IDENT_SAFE.match(key):
            continue
        obj_txt = node_text(obj, src)
        edits.append((node.start_byte, node.end_byte, f"{obj_txt}.{key}"))

    return apply_edits(code, edits)


# ---------------------------------------------------------------------------
# String-array decoding (obfuscator.io style) — the complex, guarded one.
# ---------------------------------------------------------------------------

_ROTATE_HINT = re.compile(r"push\s*\(\s*\w+\.shift\s*\(\s*\)\s*\)")
_RC4_HINT = re.compile(r"charCodeAt|fromCharCode|atob\(|0x100|256")


def _string_array_pass(code: str) -> str:
    # Bail entirely on rotated arrays — never guess (prime directive).
    if _ROTATE_HINT.search(code):
        return code

    tree = parse(code)
    src = code.encode("utf-8")
    root = tree.root_node

    # arrays: name -> values. `name` is either a var name (direct form) or a
    # function name that returns the array (getter form).
    arrays = _find_string_arrays(root, src)
    if not arrays:
        return code

    # decoders: name -> (offset, values). Covers direct/offset/getter and the
    # self-reassigning obfuscator.io form. RC4/base64 decoders are skipped.
    decoders = _find_decoders(root, src, arrays)
    if not decoders:
        return code

    # one-level aliases: `var _b = _d;`  (and `const _b = _d;`)
    _resolve_aliases(root, src, decoders)

    edits: list[tuple[int, int, str]] = []
    for node in walk(root):
        if node.type != "call_expression":
            continue
        fn = field(node, "function")
        if fn is None or fn.type != "identifier":
            continue
        dec = decoders.get(node_text(fn, src))
        if dec is None:
            continue
        offset, values = dec
        args = field(node, "arguments")
        if args is None:
            continue
        arg_nodes = list(args.named_children)
        if len(arg_nodes) != 1:
            continue
        idx = number_value(arg_nodes[0], src)
        if idx is None:
            continue
        real = int(idx) - offset
        if 0 <= real < len(values):
            edits.append((node.start_byte, node.end_byte, _js_string(values[real])))

    return apply_edits(code, edits)


def _all_string_values(array_node: Node, src: bytes):
    strings = []
    for el in array_node.named_children:
        v = string_value(el, src)
        if v is None:
            return None
        strings.append(v)
    return strings


def _find_string_arrays(root: Node, src: bytes) -> dict[str, list[str]]:
    """Map every reachable name for a string array to its values.

    Registers both `var _a = [...]` (direct) and the enclosing function name
    when the array lives inside a getter `function G(){ ... return [...]; }`.
    """
    arrays: dict[str, list[str]] = {}
    for node in walk(root):
        if node.type != "array":
            continue
        strings = _all_string_values(node, src)
        if strings is None or len(strings) < 3:
            continue
        # direct: variable_declarator name
        parent = node.parent
        if parent is not None and parent.type == "variable_declarator":
            name = field(parent, "name")
            if name is not None and name.type == "identifier":
                arrays.setdefault(node_text(name, src), strings)
        # getter: nearest enclosing function declaration
        fn = _enclosing_function_decl(node)
        if fn is not None:
            fname = field(fn, "name")
            if fname is not None:
                arrays.setdefault(node_text(fname, src), strings)
    return arrays


def _enclosing_function_decl(node: Node):
    p = node.parent
    while p is not None:
        if p.type == "function_declaration":
            return p
        p = p.parent
    return None


def _find_decoders(root: Node, src: bytes, arrays: dict[str, list[str]]):
    """Find decoder functions and their (offset, values)."""
    decoders: dict[str, tuple[int, list[str]]] = {}
    for node in walk(root):
        if node.type != "function_declaration":
            continue
        name = field(node, "name")
        if name is None:
            continue
        dname = node_text(name, src)
        if dname in arrays:
            continue  # this is the getter, not a decoder
        # Skip RC4/base64 decoders — never emit a guessed value (prime directive).
        if _RC4_HINT.search(node_text(node, src)):
            continue
        result = _decoder_offset(node, src, arrays)
        if result is not None:
            decoders[dname] = result
    return decoders


def _decoder_offset(fn: Node, src: bytes, arrays: dict[str, list[str]]):
    """Resolve `arr[i - K]` inside a decoder (handles a `const local = getter()`
    alias and a separate `i = i - K` reassignment). Returns (offset, values)."""
    # local variables bound to an array (direct name or getter call)
    local_to_values: dict[str, list[str]] = {}
    for d in walk(fn):
        if d.type != "variable_declarator":
            continue
        nm = field(d, "name")
        val = field(d, "value")
        if nm is None or val is None or nm.type != "identifier":
            continue
        vals = _values_for_ref(val, src, arrays)
        if vals is not None:
            local_to_values[node_text(nm, src)] = vals

    # find the indexing subscript
    for node in walk(fn):
        if node.type != "subscript_expression":
            continue
        obj = field(node, "object")
        index = field(node, "index")
        if obj is None or index is None:
            continue
        values = _values_for_ref(obj, src, arrays, local_to_values)
        if values is None:
            continue
        base = _index_offset(index, src)
        if base is None:
            continue
        offset_val, idx_var = base
        # a separate `idx_var = idx_var - K` reassignment adds to the offset
        offset_val += _reassign_offset(fn, src, idx_var) if idx_var else 0
        return (offset_val, values)
    return None


def _values_for_ref(node: Node, src: bytes, arrays, local_to_values=None):
    """Values if `node` refers to a known array: identifier (var/getter/local),
    or a getter call `G()`."""
    if node.type == "identifier":
        nm = node_text(node, src)
        if local_to_values and nm in local_to_values:
            return local_to_values[nm]
        if nm in arrays:
            return arrays[nm]
    elif node.type == "call_expression":
        callee = field(node, "function")
        if callee is not None and callee.type == "identifier":
            nm = node_text(callee, src)
            if nm in arrays:
                return arrays[nm]
    return None


def _index_offset(index: Node, src: bytes):
    """(offset, idx_var) for `i`, `i - K`, `i + K`; offset is the K subtracted."""
    if index.type == "identifier":
        return (0, node_text(index, src))
    if index.type == "binary_expression":
        left = field(index, "left")
        op = field(index, "operator")
        right = field(index, "right")
        if left is None or op is None or right is None:
            return None
        k = number_value(right, src)
        if k is None or left.type != "identifier":
            return None
        opt = node_text(op, src)
        idx_var = node_text(left, src)
        if opt == "-":
            return (int(k), idx_var)
        if opt == "+":
            return (-int(k), idx_var)
    return None


def _reassign_offset(fn: Node, src: bytes, idx_var: str) -> int:
    """Sum of K from `idx_var = idx_var - K` (or `+ K`) statements."""
    total = 0
    for node in walk(fn):
        if node.type != "assignment_expression":
            continue
        left = field(node, "left")
        right = field(node, "right")
        if (left is None or right is None or left.type != "identifier"
                or node_text(left, src) != idx_var
                or right.type != "binary_expression"):
            continue
        rl = field(right, "left")
        op = field(right, "operator")
        rr = field(right, "right")
        if rl is None or op is None or rr is None:
            continue
        if node_text(rl, src) != idx_var:
            continue
        k = number_value(rr, src)
        if k is None:
            continue
        opt = node_text(op, src)
        if opt == "-":
            total += int(k)
        elif opt == "+":
            total -= int(k)
    return total


def _resolve_aliases(root: Node, src: bytes, decoders: dict) -> None:
    """One-level aliases: `var _b = _d;` makes _b a decoder too."""
    for node in walk(root):
        if node.type != "variable_declarator":
            continue
        name = field(node, "name")
        value = field(node, "value")
        if name is None or value is None:
            continue
        if name.type != "identifier" or value.type != "identifier":
            continue
        target = node_text(value, src)
        alias = node_text(name, src)
        if target in decoders and alias not in decoders:
            decoders[alias] = decoders[target]
