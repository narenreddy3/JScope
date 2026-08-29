"""Snapshot + semantic diff (§9.5).

Reduce findings to build-stable identity keys (no line numbers / minified ids),
then set-difference old vs new.
"""
from __future__ import annotations

import json


def _endpoint_key(f: dict) -> str:
    return f"{f.get('method','')} {f.get('url','')} {f.get('kind','')}"


def _secret_key(f: dict) -> str:
    return f"{f.get('type','')} {f.get('preview','')}"


def _taint_key(f: dict) -> str:
    return f"{f.get('vuln','')} {f.get('source','')} {f.get('sink','')}"


def _route_key(f: dict) -> str:
    return f"{f.get('framework','')} {f.get('path','')}"


def _library_key(f: dict) -> str:
    return f"{f.get('library','')} {f.get('version','')} {','.join(f.get('cves',[]))}"


_KEYERS = {
    "endpoints": _endpoint_key,
    "secrets": _secret_key,
    "taint": _taint_key,
    "routes": _route_key,
    "libraries": _library_key,
}


def snapshot(results: dict) -> dict:
    """Reduce a full results dict to stable identity keys per category."""
    snap: dict = {"version": 1, "categories": {}}
    for cat, keyer in _KEYERS.items():
        items = results.get(cat, []) or []
        snap["categories"][cat] = sorted({keyer(f) for f in items})
    # module-level counts for deltas
    snap["modules"] = {
        m.get("id", str(i)): m.get("size", 0)
        for i, m in enumerate(results.get("modules", []) or [])
    }
    return snap


def diff(old: dict, new: dict) -> dict:
    result: dict = {"added": {}, "removed": {}, "modules": {}}
    old_cats = old.get("categories", {})
    new_cats = new.get("categories", {})
    for cat in _KEYERS:
        old_set = set(old_cats.get(cat, []))
        new_set = set(new_cats.get(cat, []))
        added = sorted(new_set - old_set)
        removed = sorted(old_set - new_set)
        if added:
            result["added"][cat] = added
        if removed:
            result["removed"][cat] = removed

    old_mods = old.get("modules", {})
    new_mods = new.get("modules", {})
    for mid in set(old_mods) | set(new_mods):
        o = old_mods.get(mid)
        n = new_mods.get(mid)
        if o is None:
            result["modules"][mid] = {"status": "added", "size": n}
        elif n is None:
            result["modules"][mid] = {"status": "removed", "size": o}
        elif o != n:
            result["modules"][mid] = {"status": "changed", "from": o, "to": n}
    return result


def has_changes(d: dict) -> bool:
    return bool(d.get("added") or d.get("removed"))


def count_new(d: dict) -> int:
    return sum(len(v) for v in d.get("added", {}).values())


def dumps(obj) -> str:
    return json.dumps(obj, indent=2, ensure_ascii=False)
