"""Module dependency graph (§7.7)."""
from __future__ import annotations

import os

from jscope.core.model import JScopeModule


def build_graph(modules: list[JScopeModule]) -> dict:
    ids = {m.id for m in modules}
    basenames: dict[str, str] = {}
    for m in modules:
        base = os.path.basename(m.path)
        basenames.setdefault(base, m.id)
        stem = base.rsplit(".", 1)[0]
        basenames.setdefault(stem, m.id)

    nodes = [{"id": m.id, "name": m.name, "path": m.path, "size": m.size,
              "bundler": m.bundler} for m in modules]
    edges = []
    seen = set()
    for m in modules:
        for dep in m.requires:
            target = _resolve(dep, ids, basenames)
            if target is None or target == m.id:
                continue
            key = (m.id, target)
            if key in seen:
                continue
            seen.add(key)
            edges.append({"from": m.id, "to": target})
    return {"nodes": nodes, "edges": edges}


def _resolve(dep: str, ids: set[str], basenames: dict[str, str]):
    if dep in ids:
        return dep
    base = os.path.basename(dep)
    if base in basenames:
        return basenames[base]
    stem = base.rsplit(".", 1)[0]
    if stem in basenames:
        return basenames[stem]
    # strip leading ./ ../
    cleaned = dep.lstrip("./")
    if cleaned in ids:
        return cleaned
    return None
