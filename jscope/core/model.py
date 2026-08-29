"""Core data model (§3). Field names are the cross-language JSON contract."""
from __future__ import annotations

import re
from dataclasses import dataclass, field, asdict
from typing import Any


@dataclass
class JScopeModule:
    id: str
    name: str
    path: str                       # filesystem-safe (see sanitize_path)
    code: str                       # reconstructed/deobfuscated module source
    size: int = 0                   # len(code)
    requires: list[str] = field(default_factory=list)
    exports: list[str] = field(default_factory=list)
    from_source_map: bool = False
    bundler: str = "unknown"        # webpack|esbuild|rollup|vite|unknown
    framework_hints: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.size:
            self.size = len(self.code)

    def to_dict(self) -> dict:
        d = asdict(self)
        return d


@dataclass
class ReconstructedProject:
    source: str                     # input file name
    bundler: str
    modules: list[JScopeModule] = field(default_factory=list)
    graph: dict = field(default_factory=lambda: {"nodes": [], "edges": []})
    used_source_map: bool = False
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "source": self.source,
            "bundler": self.bundler,
            "modules": [m.to_dict() for m in self.modules],
            "graph": self.graph,
            "used_source_map": self.used_source_map,
            "warnings": self.warnings,
        }


# ---- Finding shapes are plain dicts, documented here for reference ----
# Endpoint: {method, url, kind, params, confidence, module, line, evidence}
# Secret:   {type, severity, classification, preview, module, line, reason, entropy?}
# TaintFinding: {vuln, sink, source, severity, confidence, module, line, column,
#                evidence, reason}
# Route:    {path, framework, flags[], detail, confidence}


_SANITIZE_RE = re.compile(r"[^A-Za-z0-9._/-]")
_MULTISLASH_RE = re.compile(r"/{2,}")


def sanitize_path(name: str | None) -> str:
    """Make a module name filesystem-safe (§3)."""
    if not name:
        return "unknown.js"
    s = str(name).replace("\\", "/")
    s = _SANITIZE_RE.sub("_", s)
    s = _MULTISLASH_RE.sub("/", s)
    s = s.lstrip("/")
    return s or "unknown.js"


def as_json_ready(obj: Any) -> Any:
    """Recursively convert dataclasses/sets to JSON-serializable structures."""
    if hasattr(obj, "to_dict"):
        return obj.to_dict()
    if isinstance(obj, dict):
        return {k: as_json_ready(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [as_json_ready(v) for v in obj]
    if isinstance(obj, set):
        return sorted(as_json_ready(v) for v in obj)
    return obj
