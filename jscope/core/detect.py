"""Bundler fingerprint (§7.1).

Cheap regex-over-raw-text first guess. The unpacker that actually succeeds is
authoritative for the final label.
"""
from __future__ import annotations

import re

_WEBPACK = re.compile(
    r"webpackChunk|webpackJsonp|__webpack_require__|__webpack_modules__")
_VITE = re.compile(r"__vite__|/@vite/")
_ESBUILD = re.compile(
    r"__esbuild|__toESM\(|__toCommonJS\(|__commonJS\(|__esm\(")
_ROLLUP = re.compile(
    r"hasRequired[A-Z]|getDefaultExportFromCjs|"
    r"Object\.defineProperty\(exports,\s*['\"]__esModule['\"]")

FRAMEWORK_HINTS = [
    ("react", re.compile(r"react|createElement|useState|useEffect|jsx")),
    ("vue", re.compile(r"createElementVNode|__vue__|Vue\.|defineComponent")),
    ("angular", re.compile(r"ɵ|angular|@angular|NgModule|ɵcmp")),
    ("next", re.compile(r"__NEXT_DATA__|__BUILD_MANIFEST|next/router")),
    ("svelte", re.compile(r"svelte|SvelteComponent")),
]


def detect_bundler(code: str) -> str:
    if _WEBPACK.search(code):
        return "webpack"
    if _VITE.search(code):
        return "vite"
    if _ESBUILD.search(code):
        return "esbuild"
    if _ROLLUP.search(code):
        return "rollup"
    return "unknown"


def framework_hints(code: str) -> list[str]:
    hints = []
    sample = code[:200000]
    for name, rx in FRAMEWORK_HINTS:
        if rx.search(sample):
            hints.append(name)
    return hints
