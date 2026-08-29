"""Engine pipeline (§7): analyze(code, opts) -> ReconstructedProject.

Order of preference (first that yields modules wins):
  1. Source-map reconstruction.
  2. Whole-file string-array deob pre-pass (only if cheap gate trips).
  3. Bundle unpacking: webpack -> esbuild -> rollup/vite.
  4. Fallback: whole file as one module (still deob'd/beautified).
"""
from __future__ import annotations

from dataclasses import dataclass, field

from jscope.core import detect
from jscope.core.deobfuscate import deobfuscate, looks_obfuscated
from jscope.core.graph import build_graph
from jscope.core.model import JScopeModule, ReconstructedProject, sanitize_path
from jscope.core.render import beautify
from jscope.core.sourcemap import extract_inline_map, modules_from_map
from jscope.core.unpack import esbuild as unpack_esbuild
from jscope.core.unpack import rollup as unpack_rollup
from jscope.core.unpack import webpack as unpack_webpack


@dataclass
class AnalyzeOptions:
    name: str = "input.js"
    deobfuscate: bool = True
    beautify_output: bool = False
    string_array: bool = True
    external_map: dict | None = None


def analyze(code: str, opts: AnalyzeOptions | None = None) -> ReconstructedProject:
    opts = opts or AnalyzeOptions()
    warnings: list[str] = []
    name = opts.name

    # 1) source-map reconstruction
    sm = opts.external_map or extract_inline_map(code)
    if sm:
        mods, w = modules_from_map(sm)
        warnings.extend(w)
        if mods:
            modules = _finalize_modules(
                [_module_from_source(p, c, "unknown") for p, c in mods],
                opts, from_source_map=True)
            bundler = detect.detect_bundler(code)
            for m in modules:
                m.bundler = bundler
            proj = ReconstructedProject(
                source=name, bundler=bundler, modules=modules,
                graph=build_graph(modules), used_source_map=True,
                warnings=warnings)
            return proj

    # 2) whole-file string-array deob pre-pass (gated)
    working = code
    if opts.deobfuscate and opts.string_array and looks_obfuscated(code):
        try:
            working = deobfuscate(code, enable_string_array=True)
        except Exception as e:  # inert on failure
            warnings.append(f"pre-pass deobfuscation skipped: {e}")
            working = code

    # 3) bundle unpacking
    modules = None
    bundler = detect.detect_bundler(working)
    for unpacker, label in (
        (unpack_webpack.unpack, "webpack"),
        (unpack_esbuild.unpack, "esbuild"),
        (unpack_rollup.unpack, "rollup"),
    ):
        try:
            result = unpacker(working)
        except Exception as e:  # inert on failure
            warnings.append(f"{label} unpacker error (ignored): {e}")
            result = None
        if result:
            modules = result
            bundler = label
            break

    # 4) fallback: whole file as one module
    if not modules:
        modules = [_module_from_source(name, working, bundler)]

    modules = _finalize_modules(modules, opts, from_source_map=False)
    for m in modules:
        if m.bundler == "unknown":
            m.bundler = bundler
        m.framework_hints = detect.framework_hints(m.code)

    return ReconstructedProject(
        source=name, bundler=bundler, modules=modules,
        graph=build_graph(modules), used_source_map=False, warnings=warnings)


def _module_from_source(path: str, code: str, bundler: str) -> JScopeModule:
    return JScopeModule(
        id=path, name=path, path=sanitize_path(path), code=code,
        size=len(code), bundler=bundler)


def _finalize_modules(modules, opts: AnalyzeOptions, from_source_map: bool):
    out = []
    for m in modules:
        code = m.code
        if not from_source_map and opts.deobfuscate:
            try:
                code = deobfuscate(code, enable_string_array=opts.string_array)
            except Exception:
                code = m.code  # inert
        if opts.beautify_output:
            code = beautify(code)
        m.code = code
        m.size = len(code)
        m.from_source_map = from_source_map
        out.append(m)
    return out
