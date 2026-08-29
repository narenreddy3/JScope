"""Script fetcher (§9.3, gated) — pull a page's JS to disk, depth 0, no crawling.

Offline-first exception: this is the ONLY code that reaches out to a target, and
only when the caller passes explicit authorization. It fetches the page's inline
scripts + its own `<script src>` at depth 0 (no link-following), with timeout and
size caps, using urllib. Optional best-effort source-map recovery inlines an
external `//# sourceMappingURL` so the analyzer reconstructs original sources.
"""
from __future__ import annotations

import base64
import json
import os
import re
from urllib.parse import urljoin, urlsplit

import urllib.request

_DEFAULT_TIMEOUT = 10
_DEFAULT_MAX_BYTES = 5_000_000
_DEFAULT_MAX_SCRIPTS = 100
_UA = "JScope/0.1 (+offline analysis)"

_INLINE_RE = re.compile(
    r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>", re.S | re.I)
_SRC_RE = re.compile(r"<script[^>]*\bsrc=['\"]([^'\"]+)['\"]", re.I)
_MAP_URL_RE = re.compile(r"//[#@]\s*sourceMappingURL=([^\s'\"]+)")


def _get(url: str, timeout: int, max_bytes: int) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": _UA})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read(max_bytes)


def fetch_scripts(url, *, timeout=_DEFAULT_TIMEOUT, max_bytes=_DEFAULT_MAX_BYTES,
                  max_scripts=_DEFAULT_MAX_SCRIPTS, recover_maps=True,
                  allow_internal=False):
    """Return [{name, code, url}] for the page's inline + external scripts.

    Raises on the initial page fetch; per-script failures are skipped (inert).
    Refuses internal/reserved targets unless allow_internal=True (SSRF guard).
    """
    if not url.startswith(("http://", "https://")):
        raise ValueError("url must be http(s)")
    from jscope.netguard import check_url, is_internal
    check_url(url, allow_internal)

    html = _get(url, timeout, max_bytes).decode("utf-8", "replace")
    out: list[dict] = []
    seen_urls: set[str] = set()

    # inline scripts
    for i, m in enumerate(_INLINE_RE.finditer(html)):
        code = m.group(1).strip()
        if code:
            out.append({"name": f"inline-{i}.js", "code": code, "url": url})

    # external scripts (depth 0; no crawling)
    for m in _SRC_RE.finditer(html):
        if len(out) >= max_scripts:
            break
        src = urljoin(url, m.group(1))
        if src in seen_urls:
            continue
        seen_urls.add(src)
        if not allow_internal and is_internal(src):
            continue  # SSRF guard — skip internal script hosts
        try:
            code = _get(src, timeout, max_bytes).decode("utf-8", "replace")
        except Exception:
            continue  # inert on per-script failure
        if recover_maps:
            code = _recover_map(code, src, timeout, max_bytes)
        name = os.path.basename(urlsplit(src).path) or "script.js"
        if not name.endswith((".js", ".mjs", ".cjs")):
            name += ".js"
        out.append({"name": name, "code": code, "url": src})

    return out


def _recover_map(code: str, script_url: str, timeout: int, max_bytes: int) -> str:
    """If the script points at an external source map, fetch it and inline it as a
    base64 data URI (so the pipeline's source-map reconstruction picks it up).
    Best-effort: any failure leaves the code untouched."""
    m = _MAP_URL_RE.search(code)
    map_url = None
    if m and not m.group(1).startswith("data:"):
        map_url = urljoin(script_url, m.group(1))
    elif m is None:
        # probe the conventional <script>.map sibling
        map_url = script_url + ".map"

    if not map_url:
        return code
    try:
        raw = _get(map_url, timeout, max_bytes)
        sm = json.loads(raw.decode("utf-8", "replace"))
    except Exception:
        return code
    if "version" not in sm or "sources" not in sm:
        return code  # not a real source map — don't use it
    b64 = base64.b64encode(json.dumps(sm).encode("utf-8")).decode("ascii")
    inline = f"//# sourceMappingURL=data:application/json;base64,{b64}"
    if m:
        return code[:m.start()] + inline + code[m.end():]
    return code.rstrip() + "\n" + inline + "\n"


def _unique(name: str, used: set[str]) -> str:
    if name not in used:
        used.add(name)
        return name
    stem, ext = os.path.splitext(name)
    i = 1
    while f"{stem}-{i}{ext}" in used:
        i += 1
    final = f"{stem}-{i}{ext}"
    used.add(final)
    return final


def write_scripts(scripts, outdir: str) -> list[str]:
    """Write fetched scripts to outdir with unique, filesystem-safe names."""
    os.makedirs(outdir, exist_ok=True)
    used: set[str] = set()
    written: list[str] = []
    for s in scripts:
        safe = re.sub(r"[^A-Za-z0-9._-]", "_", s["name"]) or "script.js"
        safe = _unique(safe, used)
        path = os.path.join(outdir, safe)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(s["code"])
        written.append(path)
    return written
