"""Source-map (v3) reconstruction (§7.2).

Best reconstruction path: if the map carries `sourcesContent`, emit one module
per original source with its content and path. For reconstruction we don't need
the VLQ `mappings` — only sources + sourcesContent.
"""
from __future__ import annotations

import base64
import json
import re
from typing import Optional

_INLINE_RE = re.compile(
    r"//[#@]\s*sourceMappingURL=data:application/json[^,]*,([^\s'\"]+)")
_URL_RE = re.compile(r"//[#@]\s*sourceMappingURL=([^\s'\"]+)")


def clean_source_path(path: str) -> str:
    """Strip webpack:// prefixes, leading ./, null bytes."""
    if not path:
        return "unknown.js"
    p = path.replace("\x00", "")
    p = re.sub(r"^webpack://[^/]*/", "", p)
    p = re.sub(r"^webpack://", "", p)
    p = re.sub(r"^(\.\./)+", "", p)
    p = re.sub(r"^\./", "", p)
    p = p.lstrip("/")
    return p or "unknown.js"


def extract_inline_map(code: str) -> Optional[dict]:
    """Return parsed source map dict from an inline sourceMappingURL, or None."""
    m = _INLINE_RE.search(code)
    if m:
        payload = m.group(1)
        try:
            # base64 data url
            if ";base64" in code[m.start():m.start() + 80] or _is_base64(payload):
                raw = base64.b64decode(payload + "===")
                return json.loads(raw.decode("utf-8", "replace"))
        except Exception:
            pass
        # non-base64 data url (URL-encoded JSON)
        try:
            from urllib.parse import unquote
            return json.loads(unquote(payload))
        except Exception:
            return None
    return None


def _is_base64(s: str) -> bool:
    return bool(re.fullmatch(r"[A-Za-z0-9+/=]+", s)) and len(s) % 4 in (0, 2, 3)


def modules_from_map(sm: dict):
    """Yield (path, content) for each source that has content.

    Returns (modules, warnings) where modules is list of (clean_path, content).
    """
    warnings: list[str] = []
    sources = sm.get("sources") or []
    contents = sm.get("sourcesContent")
    if not contents:
        warnings.append("source map present but has no sourcesContent — ignored")
        return [], warnings

    root = sm.get("sourceRoot", "") or ""
    out = []
    for i, src in enumerate(sources):
        content = contents[i] if i < len(contents) else None
        if content is None:
            continue
        full = f"{root}{src}" if root else src
        out.append((clean_source_path(full), content))
    return out, warnings


def find_map_url(code: str) -> Optional[str]:
    """Return a non-inline sourceMappingURL, if present (for fetch mode)."""
    for m in _URL_RE.finditer(code):
        url = m.group(1)
        if not url.startswith("data:"):
            return url
    return None
