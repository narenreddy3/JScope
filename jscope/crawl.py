"""Headless crawl (gated) — walk same-origin routes, capture every page's JS.

Drives a headless Chrome over CDP: navigate to each same-origin URL, collect
every script the page parses (Debugger.scriptParsed + getScriptSource), then
discover more same-origin links (Runtime.evaluate over <a href>) and continue
breadth-first up to page/depth caps.

Reuses the zero-dependency CDP client from `capture.py`. Reaches out to the
target across many pages, so it is gated behind explicit authorization at the
CLI. Attaches to a Chrome you started, or launches a headless one itself.
"""
from __future__ import annotations

import os
import shutil
import socket
import subprocess
import tempfile
import time
from urllib.parse import urlsplit, urlunsplit
import urllib.request

from jscope.capture import (
    CDP, WebSocket, list_targets, pick_page_target, scripts_to_inputs,
    _SKIP_URL,
)

_LINK_JS = ("JSON.stringify(Array.from(document.querySelectorAll('a[href]'))"
            ".map(function(a){return a.href;}))")


# ---------------------------------------------------------------------------
# URL helpers
# ---------------------------------------------------------------------------

def origin_of(url: str) -> tuple[str, str, int]:
    p = urlsplit(url)
    port = p.port or (443 if p.scheme == "https" else 80)
    return (p.scheme, (p.hostname or "").lower(), port)


def same_origin(url: str, origin: tuple[str, str, int]) -> bool:
    try:
        return origin_of(url) == origin
    except Exception:
        return False


def normalize_url(url: str) -> str:
    """Drop the fragment; keep scheme/host/path/query. Skip non-navigable schemes."""
    p = urlsplit(url)
    if p.scheme not in ("http", "https"):
        return ""
    return urlunsplit((p.scheme, p.netloc, p.path or "/", p.query, ""))


def should_visit(url: str, origin, visited: set) -> bool:
    n = normalize_url(url)
    return bool(n) and same_origin(n, origin) and n not in visited


# ---------------------------------------------------------------------------
# Chrome discovery / launch
# ---------------------------------------------------------------------------

def find_chrome() -> str | None:
    env = os.environ.get("JSCOPE_CHROME")
    if env and os.path.exists(env):
        return env
    for name in ("google-chrome", "google-chrome-stable", "chromium",
                 "chromium-browser", "chrome", "msedge"):
        path = shutil.which(name)
        if path:
            return path
    candidates = [
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Chromium.app/Contents/MacOS/Chromium",
    ]
    for c in candidates:
        if os.path.exists(c):
            return c
    return None


def port_open(host: str, port: int, timeout: float = 0.5) -> bool:
    try:
        with socket.create_connection((host, port), timeout):
            return True
    except OSError:
        return False


def launch_chrome(port: int, headless: bool = True):
    binary = find_chrome()
    if not binary:
        raise RuntimeError(
            "no Chrome/Chromium/Edge found — set JSCOPE_CHROME to its path, or "
            "start Chrome yourself with --remote-debugging-port and pass --no-launch")
    profile = tempfile.mkdtemp(prefix="jscope-crawl-")
    args = [binary,
            f"--remote-debugging-port={port}",
            f"--user-data-dir={profile}",
            "--no-first-run", "--no-default-browser-check",
            "--disable-gpu", "--disable-extensions", "about:blank"]
    if headless:
        args.insert(1, "--headless=new")
    proc = subprocess.Popen(args, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    # wait for the debug endpoint
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/json/version",
                                   timeout=1)
            return proc, profile
        except Exception:
            time.sleep(0.3)
    proc.terminate()
    raise RuntimeError("Chrome did not expose its debug port in time")


# ---------------------------------------------------------------------------
# CDP crawl core (testable with an injected CDP)
# ---------------------------------------------------------------------------

def _handle_script_msg(msg, cdp, scripts, pending):
    if "method" in msg:
        if msg["method"] == "Debugger.scriptParsed":
            p = msg.get("params", {})
            sid = p.get("scriptId")
            url = p.get("url", "") or ""
            if sid is None or _SKIP_URL.match(url):
                return
            if sid not in scripts:
                scripts[sid] = {"url": url, "source": None}
                rid = cdp.send("Debugger.getScriptSource", {"scriptId": sid})
                pending[rid] = sid
    elif "id" in msg and msg["id"] in pending:
        sid = pending.pop(msg["id"])
        src = msg.get("result", {}).get("scriptSource", "")
        if src and sid in scripts:
            scripts[sid]["source"] = src


def _drain(cdp, scripts, pending, max_seconds: float, idle_gap: float = 0.4):
    start = time.monotonic()
    last = start
    while True:
        now = time.monotonic()
        if now - start > max_seconds:
            break
        msg = cdp.poll(0.1)
        if msg is None:
            if now - last > idle_gap:
                break
            continue
        last = time.monotonic()
        _handle_script_msg(msg, cdp, scripts, pending)


def _extract_links(cdp) -> list[str]:
    try:
        res = cdp.call("Runtime.evaluate",
                       {"expression": _LINK_JS, "returnByValue": True})
    except Exception:
        return []
    value = (res.get("result", {}).get("result", {}) or {}).get("value")
    if not value:
        return []
    try:
        import json
        return list(json.loads(value))
    except Exception:
        return []


def crawl_with_cdp(cdp, start_url: str, max_pages: int = 20, max_depth: int = 2,
                   settle: float = 2.0, idle_gap: float = 0.4, on_page=None,
                   allow_internal: bool = False) -> dict:
    """BFS the same-origin site over an already-connected CDP session.
    Returns {"scripts": {...}, "visited": [...]}. Pure of launch concerns."""
    from jscope.netguard import is_internal
    cdp.call("Page.enable")
    cdp.call("Runtime.enable")
    cdp.call("Debugger.enable")

    origin = origin_of(start_url)
    scripts: dict = {}
    pending: dict = {}
    visited: set[str] = set()
    queue: list[tuple[str, int]] = [(normalize_url(start_url), 0)]
    pages = 0

    while queue and pages < max_pages:
        url, depth = queue.pop(0)
        if not url or url in visited:
            continue
        if not allow_internal and is_internal(url):
            continue  # SSRF guard — never navigate to internal addresses
        visited.add(url)
        pages += 1
        cdp.send("Page.navigate", {"url": url})
        _drain(cdp, scripts, pending, max_seconds=settle, idle_gap=idle_gap)
        if on_page:
            on_page(url, len(scripts))
        if depth < max_depth:
            for link in _extract_links(cdp):
                n = normalize_url(link)
                if should_visit(n, origin, visited) and \
                        (allow_internal or not is_internal(n)) and \
                        n not in [q[0] for q in queue]:
                    queue.append((n, depth + 1))

    return {"scripts": {k: v for k, v in scripts.items() if v["source"]},
            "visited": sorted(visited)}


# ---------------------------------------------------------------------------
# Public entry point (connect/launch + crawl + write)
# ---------------------------------------------------------------------------

def crawl(start_url: str, out: str = "jscope-crawl", port: int = 9222,
          host: str = "127.0.0.1", max_pages: int = 20, max_depth: int = 2,
          settle: float = 2.0, headless: bool = True, launch: bool = True,
          quiet: bool = False, allow_internal: bool = False):
    if not start_url.startswith(("http://", "https://")):
        raise ValueError("start URL must be http(s)")
    from jscope.netguard import check_url
    check_url(start_url, allow_internal)  # SSRF guard on the seed

    proc = profile = None
    if not port_open(host, port):
        if not launch:
            raise RuntimeError(
                f"nothing listening on {host}:{port} — start Chrome with "
                f"--remote-debugging-port={port}, or drop --no-launch to auto-launch")
        proc, profile = launch_chrome(port, headless=headless)

    def _log(s):
        if not quiet:
            print(s)

    try:
        target = pick_page_target(list_targets(host, port))
        if target is None:
            raise RuntimeError("no debuggable page target found")
        ws = WebSocket.connect(target["webSocketDebuggerUrl"])
        cdp = CDP(ws)
        _log(f"crawling {start_url}  (max {max_pages} pages, depth {max_depth})")
        result = crawl_with_cdp(
            cdp, start_url, max_pages=max_pages, max_depth=max_depth,
            settle=settle, allow_internal=allow_internal,
            on_page=lambda u, n: _log(f"  visited {u}  ({n} scripts)"))
        ws.close()
    finally:
        if proc is not None:
            proc.terminate()
        if profile:
            shutil.rmtree(profile, ignore_errors=True)

    inputs = scripts_to_inputs(result["scripts"])
    os.makedirs(out, exist_ok=True)
    for item in inputs:
        with open(os.path.join(out, item["name"]), "w", encoding="utf-8") as fh:
            fh.write(item["code"])
    _log(f"crawled {len(result['visited'])} page(s), captured {len(inputs)} "
         f"script(s) to {out}/")
    return inputs
