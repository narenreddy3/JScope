"""CDP capture (§9.7) — observe scripts as Chrome parses them, no dependencies.

Overcomes the static-fetch limitation: connect to a Chrome started with
--remote-debugging-port, subscribe to `Debugger.scriptParsed`, and pull each
script's source with `Debugger.getScriptSource` while the user browses. This
sees runtime-injected <script> tags, eval()'d code, and lazy-loaded chunks that
a static HTML fetch never shows — because it hooks the JS engine's parser.

Zero third-party deps: a minimal RFC-6455 WebSocket client over stdlib `socket`,
plus a tiny CDP command/event loop. It observes the user's *own* manual browsing
(no crawling, no automation of the target).
"""
from __future__ import annotations

import base64
import json
import os
import re
import socket
import time
from collections import deque
from urllib.parse import urlsplit
import urllib.request


# ---------------------------------------------------------------------------
# Minimal WebSocket client (RFC 6455)
# ---------------------------------------------------------------------------

_OP_CONT, _OP_TEXT, _OP_BIN, _OP_CLOSE, _OP_PING, _OP_PONG = 0x0, 0x1, 0x2, 0x8, 0x9, 0xA


class WSClosed(Exception):
    pass


class WebSocket:
    """A tiny synchronous WebSocket client. Client frames are masked (required);
    server frames are read and unmasked. Control frames handled internally."""

    def __init__(self, sock: socket.socket, buf: bytes = b""):
        self.sock = sock
        self._buf = bytearray(buf)
        self._frag: list[bytes] = []
        self._frag_op = None

    @classmethod
    def connect(cls, url: str, timeout: float = 10.0) -> "WebSocket":
        parts = urlsplit(url)
        host = parts.hostname or "127.0.0.1"
        port = parts.port or (443 if parts.scheme == "wss" else 80)
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        sock = socket.create_connection((host, port), timeout)
        key = base64.b64encode(os.urandom(16)).decode()
        handshake = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        )
        sock.sendall(handshake.encode())
        resp = b""
        while b"\r\n\r\n" not in resp:
            chunk = sock.recv(4096)
            if not chunk:
                raise WSClosed("connection closed during handshake")
            resp += chunk
        header, _, rest = resp.partition(b"\r\n\r\n")
        status = header.split(b"\r\n", 1)[0]
        if b"101" not in status:
            raise WSClosed(f"handshake failed: {status!r}")
        return cls(sock, rest)

    # -- sending --
    def send(self, text: str) -> None:
        data = text.encode("utf-8")
        mask = os.urandom(4)
        frame = bytearray()
        frame.append(0x80 | _OP_TEXT)  # FIN + text
        n = len(data)
        if n < 126:
            frame.append(0x80 | n)
        elif n < 65536:
            frame.append(0x80 | 126)
            frame += n.to_bytes(2, "big")
        else:
            frame.append(0x80 | 127)
            frame += n.to_bytes(8, "big")
        frame += mask
        frame += bytes(b ^ mask[i % 4] for i, b in enumerate(data))
        self.sock.sendall(frame)

    def _send_control(self, opcode: int, payload: bytes = b"") -> None:
        mask = os.urandom(4)
        frame = bytearray([0x80 | opcode, 0x80 | len(payload)])
        frame += mask
        frame += bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self.sock.sendall(frame)

    # -- receiving --
    def _fill(self, timeout: float) -> bool:
        self.sock.settimeout(timeout)
        try:
            data = self.sock.recv(65536)
        except socket.timeout:
            return False
        if not data:
            raise WSClosed("connection closed")
        self._buf += data
        return True

    def recv_message(self, timeout: float = 0.5) -> str | None:
        """Return a full text message, or None if none arrived within `timeout`.
        Control frames (ping/pong/close) are handled internally."""
        deadline = time.monotonic() + timeout
        while True:
            frame = _parse_frame(self._buf)
            if frame is None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None
                if not self._fill(min(0.5, remaining)):
                    if time.monotonic() >= deadline:
                        return None
                continue
            fin, opcode, payload, consumed = frame
            del self._buf[:consumed]
            if opcode == _OP_CLOSE:
                raise WSClosed("server closed")
            if opcode == _OP_PING:
                self._send_control(_OP_PONG, payload)
                continue
            if opcode == _OP_PONG:
                continue
            if opcode in (_OP_TEXT, _OP_BIN):
                self._frag = [payload]
                self._frag_op = opcode
            elif opcode == _OP_CONT:
                self._frag.append(payload)
            if fin and self._frag_op is not None:
                msg = b"".join(self._frag)
                self._frag, self._frag_op = [], None
                return msg.decode("utf-8", "replace")

    def close(self) -> None:
        try:
            self._send_control(_OP_CLOSE)
        except Exception:
            pass
        try:
            self.sock.close()
        except Exception:
            pass


def _parse_frame(buf: bytearray):
    """Parse one frame from the front of buf. Returns (fin, opcode, payload,
    consumed_bytes) or None if the buffer doesn't yet hold a full frame."""
    if len(buf) < 2:
        return None
    b0, b1 = buf[0], buf[1]
    fin = bool(b0 & 0x80)
    opcode = b0 & 0x0F
    masked = bool(b1 & 0x80)
    length = b1 & 0x7F
    idx = 2
    if length == 126:
        if len(buf) < idx + 2:
            return None
        length = int.from_bytes(buf[idx:idx + 2], "big")
        idx += 2
    elif length == 127:
        if len(buf) < idx + 8:
            return None
        length = int.from_bytes(buf[idx:idx + 8], "big")
        idx += 8
    mask = b""
    if masked:
        if len(buf) < idx + 4:
            return None
        mask = buf[idx:idx + 4]
        idx += 4
    if len(buf) < idx + length:
        return None
    payload = bytes(buf[idx:idx + length])
    if masked:
        payload = bytes(p ^ mask[i % 4] for i, p in enumerate(payload))
    return (fin, opcode, payload, idx + length)


# ---------------------------------------------------------------------------
# CDP client
# ---------------------------------------------------------------------------

class CDP:
    def __init__(self, ws: WebSocket):
        self.ws = ws
        self._id = 0
        self._events: deque = deque()

    def _next(self) -> int:
        self._id += 1
        return self._id

    def send(self, method: str, params: dict | None = None) -> int:
        cid = self._next()
        self.ws.send(json.dumps({"id": cid, "method": method,
                                 "params": params or {}}))
        return cid

    def call(self, method: str, params: dict | None = None, timeout: float = 10.0) -> dict:
        cid = self.send(method, params)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            msg = self.ws.recv_message(0.5)
            if msg is None:
                continue
            d = json.loads(msg)
            if d.get("id") == cid:
                return d
            if "method" in d:
                self._events.append(d)
        raise TimeoutError(f"CDP call timed out: {method}")

    def poll(self, timeout: float = 0.5) -> dict | None:
        if self._events:
            return self._events.popleft()
        msg = self.ws.recv_message(timeout)
        if msg is None:
            return None
        return json.loads(msg)


# ---------------------------------------------------------------------------
# Target discovery
# ---------------------------------------------------------------------------

def list_targets(host: str, port: int, timeout: float = 5.0) -> list[dict]:
    url = f"http://{host}:{port}/json"
    with urllib.request.urlopen(url, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


def pick_page_target(targets: list[dict]) -> dict | None:
    for t in targets:
        if t.get("type") == "page" and t.get("webSocketDebuggerUrl"):
            return t
    for t in targets:  # fall back to anything with a ws url
        if t.get("webSocketDebuggerUrl"):
            return t
    return None


# ---------------------------------------------------------------------------
# Capture driver
# ---------------------------------------------------------------------------

_SKIP_URL = re.compile(r"^(chrome-extension|chrome|devtools|debugger)://")


def collect_scripts(cdp: CDP, duration: float | None, stop_check=None,
                    min_len: int = 1, on_script=None) -> dict:
    """Run the scriptParsed/getScriptSource loop until `duration` elapses,
    stop_check() returns True, or KeyboardInterrupt. Returns {scriptId: {...}}."""
    cdp.call("Debugger.enable")
    cdp.call("Runtime.runIfWaitingForDebugger") if False else None

    scripts: dict[str, dict] = {}
    pending: dict[int, str] = {}
    start = time.monotonic()
    try:
        while True:
            if duration is not None and time.monotonic() - start > duration:
                break
            if stop_check is not None and stop_check():
                break
            msg = cdp.poll(0.5)
            if msg is None:
                continue
            if "method" in msg:
                if msg["method"] == "Debugger.scriptParsed":
                    p = msg.get("params", {})
                    sid = p.get("scriptId")
                    url = p.get("url", "")
                    if sid is None or _SKIP_URL.match(url or ""):
                        continue
                    scripts[sid] = {"url": url, "source": None}
                    rid = cdp.send("Debugger.getScriptSource", {"scriptId": sid})
                    pending[rid] = sid
            elif "id" in msg and msg["id"] in pending:
                sid = pending.pop(msg["id"])
                src = msg.get("result", {}).get("scriptSource", "")
                if src and len(src) >= min_len and sid in scripts:
                    scripts[sid]["source"] = src
                    if on_script:
                        on_script(scripts[sid])
    except KeyboardInterrupt:
        pass
    return {sid: s for sid, s in scripts.items() if s["source"]}


def scripts_to_inputs(scripts: dict) -> list[dict]:
    """Convert collected scripts to [{name, code}], deduped by source, with
    unique filesystem-safe names."""
    inputs: list[dict] = []
    seen_src: set[str] = set()
    used: set[str] = set()
    counter = 0
    for sid, s in scripts.items():
        code = s["source"]
        h = str(hash(code))
        if h in seen_src:
            continue
        seen_src.add(h)
        url = s.get("url") or ""
        name = os.path.basename(urlsplit(url).path) if url else ""
        if not name or not name.endswith((".js", ".mjs", ".cjs")):
            name = f"inline-{counter}.js"
            counter += 1
        safe = re.sub(r"[^A-Za-z0-9._-]", "_", name) or "script.js"
        if safe in used:
            stem, ext = os.path.splitext(safe)
            i = 1
            while f"{stem}-{i}{ext}" in used:
                i += 1
            safe = f"{stem}-{i}{ext}"
        used.add(safe)
        inputs.append({"name": safe, "code": code, "url": url})
    return inputs


def capture(port: int = 9222, out: str = "jscope-capture", host: str = "127.0.0.1",
            duration: float | None = None, quiet: bool = False) -> list[dict]:
    """Connect to Chrome's debug port, collect scripts while the user browses,
    and write them to `out`. Returns the list of {name, code, url} inputs."""
    try:
        targets = list_targets(host, port)
    except Exception as e:
        raise RuntimeError(
            f"could not reach Chrome debug endpoint at http://{host}:{port}/json "
            f"— start Chrome with --remote-debugging-port={port}  ({e})")
    target = pick_page_target(targets)
    if target is None:
        raise RuntimeError("no debuggable page target found (open a tab in Chrome)")

    ws = WebSocket.connect(target["webSocketDebuggerUrl"])
    cdp = CDP(ws)

    def _log(s):
        if not quiet:
            print(s)

    _log(f"connected to: {target.get('title') or target.get('url') or 'page'}")
    _log("collecting scripts — browse the target now; press Ctrl-C to stop.")

    def _on(s):
        _log(f"  + {s['url'] or '(inline)'}")

    scripts = collect_scripts(cdp, duration=duration, on_script=_on)
    ws.close()

    inputs = scripts_to_inputs(scripts)
    os.makedirs(out, exist_ok=True)
    for item in inputs:
        with open(os.path.join(out, item["name"]), "w", encoding="utf-8") as fh:
            fh.write(item["code"])
    _log(f"captured {len(inputs)} script(s) to {out}/")
    return inputs
