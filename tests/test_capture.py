"""CDP capture tests: WebSocket framing, CDP dispatch, and a full end-to-end
run against a mock Chrome (HTTP /json + RFC-6455 WebSocket speaking CDP)."""
import base64
import hashlib
import json
import socket
import threading
import time
import unittest

from jscope import capture as cap
from jscope.capture import WebSocket, CDP, _parse_frame, scripts_to_inputs, collect_scripts

_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


# --------------------------------------------------------------------------
# Unit: frame parsing / masking
# --------------------------------------------------------------------------

def _server_frame(text: str) -> bytes:
    data = text.encode()
    h = bytearray([0x81])  # FIN + text, unmasked (server->client)
    n = len(data)
    if n < 126:
        h.append(n)
    elif n < 65536:
        h.append(126)
        h += n.to_bytes(2, "big")
    else:
        h.append(127)
        h += n.to_bytes(8, "big")
    return bytes(h) + data


class TestFraming(unittest.TestCase):
    def test_client_send_is_masked_and_roundtrips(self):
        sent = bytearray()

        class FakeSock:
            def sendall(self, b): sent.extend(b)
        ws = WebSocket(FakeSock())
        ws.send("hello")
        # bit 0x80 of second byte = mask flag must be set on client frames
        self.assertTrue(sent[1] & 0x80)
        parsed = _parse_frame(bytearray(sent))
        self.assertIsNotNone(parsed)
        fin, opcode, payload, _ = parsed
        self.assertEqual(payload.decode(), "hello")

    def test_parse_server_frame(self):
        buf = bytearray(_server_frame("world"))
        fin, opcode, payload, consumed = _parse_frame(buf)
        self.assertEqual(payload.decode(), "world")
        self.assertEqual(consumed, len(buf))

    def test_incomplete_frame_returns_none(self):
        self.assertIsNone(_parse_frame(bytearray(b"\x81")))


# --------------------------------------------------------------------------
# Unit: CDP dispatch and collect loop with a fake transport
# --------------------------------------------------------------------------

class FakeWS:
    def __init__(self, messages):
        self._out = list(messages)
        self.sent = []

    def send(self, text):
        self.sent.append(json.loads(text))

    def recv_message(self, timeout=0.5):
        return self._out.pop(0) if self._out else None


class TestCollect(unittest.TestCase):
    def test_scripts_to_inputs_dedup_and_names(self):
        scripts = {
            "1": {"url": "https://x.io/static/app.js", "source": "A();"},
            "2": {"url": "", "source": "B();"},
            "3": {"url": "https://x.io/other/app.js", "source": "A();"},  # dup source
        }
        inputs = scripts_to_inputs(scripts)
        names = [i["name"] for i in inputs]
        self.assertEqual(len(inputs), 2)          # dup source dropped
        self.assertIn("app.js", names)
        self.assertTrue(any(n.startswith("inline-") for n in names))

    def test_collect_loop_assembles_sources(self):
        # enable response, one scriptParsed event, then a getScriptSource reply
        msgs = [
            json.dumps({"id": 1, "result": {}}),  # Debugger.enable
            json.dumps({"method": "Debugger.scriptParsed",
                        "params": {"scriptId": "42", "url": "https://x.io/a.js"}}),
            json.dumps({"id": 2, "result": {"scriptSource": "alert(1);"}}),
        ]
        cdp = CDP(FakeWS(msgs))
        scripts = collect_scripts(cdp, duration=1.0)
        self.assertIn("42", scripts)
        self.assertEqual(scripts["42"]["source"], "alert(1);")


# --------------------------------------------------------------------------
# Integration: full run against a mock Chrome
# --------------------------------------------------------------------------

class MockChrome:
    """Serves GET /json and a CDP WebSocket that emits two scripts."""

    def __init__(self):
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(5)
        self.port = self.srv.getsockname()[1]
        self._stop = False
        self.t = threading.Thread(target=self._serve, daemon=True)

    def start(self):
        self.t.start()

    def stop(self):
        self._stop = True
        try:
            self.srv.close()
        except Exception:
            pass

    def _serve(self):
        while not self._stop:
            try:
                conn, _ = self.srv.accept()
            except Exception:
                return
            try:
                self._handle(conn)
            except Exception:
                pass
            finally:
                try:
                    conn.close()
                except Exception:
                    pass

    def _handle(self, conn):
        conn.settimeout(3.0)
        req = b""
        while b"\r\n\r\n" not in req:
            chunk = conn.recv(4096)
            if not chunk:
                return
            req += chunk
        head = req.decode("latin1")
        line = head.split("\r\n", 1)[0]
        if line.startswith("GET /json"):
            ws_url = f"ws://127.0.0.1:{self.port}/devtools/page/1"
            body = json.dumps([{
                "type": "page", "title": "Mock", "url": "https://x.io/",
                "webSocketDebuggerUrl": ws_url,
            }]).encode()
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                         b"Content-Length: " + str(len(body)).encode() +
                         b"\r\n\r\n" + body)
            return
        # WebSocket upgrade
        key = ""
        for h in head.split("\r\n"):
            if h.lower().startswith("sec-websocket-key:"):
                key = h.split(":", 1)[1].strip()
        accept = base64.b64encode(
            hashlib.sha1((key + _GUID).encode()).digest()).decode()
        conn.sendall(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
            b"Connection: Upgrade\r\nSec-WebSocket-Accept: " +
            accept.encode() + b"\r\n\r\n")
        self._cdp_loop(conn)

    def _cdp_loop(self, conn):
        buf = bytearray()
        sources = {"1": "const k='sk_live_deadbeef1234567890abcd';",
                   "2": "eval(location.hash);"}

        def send(obj):
            conn.sendall(_server_frame(json.dumps(obj)))

        def read_msg():
            nonlocal buf
            while True:
                fr = _parse_frame(buf)
                if fr is not None:
                    fin, op, payload, consumed = fr
                    del buf[:consumed]
                    if op == 0x8:
                        return None
                    if op == 0x1:
                        return json.loads(payload.decode())
                    continue
                try:
                    data = conn.recv(4096)
                except socket.timeout:
                    return None
                if not data:
                    return None
                buf += data

        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            msg = read_msg()
            if msg is None:
                break
            method = msg.get("method")
            cid = msg.get("id")
            if method == "Debugger.enable":
                send({"id": cid, "result": {}})
                send({"method": "Debugger.scriptParsed",
                      "params": {"scriptId": "1", "url": "https://x.io/app.js"}})
                send({"method": "Debugger.scriptParsed",
                      "params": {"scriptId": "2", "url": ""}})  # inline/injected
            elif method == "Debugger.getScriptSource":
                sid = msg["params"]["scriptId"]
                send({"id": cid, "result": {"scriptSource": sources.get(sid, "")}})


class TestEndToEnd(unittest.TestCase):
    def test_capture_against_mock_chrome(self):
        mock = MockChrome()
        mock.start()
        try:
            inputs = cap.capture(port=mock.port, out=self._tmp(), duration=1.5,
                                 quiet=True)
        finally:
            mock.stop()
        codes = "\n".join(i["code"] for i in inputs)
        # both a real .js and an injected (empty-url) inline script were captured
        self.assertGreaterEqual(len(inputs), 2)
        self.assertIn("sk_live_deadbeef1234567890abcd", codes)
        self.assertIn("eval(location.hash)", codes)

    def _tmp(self):
        import tempfile
        d = tempfile.mkdtemp(prefix="jscope-cap-")
        self.addCleanup(lambda: __import__("shutil").rmtree(d, ignore_errors=True))
        return d


if __name__ == "__main__":
    unittest.main()
