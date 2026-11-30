"""Launcher HTTP + websocket server (one port).

- GET /, /assets/...         the built UI (ui/dist), no token needed (it holds no secrets)
- WS  /pty/gdb?token=...     the GDB console: binary frames are raw terminal bytes in
                             both directions; text frames are JSON control messages:
                               client → {"type":"resize","cols":N,"rows":N}
                               server → {"type":"config","bridge":URL|null,"token":...}
                               server → {"type":"exit","code":N}
"""

from __future__ import annotations

import hmac
import json
import mimetypes
import os
import queue
import re
import threading
from http import HTTPStatus
from urllib.parse import parse_qs, unquote, urlparse

from websockets.datastructures import Headers
from websockets.exceptions import ConnectionClosed
from websockets.http11 import Response
from websockets.sync.server import ServerConnection, serve

from .ptyproc import PtyProcess

ALLOWED_ORIGINS = [None, re.compile(r"https?://(127\.0\.0\.1|localhost|\[::1\])(:\d+)?")]

STALE_PAGE = b"""<!doctype html><meta charset=utf-8><title>Itterasshai: old session</title>
<body style="font:14px system-ui;background:#0F1A38;color:#F4E9F0;padding:40px">
<h1>This link is from an old session (or has no token)</h1><p>Each <code>itterasshai</code> run has a new token.
Open the full URL the launcher printed in your terminal, including <code>?token=...</code>, or start it again.</p>"""

FALLBACK_PAGE = b"""<!doctype html><meta charset=utf-8><title>Itterasshai</title>
<body style="font:14px system-ui;background:#0F1A38;color:#F4E9F0;padding:40px">
<h1>Itterasshai</h1><p>The UI is not built yet. Run <code>make ui</code> in the repo,
or start the dev server with <code>make ui-dev</code> and use the URL the launcher prints.</p>"""


class LauncherServer:
    def __init__(self, pty: PtyProcess, token: str, ui_dir: str | None, host="127.0.0.1", port=0):
        self.pty = pty
        self.token = token
        self.ui_dir = os.path.realpath(ui_dir) if ui_dir and os.path.isdir(ui_dir) else None
        self.bridge_url: str | None = None
        self._clients: set = set()
        self._lock = threading.Lock()
        self._srv = serve(
            self._handle, host, port, origins=ALLOWED_ORIGINS,
            process_request=self._process_request, compression=None, max_size=1 << 20,
        )
        self.host, self.port = self._srv.socket.getsockname()[:2]

    @property
    def http_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def serve_in_thread(self) -> None:
        threading.Thread(target=self._srv.serve_forever, daemon=True, name="launcher-http").start()

    def shutdown(self) -> None:
        self._srv.shutdown()

    # ---------------------------------------------------------------- HTTP

    def _process_request(self, connection: ServerConnection, request):
        url = urlparse(request.path)
        if url.path.startswith("/pty/"):
            token = parse_qs(url.query).get("token", [""])[0]
            if not hmac.compare_digest(token.encode(), self.token.encode()):
                return connection.respond(HTTPStatus.FORBIDDEN, "bad token\n")
            if url.path != "/pty/gdb":
                return connection.respond(HTTPStatus.NOT_FOUND, "not found\n")
            return None  # continue the websocket handshake
        token = parse_qs(url.query).get("token", [None])[0]
        # No token (a bookmark of the bare address) or an old one (browser history): explain instead
        # of loading a UI whose websockets would all get 403 and sit at "connecting…" forever.
        if url.path in ("/", "/index.html") and (token is None or not hmac.compare_digest(token.encode(), self.token.encode())):
            return _response(200, STALE_PAGE, "text/html; charset=utf-8")
        return self._static(url.path)

    def _static(self, path: str) -> Response:
        if self.ui_dir is None:
            return _response(200, FALLBACK_PAGE, "text/html; charset=utf-8")
        rel = unquote(path).lstrip("/") or "index.html"
        full = os.path.realpath(os.path.join(self.ui_dir, rel))
        if not full.startswith(self.ui_dir + os.sep) or not os.path.isfile(full):
            full = os.path.join(self.ui_dir, "index.html")  # SPA fallback
        ctype = mimetypes.guess_type(full)[0] or "application/octet-stream"
        if ctype.startswith("text/") or ctype in ("application/javascript", "application/json"):
            ctype += "; charset=utf-8"
        with open(full, "rb") as f:
            body = f.read()
        cache = "no-cache" if full.endswith("index.html") else "public, max-age=31536000, immutable"
        return _response(200, body, ctype, cache)

    # ---------------------------------------------------------------- websocket

    def set_bridge(self, url: str) -> None:
        self.bridge_url = url
        self._broadcast_text(self._config())

    def _config(self) -> str:
        return json.dumps({"type": "config", "bridge": self.bridge_url, "token": self.token})

    def _broadcast_text(self, text: str) -> None:
        with self._lock:
            clients = list(self._clients)
        for q in clients:
            _offer(q, text)

    def _handle(self, ws: ServerConnection) -> None:
        out: queue.Queue = queue.Queue(maxsize=4096)

        def on_output(data: bytes | None):
            if data is None:
                _offer(out, json.dumps({"type": "exit", "code": self.pty.exit_code}))
                _offer(out, None)
            else:
                _offer(out, data)

        def writer():
            while (item := out.get()) is not None:
                try:
                    ws.send(item)
                except ConnectionClosed:
                    return
            try:
                ws.close()
            except Exception:  # noqa: BLE001
                pass

        scrollback = self.pty.subscribe(on_output)
        with self._lock:
            self._clients.add(out)
        _offer(out, self._config())
        if scrollback:
            _offer(out, scrollback)
        threading.Thread(target=writer, daemon=True, name="pty-ws-writer").start()
        try:
            for msg in ws:
                if isinstance(msg, bytes):
                    self.pty.write(msg)
                    continue
                try:
                    ctl = json.loads(msg)
                except ValueError:
                    continue
                if ctl.get("type") == "resize":
                    self.pty.resize(int(ctl["cols"]), int(ctl["rows"]))
                elif ctl.get("type") == "input":
                    self.pty.write(str(ctl["data"]).encode())
        except ConnectionClosed:
            pass
        finally:
            self.pty.unsubscribe(on_output)
            with self._lock:
                self._clients.discard(out)
            _offer(out, None)


def _offer(q: queue.Queue, item) -> None:
    try:
        q.put_nowait(item)
    except queue.Full:
        pass  # a stuck browser tab loses output; it can reload to get the scrollback


def _response(status: int, body: bytes, ctype: str, cache: str = "no-cache") -> Response:
    headers = Headers([
        ("Content-Type", ctype), ("Content-Length", str(len(body))), ("Cache-Control", cache),
        ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"),
    ])
    return Response(status, HTTPStatus(status).phrase, headers, body)
