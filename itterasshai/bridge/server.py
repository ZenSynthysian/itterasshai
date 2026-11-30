"""Websocket JSON-RPC server, running in background threads inside GDB.

Threads:
- one server thread (accept loop)
- per client: one reader thread (from websockets) that handles requests in
  order, and one writer thread that drains that client's outbound queue.

GDB's main thread only ever *enqueues* messages (broadcast), so a slow or
stuck client can never block GDB.
"""

from __future__ import annotations

import hmac
import queue
import re
import threading
from http import HTTPStatus
from urllib.parse import parse_qs, urlparse

import gdb
from websockets.exceptions import ConnectionClosed
from websockets.sync.server import ServerConnection, serve

from . import errors, jsonrpc
from .dispatch import DEFAULT_TIMEOUT, call_on_main
from .errors import BridgeError
from .registry import Registry

ALLOWED_ORIGINS = [None, re.compile(r"https?://(127\.0\.0\.1|localhost|\[::1\])(:\d+)?")]
OUTBOX_LIMIT = 4000  # queued messages per client before we drop it


class Client:
    def __init__(self, ws: ServerConnection):
        self.ws = ws
        self.outbox: queue.Queue[str | None] = queue.Queue(maxsize=OUTBOX_LIMIT)
        self.writer = threading.Thread(target=self._write_loop, daemon=True, name="itt-ws-writer")
        self.writer.start()

    def send(self, text: str) -> None:
        try:
            self.outbox.put_nowait(text)
        except queue.Full:
            self.close()  # too far behind; the UI reconnects and asks for a snapshot

    def _write_loop(self) -> None:
        while (text := self.outbox.get()) is not None:
            try:
                self.ws.send(text)
            except ConnectionClosed:
                return

    def close(self) -> None:
        try:
            self.outbox.put_nowait(None)
        except queue.Full:
            pass
        try:
            self.ws.close()
        except Exception:  # noqa: BLE001
            pass


class BridgeServer:
    def __init__(self, registry: Registry, token: str, host: str = "127.0.0.1", port: int = 0):
        self.registry = registry
        self.token = token
        self.clients: set[Client] = set()
        self.on_disconnect: list = []  # fn(client_id), called on GDB's main thread
        self._lock = threading.Lock()
        self._srv = serve(
            self._handle, host, port,
            origins=ALLOWED_ORIGINS, process_request=self._check_request,
            compression=None, max_size=16 * 1024 * 1024,
        )
        self.host, self.port = self._srv.socket.getsockname()[:2]
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True, name="itt-ws")

    @property
    def url(self) -> str:
        return f"ws://{self.host}:{self.port}/rpc"

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._srv.shutdown()
        for c in list(self.clients):
            c.close()

    # ------------------------------------------------------------ connection

    def _check_request(self, connection: ServerConnection, request):
        url = urlparse(request.path)
        if url.path != "/rpc":
            return connection.respond(HTTPStatus.NOT_FOUND, "not found\n")
        token = parse_qs(url.query).get("token", [""])[0]
        if not hmac.compare_digest(token.encode(), self.token.encode()):
            return connection.respond(HTTPStatus.FORBIDDEN, "bad token\n")
        return None

    def _handle(self, ws: ServerConnection) -> None:
        client = Client(ws)
        with self._lock:
            self.clients.add(client)
        try:
            for message in ws:
                reply = self.handle_text(message, client_id=id(client))
                if reply is not None:
                    client.send(reply)
        except ConnectionClosed:
            pass
        finally:
            with self._lock:
                self.clients.discard(client)
            client.close()
            # Drop what this client subscribed to (e.g. lazy slices). A page reload never says
            # goodbye, so this is the only reliable place. Runs on GDB's main thread, later.
            cid = id(client)
            for hook in list(self.on_disconnect):
                gdb.post_event(lambda hook=hook: hook(cid))

    def broadcast(self, method: str, params: dict) -> None:
        text = jsonrpc.notification(method, params)
        with self._lock:
            clients = list(self.clients)
        for c in clients:
            c.send(text)

    # ------------------------------------------------------------ requests

    def handle_text(self, text: str | bytes, client_id: int | None = None) -> str | None:
        req = jsonrpc.parse(text)
        if isinstance(req, str):
            return req
        req.params["_client"] = client_id  # reserved: lets methods keep per-client state
        method = self.registry.rpcs.get(req.method)
        if method is None:
            return jsonrpc.error(req.id, errors.METHOD_NOT_FOUND, f"unknown method {req.method!r}")
        try:
            if method.main_thread:
                result = call_on_main(lambda: method.fn(req.params), DEFAULT_TIMEOUT)
            else:
                result = method.fn(req.params)
        except BridgeError as e:
            return jsonrpc.error(req.id, e.code, e.message, e.data)
        except TimeoutError as e:
            return jsonrpc.error(req.id, errors.TIMEOUT, str(e))
        except gdb.error as e:
            msg = str(e)
            code = errors.RUNNING if "is running" in msg else errors.GDB_ERROR
            return jsonrpc.error(req.id, code, msg)
        except (KeyError, TypeError, ValueError) as e:
            return jsonrpc.error(req.id, errors.INVALID_PARAMS, f"{type(e).__name__}: {e}")
        except Exception as e:  # noqa: BLE001
            return jsonrpc.error(req.id, errors.INTERNAL_ERROR, f"{type(e).__name__}: {e}")
        return None if req.id is None else jsonrpc.response(req.id, result)
