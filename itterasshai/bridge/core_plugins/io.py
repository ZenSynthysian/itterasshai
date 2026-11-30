"""Program I/O: the GUI pane shares pwnio's pty (docs/program-io.md).

pwnio (itterasshai/pwnio.py, or the user's own copy) owns the program's pty through its `Tube`.
At load time we wrap two Tube methods in memory, without editing pwnio.py:

- `_read_locked`: after pwnio reads program output into `rbuf`, copy the new
  bytes ("out"). `recv*` in the console still consumes `rbuf` as before.
- `send`: copy what is about to be sent ("in"), whether it came from the
  console (`sendline`) or from the pane (`io.write`).

The wrappers run in pwnio's reader thread with its lock held, so they only
put bytes on a queue. A pump thread batches the queue (bursts become a few
messages), numbers each chunk, keeps a replay buffer, and broadcasts
`io.data`.
"""

from __future__ import annotations

import base64
import collections
import queue
import threading
import time

import __main__

from itterasshai.bridge import events
from itterasshai.bridge.errors import BridgeError
from itterasshai.bridge.registry import rpc

IO_UNAVAILABLE = 1005
HISTORY_BYTES = 1 << 20  # replay buffer for reconnecting clients
BATCH_SECONDS = 0.012
BATCH_BYTES = 64 * 1024


class IoTap:
    def __init__(self):
        self.available = False
        self.seq = 0
        self._q: queue.SimpleQueue = queue.SimpleQueue()
        self._history: collections.deque = collections.deque()  # (seq, dir, tube, bytes)
        self._history_size = 0
        self._lock = threading.Lock()
        self._pump: threading.Thread | None = None

    # ---------------------------------------------------------------- install

    def install(self) -> bool:
        tube_cls = getattr(__main__, "Tube", None)
        if tube_cls is None or not hasattr(tube_cls, "_read_locked"):
            return False  # pwnio not loaded
        if not getattr(tube_cls, "_itt_tapped", False):
            q = self._q
            orig_read, orig_send = tube_cls._read_locked, tube_cls.send

            def _read_locked(tube, _orig=orig_read):
                before = len(tube.rbuf)
                got = _orig(tube)
                if got:
                    q.put(("out", id(tube), bytes(tube.rbuf[before:])))
                return got

            def send(tube, data, _orig=orig_send):
                q.put(("in", id(tube), bytes(data)))
                return _orig(tube, data)

            orig_init = tube_cls.__init__

            def __init__(tube, *a, _orig=orig_init, **kw):
                _orig(tube, *a, **kw)
                # A new program pty (`pio run`): tell the UI right away, before any output,
                # so it knows the program is pio-managed (continue &, pause via interrupt).
                events.broadcast("io.tube", {"tube": id(tube), "pty": getattr(tube, "slave", None)})

            tube_cls.__init__ = __init__
            tube_cls._read_locked = _read_locked
            tube_cls.send = send
            tube_cls._itt_tapped = True
        self.available = True
        self._pump = threading.Thread(target=self._pump_loop, daemon=True, name="itt-io-pump")
        self._pump.start()
        return True

    # ---------------------------------------------------------------- pump

    def _pump_loop(self) -> None:
        while True:
            first = self._q.get()
            batch = [first]
            size = len(first[2])
            deadline = time.monotonic() + BATCH_SECONDS
            while size < BATCH_BYTES and (left := deadline - time.monotonic()) > 0:
                try:
                    item = self._q.get(timeout=left)
                except queue.Empty:
                    break
                batch.append(item)
                size += len(item[2])
            for direction, tube, data in _merge(batch):
                self._emit(direction, tube, data)

    def _emit(self, direction: str, tube: int, data: bytes) -> None:
        with self._lock:
            self.seq += 1
            seq = self.seq
            self._history.append((seq, direction, tube, data))
            self._history_size += len(data)
            while self._history_size > HISTORY_BYTES and len(self._history) > 1:
                self._history_size -= len(self._history.popleft()[3])
        events.broadcast("io.data", _chunk(seq, direction, tube, data))

    def history(self, since: int) -> list[dict]:
        with self._lock:
            return [_chunk(*c) for c in self._history if c[0] > since]


def _merge(batch):
    """Join consecutive chunks with the same direction and tube."""
    out: list[list] = []
    for direction, tube, data in batch:
        if out and out[-1][0] == direction and out[-1][1] == tube:
            out[-1][2] += data
        else:
            out.append([direction, tube, bytearray(data)])
    return [(d, t, bytes(b)) for d, t, b in out]


def _chunk(seq: int, direction: str, tube: int, data: bytes) -> dict:
    return {"seq": seq, "dir": direction, "tube": tube, "b64": base64.b64encode(data).decode()}


def _current_tube():
    return getattr(__main__, "TUBE", None)


TAP = IoTap()
TAP.install()


@rpc("io.status", main_thread=False)
def io_status(params: dict) -> dict:
    tube = _current_tube()
    return {
        "available": TAP.available,
        "tube": id(tube) if tube is not None else None,
        "pty": getattr(tube, "slave", None),
        "seq": TAP.seq,
    }


@rpc("io.write", main_thread=False)
def io_write(params: dict) -> dict:
    """Send bytes to the program: {"b64": "..."} or {"text": "..."}. Same path as `send`."""
    if not TAP.available:
        raise BridgeError(IO_UNAVAILABLE, "pwnio is not loaded, so there is no shared program pty")
    tube = _current_tube()
    if tube is None or tube.closed:
        raise BridgeError(IO_UNAVAILABLE, "no program pty yet: start the program with `pio run` (or `pio run -b`)")
    data = base64.b64decode(params["b64"]) if "b64" in params else params["text"].encode()
    return {"pending": tube.send(data), "sent": len(data)}


@rpc("io.history", main_thread=False)
def io_history(params: dict) -> list:
    """Chunks after `since` (seq), for a client that (re)connects."""
    return TAP.history(int(params.get("since", 0)))
