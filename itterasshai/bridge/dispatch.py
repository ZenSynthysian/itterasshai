"""Run work on GDB's main thread. The GDB Python API is not thread-safe, so every
call into gdb/pwndbg from the websocket threads goes through call_on_main()."""

from __future__ import annotations

import concurrent.futures
import threading
from typing import Any, Callable

import gdb

DEFAULT_TIMEOUT = 5.0


def on_main_thread() -> bool:
    # GDB's Python runs on threading.main_thread() (checked by the tests).
    return threading.current_thread() is threading.main_thread()


def call_on_main(fn: Callable[[], Any], timeout: float = DEFAULT_TIMEOUT) -> Any:
    """Run fn() on GDB's main thread and return its result (or raise its exception).

    Raises TimeoutError if the main thread doesn't get to it in `timeout` seconds,
    e.g. while GDB is busy loading symbols. The posted call still runs later; its
    result is then dropped.
    """
    if on_main_thread():
        return fn()
    fut: concurrent.futures.Future = concurrent.futures.Future()

    def run():
        if not fut.set_running_or_notify_cancel():
            return
        try:
            fut.set_result(fn())
        except BaseException as e:  # noqa: BLE001 - hand every failure back to the caller
            fut.set_exception(e)

    gdb.post_event(run)
    try:
        return fut.result(timeout)
    except concurrent.futures.TimeoutError:
        fut.cancel()
        raise TimeoutError(f"GDB main thread did not respond within {timeout}s") from None
