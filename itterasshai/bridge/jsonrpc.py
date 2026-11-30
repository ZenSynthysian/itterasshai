"""JSON-RPC 2.0 framing. Pure functions, no GDB."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from . import errors


@dataclass
class Request:
    method: str
    params: dict
    id: int | str | None  # None means notification: no response is sent


def _dumps(obj: Any) -> str:
    return json.dumps(obj, separators=(",", ":"), default=str)


def response(req_id, result) -> str:
    return _dumps({"jsonrpc": "2.0", "id": req_id, "result": result})


def error(req_id, code: int, message: str, data=None) -> str:
    err = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return _dumps({"jsonrpc": "2.0", "id": req_id, "error": err})


def notification(method: str, params: dict) -> str:
    return _dumps({"jsonrpc": "2.0", "method": method, "params": params})


def parse(text: str | bytes) -> Request | str:
    """Return a Request, or an error response string to send back as-is."""
    try:
        msg = json.loads(text)
    except (ValueError, UnicodeDecodeError) as e:
        return error(None, errors.PARSE_ERROR, f"parse error: {e}")
    if not isinstance(msg, dict):
        return error(None, errors.INVALID_REQUEST, "batch requests are not supported")
    req_id = msg.get("id")
    if msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
        return error(req_id, errors.INVALID_REQUEST, "expected a JSON-RPC 2.0 request")
    if req_id is not None and not isinstance(req_id, (int, str)):
        return error(None, errors.INVALID_REQUEST, "id must be a number or string")
    params = msg.get("params", {})
    if params is None:
        params = {}
    if not isinstance(params, dict):
        return error(req_id, errors.INVALID_PARAMS, "params must be an object")
    return Request(method=msg["method"], params=params, id=req_id)
