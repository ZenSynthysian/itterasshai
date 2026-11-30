import json

from itterasshai.bridge import errors, jsonrpc as rpc


def err_code(text):
    return json.loads(text)["error"]["code"]


def test_parse_valid_request():
    req = rpc.parse('{"jsonrpc":"2.0","id":7,"method":"session.hello","params":{"a":1}}')
    assert isinstance(req, rpc.Request)
    assert (req.method, req.params, req.id) == ("session.hello", {"a": 1}, 7)


def test_params_default_to_empty_dict():
    req = rpc.parse('{"jsonrpc":"2.0","id":"x","method":"m"}')
    assert req.params == {}
    assert rpc.parse('{"jsonrpc":"2.0","id":1,"method":"m","params":null}').params == {}


def test_notification_has_no_id():
    req = rpc.parse('{"jsonrpc":"2.0","method":"m"}')
    assert req.id is None


def test_parse_errors():
    assert err_code(rpc.parse("{not json")) == errors.PARSE_ERROR
    assert err_code(rpc.parse(b"\xff\xfe")) == errors.PARSE_ERROR
    assert err_code(rpc.parse("[1,2]")) == errors.INVALID_REQUEST
    assert err_code(rpc.parse('{"id":1,"method":"m"}')) == errors.INVALID_REQUEST  # missing jsonrpc
    assert err_code(rpc.parse('{"jsonrpc":"2.0","id":1}')) == errors.INVALID_REQUEST  # missing method
    assert err_code(rpc.parse('{"jsonrpc":"2.0","id":[1],"method":"m"}')) == errors.INVALID_REQUEST
    assert err_code(rpc.parse('{"jsonrpc":"2.0","id":1,"method":"m","params":[1]}')) == errors.INVALID_PARAMS


def test_error_keeps_request_id():
    out = json.loads(rpc.parse('{"jsonrpc":"2.0","id":42,"method":"m","params":3}'))
    assert out["id"] == 42


def test_response_and_notification_shapes():
    assert json.loads(rpc.response(1, {"x": 2})) == {"jsonrpc": "2.0", "id": 1, "result": {"x": 2}}
    assert json.loads(rpc.notification("state.update", {"slice": "regs"})) == {
        "jsonrpc": "2.0", "method": "state.update", "params": {"slice": "regs"},
    }
    e = json.loads(rpc.error(3, errors.RUNNING, "running", {"hint": "pause"}))
    assert e["error"] == {"code": errors.RUNNING, "message": "running", "data": {"hint": "pause"}}
