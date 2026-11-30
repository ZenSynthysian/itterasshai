import pytest

from itterasshai.bridge.registry import Registry


def make(fn, module):
    fn.__module__ = module
    return fn


def test_stop_handlers_sorted_by_order_then_name():
    r = Registry()
    r.on_stop("heap", order=90)(make(lambda c: 1, "m"))
    r.on_stop("regs", order=10)(make(lambda c: 1, "m"))
    r.on_stop("disasm", order=10)(make(lambda c: 1, "m"))
    assert [h.name for h in r.ordered_stop_handlers()] == ["disasm", "regs", "heap"]


def test_same_module_may_reregister_other_module_may_not():
    r = Registry()
    r.rpc("got.reset")(make(lambda p: 1, "plugins.got_watch"))
    r.rpc("got.reset")(make(lambda p: 2, "plugins.got_watch"))  # reload of the same plugin
    assert r.rpcs["got.reset"].fn({}) == 2
    with pytest.raises(ValueError, match="already registered by plugins.got_watch"):
        r.rpc("got.reset")(make(lambda p: 3, "plugins.other"))


def test_unregister_module_removes_only_its_entries():
    r = Registry()
    r.on_stop("got")(make(lambda c: 1, "plugins.got_watch"))
    r.rpc("got.reset")(make(lambda p: 1, "plugins.got_watch"))
    r.on_stop("regs")(make(lambda c: 1, "core.regs"))
    assert sorted(r.unregister_module("plugins.got_watch")) == ["got", "got.reset"]
    assert list(r.stop_handlers) == ["regs"]
    assert r.rpcs == {}


def test_rpc_main_thread_flag_defaults_true():
    r = Registry()
    r.rpc("a")(make(lambda p: 1, "m"))
    r.rpc("b", main_thread=False)(make(lambda p: 1, "m"))
    assert r.rpcs["a"].main_thread and not r.rpcs["b"].main_thread
