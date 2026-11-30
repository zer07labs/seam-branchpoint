"""Subject erasure (docs/erasure.md): the SDK holds nothing a purge waits on. After evaluations and an accepted flush,
no raw unit string is reachable from the client, and the upload buffer is empty. The unit is built at runtime, so no
interned literal can produce a false hit, and the walk starts at the client and never enters the fakes (the fake
collector holds the uploaded receipts, which carry only `unit_tag`).

Limits (docs/erasure.md): the walk does not enter functions, closures, classes, modules or thread frames, and does not
look inside bytes, so a unit kept there would go undetected."""

from __future__ import annotations

import gc
import secrets
import types

from _env import EID_SPLIT, make_env, ready

import seam_branchpoint._fake as fake

_OPAQUE = (types.ModuleType, type, types.FunctionType, types.BuiltinFunctionType, types.CodeType,
           types.MethodWrapperType, types.WrapperDescriptorType, types.GetSetDescriptorType)


def _reachable_strings(root: object) -> list[str]:
    """Every str reachable from `root`, not descending into modules, classes, functions or the fakes."""
    seen: set[int] = set()
    out: list[str] = []
    stack = [root]
    while stack:
        o = stack.pop()
        if id(o) in seen:
            continue
        seen.add(id(o))
        if isinstance(o, str):
            out.append(o)
            continue
        if isinstance(o, (bytes, bytearray, int, float, bool)) or o is None or isinstance(o, _OPAQUE):
            continue
        if getattr(type(o), "__module__", "") == fake.__name__:
            continue
        stack.extend(gc.get_referents(o))
    return out


def _unit() -> str:
    return "erasure-subject-" + secrets.token_hex(12)


def _contains(strings: list[str], unit: str) -> bool:
    return any(unit in s for s in strings)


def test_no_raw_unit_is_reachable_after_evaluations_and_a_flush():
    env = ready(make_env())
    c = env.client
    unit = _unit()
    for key in ("checkout", "dp.checkout", "no-such-flag"):
        for _ in range(3):
            a = c.evaluate(key, unit, default="safe")
            del a
    assert c.stats()["receipts_written"] >= 1
    c.flush()
    s = c.stats()
    assert s["receipts_buffered"] == 0  # the bounded buffer drained into an accepted upload
    assert env.uploaded_receipts() and all(unit not in str(r) for r in env.uploaded_receipts())
    strings = _reachable_strings(c)
    assert EID_SPLIT in strings  # the walk reaches the cached document, so it is not shallow
    assert not _contains(strings, unit)


def test_the_walk_finds_a_retained_unit():
    """The check above is not vacuous: a client made to retain the unit is caught."""
    env = ready(make_env())
    c = env.client
    unit = _unit()
    c.evaluate("checkout", unit, default="safe")
    assert not _contains(_reachable_strings(c), unit)
    c._retained_for_test = {"nested": [("x", unit)]}  # simulate a client that keeps the unit
    assert _contains(_reachable_strings(c), unit)
