"""M1 (security-hardening W0): a revoked SDK key (R10.7 `credential_inactive`) is final, and a closed client holds no
key material."""

from __future__ import annotations

import gc
import time

import pytest
from _env import make_env, ready
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from seam_branchpoint import EVENT_STALE, Response, SdkKey

REVOKED = Response(401, b'{"error":"credential_inactive"}')


def _cp_calls(env) -> int:
    return len(env.cp.calls)


@pytest.mark.parametrize("route", ["document", "certificates"])
def test_a_revoked_key_stops_every_assignment_call(route):
    env = ready(make_env())
    events: list[str] = []
    env.client.add_listener(events.append)
    env.client.check_state()
    assert env.client.evaluate("checkout", "user-1").reason == "assigned"  # attested while the key is live
    env.cp.script(route, REVOKED)
    got = env.client.refresh_document() if route == "document" else env.client.renew_certificate()
    assert got == "credential_inactive"
    n = _cp_calls(env)
    # the cached document and the still-valid certificate are gone: the unattested default, no receipt
    a = env.client.evaluate("checkout", "user-1", default="d")
    assert (a.value, a.reason, a.receipt_id, a.evidence_grade) == ("d", "config_unavailable", None, None)
    assert not env.client.has_document()
    assert EVENT_STALE in events
    # no retry: neither the worker schedule nor a manual call reaches the CP again
    env.clock.advance(10 * 3_600_000)
    for _ in range(3):
        env.client._tick()
    assert env.client.refresh_document() == "credential_inactive"
    assert env.client.renew_certificate() == "credential_inactive"
    assert _cp_calls(env) == n
    s = env.client.stats()
    assert s["sdk_key_revoked"] is True and s["document_version"] is None and s["certificate_digest"] is None
    # no key material is left on a revoked client
    assert env.client._sdk_key is None and env.client._key is None and env.client._slot is None
    env.client.close()


@pytest.mark.parametrize("answer", [Response(401, b'{"error":"unauthorized"}'), Response(403, b'{"error":"forbidden"}')])
def test_unauthorized_and_forbidden_are_not_revocation(answer):
    env = ready(make_env())
    env.cp.script("document", answer)
    assert env.client.refresh_document() in ("unauthorized", "forbidden")
    assert env.client.evaluate("checkout", "user-1").reason == "assigned"  # the cache and certificate keep serving
    assert env.client.stats()["sdk_key_revoked"] is False
    assert env.client.refresh_document() == "not_modified"  # still polls
    env.client.close()


def test_receipts_attested_before_revocation_still_upload():
    env = ready(make_env())
    assert env.client.evaluate("checkout", "user-1").reason == "assigned"
    env.cp.script("document", REVOKED)
    env.client.refresh_document()
    assert env.client.flush() == "sent"
    assert env.client.stats()["receipts_uploaded"] == 1
    env.client.close()


def test_a_running_worker_makes_no_cp_call_after_revocation():
    env = make_env(real_clocks=True, poll_interval_ms=5, backoff_base_ms=1, backoff_cap_ms=4)
    env.client.start()
    assert env.client.wait_ready(5.0)
    env.cp.script("document", REVOKED)
    deadline = time.monotonic() + 5
    while not env.client.stats()["sdk_key_revoked"] and time.monotonic() < deadline:
        time.sleep(0.005)
    assert env.client.stats()["sdk_key_revoked"]
    time.sleep(0.05)  # let any call that was already in flight land
    n = _cp_calls(env)
    time.sleep(0.2)  # ~40 poll intervals
    assert _cp_calls(env) == n
    assert env.client.stats()["worker_alive"]  # it keeps draining buffered receipts
    env.client.close()


def test_a_closed_client_holds_no_key():
    env = ready(make_env())
    env.client.evaluate("checkout", "user-1")
    env.client.close()
    c = env.client
    assert c._sdk_key is None and c._key is None and c._slot is None
    assert all(s.key is None for s in c._uploader.slots)
    # nothing reachable from the client is an SDK key or an Ed25519 private key (the transport is the caller's; the fake
    # one holds the fake CP's signing keys)
    seen, stack = {id(env.transport)}, [c]
    while stack:
        o = stack.pop()
        if id(o) in seen:
            continue
        seen.add(id(o))
        assert not isinstance(o, (SdkKey, Ed25519PrivateKey)), type(o)
        stack.extend(r for r in gc.get_referents(o) if not isinstance(r, type)
                     and (type(r).__module__ != "builtins" or isinstance(r, (dict, list, tuple, set, frozenset))))
    assert c.refresh_document() == "closed" and c.renew_certificate() == "closed"


def test_a_304_answered_as_the_key_is_revoked_reinstalls_nothing():
    """Revocation lands from the other route between the 304's revoked check and its re-install: nothing is put back."""
    env = ready(make_env())
    c = env.client
    orig_doc, orig_mono = env.cp.get_document, c._mono
    armed = [False]

    def get_document(token, inm):
        r = orig_doc(token, inm)
        armed[0] = r.status == 304
        return r

    def mono():
        if armed[0]:  # first clock read after the answer: past the post-call check, before the 304 install
            armed[0] = False
            c._revoke()
        return orig_mono()

    env.cp.get_document, c._mono = get_document, mono
    assert c.refresh_document() == "credential_inactive"
    assert c._snap is None and not c.has_document()
    a = c.evaluate("checkout", "user-1", default="d")
    assert (a.value, a.reason, a.receipt_id) == ("d", "config_unavailable", None)
    c.close()


@pytest.mark.parametrize("route", ["document", "certificates"])
def test_a_stale_listener_calling_a_route_during_revocation_does_not_deadlock(route):
    """Lock order: a STALE listener (under `_emit_lock`) calls a route while the worker holds that route's lock and is
    told the key is revoked. The revocation must not wait on `_emit_lock` while holding the route lock."""
    import threading

    env = ready(make_env())
    c = env.client
    c.check_state()
    inside, go = threading.Event(), threading.Event()

    def blocked(*a):
        inside.set()
        go.wait(5)
        return REVOKED

    if route == "document":
        env.cp.get_document = blocked
        call = c.refresh_document
    else:
        env.cp.post_certificate = blocked
        call = c.renew_certificate
    worker = threading.Thread(target=call, daemon=True)
    worker.start()
    assert inside.wait(5)
    answers: list[str] = []

    def listener(ev):
        if ev == EVENT_STALE and not answers:
            go.set()
            answers.append(call())  # waits for the worker to release the route lock

    c.add_listener(listener)
    env.clock.advance(10 * 3_600_000)  # the cached document goes stale: check_state fires STALE under _emit_lock
    done = threading.Event()
    threading.Thread(target=lambda: (c.check_state(), done.set()), daemon=True).start()
    assert done.wait(5), "deadlock: listener holds _emit_lock, revocation holds the route lock"
    worker.join(5)
    assert not worker.is_alive()
    assert answers == ["credential_inactive"] and c.stats()["sdk_key_revoked"] is True
    c.close()
