"""L1-D barrier (spec §11): an experiment whose `assigner` is `decision_api` — the lifecycle-owned exploration split
that decision-api draws — is never assigned by an SDK. It is never valid in an SDK document; if a producer ever put
one there, a reader reads the unknown assigner as `unspecified` and the fail-soft rows apply in order (§3): the
caller default, no receipt, no `seq`, while every other experiment in the same document keeps assigning.

These tests run against the reader as released (0.2.0 had no knowledge of `decision_api`), so they pin the old-reader
refusal the integration plan relies on (IP r10.1 §4.4)."""

from __future__ import annotations

import pytest

from _env import EID_SPLIT, L2_ARMS, SALT, make_env, ready

from seam_branchpoint._fake import experiment_json

EID_LIVE = "01JBP9000000000000000000D1"
EID_NOSALT = "01JBP9000000000000000000D2"
EID_PAUSED = "01JBP9000000000000000000D3"
EID_NUM = "01JBP9000000000000000000D4"
EID_NULL = "01JBP9000000000000000000D5"

EXPLORE_ARMS = [("explore", 500), ("control", 9500)]


def _projected(key: str, eid: str, **kw) -> dict:
    return experiment_json(key, eid, SALT, EXPLORE_ARMS, assigner="decision_api", decision_point=f"dp.{key}", **kw)


def _experiments() -> list[dict]:
    no_salt = _projected("gate-nosalt", EID_NOSALT)
    del no_salt["salt_hex"]  # the lifecycle projection carries no salt at all
    numeric = _projected("gate-num", EID_NUM)
    numeric["assigner"] = 3  # a non-string assigner (e.g. a proto enum number leaked as JSON) is also unspecified
    null = _projected("gate-null", EID_NULL)
    null["assigner"] = None
    return [
        experiment_json("checkout", EID_SPLIT, SALT, L2_ARMS, decision_point="dp.checkout"),
        _projected("gate-live", EID_LIVE),
        no_salt,
        _projected("gate-paused", EID_PAUSED, state="paused"),
        numeric,
        null,
    ]


CASES = [
    ("gate-live", EID_LIVE, "config_invalid"),      # live, valid salt and arms: only the assigner is wrong
    ("dp.gate-live", EID_LIVE, "config_invalid"),   # found by decision_point too
    ("gate-nosalt", EID_NOSALT, "salt_absent"),     # row 6 precedes row 7
    ("gate-paused", EID_PAUSED, "paused"),          # row 4 precedes row 7
    ("gate-num", EID_NUM, "config_invalid"),
    ("gate-null", EID_NULL, "config_invalid"),
]


@pytest.fixture
def env():
    return ready(make_env(experiments=_experiments()))


def _chain_state(c):
    s = c.stats()
    return dict(c._chain._heads), s["receipts_written"], s["receipts_buffered"]


@pytest.mark.parametrize(("name", "eid", "reason"), CASES)
def test_decision_api_assigner_is_never_assigned(env, name, eid, reason):
    c = env.client
    before, n0 = _chain_state(c), c.stats()["evaluations"].get(reason, 0)
    for i in range(200):
        a = c.evaluate(name, f"unit-{i}", default="safe")
        assert (a.value, a.outcome, a.reason, a.variant_id, a.receipt_id, a.evidence_grade) == \
            ("safe", "default", reason, None, None, None)
        assert a.propensity == 1.0
        assert a.experiment_id == eid
    assert _chain_state(c) == before  # no receipt written or buffered, no seq consumed
    assert c.stats()["evaluations"][reason] - n0 == 200
    # the sibling in the same document still assigns and receipts
    a = c.evaluate("checkout", "unit-0")
    assert a.outcome == "variant" and a.receipt_id is not None and a.experiment_id == EID_SPLIT


def test_sibling_experiment_still_assigns_and_receipts(env):
    c = env.client
    for name, _, _ in CASES:
        c.evaluate(name, "unit-0")
    a = c.evaluate("checkout", "unit-0")
    assert a.outcome == "variant" and a.receipt_id is not None and a.experiment_id == EID_SPLIT
    c.flush()
    uploaded = env.uploaded_receipts()
    assert uploaded and {r["experiment_id"] for r in uploaded} == {EID_SPLIT}
