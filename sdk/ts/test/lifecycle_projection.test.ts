// L1-D barrier (spec §11): an experiment whose `assigner` is `decision_api` — the lifecycle-owned exploration split
// decision-api draws — is never assigned by an SDK. It is never valid in an SDK document; if a producer ever put one
// there, the reader reads the unknown assigner as `unspecified` and the fail-soft rows apply in order (§3): the caller
// default, no receipt, no seq, while every other experiment in the same document keeps assigning. These tests run
// against the reader as released (0.2.0 knew nothing of `decision_api`), pinning the old-reader refusal that the
// integration plan relies on (IP r10.1 §4.4).

import assert from "node:assert/strict";
import { after, describe, test } from "node:test";
import type { FakeExperiment } from "../src/fake.ts";
import { EID, SPLIT_ARMS, harness, units } from "./_harness.ts";

const keepAlive = setInterval(() => {}, 1 << 30); // the client's timers are unref()ed (see client.test.ts)
after(() => clearInterval(keepAlive));

const QUIET = { flushAt: 1_000_000, flushIntervalMs: 2 ** 31 - 1, pollIntervalMs: 2 ** 31 - 1 };
const GATE = { live: "01J000000000000000000000D1", nosalt: "01J000000000000000000000D2",
  paused: "01J000000000000000000000D3", num: "01J000000000000000000000D4",
  null: "01J000000000000000000000D5" } as const;
const EXPLORE_ARMS = [{ variantId: "explore", weightBp: 500 }, { variantId: "control", weightBp: 9500 }];
const projected = (key: string, experimentId: string, o: Partial<FakeExperiment> = {}): FakeExperiment =>
  ({ key, decisionPoint: `dp.${key}`, experimentId, arms: EXPLORE_ARMS, ...o,
    extra: { assigner: "decision_api", ...o.extra } });

const PROJECTED: FakeExperiment[] = [
  projected("gate-live", GATE.live),
  projected("gate-nosalt", GATE.nosalt, { salt: null }), // the lifecycle projection carries no salt at all
  projected("gate-paused", GATE.paused, { state: "paused" }),
  projected("gate-num", GATE.num, { extra: { assigner: 3 } }), // a non-string assigner is also unspecified
  projected("gate-null", GATE.null, { extra: { assigner: null } }),
];
const EXPERIMENTS: FakeExperiment[] = [
  { key: "checkout", decisionPoint: "dp.checkout", experimentId: EID.split, arms: SPLIT_ARMS }, ...PROJECTED];

const CASES: [name: string, experimentId: string, reason: string][] = [
  ["gate-live", GATE.live, "config_invalid"], // live, valid salt and arms: only the assigner is wrong
  ["dp.gate-live", GATE.live, "config_invalid"], // found by decision_point too
  ["gate-nosalt", GATE.nosalt, "salt_absent"], // row 6 precedes row 7
  ["gate-paused", GATE.paused, "paused"], // row 4 precedes row 7
  ["gate-num", GATE.num, "config_invalid"],
  ["gate-null", GATE.null, "config_invalid"],
];

describe("a decision_api experiment is never assigned (old-reader refusal)", () => {
  for (const [name, experimentId, reason] of CASES) {
    test(`${name} → ${reason}, default, no receipt, no seq`, async () => {
      const h = harness({ experiments: EXPERIMENTS, client: QUIET });
      await h.client.start();
      const s0 = h.client.stats();
      for (const u of units(200)) {
        const a = h.client.evaluate(name, u, "safe");
        assert.deepEqual(
          [a.value, a.outcome, a.reason, a.variantId, a.receiptId, a.evidenceGrade, a.propensity, a.experimentId],
          ["safe", "default", reason, null, null, null, 1, experimentId]);
      }
      const s1 = h.client.stats();
      assert.equal(s1.receipts_written, s0.receipts_written);
      assert.equal(s1.receipts_buffered, s0.receipts_buffered);
      assert.equal((s1.evaluations[reason] ?? 0) - (s0.evaluations[reason] ?? 0), 200);
      // the sibling in the same document still assigns; the only receipt ever uploaded is its own (seq 0)
      assert.equal(h.client.evaluate("checkout", "user-0", "safe").outcome, "variant");
      await h.client.flush();
      const seqs = h.collector.batches.flatMap((b) =>
        ((b as { receipts?: { canonical: string }[] }).receipts ?? []).map((r) => JSON.parse(r.canonical)));
      assert.deepEqual(seqs.map((r) => [r.experiment_id, r.seq]), [[EID.split, 0]]);
      await h.client.close();
    });
  }
});
