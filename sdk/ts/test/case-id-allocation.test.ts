// The 100 case id vectors (contract/golden/branchpoint-sdk/case-id-vectors.json) through the
// TypeScript SDK and through spec §3 written a second time below. The file is made by
// tests/conformance/test_case_id_allocation.py, which holds the reasons for the cases.

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { describe, test } from "node:test";
import { evaluate, prepareExperiment } from "../src/index.ts";
import { type G, fromHex, sdkg } from "./_golden.ts";

const g = sdkg("case-id-vectors.json");
const CASE_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[47][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

const sha256 = (...parts: (Buffer | string)[]): Buffer => {
  const h = createHash("sha256");
  for (const p of parts) h.update(p);
  return h.digest();
};

/** RFC 2104 by hand for a 32-byte key. */
function hmac(key: Buffer, message: string): Buffer {
  const pad = (x: number): Buffer => Buffer.from(Array.from({ length: 64 }, (_, i) => (key[i] ?? 0) ^ x));
  return sha256(pad(0x5c), sha256(pad(0x36), message));
}

/** Only for an experiment that assigns: the arm that owns the bucket, by walking along the weights. */
function assigned(e: G, unit: string): G {
  const salt = fromHex(e.salt_hex);
  const mac = hmac(salt, `bpa1\n${e.experiment_id}\n${unit}`);
  const bucket = Number(BigInt(`0x${mac.subarray(0, 8).toString("hex")}`) % 10000n);
  const rest = { reason: "", bucket, unit_tag: hmac(salt, `bpa1-tag\n${unit}`).subarray(0, 16).toString("hex") };
  if (e.mode === "holdout") {
    return bucket < e.budget_bp
      ? { outcome: "held_out", variant_id: "", propensity_bp: e.budget_bp, ...rest }
      : { outcome: "variant", variant_id: e.arms[0].variant_id, propensity_bp: 10000 - e.budget_bp, ...rest };
  }
  let left = bucket;
  for (const a of e.arms) {
    if (left < a.weight_bp) return { outcome: "variant", variant_id: a.variant_id, propensity_bp: a.weight_bp, ...rest };
    left -= a.weight_bp;
  }
  throw new Error("weights that sum to 10000 own every bucket");
}

function sdkAnswer(e: G, unit: string): G {
  const r = evaluate(prepareExperiment({
    experimentId: e.experiment_id, mode: e.mode, state: e.state, bucketVersion: e.bucket_version,
    salt: e.salt_hex === null ? null : fromHex(e.salt_hex), saltKid: e.salt_kid,
    arms: e.arms.map((a: G) => ({ variantId: a.variant_id, weightBp: a.weight_bp })), budgetBp: e.budget_bp,
    variantKind: e.variant_kind, assigner: e.assigner,
  }), unit);
  return { outcome: r.outcome, variant_id: r.variantId, propensity_bp: r.propensityBp, reason: r.reason,
    bucket: r.bucket, unit_tag: r.unitTag };
}

const recorded = (v: G): G => ({ outcome: v.outcome, variant_id: v.variant_id, propensity_bp: v.propensity_bp,
  reason: v.reason, bucket: v.bucket, unit_tag: v.unit_tag });

describe("case id allocation", () => {
  test("100/100 vectors: the SDK gives the recorded answer", () => {
    assert.equal(g.vectors.length, 100);
    let same = 0;
    for (const v of g.vectors) {
      assert.match(v.case_id, CASE_ID);
      assert.deepEqual(sdkAnswer(g.experiments[v.experiment], v.case_id), recorded(v), `vector ${v.n}`);
      same++;
    }
    assert.equal(same, 100);
  });

  test("the second implementation agrees on all 89 vectors that hash; the other 11 are the not eligible ones", () => {
    const hashed = g.vectors.filter((v: G) => v.bucket !== null);
    assert.equal(hashed.length, 89);
    for (const v of hashed) assert.deepEqual(assigned(g.experiments[v.experiment], v.case_id), recorded(v), `${v.n}`);
    const rest = g.vectors.filter((v: G) => v.bucket === null);
    assert.ok(rest.every((v: G) => v.case === "not eligible" && v.outcome === "default" && v.reason !== ""));
  });

  test("every thing below a holdout budget is held out", () => {
    const held = g.vectors.filter((v: G) => {
      const e = g.experiments[v.experiment];
      return e.mode === "holdout" && v.bucket !== null && v.bucket < e.budget_bp;
    });
    assert.equal(held.length, 6);
    for (const v of held) assert.equal(sdkAnswer(g.experiments[v.experiment], v.case_id).outcome, "held_out");
  });

  test("what is not a case_id is refused by its form; v1 itself refuses only the empty one", () => {
    assert.equal(g.refused_ids.length, 11);
    for (const r of g.refused_ids) {
      assert.doesNotMatch(r.text, CASE_ID, r.why);
      assert.deepEqual(sdkAnswer(g.experiments.half, r.text), r.v1, r.why);
    }
    assert.deepEqual(g.refused_ids.filter((r: G) => r.v1.outcome === "default").map((r: G) => r.why), ["empty"]);
  });
});
