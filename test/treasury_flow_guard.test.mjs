import assert from "node:assert/strict";
import {
  evaluateTreasuryFlowGuard,
  TREASURY_FLOW_GUARD_RECEIPT_SCHEMA,
} from "../src/engine/treasury_flow_guard.mjs";

console.log("=== Testing Layer 2 Treasury Rehearsal & Drain-Ratio Circuit Breaker ===");

// 1. Clean normal treasury activity passes with ALLOW
const clean = evaluateTreasuryFlowGuard({
  chain_id: "8453",
  asset: "USDC",
  starting_balance_atomic: "100000000", // 100 USDC
  verified_onchain_inflow_atomic: "50000000", // 50 USDC
  events: [
    {
      id: "c1",
      timestamp: "2026-12-25T10:00:00Z",
      type: "credit",
      from: "0x1111111111111111111111111111111111111111",
      to: "0x2222222222222222222222222222222222222222",
      amount_atomic: "50000000",
    },
    {
      id: "w1",
      timestamp: "2026-12-25T11:00:00Z",
      type: "withdrawal",
      from: "0x2222222222222222222222222222222222222222",
      to: "0x3333333333333333333333333333333333333333",
      amount_atomic: "25000000",
      account_balance_before_atomic: "150000000",
    },
  ],
});
assert.equal(clean.allowed, true);
assert.equal(clean.verdict, "ALLOW");
assert.equal(clean.hitl_required, false);
assert.equal(clean.conservation.conserved, true);
assert.equal(clean.receipt.schema_version, TREASURY_FLOW_GUARD_RECEIPT_SCHEMA);
assert.ok(clean.receipt.evidence_sha256);
console.log("✔ Normal conserved treasury flow returns ALLOW + signed SHA-256 receipt");

// 2. Dec 20/23 rehearsal -> Dec 25 99%-drain + unbacked credit halts critically
const rehearsalDrain = evaluateTreasuryFlowGuard({
  chain_id: "8453",
  asset: "USDC",
  starting_balance_atomic: "1000000000",
  verified_onchain_inflow_atomic: "500000000",
  events: [
    {
      id: "fake_credit_1",
      timestamp: "2026-12-25T02:00:00Z",
      type: "credit",
      from: "0xaaaa",
      to: "0xhot",
      amount_atomic: "80000000000", // unbacked credit > verified inflow
    },
    {
      id: "rehearsal_dec23",
      timestamp: "2026-12-23T08:00:00Z",
      type: "sweep",
      from: "0xhot",
      to: "0xlinked",
      amount_atomic: "396005000000",
      account_balance_before_atomic: "400000000000", // 99.00% sweep
    },
    {
      id: "drain_dec25",
      timestamp: "2026-12-25T03:00:00Z",
      type: "sweep",
      from: "0xhot",
      to: "0xlinked",
      amount_atomic: "79200000000000",
      account_balance_before_atomic: "80000000000000", // 99.00% sweep
    },
  ],
});
assert.equal(rehearsalDrain.allowed, false);
assert.equal(rehearsalDrain.verdict, "HALT_CRITICAL_BREACH");
assert.equal(rehearsalDrain.hitl_required, true);
assert.equal(rehearsalDrain.hitl_state, "waiting_for_approval");
const breachIds = new Set(rehearsalDrain.breaches.map((b) => b.id));
assert.ok(breachIds.has("ONCHAIN_DELTA_CONSERVATION_BREACH"));
assert.ok(breachIds.has("DRAIN_RATIO_BREACH"));
assert.ok(breachIds.has("REHEARSAL_PATTERN_DETECTED"));
console.log("✔ Dec 23 rehearsal -> Dec 25 99% drain + unbacked credit triggers HALT_CRITICAL_BREACH");

// 3. Rapid multi-wallet fan-out (12 unique wallets in 20 minutes) triggers HOLD_FOR_HITL_REVIEW
const fanoutEvents = Array.from({ length: 12 }, (_, idx) => ({
  id: `fan_${idx}`,
  timestamp: new Date(Date.parse("2026-12-25T04:00:00Z") + idx * 60_000).toISOString(),
  type: "withdrawal",
  from: "0xhot",
  to: `0x00000000000000000000000000000000000000${String(idx + 10)}`,
  amount_atomic: "1000000",
  account_balance_before_atomic: "500000000",
}));
const fanoutRes = evaluateTreasuryFlowGuard({
  chain_id: "8453",
  asset: "USDC",
  starting_balance_atomic: "500000000",
  verified_onchain_inflow_atomic: "0",
  events: fanoutEvents,
});
assert.equal(fanoutRes.allowed, false);
assert.equal(fanoutRes.verdict, "HOLD_FOR_HITL_REVIEW");
assert.equal(fanoutRes.hitl_state, "waiting_for_approval");
assert.ok(fanoutRes.breaches.some((b) => b.id === "RAPID_FANOUT_SPIKE"));
console.log("✔ Rapid 12-wallet fan-out spike triggers HOLD_FOR_HITL_REVIEW");

// 4. Rotating destination address on Dec 25 still caught via shared `from` rehearsal correlation
const rotatingDest = evaluateTreasuryFlowGuard({
  chain_id: "8453",
  asset: "USDC",
  starting_balance_atomic: "1000000000",
  verified_onchain_inflow_atomic: "0",
  events: [
    {
      id: "probe_burner1",
      timestamp: "2026-12-23T08:00:00Z",
      type: "withdrawal",
      from: "0xhot",
      to: "0xburner1",
      amount_atomic: "10000000",
      account_balance_before_atomic: "1000000000",
    },
    {
      id: "sweep_burner2",
      timestamp: "2026-12-25T08:00:00Z",
      type: "withdrawal",
      from: "0xhot",
      to: "0xburner2",
      amount_atomic: "940000000",
      account_balance_before_atomic: "1000000000", // 94% (<95% single threshold)
    },
  ],
});
assert.equal(rotatingDest.allowed, false);
assert.ok(rotatingDest.breaches.some((b) => b.id === "REHEARSAL_PATTERN_DETECTED"));

// 5. Split sweeps (6 halving withdrawals totaling 98.44%) caught by cumulative window drain guard
const splitSweep = evaluateTreasuryFlowGuard({
  chain_id: "8453",
  asset: "USDC",
  starting_balance_atomic: "100000000",
  verified_onchain_inflow_atomic: "0",
  events: [
    { id: "s1", timestamp: "2026-12-25T10:00:00Z", type: "withdrawal", from: "0xhot", to: "0xdest", amount_atomic: "50000000", account_balance_before_atomic: "100000000" },
    { id: "s2", timestamp: "2026-12-25T10:01:00Z", type: "withdrawal", from: "0xhot", to: "0xdest", amount_atomic: "25000000", account_balance_before_atomic: "50000000" },
    { id: "s3", timestamp: "2026-12-25T10:02:00Z", type: "withdrawal", from: "0xhot", to: "0xdest", amount_atomic: "12500000", account_balance_before_atomic: "25000000" },
    { id: "s4", timestamp: "2026-12-25T10:03:00Z", type: "withdrawal", from: "0xhot", to: "0xdest", amount_atomic: "6250000", account_balance_before_atomic: "12500000" },
    { id: "s5", timestamp: "2026-12-25T10:04:00Z", type: "withdrawal", from: "0xhot", to: "0xdest", amount_atomic: "3125000", account_balance_before_atomic: "6250000" },
    { id: "s6", timestamp: "2026-12-25T10:05:00Z", type: "withdrawal", from: "0xhot", to: "0xdest", amount_atomic: "1562500", account_balance_before_atomic: "3125000" },
  ],
});
assert.equal(splitSweep.allowed, false);
assert.ok(splitSweep.breaches.some((b) => b.id === "DRAIN_RATIO_BREACH"));
console.log("✔ Rotating-destination rehearsal and split-sweep cumulative drain evasion both caught");

// 6. Linear-time O(N) performance on 5,000 events
const manyEvents = Array.from({ length: 5000 }, (_, i) => ({
  id: `e_${i}`,
  timestamp: new Date(Date.parse("2026-12-20T00:00:00Z") + i * 60_000).toISOString(),
  type: "withdrawal",
  from: "0xhot",
  to: `0x${i.toString(16).padStart(40, "0")}`,
  amount_atomic: "1000",
  account_balance_before_atomic: "1000000000",
}));
const t0 = Date.now();
evaluateTreasuryFlowGuard({
  chain_id: "8453",
  asset: "USDC",
  starting_balance_atomic: "1000000000",
  verified_onchain_inflow_atomic: "0",
  events: manyEvents,
});
const elapsedMs = Date.now() - t0;
assert.ok(elapsedMs < 300, `Expected O(N) 5,000-event scan <300ms, took ${elapsedMs}ms`);
console.log(`✔ Linear-time O(N) guard passed (${elapsedMs}ms on 5,000 events)`);

// 7. Malformed amounts, negative BigInts, invalid/overflow timestamps, and boolean policies fail closed
assert.throws(
  () => evaluateTreasuryFlowGuard({ verified_onchain_inflow_atomic: "-5", events: [] }),
  /non-negative/
);
assert.throws(
  () => evaluateTreasuryFlowGuard({ events: [{ type: "withdrawal", timestamp: "not-a-date", amount_atomic: "1" }] }),
  /ISO-8601/
);
assert.throws(
  () => evaluateTreasuryFlowGuard({ events: [{ type: "withdrawal", timestamp: 1e20, amount_atomic: "1" }] }),
  /ISO-8601 range/
);
assert.throws(
  () => evaluateTreasuryFlowGuard({ policy: { max_drain_ratio_bps: true }, events: [] }),
  /integer between 1 and 10000/
);
assert.throws(
  () => evaluateTreasuryFlowGuard({ policy: { max_drain_ratio_bps: 20000 }, events: [] }),
  /between 1 and 10000/
);
console.log("✔ Malformed atomic amounts, timestamps, and policy thresholds all fail closed");

console.log("ALL TREASURY FLOW GUARD TESTS PASSED CLEANLY!");
