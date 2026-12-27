import crypto from "node:crypto";

export const TREASURY_FLOW_GUARD_RECEIPT_SCHEMA = "dizzy.treasury_flow_guard_receipt.v1";

const MAX_EVENTS = 5_000;
const MAX_DECIMAL_DIGITS = 78;
const MAX_SAFE_EPOCH_MS = 8.64e15; // ECMA-262 Date max valid timestamp
const DEFAULT_POLICY = Object.freeze({
  max_drain_ratio_bps: 9500,        // 95.00% balance sweep triggers drain-ratio guard
  critical_drain_ratio_bps: 9900,   // >= 99.00% single sweep or repeated >= max_drain_ratio_bps halts critically
  rehearsal_lookback_hours: 168,    // 7-day rolling lookback for Dec 20/23 -> Dec 25 rehearsal patterns
  rehearsal_min_gap_minutes: 30,    // Probe must precede follow-up drain by >= 30 minutes
  rehearsal_escalation_factor: 2,   // Follow-up drain >= 2x probe size (or crosses drain-ratio threshold)
  max_unique_destinations: 10,      // Rapid fan-out threshold (catches ~40-wallet drain scripts)
  fanout_window_minutes: 60,        // Sliding fan-out & split-sweep cumulative drain window
});

const ALLOWED_EVENT_TYPES = new Set(["credit", "withdrawal", "sweep"]);

function sha256Hex(value) {
  const payload = typeof value === "string" ? value : JSON.stringify(value);
  return crypto.createHash("sha256").update(payload, "utf8").digest("hex");
}

function parseStrictNonNegativeBigInt(raw, fieldName) {
  if (typeof raw === "bigint") {
    if (raw < 0n) throw new Error(`${fieldName} must be non-negative.`);
    return raw;
  }
  if (typeof raw === "number") {
    if (!Number.isSafeInteger(raw) || raw < 0) {
      throw new Error(`${fieldName} must be a non-negative integer or atomic string.`);
    }
    return BigInt(raw);
  }
  if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (!trimmed) throw new Error(`${fieldName} must not be empty.`);
    if (/^0x[0-9a-fA-F]{1,64}$/.test(trimmed)) {
      return BigInt(trimmed);
    }
    if (/^[0-9]{1,78}$/.test(trimmed) && trimmed.length <= MAX_DECIMAL_DIGITS) {
      return BigInt(trimmed);
    }
    throw new Error(`${fieldName} must be a valid non-negative integer string (<= 78 digits or <= 64 hex chars).`);
  }
  throw new Error(`${fieldName} is required and must be a non-negative integer or atomic string.`);
}

function parseTimestampMs(raw, fieldName) {
  let ms;
  if (typeof raw === "number") {
    if (!Number.isFinite(raw) || raw <= 0) throw new Error(`${fieldName} must be a valid positive timestamp.`);
    ms = raw < 1e12 ? Math.trunc(raw * 1000) : Math.trunc(raw);
  } else if (typeof raw === "string" && raw.trim()) {
    ms = Date.parse(raw.trim());
    if (!Number.isFinite(ms)) throw new Error(`${fieldName} is not a valid ISO-8601 timestamp.`);
  } else {
    throw new Error(`${fieldName} is required.`);
  }
  if (!Number.isFinite(ms) || ms <= 0 || ms > MAX_SAFE_EPOCH_MS) {
    throw new Error(`${fieldName} must be a valid positive timestamp within ISO-8601 range.`);
  }
  return ms;
}

function normalizeAddress(raw) {
  if (typeof raw !== "string") return "";
  return raw.trim().toLowerCase();
}

function computeDrainRatioBps(amountAtomic, balanceBeforeAtomic) {
  if (balanceBeforeAtomic === null || balanceBeforeAtomic === undefined) return 0;
  if (balanceBeforeAtomic === 0n) {
    return amountAtomic > 0n ? 10000 : 0;
  }
  const ratioBig = (amountAtomic * 10000n) / balanceBeforeAtomic;
  return ratioBig > 10000n ? 10000 : Number(ratioBig);
}

function parsePolicy(rawPolicy = {}) {
  if (rawPolicy !== null && (typeof rawPolicy !== "object" || Array.isArray(rawPolicy))) {
    throw new Error("policy must be a JSON object.");
  }
  const src = rawPolicy || {};
  const parseIntRange = (key, def, min, max) => {
    if (src[key] === undefined) return def;
    if (typeof src[key] !== "number" || !Number.isInteger(src[key]) || src[key] < min || src[key] > max) {
      throw new Error(`policy.${key} must be an integer between ${min} and ${max}.`);
    }
    return src[key];
  };
  const maxDrainBps = parseIntRange("max_drain_ratio_bps", DEFAULT_POLICY.max_drain_ratio_bps, 1, 10000);
  const criticalDrainBps = parseIntRange(
    "critical_drain_ratio_bps",
    Math.max(maxDrainBps, DEFAULT_POLICY.critical_drain_ratio_bps),
    maxDrainBps,
    10000
  );
  return {
    max_drain_ratio_bps: maxDrainBps,
    critical_drain_ratio_bps: criticalDrainBps,
    rehearsal_lookback_hours: parseIntRange("rehearsal_lookback_hours", DEFAULT_POLICY.rehearsal_lookback_hours, 1, 2160),
    rehearsal_min_gap_minutes: parseIntRange("rehearsal_min_gap_minutes", DEFAULT_POLICY.rehearsal_min_gap_minutes, 1, 1440),
    rehearsal_escalation_factor: parseIntRange("rehearsal_escalation_factor", DEFAULT_POLICY.rehearsal_escalation_factor, 2, 1000),
    max_unique_destinations: parseIntRange("max_unique_destinations", DEFAULT_POLICY.max_unique_destinations, 2, 1000),
    fanout_window_minutes: parseIntRange("fanout_window_minutes", DEFAULT_POLICY.fanout_window_minutes, 1, 1440),
  };
}

/**
 * O(N) sliding-window rehearsal scanner over a single correlated event group
 * (ordered by timestamp ascending). Uses a monotonic-increasing deque of prior
 * positive probes in [curr.ts - lookbackMs, curr.ts - minGapMs] plus a latest
 * high-drain tracker so 5,000-event inputs execute in linear time.
 */
function detectRehearsalsLinear(groupEvents, { lookbackMs, minGapMs, escalationFactor, maxDrainBps }) {
  const matches = [];
  if (groupEvents.length < 2) return matches;

  // Monotonic increasing deque of indices j into groupEvents by amountAtomic (positive only)
  const minDeque = [];
  let minHead = 0;
  // Separate deque of indices j that exceeded maxDrainBps
  const highDrainQueue = [];
  let highHead = 0;

  let eligibleRight = 0; // next index to admit into [curr.ts - lookbackMs, curr.ts - minGapMs]

  for (let i = 0; i < groupEvents.length; i++) {
    const curr = groupEvents[i];
    const minTs = curr.timestampMs - lookbackMs;
    const maxTs = curr.timestampMs - minGapMs;

    // Admit newly eligible prior events whose timestamp <= maxTs
    while (eligibleRight < i && groupEvents[eligibleRight].timestampMs <= maxTs) {
      const cand = groupEvents[eligibleRight];
      if (cand.timestampMs >= minTs && cand.amountAtomic > 0n) {
        while (minDeque.length > minHead && groupEvents[minDeque[minDeque.length - 1]].amountAtomic >= cand.amountAtomic) {
          minDeque.pop();
        }
        minDeque.push(eligibleRight);
      }
      if (cand.timestampMs >= minTs && cand.drainRatioBps >= maxDrainBps) {
        highDrainQueue.push(eligibleRight);
      }
      eligibleRight++;
    }

    // Evict stale entries older than minTs
    while (minHead < minDeque.length && groupEvents[minDeque[minHead]].timestampMs < minTs) {
      minHead++;
    }
    while (highHead < highDrainQueue.length && groupEvents[highDrainQueue[highHead]].timestampMs < minTs) {
      highHead++;
    }

    let matchedProbe = null;
    let repeatedHighDrain = false;

    if (minHead < minDeque.length) {
      const smallestProbe = groupEvents[minDeque[minHead]];
      if (curr.amountAtomic >= smallestProbe.amountAtomic * escalationFactor) {
        matchedProbe = smallestProbe;
      }
    }
    if (curr.drainRatioBps >= maxDrainBps && highHead < highDrainQueue.length) {
      repeatedHighDrain = true;
      if (!matchedProbe) {
        matchedProbe = groupEvents[highDrainQueue[highHead]];
      }
    }

    if (matchedProbe) {
      matches.push({
        probeId: matchedProbe.id,
        drainId: curr.id,
        critical: curr.drainRatioBps >= maxDrainBps || repeatedHighDrain,
      });
    }
  }

  return matches;
}

/**
 * Layer 2 Stateful Treasury Rehearsal & 99%-Drain Velocity Circuit Breaker.
 *
 * Evaluates a rolling window of credit/withdrawal/sweep ledger events in O(N log N) time:
 *  1. Onchain-delta conservation (cumulative internal credits & outflows vs verified canonical inflow)
 *  2. Single & sliding-window cumulative drain-ratio sweeps (catches both 99% and split sweeps)
 *  3. Multi-day rehearsal -> escalation patterns across pair, shared-from, and shared-to correlations
 *  4. Rapid multi-wallet fan-out spikes within a sliding time window
 */
export function evaluateTreasuryFlowGuard(payload = {}) {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    throw new Error("Request body must be a JSON object.");
  }

  const chainId = String(payload.chain_id || "8453").trim();
  const asset = String(payload.asset || "USDC").trim().toUpperCase();
  const policy = parsePolicy(payload.policy);

  const verifiedInflow = parseStrictNonNegativeBigInt(
    payload.verified_onchain_inflow_atomic ?? "0",
    "verified_onchain_inflow_atomic"
  );
  const startingBalance = parseStrictNonNegativeBigInt(
    payload.starting_balance_atomic ?? "0",
    "starting_balance_atomic"
  );

  if (!Array.isArray(payload.events)) {
    throw new Error("Missing required 'events' array.");
  }
  if (payload.events.length > MAX_EVENTS) {
    throw new Error(`events array exceeds maximum allowed length (${MAX_EVENTS}).`);
  }

  const normalizedEvents = payload.events.map((ev, idx) => {
    if (!ev || typeof ev !== "object" || Array.isArray(ev)) {
      throw new Error(`events[${idx}] must be a JSON object.`);
    }
    const type = typeof ev.type === "string" ? ev.type.trim().toLowerCase() : "";
    if (!ALLOWED_EVENT_TYPES.has(type)) {
      throw new Error(`events[${idx}].type must be one of: credit, withdrawal, sweep.`);
    }
    const id = typeof ev.id === "string" && ev.id.trim() ? ev.id.trim() : `evt_${idx}`;
    const timestampMs = parseTimestampMs(ev.timestamp, `events[${idx}].timestamp`);
    const amountAtomic = parseStrictNonNegativeBigInt(ev.amount_atomic, `events[${idx}].amount_atomic`);
    const balanceBeforeAtomic =
      ev.account_balance_before_atomic !== undefined && ev.account_balance_before_atomic !== null
        ? parseStrictNonNegativeBigInt(ev.account_balance_before_atomic, `events[${idx}].account_balance_before_atomic`)
        : null;
    const from = normalizeAddress(ev.from || "");
    const to = normalizeAddress(ev.to || "");
    const drainRatioBps = type === "credit" ? 0 : computeDrainRatioBps(amountAtomic, balanceBeforeAtomic);

    return {
      id,
      type,
      timestampMs,
      timestampIso: new Date(timestampMs).toISOString(),
      amountAtomic,
      balanceBeforeAtomic,
      drainRatioBps,
      from,
      to,
    };
  });

  // Sort deterministically by timestamp ascending (preserving relative order on ties)
  const events = normalizedEvents
    .map((ev, index) => ({ ev, index }))
    .sort((a, b) => (a.ev.timestampMs !== b.ev.timestampMs ? a.ev.timestampMs - b.ev.timestampMs : a.index - b.index))
    .map((item) => item.ev);

  const breaches = [];

  // 1. Onchain-Delta Conservation Invariant
  let totalCredits = 0n;
  let totalOutflows = 0n;
  const creditIds = [];
  const outflowEvents = [];

  for (const ev of events) {
    if (ev.type === "credit") {
      totalCredits += ev.amountAtomic;
      if (creditIds.length < 20) creditIds.push(ev.id);
    } else {
      totalOutflows += ev.amountAtomic;
      outflowEvents.push(ev);
    }
  }

  const unbackedCreditExcess = totalCredits > verifiedInflow ? totalCredits - verifiedInflow : 0n;
  const maxSpendable = startingBalance + verifiedInflow;
  const unbackedOutflowExcess = totalOutflows > maxSpendable ? totalOutflows - maxSpendable : 0n;

  if (unbackedCreditExcess > 0n) {
    breaches.push({
      id: "ONCHAIN_DELTA_CONSERVATION_BREACH",
      severity: "CRITICAL",
      title: "Internal credits exceed verified onchain canonical inflow",
      detail: `Cumulative internal credits (${totalCredits}) exceed verified onchain inflow (${verifiedInflow}) by ${unbackedCreditExcess} atomic units.`,
      event_ids: creditIds,
    });
  }

  if (unbackedOutflowExcess > 0n) {
    breaches.push({
      id: "OUTFLOW_EXCEEDS_BACKED_BALANCE",
      severity: "CRITICAL",
      title: "Cumulative outflows exceed starting balance plus verified onchain inflow",
      detail: `Cumulative outflows (${totalOutflows}) exceed backed balance (${maxSpendable}) by ${unbackedOutflowExcess} atomic units.`,
      event_ids: outflowEvents.slice(0, 20).map((e) => e.id),
    });
  }

  // 2. Single-Event AND O(N) Sliding-Window Cumulative Drain-Ratio Breaker (stops split sweeps)
  const drainBreachIds = new Set();
  let highDrainEventCount = 0;
  let maxObservedDrainBps = 0;
  let anyCriticalDrain = false;

  for (const ev of outflowEvents) {
    if (ev.drainRatioBps > maxObservedDrainBps) maxObservedDrainBps = ev.drainRatioBps;
    if (ev.drainRatioBps >= policy.max_drain_ratio_bps) {
      highDrainEventCount++;
      if (drainBreachIds.size < 20) drainBreachIds.add(ev.id);
      if (ev.drainRatioBps >= policy.critical_drain_ratio_bps) anyCriticalDrain = true;
    }
  }

  // Per-source sliding-window cumulative drain check (catches 50% + 25% + 12.5% + ... split sweeps)
  const drainWindowMs = policy.fanout_window_minutes * 60 * 1000;
  const outflowsBySource = new Map();
  for (const ev of outflowEvents) {
    const srcKey = ev.from || "__global__";
    const list = outflowsBySource.get(srcKey) || [];
    list.push(ev);
    outflowsBySource.set(srcKey, list);
  }

  for (const srcEvents of outflowsBySource.values()) {
    let left = 0;
    let windowSum = 0n;
    for (let right = 0; right < srcEvents.length; right++) {
      const ev = srcEvents[right];
      windowSum += ev.amountAtomic;
      while (ev.timestampMs - srcEvents[left].timestampMs > drainWindowMs) {
        windowSum -= srcEvents[left].amountAtomic;
        left++;
      }
      if (right > left) {
        const baseline = srcEvents[left].balanceBeforeAtomic;
        if (baseline !== null && baseline > 0n) {
          const cumRatioBps = computeDrainRatioBps(windowSum, baseline);
          if (cumRatioBps > maxObservedDrainBps) maxObservedDrainBps = cumRatioBps;
          if (cumRatioBps >= policy.max_drain_ratio_bps) {
            highDrainEventCount++;
            if (cumRatioBps >= policy.critical_drain_ratio_bps) anyCriticalDrain = true;
            for (let k = left; k <= right && drainBreachIds.size < 20; k++) {
              drainBreachIds.add(srcEvents[k].id);
            }
          }
        }
      }
    }
  }

  if (highDrainEventCount > 0) {
    const isCritical = highDrainEventCount >= 2 || anyCriticalDrain;
    breaches.push({
      id: "DRAIN_RATIO_BREACH",
      severity: isCritical ? "CRITICAL" : "HIGH",
      title: "Near-total balance sweep / cumulative split-drain threshold breached",
      detail: `Observed drain ratio up to ${(maxObservedDrainBps / 100).toFixed(2)}% of account balance (threshold ${(policy.max_drain_ratio_bps / 100).toFixed(2)}%).`,
      event_ids: Array.from(drainBreachIds),
    });
  }

  // 3. O(N) Multi-Day Rehearsal -> Full-Drain Detection across pair, shared-from, and shared-to keys
  const lookbackMs = policy.rehearsal_lookback_hours * 3600 * 1000;
  const minGapMs = policy.rehearsal_min_gap_minutes * 60 * 1000;
  const escalationFactor = BigInt(policy.rehearsal_escalation_factor);

  const correlationGroups = new Map();
  const addGroup = (key, ev) => {
    const list = correlationGroups.get(key) || [];
    list.push(ev);
    correlationGroups.set(key, list);
  };
  for (const ev of outflowEvents) {
    if (ev.from && ev.to) addGroup(`pair:${ev.from}->${ev.to}`, ev);
    if (ev.from) addGroup(`from:${ev.from}`, ev);
    if (ev.to) addGroup(`to:${ev.to}`, ev);
  }

  const dedupRehearsals = new Map();
  for (const groupEvents of correlationGroups.values()) {
    const found = detectRehearsalsLinear(groupEvents, {
      lookbackMs,
      minGapMs,
      escalationFactor,
      maxDrainBps: policy.max_drain_ratio_bps,
    });
    for (const m of found) {
      const sig = `${m.probeId}->${m.drainId}`;
      const existing = dedupRehearsals.get(sig);
      if (!existing || (m.critical && !existing.critical)) {
        dedupRehearsals.set(sig, m);
      }
    }
  }

  const rehearsalMatches = Array.from(dedupRehearsals.values());
  if (rehearsalMatches.length > 0) {
    const anyCritical = rehearsalMatches.some((m) => m.critical);
    const ids = new Set();
    for (const m of rehearsalMatches) {
      if (ids.size < 20) ids.add(m.probeId);
      if (ids.size < 20) ids.add(m.drainId);
    }
    breaches.push({
      id: "REHEARSAL_PATTERN_DETECTED",
      severity: anyCritical ? "CRITICAL" : "HIGH",
      title: "Multi-day dry-run rehearsal followed by escalated sweep detected",
      detail: `Detected ${rehearsalMatches.length} prior-probe -> follow-up sweep sequence(s) within ${policy.rehearsal_lookback_hours}h lookback window.`,
      event_ids: Array.from(ids),
    });
  }

  // 4. O(N) Rapid Multi-Wallet Fan-Out Guard (sliding window, index-only tracking)
  const fanoutWindowMs = policy.fanout_window_minutes * 60 * 1000;
  let maxUniqueDestInWindow = 0;
  let peakLeft = -1;
  let peakRight = -1;

  const destCounts = new Map();
  let left = 0;
  for (let right = 0; right < outflowEvents.length; right++) {
    const ev = outflowEvents[right];
    if (ev.to) {
      destCounts.set(ev.to, (destCounts.get(ev.to) || 0) + 1);
    }
    while (ev.timestampMs - outflowEvents[left].timestampMs > fanoutWindowMs) {
      const oldDest = outflowEvents[left].to;
      if (oldDest) {
        const nextCount = (destCounts.get(oldDest) || 1) - 1;
        if (nextCount <= 0) destCounts.delete(oldDest);
        else destCounts.set(oldDest, nextCount);
      }
      left++;
    }
    if (destCounts.size > maxUniqueDestInWindow) {
      maxUniqueDestInWindow = destCounts.size;
      if (destCounts.size >= policy.max_unique_destinations) {
        peakLeft = left;
        peakRight = right;
      }
    }
  }

  if (maxUniqueDestInWindow >= policy.max_unique_destinations && peakLeft >= 0) {
    const peakFanoutEventIds = outflowEvents
      .slice(peakLeft, Math.min(peakRight + 1, peakLeft + 20))
      .map((e) => e.id);
    breaches.push({
      id: "RAPID_FANOUT_SPIKE",
      severity: "HIGH",
      title: "Rapid multi-wallet outflow fan-out threshold exceeded",
      detail: `${maxUniqueDestInWindow} unique destination wallets received outflows within ${policy.fanout_window_minutes} minutes (threshold ${policy.max_unique_destinations}).`,
      event_ids: peakFanoutEventIds,
    });
  }

  const hasCritical = breaches.some((b) => b.severity === "CRITICAL");
  const hasHigh = breaches.some((b) => b.severity === "HIGH");
  const verdict = hasCritical
    ? "HALT_CRITICAL_BREACH"
    : hasHigh || breaches.length > 0
      ? "HOLD_FOR_HITL_REVIEW"
      : "ALLOW";
  const hitlRequired = verdict !== "ALLOW";
  const hitlState = verdict === "ALLOW" ? "resumed" : "waiting_for_approval";

  const conservation = {
    starting_balance_atomic: startingBalance.toString(),
    verified_onchain_inflow_atomic: verifiedInflow.toString(),
    total_credits_atomic: totalCredits.toString(),
    total_outflows_atomic: totalOutflows.toString(),
    unbacked_credit_excess_atomic: unbackedCreditExcess.toString(),
    unbacked_outflow_excess_atomic: unbackedOutflowExcess.toString(),
    conserved: unbackedCreditExcess === 0n && unbackedOutflowExcess === 0n,
  };

  const telemetry = {
    events_evaluated: events.length,
    outflow_events: outflowEvents.length,
    max_observed_drain_bps: maxObservedDrainBps,
    rehearsal_sequences: rehearsalMatches.length,
    peak_unique_destinations_in_window: maxUniqueDestInWindow,
  };

  const receiptBody = {
    schema_version: TREASURY_FLOW_GUARD_RECEIPT_SCHEMA,
    timestamp: new Date().toISOString(),
    chain_id: chainId,
    asset,
    verdict,
    hitl_required: hitlRequired,
    hitl_state: hitlState,
    breach_count: breaches.length,
    conservation,
    telemetry,
  };

  return {
    success: true,
    allowed: verdict === "ALLOW",
    verdict,
    hitl_required: hitlRequired,
    hitl_state: hitlState,
    conservation,
    telemetry,
    breaches,
    receipt: {
      ...receiptBody,
      evidence_sha256: sha256Hex({ ...receiptBody, breaches }),
    },
  };
}
