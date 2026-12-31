/**
 * Universal Cryptographic Receipt Verifier for `dizzy.*.v1` Receipts
 *
 * Independently recomputes and timing-safe compares the SHA-256 integrity digest across all
 * tamper-evident receipts emitted by AI Shield Gateway, @simultech369/ai-shield-mcp,
 * @simultech369/dizzy-control-plane, @simultech369/antseed-provider-ai-shield, and the
 * AI Shield GitHub Action. Zero external dependencies, 100% deterministic offline execution.
 */

import crypto from "node:crypto";

const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;
const MAX_STABLE_JSON_DEPTH = 32;
const MAX_CANONICAL_NODES = 10_000;

export const SUPPORTED_RECEIPT_SCHEMAS = Object.freeze([
  "dizzy.pii_inference_proxy_receipt.v1",
  "dizzy.solidity_scan_receipt.v1",
  "dizzy.deposit_verification_receipt.v1",
  "dizzy.treasury_flow_guard_receipt.v1",
  "dizzy.citation_grounding.v1",
  "dizzy.council_review_receipt.v1",
  "dizzy.github_action_audit_receipt.v1",
  "dizzy.health_probe_receipt.v1",
  "dizzy.x402_payment_guard_receipt.v1",
  "dizzy.cost_kill_switch_receipt.v1",
]);

function isPlainObject(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function hasOwn(obj, key) {
  return Object.prototype.hasOwnProperty.call(obj, key);
}

function own(obj, key) {
  return hasOwn(obj, key) ? obj[key] : undefined;
}

const PRODUCER_KEY_ORDERS = Object.freeze({
  "dizzy.solidity_scan_receipt.v1": Object.freeze([
    "schema_version",
    "timestamp",
    "source_sha256",
    "total_lines",
    "rules_evaluated",
    "issues_found",
    "security_score",
    "posture",
  ]),
  "dizzy.deposit_verification_receipt.v1": Object.freeze([
    "schema_version",
    "timestamp",
    "chain_id",
    "tx_hash",
    "asset",
    "token_address",
    "decimals",
    "recipient",
    "confirmations",
    "verdict",
    "verified",
    "total_amount_atomic",
    "total_amount_formatted",
    "credit_count",
    "failed_invariant_count",
  ]),
  "dizzy.health_probe_receipt.v1": Object.freeze([
    "schema_version",
    "skill",
    "verified",
    "verdict",
    "timestamp",
  ]),
  "dizzy.citation_grounding.v1": Object.freeze([
    "schema_version",
    "authority",
    "disclaimer",
    "claim_id",
    "timestamp",
    "citations_evaluated",
    "exact_matches",
    "normalized_matches",
    "line_drifts",
    "phantom_citations",
    "missing_files",
    "accuracy_score",
    "evidence_gap",
    "provenance_badge",
    "grounding_verdict",
    "details",
    "citations",
  ]),
  "dizzy.treasury_flow_guard_receipt.v1": Object.freeze([
    "schema_version",
    "timestamp",
    "chain_id",
    "asset",
    "verdict",
    "hitl_required",
    "hitl_state",
    "breach_count",
    "conservation",
    "telemetry",
  ]),
  "dizzy.council_review_receipt.v1": Object.freeze([
    "schema_version",
    "timestamp",
    "lines_scanned",
    "input_sha256",
    "score",
    "verdict",
    "finding_count",
    "zero_egress_offline",
  ]),
  "dizzy.github_action_audit_receipt.v1": Object.freeze([
    "schema_version",
    "timestamp",
    "files_scanned",
    "counts",
    "total_findings",
    "suppressions_count",
    "fail_on",
    "verdict",
    "zero_egress_offline",
  ]),
});

const CITATION_ITEM_KEYS = Object.freeze([
  "citation_index",
  "file_path",
  "claimed_quote",
  "claimed_lines",
  "status",
  "verified",
  "actual_lines",
  "details",
]);
const TREASURY_CONSERVATION_KEYS = Object.freeze([
  "starting_balance_atomic",
  "verified_onchain_inflow_atomic",
  "total_credits_atomic",
  "total_outflows_atomic",
  "unbacked_credit_excess_atomic",
  "unbacked_outflow_excess_atomic",
  "conserved",
]);
const TREASURY_TELEMETRY_KEYS = Object.freeze([
  "events_evaluated",
  "outflow_events",
  "max_observed_drain_bps",
  "rehearsal_sequences",
  "peak_unique_destinations_in_window",
]);
const TREASURY_BREACH_KEYS = Object.freeze(["id", "severity", "title", "detail", "event_ids"]);
const COUNCIL_FINDING_KEYS = Object.freeze(["id", "severity", "title", "line", "remediation"]);
const ACTION_COUNTS_KEYS = Object.freeze(["CRITICAL", "HIGH", "MEDIUM", "LOW"]);

/**
 * Reorders an object's own keys into the producer's canonical insertion order while
 * strictly preserving any extra/unknown keys (never drops keys so extra fields cannot hide).
 */
function reorderObject(obj, keyOrder, nestedTransforms = null) {
  if (!isPlainObject(obj)) return obj;
  // Use null-prototype object so an own `"__proto__"` key is preserved verbatim instead of
  // invoking Object.prototype.__proto__ setter and silently stripping tampered fields.
  const out = Object.create(null);
  const seen = new Set();
  for (const key of keyOrder) {
    if (hasOwn(obj, key)) {
      const transform = nestedTransforms && hasOwn(nestedTransforms, key) ? nestedTransforms[key] : null;
      out[key] = transform ? transform(obj[key]) : obj[key];
      seen.add(key);
    }
  }
  for (const key of Object.keys(obj)) {
    if (!seen.has(key)) {
      out[key] = obj[key];
    }
  }
  return out;
}

function buildProducerCanonicalBody(schema, body) {
  const order = PRODUCER_KEY_ORDERS[schema];
  if (!order) return body;
  if (schema === "dizzy.citation_grounding.v1") {
    return reorderObject(body, order, {
      citations: (arr) => (Array.isArray(arr) ? arr.map((item) => reorderObject(item, CITATION_ITEM_KEYS)) : arr),
    });
  }
  if (schema === "dizzy.treasury_flow_guard_receipt.v1") {
    return reorderObject(body, order, {
      conservation: (val) => reorderObject(val, TREASURY_CONSERVATION_KEYS),
      telemetry: (val) => reorderObject(val, TREASURY_TELEMETRY_KEYS),
    });
  }
  if (schema === "dizzy.github_action_audit_receipt.v1") {
    return reorderObject(body, order, {
      counts: (val) => reorderObject(val, ACTION_COUNTS_KEYS),
    });
  }
  return reorderObject(body, order);
}

/**
 * Iterative, stack-safe DoS guard enforcing node count and depth budgets across ALL 10
 * receipt schemas (including the 7 JSON.stringify-hashed schemas).
 */
function assertCanonicalBudget(roots, maxNodes = MAX_CANONICAL_NODES, maxDepth = MAX_STABLE_JSON_DEPTH) {
  let visited = 0;
  const stack = [];
  for (const r of roots) {
    if (r !== undefined) stack.push({ val: r, depth: 0 });
  }
  while (stack.length > 0) {
    const { val, depth } = stack.pop();
    if (++visited > maxNodes) {
      throw new Error("Receipt payload exceeds maximum canonicalization node budget.");
    }
    if (depth > maxDepth) {
      throw new Error("Receipt payload exceeds maximum nesting depth.");
    }
    if (val === null || typeof val !== "object") continue;
    if (Array.isArray(val)) {
      if (visited + stack.length + val.length > maxNodes) {
        throw new Error("Receipt payload exceeds maximum canonicalization node budget.");
      }
      for (let i = 0; i < val.length; i++) {
        stack.push({ val: val[i], depth: depth + 1 });
      }
    } else {
      const keys = Object.keys(val);
      if (visited + stack.length + keys.length > maxNodes) {
        throw new Error("Receipt payload exceeds maximum canonicalization node budget.");
      }
      for (let i = 0; i < keys.length; i++) {
        stack.push({ val: val[keys[i]], depth: depth + 1 });
      }
    }
  }
}

function stableJson(value, depth = 0, seen = new WeakSet(), budget = { count: 0 }) {
  if (++budget.count > MAX_CANONICAL_NODES) {
    throw new Error("Receipt payload exceeds maximum canonicalization node budget.");
  }
  if (depth > MAX_STABLE_JSON_DEPTH) return '"[MaxDepth]"';
  if (value === null || value === undefined) return "null";
  if (typeof value === "bigint") return JSON.stringify(value.toString());
  if (typeof value === "function" || typeof value === "symbol") return JSON.stringify(String(value));
  if (typeof value !== "object") return JSON.stringify(value);
  if (seen.has(value)) return '"[Circular]"';
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      return `[${value.map((item) => stableJson(item, depth + 1, seen, budget)).join(",")}]`;
    }
    return `{${Object.keys(value)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${stableJson(value[key], depth + 1, seen, budget)}`)
      .join(",")}}`;
  } finally {
    seen.delete(value);
  }
}

function sha256Text(str) {
  return crypto.createHash("sha256").update(String(str), "utf8").digest("hex");
}

function timingSafeHexEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  if (!SHA256_HEX_RE.test(a) || !SHA256_HEX_RE.test(b)) return false;
  const bufA = Buffer.from(a.toLowerCase(), "hex");
  const bufB = Buffer.from(b.toLowerCase(), "hex");
  return bufA.length === bufB.length && crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Verifies any `dizzy.*.v1` receipt object (or full response envelope containing `{ receipt, findings?, breaches? }`).
 *
 * @param {object} input - Either a standalone receipt object or `{ receipt, findings?, breaches? }`.
 * @param {object} [attachments] - Optional `{ findings, breaches }` when passing a standalone receipt for schemas that bind outer arrays.
 */
export function verifyDizzyReceipt(input, attachments = {}) {
  if (!isPlainObject(input)) {
    return {
      success: true,
      valid: false,
      schema_version: null,
      digest_field: null,
      claimed_sha256: null,
      recomputed_sha256: null,
      reason: "Input must be a JSON object containing a receipt (or a full response envelope with 'receipt').",
    };
  }

  const att = isPlainObject(attachments) ? attachments : {};

  // Unwrap up to 2 levels of response envelopes (`{ receipt, findings?, breaches?, suppressedFindings?, result? }`)
  // so both direct envelopes and remote MCP wrappers (`{ receipt: fullEnvelope }`) verify identically.
  let receipt = input;
  let outerFindings = own(att, "findings");
  let outerBreaches = own(att, "breaches");
  let outerSuppressed = own(att, "suppressedFindings") ?? own(att, "suppressed_findings");

  for (let depth = 0; depth < 2 && isPlainObject(receipt) && !hasOwn(receipt, "schema_version"); depth++) {
    if (outerFindings === undefined && Array.isArray(own(receipt, "findings"))) outerFindings = receipt.findings;
    if (outerBreaches === undefined && Array.isArray(own(receipt, "breaches"))) outerBreaches = receipt.breaches;
    if (outerSuppressed === undefined) {
      if (Array.isArray(own(receipt, "suppressedFindings"))) outerSuppressed = receipt.suppressedFindings;
      else if (Array.isArray(own(receipt, "suppressed_findings"))) outerSuppressed = receipt.suppressed_findings;
    }

    const innerReceipt = own(receipt, "receipt");
    const innerResult = own(receipt, "result");
    const innerPii = own(receipt, "pii_shield");
    const innerSkill = own(receipt, "skill_receipt");

    if (isPlainObject(innerReceipt)) {
      receipt = innerReceipt;
    } else if (isPlainObject(innerResult) && hasOwn(innerResult, "schema_version")) {
      receipt = innerResult;
    } else if (isPlainObject(innerPii) && isPlainObject(own(innerPii, "receipt"))) {
      receipt = innerPii.receipt;
    } else if (isPlainObject(innerSkill)) {
      receipt = innerSkill;
    } else {
      break;
    }
  }

  const rawSchema = isPlainObject(receipt) ? own(receipt, "schema_version") : null;
  const schema = typeof rawSchema === "string" ? rawSchema.trim() : null;
  if (!schema || !SUPPORTED_RECEIPT_SCHEMAS.includes(schema)) {
    return {
      success: true,
      valid: false,
      schema_version: schema,
      digest_field: null,
      claimed_sha256: null,
      recomputed_sha256: null,
      reason: schema
        ? `Unsupported receipt schema_version '${schema}'.`
        : "Missing 'schema_version' field on receipt.",
    };
  }

  const digestField = schema === "dizzy.citation_grounding.v1" ? "receipt_sha256" : "evidence_sha256";
  const rawClaimed = own(receipt, digestField);
  const claimed = typeof rawClaimed === "string" ? rawClaimed.trim() : null;
  if (!claimed || !SHA256_HEX_RE.test(claimed)) {
    return {
      success: true,
      valid: false,
      schema_version: schema,
      digest_field: digestField,
      claimed_sha256: claimed,
      recomputed_sha256: null,
      reason: `Missing or malformed 64-hex '${digestField}' digest.`,
    };
  }

  // Copy own keys onto a null-prototype object so an attacker's own `"__proto__"` key is never dropped
  const body = Object.assign(Object.create(null), receipt);
  delete body[digestField];

  let recomputed;
  let fallbackRecomputed = null;
  let canonicalizationMode = "exact";
  try {
    assertCanonicalBudget([body, outerFindings, outerBreaches, outerSuppressed]);

    if (
      schema === "dizzy.pii_inference_proxy_receipt.v1" ||
      schema === "dizzy.x402_payment_guard_receipt.v1" ||
      schema === "dizzy.cost_kill_switch_receipt.v1"
    ) {
      canonicalizationMode = "stable_json";
      recomputed = sha256Text(stableJson(body));
    } else if (
      schema === "dizzy.solidity_scan_receipt.v1" ||
      schema === "dizzy.deposit_verification_receipt.v1" ||
      schema === "dizzy.citation_grounding.v1" ||
      schema === "dizzy.health_probe_receipt.v1"
    ) {
      recomputed = sha256Text(JSON.stringify(body));
      if (!timingSafeHexEqual(claimed, recomputed)) {
        fallbackRecomputed = sha256Text(JSON.stringify(buildProducerCanonicalBody(schema, body)));
      }
    } else if (schema === "dizzy.treasury_flow_guard_receipt.v1") {
      if (hasOwn(body, "breaches")) {
        return {
          success: true,
          valid: false,
          schema_version: schema,
          digest_field: digestField,
          claimed_sha256: claimed,
          recomputed_sha256: null,
          reason: "TAMPER DETECTED: receipt body must not contain shadowed 'breaches' property.",
        };
      }
      if (!Array.isArray(outerBreaches)) {
        return {
          success: true,
          valid: false,
          schema_version: schema,
          digest_field: digestField,
          claimed_sha256: claimed,
          recomputed_sha256: null,
          reason:
            "Schema 'dizzy.treasury_flow_guard_receipt.v1' binds the outer 'breaches' array; pass the full response envelope or supply 'breaches'.",
        };
      }
      recomputed = sha256Text(JSON.stringify(Object.assign(Object.create(null), body, { breaches: outerBreaches })));
      if (!timingSafeHexEqual(claimed, recomputed)) {
        const canonicalBody = buildProducerCanonicalBody(schema, body);
        const canonicalBreaches = outerBreaches.map((b) => reorderObject(b, TREASURY_BREACH_KEYS));
        fallbackRecomputed = sha256Text(
          JSON.stringify(Object.assign(Object.create(null), canonicalBody, { breaches: canonicalBreaches }))
        );
      }
    } else if (schema === "dizzy.council_review_receipt.v1") {
      if (hasOwn(body, "findings")) {
        return {
          success: true,
          valid: false,
          schema_version: schema,
          digest_field: digestField,
          claimed_sha256: claimed,
          recomputed_sha256: null,
          reason: "TAMPER DETECTED: receipt body must not contain shadowed 'findings' property.",
        };
      }
      if (!Array.isArray(outerFindings)) {
        return {
          success: true,
          valid: false,
          schema_version: schema,
          digest_field: digestField,
          claimed_sha256: claimed,
          recomputed_sha256: null,
          reason:
            "Schema 'dizzy.council_review_receipt.v1' binds the outer 'findings' array; pass the full response envelope or supply 'findings'.",
        };
      }
      recomputed = sha256Text(JSON.stringify(Object.assign(Object.create(null), body, { findings: outerFindings })));
      if (!timingSafeHexEqual(claimed, recomputed)) {
        const canonicalBody = buildProducerCanonicalBody(schema, body);
        const canonicalFindings = outerFindings.map((f) => reorderObject(f, COUNCIL_FINDING_KEYS));
        fallbackRecomputed = sha256Text(
          JSON.stringify(Object.assign(Object.create(null), canonicalBody, { findings: canonicalFindings }))
        );
      }
    } else if (schema === "dizzy.github_action_audit_receipt.v1") {
      if (hasOwn(body, "findings") || hasOwn(body, "suppressed_findings")) {
        return {
          success: true,
          valid: false,
          schema_version: schema,
          digest_field: digestField,
          claimed_sha256: claimed,
          recomputed_sha256: null,
          reason: "TAMPER DETECTED: receipt body must not contain shadowed 'findings' or 'suppressed_findings' property.",
        };
      }
      if (!Array.isArray(outerFindings)) {
        return {
          success: true,
          valid: false,
          schema_version: schema,
          digest_field: digestField,
          claimed_sha256: claimed,
          recomputed_sha256: null,
          reason:
            "Schema 'dizzy.github_action_audit_receipt.v1' binds the outer 'findings' array; pass the full audit report or supply 'findings'.",
        };
      }
      if (outerFindings.some((f) => !isPlainObject(f))) {
        return {
          success: true,
          valid: false,
          schema_version: schema,
          digest_field: digestField,
          claimed_sha256: claimed,
          recomputed_sha256: null,
          reason: "All entries in 'findings' must be JSON objects.",
        };
      }
      // v1.5+ receipts (containing suppressions_count) bind full finding metadata + suppressed_findings;
      // legacy v1.4 receipts remain 100% compatible via the else branch.
      if (hasOwn(body, "suppressions_count")) {
        if (!Array.isArray(outerSuppressed)) {
          if (body.suppressions_count === 0) {
            outerSuppressed = [];
          } else {
            return {
              success: true,
              valid: false,
              schema_version: schema,
              digest_field: digestField,
              claimed_sha256: claimed,
              recomputed_sha256: null,
              reason:
                "Schema 'dizzy.github_action_audit_receipt.v1' with suppressions_count > 0 binds 'suppressedFindings'; pass the full audit report or supply 'suppressed_findings'.",
            };
          }
        }
        if (outerSuppressed.some((f) => !isPlainObject(f))) {
          return {
            success: true,
            valid: false,
            schema_version: schema,
            digest_field: digestField,
            claimed_sha256: claimed,
            recomputed_sha256: null,
            reason: "All entries in 'suppressedFindings' must be JSON objects.",
          };
        }
        const normalizedFindings = outerFindings.map((f) => ({
          file: own(f, "file"),
          line: own(f, "line"),
          scanner: own(f, "scanner"),
          rule_id: own(f, "rule_id"),
          severity: own(f, "severity"),
          title: own(f, "title"),
          remediation: own(f, "remediation"),
        }));
        const normalizedSuppressed = outerSuppressed.map((f) => ({
          file: own(f, "file"),
          line: own(f, "line"),
          scanner: own(f, "scanner"),
          rule_id: own(f, "rule_id"),
          severity: own(f, "severity"),
          title: own(f, "title"),
          remediation: own(f, "remediation"),
          suppression_reason: own(f, "suppression_reason"),
        }));
        recomputed = sha256Text(
          JSON.stringify(
            Object.assign(Object.create(null), body, {
              findings: normalizedFindings,
              suppressed_findings: normalizedSuppressed,
            })
          )
        );
        if (!timingSafeHexEqual(claimed, recomputed)) {
          const canonicalBody = buildProducerCanonicalBody(schema, body);
          fallbackRecomputed = sha256Text(
            JSON.stringify(
              Object.assign(Object.create(null), canonicalBody, {
                findings: normalizedFindings,
                suppressed_findings: normalizedSuppressed,
              })
            )
          );
        }
      } else {
        const legacyFindings = outerFindings.map((f) => ({
          file: own(f, "file"),
          line: own(f, "line"),
          rule_id: own(f, "rule_id"),
          severity: own(f, "severity"),
        }));
        recomputed = sha256Text(JSON.stringify(Object.assign(Object.create(null), body, { findings: legacyFindings })));
        if (!timingSafeHexEqual(claimed, recomputed)) {
          const canonicalBody = buildProducerCanonicalBody(schema, body);
          fallbackRecomputed = sha256Text(
            JSON.stringify(Object.assign(Object.create(null), canonicalBody, { findings: legacyFindings }))
          );
        }
      }
    }
  } catch (err) {
    return {
      success: true,
      valid: false,
      schema_version: schema,
      digest_field: digestField,
      claimed_sha256: claimed,
      recomputed_sha256: null,
      reason: `Failed to canonicalize receipt payload: ${err?.message || "serialization_error"}`,
    };
  }

  let valid = timingSafeHexEqual(claimed, recomputed);
  if (!valid && fallbackRecomputed && timingSafeHexEqual(claimed, fallbackRecomputed)) {
    valid = true;
    recomputed = fallbackRecomputed;
    canonicalizationMode = "producer_key_order_fallback";
  }

  return {
    success: true,
    valid,
    schema_version: schema,
    digest_field: digestField,
    canonicalization_mode: canonicalizationMode,
    claimed_sha256: claimed.toLowerCase(),
    recomputed_sha256: recomputed,
    reason: valid
      ? canonicalizationMode === "producer_key_order_fallback"
        ? "Cryptographic SHA-256 digest matches canonical producer field order (input keys were reordered by an intermediate JSON store)."
        : "Cryptographic SHA-256 digest matches canonical receipt payload."
      : "TAMPER DETECTED: recomputed SHA-256 digest does not match claimed receipt digest.",
  };
}
