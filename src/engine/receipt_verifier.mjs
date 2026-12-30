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
      for (let i = 0; i < val.length; i++) {
        stack.push({ val: val[i], depth: depth + 1 });
      }
    } else {
      const keys = Object.keys(val);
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

  const body = { ...receipt };
  delete body[digestField];

  let recomputed;
  try {
    assertCanonicalBudget([body, outerFindings, outerBreaches, outerSuppressed]);

    if (
      schema === "dizzy.pii_inference_proxy_receipt.v1" ||
      schema === "dizzy.x402_payment_guard_receipt.v1" ||
      schema === "dizzy.cost_kill_switch_receipt.v1"
    ) {
      recomputed = sha256Text(stableJson(body));
    } else if (
      schema === "dizzy.solidity_scan_receipt.v1" ||
      schema === "dizzy.deposit_verification_receipt.v1" ||
      schema === "dizzy.citation_grounding.v1" ||
      schema === "dizzy.health_probe_receipt.v1"
    ) {
      recomputed = sha256Text(JSON.stringify(body));
    } else if (schema === "dizzy.treasury_flow_guard_receipt.v1") {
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
      recomputed = sha256Text(JSON.stringify({ ...body, breaches: outerBreaches }));
    } else if (schema === "dizzy.council_review_receipt.v1") {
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
      recomputed = sha256Text(JSON.stringify({ ...body, findings: outerFindings }));
    } else if (schema === "dizzy.github_action_audit_receipt.v1") {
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
          JSON.stringify({ ...body, findings: normalizedFindings, suppressed_findings: normalizedSuppressed })
        );
      } else {
        const legacyFindings = outerFindings.map((f) => ({
          file: own(f, "file"),
          line: own(f, "line"),
          rule_id: own(f, "rule_id"),
          severity: own(f, "severity"),
        }));
        recomputed = sha256Text(JSON.stringify({ ...body, findings: legacyFindings }));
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

  const valid = timingSafeHexEqual(claimed, recomputed);
  return {
    success: true,
    valid,
    schema_version: schema,
    digest_field: digestField,
    claimed_sha256: claimed.toLowerCase(),
    recomputed_sha256: recomputed,
    reason: valid
      ? "Cryptographic SHA-256 digest matches canonical receipt payload."
      : "TAMPER DETECTED: recomputed SHA-256 digest does not match claimed receipt digest.",
  };
}
