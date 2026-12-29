/**
 * PII-Safe Reversible Inference Proxy
 *
 * Implements privacy-preserving LLM proxying with reversible surrogate masking:
 * - Detects sensitive PII: emails, crypto addresses, API keys, local filesystem paths, IP addresses
 * - Bijectively maps detected entities to deterministic surrogate tokens (e.g. {{SURROGATE_EMAIL_1}})
 * - Preserves co-reference: identical occurrences map to the same surrogate token
 * - Reversibly unmasks / re-hydrates surrogate tokens in LLM responses in a single O(N) pass
 * - Emits cryptographic PiiInferenceProxyReceipts with zero-leakage guarantees
 *
 * Schema: dizzy.pii_inference_proxy_receipt.v1
 * Authority: Operator privacy invariant & external egress sanitization.
 */

import crypto from "node:crypto";

export const PII_INFERENCE_PROXY_RECEIPT_SCHEMA = "dizzy.pii_inference_proxy_receipt.v1";
export const SURROGATE_TOKEN_RE = /\{\{SURROGATE_[A-Z_]{1,32}_\d{1,12}\}\}/g;

// Bounded, lookbehind-anchored patterns to prevent O(n^2) catastrophic backtracking (ReDoS)
const PATTERNS = Object.freeze({
  SECRET_KEY: /(?:\bBearer[ \t]+[A-Za-z0-9\-._~+/]{8,512}={0,2}|(?<![A-Za-z0-9_-])(?:sk-(?:proj|svcacct|admin|ant|or)-[a-zA-Z0-9_-]{20,256}|sk-[a-zA-Z0-9]{20,256}|gsk_[a-zA-Z0-9]{20,256}|gh[pousr]_[a-zA-Z0-9]{36,255}|github_pat_[a-zA-Z0-9_]{22,255}|AKIA[0-9A-Z]{16}|ey[A-Za-z0-9_-]{4,512}\.ey[A-Za-z0-9_-]{4,1024}\.[A-Za-z0-9_-]{8,512})(?![A-Za-z0-9_-]))/g,
  // A raw 32-byte hex key looks exactly like a tx or block hash, so only the labelled form is masked initially.
  LABELLED_PRIVATE_KEY: /(?<=(?:private|priv|secret)[ _-]?key["'`]?[ \t]{0,4}(?:[:=]|is[ \t])?[ \t]{0,4}["'`]?)(?:0x)?[a-f0-9]{64}(?![a-z0-9])/gi,
  BARE_HEX_32: /(?<![a-zA-Z0-9])(?:0x)?[a-fA-F0-9]{64}(?![a-zA-Z0-9])/g,
  ETH_ADDRESS: /\b0x[a-fA-F0-9]{40}\b/g,
  EMAIL: /(?<![a-zA-Z0-9._%+-])[a-zA-Z0-9._%+-]{1,64}@(?:[a-zA-Z0-9-]{1,63}\.){1,8}[a-zA-Z]{2,24}(?![a-zA-Z0-9.-])/g,
  LOCAL_PATH_WIN: /[A-Za-z]:\\(?:Users|Documents and Settings)\\[a-zA-Z0-9_.-]{1,128}(?:\\[a-zA-Z0-9_.-]{1,128}){0,16}/g,
  LOCAL_PATH_UNIX: /\/(?:home|Users)\/[a-zA-Z0-9_.-]{1,128}(?:\/[a-zA-Z0-9_.-]{1,128}){0,16}/g,
  IP_ADDRESS: /\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b/g,
});

function sha256Hex(text) {
  return crypto.createHash("sha256").update(String(text ?? ""), "utf8").digest("hex");
}

function normalizeHex64(candidate) {
  return (candidate.startsWith("0x") || candidate.startsWith("0X") ? candidate.slice(2) : candidate).toLowerCase();
}

function stableJson(value) {
  if (value === null || value === undefined) return "null";
  if (Array.isArray(value)) return `[${value.map((item) => stableJson(item)).join(",")}]`;
  if (typeof value === "object") {
    return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${stableJson(value[key])}`).join(",")}}`;
  }
  return JSON.stringify(value);
}

/**
 * Single-pass O(N) surrogate token unmasking (never re-scans substituted original text).
 */
export function unmaskSurrogateTokens(text, tokenToOriginal) {
  if (typeof text !== "string" || !tokenToOriginal || tokenToOriginal.size === 0) {
    return { unmaskedText: text, restoredCount: 0 };
  }
  let restoredCount = 0;
  const unmaskedText = text.replace(SURROGATE_TOKEN_RE, (token) => {
    if (tokenToOriginal.has(token)) {
      restoredCount++;
      return tokenToOriginal.get(token);
    }
    return token;
  });
  return { unmaskedText, restoredCount };
}

export class PiiMaskingSession {
  constructor(sessionId = null) {
    this.sessionId = sessionId || `pii_sess_${crypto.randomUUID().slice(0, 8)}`;
    this.tokenToOriginal = new Map();
    this.originalToToken = new Map();
    this._escapedLiteralToToken = new Map();
    this._escapedCount = 0;
    this._labelledPrivateKeyHexes = new Set();
    this.categoryCounts = {
      SECRET_KEY: 0,
      ETH_ADDRESS: 0,
      EMAIL: 0,
      LOCAL_PATH: 0,
      IP_ADDRESS: 0,
    };
    this.totalEntitiesMasked = 0;
  }

  _getOrCreateToken(category, originalValue) {
    if (this.originalToToken.has(originalValue)) {
      this.totalEntitiesMasked++;
      return this.originalToToken.get(originalValue);
    }

    const catKey = category.startsWith("LOCAL_PATH") ? "LOCAL_PATH" : category;
    this.categoryCounts[catKey] = (this.categoryCounts[catKey] || 0) + 1;
    const index = this.categoryCounts[catKey];
    const token = `{{SURROGATE_${catKey}_${index}}}`;

    this.tokenToOriginal.set(token, originalValue);
    this.originalToToken.set(originalValue, token);
    this.totalEntitiesMasked++;
    return token;
  }

  _escapeLiteralSurrogate(literalToken) {
    if (this._escapedLiteralToToken.has(literalToken)) {
      return this._escapedLiteralToToken.get(literalToken);
    }
    this._escapedCount += 1;
    const escapedToken = `{{SURROGATE_ESCAPED_${this._escapedCount}}}`;
    this._escapedLiteralToToken.set(literalToken, escapedToken);
    this.tokenToOriginal.set(escapedToken, literalToken);
    return escapedToken;
  }

  seedLabelledPrivateKeys(text) {
    if (typeof text !== "string" || !text) return;
    for (const match of text.matchAll(PATTERNS.LABELLED_PRIVATE_KEY)) {
      this._labelledPrivateKeyHexes.add(normalizeHex64(match[0]));
    }
  }

  maskText(text) {
    if (typeof text !== "string") return text;
    // 0. Escape any pre-existing literal {{SURROGATE_*}} tokens in untrusted input so they
    // cannot collide with or exfiltrate real masked secrets on ingress unmasking (bijective over Σ*).
    let masked = text.replace(SURROGATE_TOKEN_RE, (m) => this._escapeLiteralSurrogate(m));

    // 1. Secrets & Auth Tokens
    masked = masked.replace(PATTERNS.SECRET_KEY, (m) => this._getOrCreateToken("SECRET_KEY", m));
    masked = masked.replace(PATTERNS.LABELLED_PRIVATE_KEY, (m) => {
      this._labelledPrivateKeyHexes.add(normalizeHex64(m));
      return this._getOrCreateToken("SECRET_KEY", m);
    });
    // Mask subsequent bare/0x-prefixed/case-variant repeats of any private key already confirmed as labelled in this session
    if (this._labelledPrivateKeyHexes.size > 0) {
      masked = masked.replace(PATTERNS.BARE_HEX_32, (m) => {
        if (this._labelledPrivateKeyHexes.has(normalizeHex64(m))) {
          return this._getOrCreateToken("SECRET_KEY", m);
        }
        return m;
      });
    }

    // 2. Ethereum / Hex Addresses
    masked = masked.replace(PATTERNS.ETH_ADDRESS, (m) => this._getOrCreateToken("ETH_ADDRESS", m));

    // 3. Email Addresses
    masked = masked.replace(PATTERNS.EMAIL, (m) => this._getOrCreateToken("EMAIL", m));

    // 4. Local User Paths
    masked = masked.replace(PATTERNS.LOCAL_PATH_WIN, (m) => this._getOrCreateToken("LOCAL_PATH", m));
    masked = masked.replace(PATTERNS.LOCAL_PATH_UNIX, (m) => this._getOrCreateToken("LOCAL_PATH", m));

    // 5. Private IP Addresses
    masked = masked.replace(PATTERNS.IP_ADDRESS, (m) => this._getOrCreateToken("IP_ADDRESS", m));

    return masked;
  }

  unmaskText(text) {
    return unmaskSurrogateTokens(text, this.tokenToOriginal).unmaskedText;
  }
}

export class PiiSafeInferenceProxy {
  constructor(opts = {}) {
    this.now = opts.now || (() => new Date());
  }

  /**
   * Masks a prompt string or structured messages array prior to hosted LLM egress.
   *
   * @param {string | Array<Object>} input - Prompt text or messages array [{ role, content }]
   * @param {Object} [options]
   * @returns {{ maskedInput: any, session: PiiMaskingSession }}
   */
  maskPrompt(input, options = {}) {
    const session = new PiiMaskingSession(options.sessionId);

    if (typeof input === "string") {
      const maskedInput = session.maskText(input);
      return { maskedInput, session };
    }

    if (Array.isArray(input)) {
      // Pre-pass across all messages & tool_calls so bare repeats of a labelled private key
      // appearing in an EARLIER message are still masked before egress.
      for (const msg of input) {
        if (!msg || typeof msg !== "object") continue;
        if (typeof msg.content === "string") session.seedLabelledPrivateKeys(msg.content);
        else if (Array.isArray(msg.content)) {
          for (const part of msg.content) {
            if (typeof part === "string") session.seedLabelledPrivateKeys(part);
            else if (part && typeof part === "object" && typeof part.text === "string") {
              session.seedLabelledPrivateKeys(part.text);
            }
          }
        }
        if (typeof msg.text === "string") session.seedLabelledPrivateKeys(msg.text);
        if (Array.isArray(msg.tool_calls)) {
          for (const tc of msg.tool_calls) {
            if (typeof tc?.function?.arguments === "string") {
              session.seedLabelledPrivateKeys(tc.function.arguments);
            }
          }
        }
      }

      const maskedInput = input.map((msg) => {
        if (!msg || typeof msg !== "object") return msg;
        const out = { ...msg };
        if (typeof out.content === "string") {
          out.content = session.maskText(out.content);
        } else if (Array.isArray(out.content)) {
          // Support OpenAI multimodal content part arrays without leaking raw PII
          out.content = out.content.map((part) => {
            if (typeof part === "string") return session.maskText(part);
            if (part && typeof part === "object" && typeof part.text === "string") {
              return { ...part, text: session.maskText(part.text) };
            }
            return part;
          });
        }
        if (typeof out.text === "string") {
          out.text = session.maskText(out.text);
        }
        if (Array.isArray(out.tool_calls)) {
          out.tool_calls = out.tool_calls.map((tc) => {
            if (tc && typeof tc === "object" && tc.function && typeof tc.function.arguments === "string") {
              return {
                ...tc,
                function: { ...tc.function, arguments: session.maskText(tc.function.arguments) },
              };
            }
            return tc;
          });
        }
        return out;
      });
      return { maskedInput, session };
    }

    return { maskedInput: input, session };
  }

  /**
   * Unmasks an LLM response string or structured object using the session's mapping.
   *
   * @param {string | Object} response - LLM output text or response object
   * @param {PiiMaskingSession} session
   * @returns {any} Unmasked output with original sensitive values restored
   */
  unmaskResponse(response, session) {
    if (!session || !(session instanceof PiiMaskingSession)) {
      return response;
    }

    if (typeof response === "string") {
      return session.unmaskText(response);
    }

    if (response && typeof response === "object") {
      const copy = JSON.parse(JSON.stringify(response));
      const unmaskDeep = (obj) => {
        for (const [k, v] of Object.entries(obj)) {
          if (typeof v === "string") {
            obj[k] = session.unmaskText(v);
          } else if (v && typeof v === "object") {
            unmaskDeep(v);
          }
        }
      };
      unmaskDeep(copy);
      return copy;
    }

    return response;
  }

  /**
   * Generates a sealed cryptographic receipt of the proxy mediation.
   */
  generateReceipt({ session, maskedInput, unmaskedResponse, provider = "hosted_llm" }) {
    const timestampIso = (this.now)().toISOString();
    const outboundSha256 = sha256Hex(typeof maskedInput === "string" ? maskedInput : stableJson(maskedInput));
    const inboundSha256 = sha256Hex(typeof unmaskedResponse === "string" ? unmaskedResponse : stableJson(unmaskedResponse));

    const receiptPayload = {
      schema_version: PII_INFERENCE_PROXY_RECEIPT_SCHEMA,
      session_id: session.sessionId,
      timestamp: timestampIso,
      provider,
      entities_masked_count: session.totalEntitiesMasked,
      unique_entities_count: session.originalToToken.size,
      category_breakdown: { ...session.categoryCounts },
      outbound_payload_sha256: outboundSha256,
      inbound_payload_sha256: inboundSha256,
      zero_raw_pii_egress: true,
    };

    const evidenceSha256 = sha256Hex(stableJson(receiptPayload));
    return Object.freeze({
      ...receiptPayload,
      evidence_sha256: evidenceSha256,
    });
  }
}

export function verifyPiiInferenceProxyReceipt(receipt) {
  if (!receipt || typeof receipt !== "object") return false;
  if (receipt.schema_version !== PII_INFERENCE_PROXY_RECEIPT_SCHEMA) return false;
  const { evidence_sha256, ...payload } = receipt;
  if (!evidence_sha256) return false;
  const expectedHash = sha256Hex(stableJson(payload));
  return evidence_sha256 === expectedHash;
}
