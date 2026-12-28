/**
 * AI Shield Gateway — Zero-MCP-SDK Dependency MCP Server (JSON-RPC 2.0 over stdio)
 *
 * Exposes 7 deterministic security & privacy tools to Claude Desktop, Cursor,
 * Windsurf, Antigravity, Cline, and OpenAI Agents with zero external MCP SDK deps:
 *   - shield_mask_pii
 *   - shield_unmask_pii
 *   - shield_scan_solidity
 *   - shield_verify_deposit
 *   - shield_verify_treasury_flow
 *   - shield_verify_citations
 *   - shield_council_review
 *
 * Modes:
 *   - Default (local): 100% offline, zero network egress, zero filesystem reads, zero
 *     third-party runtime imports, $0.
 *   - Remote (opt-in via AI_SHIELD_REMOTE_URL): forwards over HTTPS (redirect: "error",
 *     30s timeout, 2 MiB body cap) and lazily decodes HTTP 402 challenges via
 *     `@simultech369/dizzy-control-plane` without auto-spending funds.
 */

import crypto from "node:crypto";
import { PiiSafeInferenceProxy } from "../engine/pii_safe_inference_proxy.mjs";
import { encryptSessionMap, decryptSessionMap, isPlaceholderSecret } from "../engine/session_crypto.mjs";
import { scanSolidityCode } from "../engine/solidity_scanner.mjs";
import { verifyDepositReceipt } from "../engine/deposit_verifier.mjs";
import { evaluateTreasuryFlowGuard } from "../engine/treasury_flow_guard.mjs";
import { CitationGroundingVerifier } from "../engine/citation_grounding_verifier.mjs";
import { runCouncilCodeReview } from "../engine/antseed_skills.mjs";

export const MCP_SERVER_NAME = "ai-shield-gateway";
export const MCP_SERVER_VERSION = "1.3.0";
export const SUPPORTED_PROTOCOL_VERSIONS = Object.freeze(["2025-03-26", "2024-11-05"]);
export const MAX_FRAME_BYTES = 1_048_576; // 1 MiB inbound frame cap
export const MAX_TOOL_TEXT_CHARS = 200_000;
export const MAX_REMOTE_RESPONSE_BYTES = 2_097_152; // 2 MiB outbound response cap
export const DEFAULT_EXPECTED_PAYEE = "0x487f865212902e176ba60ec0573b87859e59b271";

const TOOL_TO_REMOTE_PATH = Object.freeze({
  shield_mask_pii: "/v1/mask",
  shield_unmask_pii: "/v1/unmask",
  shield_scan_solidity: "/v1/scan-contract",
  shield_verify_deposit: "/v1/verify-deposit",
  shield_verify_treasury_flow: "/v1/verify-treasury-flow",
  shield_verify_citations: "/v1/verify-citations",
  shield_council_review: "/v1/chat/completions",
});

export const MCP_TOOLS = Object.freeze([
  {
    name: "shield_mask_pii",
    description:
      "Bijectively mask PII & secrets (OpenAI/Anthropic/Groq/OpenRouter/GitHub keys, labelled EVM private keys + same-session repeats, ETH addresses, emails, local paths, private IPs) with AES-256-GCM recovery token and SHA-256 receipt.",
    inputSchema: {
      type: "object",
      properties: {
        text: { type: "string", description: "Plain text prompt or document to mask (max 200,000 chars)" },
        messages: {
          type: "array",
          description: "OpenAI-style chat messages array [{ role, content }] to mask",
          items: { type: "object" },
        },
      },
    },
  },
  {
    name: "shield_unmask_pii",
    description: "Re-hydrate original PII entities into a masked completion using its authenticated AES-256-GCM recovery_token.",
    inputSchema: {
      type: "object",
      required: ["text", "recovery_token"],
      properties: {
        text: { type: "string", description: "Masked completion containing {{SURROGATE_*}} tokens" },
        recovery_token: { type: "string", description: "v2 AES-256-GCM recovery token returned by shield_mask_pii" },
      },
    },
  },
  {
    name: "shield_scan_solidity",
    description:
      "Linear-time Solidity smart-contract security & deposit-processing invariant scanner (tx.origin, reentrancy, unchecked transfers, multi-decimal USDC/cbBTC bugs) with SHA-256 receipt.",
    inputSchema: {
      type: "object",
      required: ["code"],
      properties: {
        code: { type: "string", description: "Solidity source code (max 200,000 chars)" },
        options: {
          type: "object",
          properties: {
            strict: { type: "boolean", description: "Enable stricter invariant posture scoring" },
          },
        },
      },
    },
  },
  {
    name: "shield_verify_deposit",
    description:
      "Fail-closed EVM ERC-20 deposit receipt verifier (Base & Ethereum canonical USDC 6-dec & cbBTC 8-dec contracts, reverted tx, ERC-721 4-topic spoof, reorg, confirmation depth, and idempotency replay guards).",
    inputSchema: {
      type: "object",
      required: ["expected_recipient", "receipt"],
      properties: {
        chain_id: { type: "string", description: "Chain ID (e.g. '8453' for Base Mainnet, '1' for Ethereum)" },
        asset: { type: "string", description: "Canonical asset symbol (e.g. 'USDC', 'cbBTC')" },
        expected_token_address: { type: "string", description: "Optional explicit ERC-20 contract address" },
        expected_decimals: { type: "integer", description: "Optional explicit token decimals (0..18)" },
        expected_recipient: { type: "string", description: "Expected 0x deposit recipient address" },
        min_amount_atomic: { type: "string", description: "Optional minimum atomic credit amount" },
        min_confirmations: { type: "integer", description: "Minimum confirmation depth (default 12)" },
        current_block: { type: "integer", description: "Current chain head block number" },
        consumed_idempotency_keys: {
          type: "array",
          items: { type: "string" },
          description: "Previously credited chainId:txHash:logIndex keys to reject replays",
        },
        receipt: { type: "object", description: "EVM transaction receipt JSON (transactionHash, blockNumber, status, logs)" },
      },
    },
  },
  {
    name: "shield_verify_treasury_flow",
    description:
      "Layer 2 stateful treasury rehearsal & 99%-drain velocity circuit breaker enforcing BigInt onchain-delta conservation, single/cumulative drain ratios, multi-day rehearsal detection, and rapid fan-out HITL holds.",
    inputSchema: {
      type: "object",
      required: ["events"],
      properties: {
        chain_id: { type: "string" },
        asset: { type: "string" },
        starting_balance_atomic: { type: "string" },
        verified_onchain_inflow_atomic: { type: "string" },
        policy: { type: "object" },
        events: { type: "array", items: { type: "object" } },
      },
    },
  },
  {
    name: "shield_verify_citations",
    description:
      "Cryptographic RAG citation grounding verifier checking verbatim quotes strictly against caller-supplied context_packets (zero filesystem access).",
    inputSchema: {
      type: "object",
      required: ["citations", "context_packets"],
      properties: {
        claim_id: { type: "string" },
        citations: { type: "array", items: { type: "object" } },
        context_packets: { type: "object", description: "Map of document key -> source text" },
        options: { type: "object" },
      },
    },
  },
  {
    name: "shield_council_review",
    description:
      "CouncilEngine-aligned offline static CWE & anti-wrapper security review (CWE-95, CWE-78, CWE-502, CWE-89, hardcoded secrets, SSRF/unsafe patterns) with typed SHA-256 receipt.",
    inputSchema: {
      type: "object",
      required: ["code"],
      properties: {
        code: { type: "string", description: "Source code snippet to audit offline (max 200,000 chars)" },
      },
    },
  },
]);

const TOOL_NAMES = new Set(MCP_TOOLS.map((t) => t.name));

function isPlainObject(value) {
  return Boolean(value && typeof value === "object" && !Array.isArray(value));
}

export function validateRemoteBaseUrl(rawUrl) {
  if (typeof rawUrl !== "string" || !rawUrl.trim()) return null;
  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new Error("AI_SHIELD_REMOTE_URL must be a valid URL.");
  }
  if (parsed.username || parsed.password) {
    throw new Error("AI_SHIELD_REMOTE_URL must not contain embedded credentials.");
  }
  const host = parsed.hostname.toLowerCase();
  const isLocal = host === "localhost" || host === "127.0.0.1" || host === "::1" || host === "[::1]";
  if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && isLocal)) {
    throw new Error("AI_SHIELD_REMOTE_URL must use https:// (or http://localhost / 127.0.0.1 / [::1] for local testing).");
  }
  return parsed.origin + parsed.pathname.replace(/\/+$/, "");
}

function resolveLocalMcpSessionSecret(explicitSecret) {
  const candidate = explicitSecret ?? process.env.SESSION_SECRET;
  if (typeof candidate === "string" && candidate.trim().length >= 16 && !isPlaceholderSecret(candidate)) {
    return candidate.trim();
  }
  return crypto.randomBytes(32).toString("hex");
}

function toolSuccess(data) {
  return {
    content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
    isError: false,
  };
}

function toolFailure(errorMessage, extra = {}) {
  return {
    content: [{ type: "text", text: JSON.stringify({ success: false, error: String(errorMessage), ...extra }, null, 2) }],
    isError: true,
  };
}

function jsonRpcResult(id, result) {
  return { jsonrpc: "2.0", id, result };
}

function jsonRpcError(id, code, message, data = undefined) {
  const err = { code, message };
  if (data !== undefined) err.data = data;
  return { jsonrpc: "2.0", id, error: err };
}

async function readBoundedText(response, maxBytes) {
  if (!response.body || typeof response.body.getReader !== "function") {
    const text = await response.text();
    if (Buffer.byteLength(text, "utf8") > maxBytes) {
      throw new Error(`Remote response exceeded ${maxBytes} bytes.`);
    }
    return text;
  }
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      const buf = Buffer.from(value);
      total += buf.length;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new Error(`Remote response exceeded ${maxBytes} bytes.`);
      }
      chunks.push(buf);
    }
  } finally {
    reader.releaseLock?.();
  }
  return Buffer.concat(chunks, total).toString("utf8");
}

/**
 * Creates a testable, zero-dependency MCP server controller handling MCP JSON-RPC 2.0
 * messages (local offline execution by default, or opt-in HTTPS remote gateway mode).
 */
export function createAiShieldMcpServer(options = {}) {
  const piiProxy = new PiiSafeInferenceProxy();
  const localSessionSecret = resolveLocalMcpSessionSecret(options.sessionSecret);
  const cryptoOpts = { secret: localSessionSecret, nodeEnv: "development" };
  const remoteBaseUrl = options.remoteBaseUrl !== undefined
    ? validateRemoteBaseUrl(options.remoteBaseUrl)
    : validateRemoteBaseUrl(process.env.AI_SHIELD_REMOTE_URL || "");
  const remoteApiKey = String(options.remoteApiKey ?? process.env.AI_SHIELD_API_KEY ?? "").trim();
  const remoteRapidApiSecret = String(options.remoteRapidApiSecret ?? process.env.AI_SHIELD_RAPIDAPI_SECRET ?? "").trim();
  const expectedPayee = String(options.expectedPayee ?? DEFAULT_EXPECTED_PAYEE).trim();
  const fetchImpl = options.fetchImpl || globalThis.fetch;

  async function executeLocalTool(name, args) {
    switch (name) {
      case "shield_mask_pii": {
        const { text, messages } = args;
        if (text === undefined && messages === undefined) {
          return toolFailure("Missing required parameter: provide 'text' (string) or 'messages' (array).");
        }
        if (text !== undefined && messages !== undefined) {
          return toolFailure("Provide either 'text' or 'messages', not both.");
        }
        if (text !== undefined) {
          if (typeof text !== "string") return toolFailure("'text' must be a string.");
          if (text.length > MAX_TOOL_TEXT_CHARS) {
            return toolFailure(`'text' exceeds maximum length of ${MAX_TOOL_TEXT_CHARS} chars.`);
          }
        }
        if (messages !== undefined) {
          if (!Array.isArray(messages)) return toolFailure("'messages' must be an array.");
          let serialized;
          try {
            serialized = JSON.stringify(messages);
          } catch {
            return toolFailure("'messages' must be JSON-serializable (no circular references).");
          }
          if (serialized.length > MAX_TOOL_TEXT_CHARS) {
            return toolFailure(`'messages' serialized length exceeds ${MAX_TOOL_TEXT_CHARS} chars.`);
          }
        }
        const { maskedInput, session } = piiProxy.maskPrompt(text !== undefined ? text : messages);
        const recoveryToken = encryptSessionMap(session.tokenToOriginal, cryptoOpts);
        const receipt = piiProxy.generateReceipt({
          session,
          maskedInput,
          unmaskedResponse: "(pending_completion)",
          provider: "local_mcp",
        });
        return toolSuccess({
          success: true,
          ...(typeof text === "string" ? { masked_text: maskedInput } : { masked_messages: maskedInput }),
          recovery_token: recoveryToken,
          entities_masked: session.totalEntitiesMasked,
          breakdown: session.categoryCounts,
          receipt,
        });
      }

      case "shield_unmask_pii": {
        const { text, recovery_token } = args;
        if (typeof text !== "string" || !text) {
          return toolFailure("Missing required 'text' string to unmask.");
        }
        if (text.length > MAX_TOOL_TEXT_CHARS) {
          return toolFailure(`'text' exceeds maximum length of ${MAX_TOOL_TEXT_CHARS} chars.`);
        }
        if (typeof recovery_token !== "string" || !recovery_token) {
          return toolFailure("Missing required 'recovery_token' string.");
        }
        if (recovery_token.length > MAX_FRAME_BYTES) {
          return toolFailure("'recovery_token' exceeds maximum safe length.");
        }
        const tokenToOriginal = decryptSessionMap(recovery_token, cryptoOpts);
        if (!tokenToOriginal) {
          return toolFailure("Invalid, tampered, or unrecognized recovery_token.");
        }
        let unmasked = text;
        let restoredCount = 0;
        for (const [token, original] of tokenToOriginal.entries()) {
          if (unmasked.includes(token)) {
            unmasked = unmasked.split(token).join(original);
            restoredCount++;
          }
        }
        return toolSuccess({
          success: true,
          unmasked_text: unmasked,
          entities_restored: restoredCount,
        });
      }

      case "shield_scan_solidity": {
        const { code, options: scanOptions } = args;
        if (typeof code !== "string" || !code.trim()) {
          return toolFailure("Missing required 'code' string containing Solidity source.");
        }
        if (code.length > MAX_TOOL_TEXT_CHARS) {
          return toolFailure(`'code' exceeds maximum length of ${MAX_TOOL_TEXT_CHARS} chars.`);
        }
        return toolSuccess(scanSolidityCode(code, isPlainObject(scanOptions) ? scanOptions : {}));
      }

      case "shield_verify_deposit": {
        if (!args.expected_recipient || !isPlainObject(args.receipt)) {
          return toolFailure("Missing required parameters: provide 'expected_recipient' and 'receipt' object.");
        }
        return toolSuccess(verifyDepositReceipt(args));
      }

      case "shield_verify_treasury_flow": {
        if (!Array.isArray(args.events)) {
          return toolFailure("Missing required 'events' array.");
        }
        return toolSuccess(evaluateTreasuryFlowGuard(args));
      }

      case "shield_verify_citations": {
        const { claim_id, citations, context_packets, options: verifyOptions } = args;
        if (!Array.isArray(citations) && !verifyOptions?.unverifiedExplanation) {
          return toolFailure("Missing required 'citations' array.");
        }
        if (context_packets !== undefined && !isPlainObject(context_packets)) {
          return toolFailure("'context_packets' must be an object mapping document names to text.");
        }
        // Strictly allowFilesystem: false so untrusted prompts can never probe local files
        const verifier = new CitationGroundingVerifier({ allowFilesystem: false });
        const result = verifier.verifyCitations(
          claim_id,
          citations || [],
          context_packets || {},
          isPlainObject(verifyOptions) ? verifyOptions : {}
        );
        return toolSuccess({ success: true, result });
      }

      case "shield_council_review": {
        const { code } = args;
        if (typeof code !== "string" || !code.trim()) {
          return toolFailure("Missing required 'code' string to audit.");
        }
        if (code.length > MAX_TOOL_TEXT_CHARS) {
          return toolFailure(`'code' exceeds maximum length of ${MAX_TOOL_TEXT_CHARS} chars.`);
        }
        return toolSuccess(runCouncilCodeReview(code));
      }

      default:
        return null;
    }
  }

  async function executeRemoteTool(name, args) {
    const routePath = TOOL_TO_REMOTE_PATH[name];
    if (!routePath) return null;
    const url = `${remoteBaseUrl}${routePath}`;
    const headers = { "Content-Type": "application/json" };
    if (remoteRapidApiSecret) {
      headers["X-RapidAPI-Proxy-Secret"] = remoteRapidApiSecret;
    } else if (remoteApiKey) {
      headers.Authorization = /^Bearer\s+/i.test(remoteApiKey) ? remoteApiKey : `Bearer ${remoteApiKey}`;
    }

    if (name === "shield_council_review") {
      if (typeof args.code !== "string" || !args.code.trim()) {
        return toolFailure("Missing required 'code' string to audit.");
      }
      if (args.code.length > MAX_TOOL_TEXT_CHARS) {
        return toolFailure(`'code' exceeds maximum length of ${MAX_TOOL_TEXT_CHARS} chars.`);
      }
    }

    const bodyPayload =
      name === "shield_council_review"
        ? { model: "council-code-review", messages: [{ role: "user", content: args.code }] }
        : args;

    let res;
    try {
      res = await fetchImpl(url, {
        method: "POST",
        headers,
        body: JSON.stringify(bodyPayload),
        redirect: "error",
        signal: AbortSignal.timeout(30_000),
      });
    } catch (err) {
      return toolFailure(`Remote gateway request failed: ${err?.message || "network_error"}`);
    }

    if (res.status === 402) {
      const rawPayReq =
        res.headers?.get?.("payment-required") ||
        res.headers?.get?.("PAYMENT-REQUIRED") ||
        res.headers?.get?.("x-payment-required");
      let paymentRequired = null;
      let inspection = null;
      try {
        const {
          BASE_MAINNET_NETWORK,
          CANONICAL_USDC_BY_NETWORK,
          decodePaymentRequiredHeader,
          inspectX402Challenge,
        } = await import("@simultech369/dizzy-control-plane");
        paymentRequired = decodePaymentRequiredHeader(rawPayReq);
        if (!paymentRequired) {
          const bodyText = await readBoundedText(res, MAX_FRAME_BYTES).catch(() => "");
          if (bodyText) {
            const parsedBody = JSON.parse(bodyText);
            if (isPlainObject(parsedBody)) paymentRequired = parsedBody;
          }
        } else {
          await res.body?.cancel?.().catch(() => {});
        }
        if (isPlainObject(paymentRequired)) {
          inspection = inspectX402Challenge(paymentRequired, {
            allowedNetworks: [BASE_MAINNET_NETWORK],
            allowedAssetsByNetwork: CANONICAL_USDC_BY_NETWORK,
            allowedPayees: [expectedPayee],
            maxAmountAtomic: 50_000n,
            expectedResourceUrl: url,
          });
        }
      } catch {
        await res.body?.cancel?.().catch(() => {});
        paymentRequired = null;
      }
      const offeredResourceUrl =
        typeof paymentRequired?.resource === "string"
          ? paymentRequired.resource
          : paymentRequired?.resource?.url;
      return toolFailure("Remote gateway requires x402 payment or API authentication (MCP server never auto-spends).", {
        http_status: 402,
        resource_url: offeredResourceUrl || url,
        x402_policy_check: inspection
          ? {
              allowed_by_default_policy: inspection.allowed,
              selected_option: inspection.selected,
              estimated_usd: inspection.estimatedUsd,
              has_bazaar_extension: inspection.hasBazaar,
              reasons: inspection.reasons,
              receipt_sha256: inspection.receipt?.evidence_sha256,
            }
          : null,
      });
    }

    let rawText;
    try {
      rawText = await readBoundedText(res, MAX_REMOTE_RESPONSE_BYTES);
    } catch (err) {
      return toolFailure(err.message);
    }

    let parsed = null;
    try {
      parsed = rawText ? JSON.parse(rawText) : null;
    } catch {
      parsed = null;
    }

    if (!res.ok) {
      return toolFailure(`Remote gateway returned HTTP ${res.status}`, {
        http_status: res.status,
        detail: parsed?.error || rawText.slice(0, 300),
      });
    }

    return toolSuccess(parsed ?? { raw: rawText });
  }

  async function handleMessage(msg) {
    if (!isPlainObject(msg) || msg.jsonrpc !== "2.0" || typeof msg.method !== "string" || !msg.method) {
      const hasValidId =
        isPlainObject(msg) &&
        Object.prototype.hasOwnProperty.call(msg, "id") &&
        (typeof msg.id === "string" || typeof msg.id === "number" || msg.id === null);
      return jsonRpcError(hasValidId ? msg.id : null, -32600, "Invalid Request");
    }

    const hasId = Object.prototype.hasOwnProperty.call(msg, "id") && msg.id !== undefined;
    // JSON-RPC 2.0 notifications (no id) must produce zero output
    if (!hasId) {
      return null;
    }

    const { id, method, params } = msg;
    const validId = typeof id === "string" || (typeof id === "number" && Number.isFinite(id));
    if (!validId) {
      return jsonRpcError(null, -32600, "Invalid Request: MCP request 'id' must be a string or finite number");
    }

    if (method === "initialize") {
      const requestedVersion = isPlainObject(params) ? params.protocolVersion : null;
      const negotiated = SUPPORTED_PROTOCOL_VERSIONS.includes(requestedVersion)
        ? requestedVersion
        : SUPPORTED_PROTOCOL_VERSIONS[0];
      return jsonRpcResult(id, {
        protocolVersion: negotiated,
        capabilities: {
          tools: { listChanged: false },
        },
        serverInfo: {
          name: MCP_SERVER_NAME,
          version: MCP_SERVER_VERSION,
        },
      });
    }

    if (method === "ping") {
      return jsonRpcResult(id, {});
    }

    if (method === "tools/list") {
      return jsonRpcResult(id, { tools: MCP_TOOLS });
    }

    if (method === "resources/list") {
      return jsonRpcResult(id, { resources: [] });
    }

    if (method === "prompts/list") {
      return jsonRpcResult(id, { prompts: [] });
    }

    if (method === "tools/call") {
      if (!isPlainObject(params) || typeof params.name !== "string" || !params.name) {
        return jsonRpcError(id, -32602, "Invalid params: 'name' string is required");
      }
      if (!TOOL_NAMES.has(params.name)) {
        return jsonRpcError(id, -32602, `Unknown tool: '${params.name}'`);
      }
      const toolArgs = params.arguments === undefined ? {} : params.arguments;
      if (!isPlainObject(toolArgs)) {
        return jsonRpcError(id, -32602, "Invalid params: 'arguments' must be a JSON object");
      }

      try {
        const result = remoteBaseUrl
          ? await executeRemoteTool(params.name, toolArgs)
          : await executeLocalTool(params.name, toolArgs);
        return jsonRpcResult(id, result);
      } catch (err) {
        return jsonRpcResult(id, toolFailure(err?.message || "Tool execution failed."));
      }
    }

    return jsonRpcError(id, -32601, `Method not found: '${method}'`);
  }

  return {
    mode: remoteBaseUrl ? "remote" : "local",
    remoteBaseUrl,
    handleMessage,
  };
}

/**
 * Attaches byte-accurate dual-framing stdio transport (auto-detects both MCP NDJSON
 * and LSP Content-Length headers on raw Buffers, enforcing MAX_FRAME_BYTES).
 */
export function attachStdioTransport(server, { input = process.stdin, output = process.stdout } = {}) {
  let buffer = Buffer.alloc(0);
  let replyFraming = "ndjson"; // "ndjson" | "content-length"
  let discardingOversizedLine = false;
  let discardBytesRemaining = 0;
  let framingCorrupted = false;
  let processingChain = Promise.resolve();

  function writeFrame(responseObj, framing = replyFraming) {
    if (!responseObj || output.writableEnded || output.destroyed) return;
    const json = JSON.stringify(responseObj);
    if (framing === "content-length") {
      const byteLen = Buffer.byteLength(json, "utf8");
      output.write(`Content-Length: ${byteLen}\r\n\r\n${json}`);
    } else {
      output.write(`${json}\n`);
    }
  }

  function enqueueJsonText(rawText, framing = replyFraming) {
    processingChain = processingChain.then(async () => {
      try {
        let parsed;
        try {
          parsed = JSON.parse(rawText);
        } catch {
          writeFrame(jsonRpcError(null, -32700, "Parse error"), framing);
          return;
        }
        if (Array.isArray(parsed)) {
          writeFrame(jsonRpcError(null, -32600, "Invalid Request: batch arrays are not supported"), framing);
          return;
        }
        const reply = await server.handleMessage(parsed);
        if (reply !== null) {
          writeFrame(reply, framing);
        }
      } catch {
        writeFrame(jsonRpcError(null, -32603, "Internal error"), framing);
      }
    });
  }

  function drainBuffer() {
    while (buffer.length > 0) {
      if (framingCorrupted) {
        buffer = Buffer.alloc(0);
        return;
      }

      if (discardBytesRemaining > 0) {
        const drop = Math.min(buffer.length, discardBytesRemaining);
        buffer = buffer.subarray(drop);
        discardBytesRemaining -= drop;
        continue;
      }

      if (discardingOversizedLine) {
        const nl = buffer.indexOf(0x0a);
        if (nl === -1) {
          buffer = Buffer.alloc(0);
          return;
        }
        buffer = buffer.subarray(nl + 1);
        discardingOversizedLine = false;
        continue;
      }

      // Skip leading CR/LF/spaces/tabs between frames
      let start = 0;
      while (
        start < buffer.length &&
        (buffer[start] === 0x0a || buffer[start] === 0x0d || buffer[start] === 0x20 || buffer[start] === 0x09)
      ) {
        start++;
      }
      if (start > 0) {
        buffer = buffer.subarray(start);
        if (buffer.length === 0) return;
      }

      // Detect LSP Content-Length / multi-header framing cleanly even across partial chunks
      const firstByte = buffer[0];
      const looksLikeJson = firstByte === 0x7b || firstByte === 0x5b; // '{' or '['
      const firstLineEnd = buffer.indexOf(0x0a);
      const firstLineAscii = buffer
        .subarray(0, firstLineEnd === -1 ? Math.min(buffer.length, 64) : Math.min(firstLineEnd, 64))
        .toString("ascii");
      const isHeaderFramed =
        !looksLikeJson &&
        (/^content-(?:length|type):/i.test(firstLineAscii) ||
          (firstLineEnd === -1 && /^content(?:-(?:l|le|len|leng|lengt|length|t|ty|typ|type))?$/i.test(firstLineAscii)));
      if (isHeaderFramed) {
        replyFraming = "content-length";
        const headerEnd = buffer.indexOf("\r\n\r\n");
        if (headerEnd === -1) {
          if (buffer.length > 4096) {
            buffer = Buffer.alloc(0);
            framingCorrupted = true;
            writeFrame(jsonRpcError(null, -32600, "Invalid Request: header exceeds 4 KiB"), "content-length");
          }
          return;
        }
        const headerStr = buffer.subarray(0, headerEnd).toString("ascii");
        const clMatches = [...headerStr.matchAll(/^content-length:\s*([^\r\n]+)$/gim)];
        const bodyStart = headerEnd + 4;
        if (clMatches.length !== 1 || !/^[0-9]+$/.test(clMatches[0][1].trim())) {
          // Unknown or ambiguous body length -> fail closed so trailing bytes cannot smuggle NDJSON
          buffer = Buffer.alloc(0);
          framingCorrupted = true;
          writeFrame(
            jsonRpcError(null, -32600, "Invalid Request: missing, malformed, or duplicate Content-Length header"),
            "content-length"
          );
          return;
        }
        const lenBig = BigInt(clMatches[0][1].trim());
        if (lenBig > BigInt(MAX_FRAME_BYTES)) {
          if (lenBig > BigInt(Number.MAX_SAFE_INTEGER)) {
            buffer = Buffer.alloc(0);
            framingCorrupted = true;
          } else {
            const contentLength = Number(lenBig);
            const alreadyHave = Math.max(0, buffer.length - bodyStart);
            const consumeNow = Math.min(alreadyHave, contentLength);
            discardBytesRemaining = contentLength - consumeNow;
            buffer = buffer.subarray(bodyStart + consumeNow);
          }
          writeFrame(jsonRpcError(null, -32600, `Invalid Request: frame exceeds ${MAX_FRAME_BYTES} byte cap`), "content-length");
          continue;
        }
        const contentLength = Number(lenBig);
        if (buffer.length < bodyStart + contentLength) {
          return; // wait for more bytes
        }
        const bodyText = buffer.subarray(bodyStart, bodyStart + contentLength).toString("utf8");
        buffer = buffer.subarray(bodyStart + contentLength);
        enqueueJsonText(bodyText, "content-length");
        continue;
      }

      // Standard MCP NDJSON framing (newline-delimited JSON)
      const newlineIdx = buffer.indexOf(0x0a);
      if (newlineIdx === -1) {
        if (buffer.length > MAX_FRAME_BYTES) {
          buffer = Buffer.alloc(0);
          discardingOversizedLine = true;
          writeFrame(jsonRpcError(null, -32600, `Invalid Request: frame exceeds ${MAX_FRAME_BYTES} byte cap`), "ndjson");
        }
        return;
      }
      if (newlineIdx > MAX_FRAME_BYTES) {
        buffer = buffer.subarray(newlineIdx + 1);
        writeFrame(jsonRpcError(null, -32600, `Invalid Request: frame exceeds ${MAX_FRAME_BYTES} byte cap`), "ndjson");
        continue;
      }
      replyFraming = "ndjson";
      const lineText = buffer.subarray(0, newlineIdx).toString("utf8").trim();
      buffer = buffer.subarray(newlineIdx + 1);
      if (lineText) {
        enqueueJsonText(lineText, "ndjson");
      }
    }
  }

  const onData = (chunk) => {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, "utf8");
    buffer = buffer.length === 0 ? buf : Buffer.concat([buffer, buf]);
    drainBuffer();
  };

  const onEnd = () => {
    if (buffer.length > 0 && !discardingOversizedLine && discardBytesRemaining === 0 && !framingCorrupted) {
      const tail = buffer.toString("utf8").trim();
      buffer = Buffer.alloc(0);
      const lowerTail = tail.toLowerCase();
      if (tail && !lowerTail.startsWith("content-length:") && !lowerTail.startsWith("content-type:")) {
        if (Buffer.byteLength(tail, "utf8") > MAX_FRAME_BYTES) {
          writeFrame(jsonRpcError(null, -32600, `Invalid Request: frame exceeds ${MAX_FRAME_BYTES} byte cap`), "ndjson");
        } else {
          enqueueJsonText(tail, "ndjson");
        }
      }
    }
  };

  input.on("data", onData);
  input.on("end", onEnd);

  return {
    flush: () => processingChain,
    detach: () => {
      input.off("data", onData);
      input.off("end", onEnd);
    },
  };
}
