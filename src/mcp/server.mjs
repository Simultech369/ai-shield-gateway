/**
 * AI Shield Gateway — Zero-MCP-SDK Dependency MCP Server (JSON-RPC 2.0 over stdio)
 *
 * Exposes 9 deterministic security & privacy tools (8 offline $0 engines + 1 hosted
 * SSRF-hardened web extractor) to Claude Desktop, Cursor, Windsurf, Antigravity, Cline,
 * and OpenAI Agents with zero external MCP SDK deps:
 *   - shield_mask_pii
 *   - shield_unmask_pii
 *   - shield_scan_solidity
 *   - shield_verify_deposit
 *   - shield_verify_treasury_flow
 *   - shield_verify_citations
 *   - shield_council_review
 *   - shield_verify_receipt
 *   - shield_extract_url (hosted gateway mode)
 *
 * Modes:
 *   - Default (local): 100% offline, zero network egress, zero filesystem reads, zero
 *     third-party runtime imports, $0.
 *   - Remote (opt-in via AI_SHIELD_REMOTE_URL): forwards over HTTPS (redirect: "error",
 *     30s timeout, 2 MiB body cap) and lazily decodes HTTP 402 challenges via
 *     `@simultech369/dizzy-control-plane` without auto-spending funds.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import { PiiSafeInferenceProxy, unmaskSurrogateTokens } from "../engine/pii_safe_inference_proxy.mjs";
import { encryptSessionMap, decryptSessionMap, isPlaceholderSecret } from "../engine/session_crypto.mjs";
import { scanSolidityCode } from "../engine/solidity_scanner.mjs";
import { verifyDepositReceipt } from "../engine/deposit_verifier.mjs";
import { evaluateTreasuryFlowGuard } from "../engine/treasury_flow_guard.mjs";
import { CitationGroundingVerifier } from "../engine/citation_grounding_verifier.mjs";
import { runCouncilCodeReview } from "../engine/antseed_skills.mjs";
import { verifyDizzyReceipt } from "../engine/receipt_verifier.mjs";

export const MCP_SERVER_NAME = "ai-shield-gateway";
export const MCP_SERVER_VERSION = "1.5.0";
export const SUPPORTED_PROTOCOL_VERSIONS = Object.freeze(["2025-03-26", "2024-11-05"]);
export const MAX_FRAME_BYTES = 1_048_576; // 1 MiB inbound frame cap
export const MAX_TOOL_TEXT_CHARS = 200_000;
export const MAX_CITATIONS_COUNT = 100;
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
  shield_extract_url: "/v1/extract",
  shield_verify_receipt: "/v1/verify-receipt",
});

const LOCAL_READONLY_ANNOTATIONS = Object.freeze({
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
});

const REMOTE_READONLY_ANNOTATIONS = Object.freeze({
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: true,
});

export const MCP_TOOLS = Object.freeze([
  {
    name: "shield_mask_pii",
    title: "Bijective PII & Secret Masker",
    description:
      "Bijectively mask PII & secrets (OpenAI/Anthropic/Groq/OpenRouter/GitHub keys, labelled EVM private keys + same-session repeats, ETH addresses, emails, local paths, private IPs) with AES-256-GCM recovery token and SHA-256 receipt.",
    annotations: LOCAL_READONLY_ANNOTATIONS,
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
    title: "Authenticated PII Surrogate Unmasker",
    description: "Re-hydrate original PII entities into a masked completion using its authenticated AES-256-GCM recovery_token.",
    annotations: LOCAL_READONLY_ANNOTATIONS,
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
    title: "Solidity Security & Deposit-Invariant Scanner",
    description:
      "Linear-time Solidity smart-contract security & deposit-processing invariant scanner (tx.origin, reentrancy, unchecked transfers, multi-decimal USDC/cbBTC bugs) with SHA-256 receipt.",
    annotations: LOCAL_READONLY_ANNOTATIONS,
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
    title: "Deterministic EVM ERC-20 Deposit Verifier",
    description:
      "Fail-closed EVM ERC-20 deposit receipt verifier (Base & Ethereum canonical USDC 6-dec & cbBTC 8-dec contracts, reverted tx, ERC-721 4-topic spoof, reorg, confirmation depth, and idempotency replay guards). Pass 'receipt' for $0 offline verification, or pass 'tx_hash' with AI_SHIELD_REMOTE_URL for live Base/ETH RPC resolution.",
    annotations: LOCAL_READONLY_ANNOTATIONS,
    inputSchema: {
      type: "object",
      required: ["expected_recipient"],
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
        tx_hash: {
          type: "string",
          description: "Optional 0x transaction hash for automatic live Base/Ethereum RPC resolution (requires AI_SHIELD_REMOTE_URL hosted gateway mode)",
        },
        receipt: { type: "object", description: "EVM transaction receipt JSON (transactionHash, blockNumber, status, logs)" },
      },
    },
  },
  {
    name: "shield_verify_treasury_flow",
    title: "Layer 2 Treasury Rehearsal & Drain-Ratio Circuit Breaker",
    description:
      "Layer 2 stateful treasury rehearsal & 99%-drain velocity circuit breaker enforcing BigInt onchain-delta conservation, single/cumulative drain ratios, multi-day rehearsal detection, and rapid fan-out HITL holds.",
    annotations: LOCAL_READONLY_ANNOTATIONS,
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
    title: "Cryptographic RAG Citation Grounding Verifier",
    description:
      "Cryptographic RAG citation grounding verifier checking verbatim quotes strictly against caller-supplied context_packets (zero filesystem access).",
    annotations: LOCAL_READONLY_ANNOTATIONS,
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
    title: "CouncilEngine Offline CWE & Anti-Wrapper Reviewer",
    description:
      "CouncilEngine-aligned offline static CWE & anti-wrapper security review (CWE-95, CWE-78, CWE-502, CWE-89, hardcoded secrets, SSRF/unsafe patterns) with typed SHA-256 receipt.",
    annotations: LOCAL_READONLY_ANNOTATIONS,
    inputSchema: {
      type: "object",
      required: ["code"],
      properties: {
        code: { type: "string", description: "Source code snippet to audit offline (max 200,000 chars)" },
      },
    },
  },
  {
    name: "shield_extract_url",
    title: "Hosted SSRF-Hardened Web-to-Markdown Extractor",
    description:
      "Extracts clean semantic Markdown with SHA-256 content hash from public HTTP(S) URLs using pinned-DNS SSRF protection, redirect downgrade blocking, and read-only DOM serialization. Requires hosted gateway mode (AI_SHIELD_REMOTE_URL).",
    annotations: REMOTE_READONLY_ANNOTATIONS,
    inputSchema: {
      type: "object",
      required: ["url"],
      properties: {
        url: { type: "string", description: "Public http:// or https:// URL to extract" },
        options: {
          type: "object",
          properties: {
            include_images: { type: "boolean", description: "Include safe Markdown image links" },
            max_chars: { type: "integer", description: "Maximum output character budget" },
            timeout_ms: { type: "integer", description: "Upstream fetch deadline in ms (500..30000)" },
          },
        },
      },
    },
  },
  {
    name: "shield_verify_receipt",
    title: "Universal Cryptographic Receipt Verifier",
    description:
      "Independently recomputes and timing-safe verifies SHA-256 digests across all 10 dizzy.*.v1 receipts (PII proxy, Solidity scan, EVM deposit, treasury flow, citations, Council review, GitHub Action audit, health probe, x402 payment guard, and cost kill switch).",
    annotations: LOCAL_READONLY_ANNOTATIONS,
    inputSchema: {
      type: "object",
      required: ["receipt"],
      properties: {
        receipt: {
          type: "object",
          description: "A dizzy.*.v1 receipt object or full response envelope containing 'receipt'",
        },
        findings: {
          type: "array",
          items: { type: "object" },
          description: "Optional outer findings array (required for standalone council_review or github_action_audit receipts)",
        },
        breaches: {
          type: "array",
          items: { type: "object" },
          description: "Optional outer breaches array (required for standalone treasury_flow_guard receipts)",
        },
        suppressed_findings: {
          type: "array",
          items: { type: "object" },
          description: "Optional outer suppressed findings array (required for v1.5+ github_action_audit receipts with suppressions)",
        },
      },
    },
  },
]);

const REMOTE_MCP_TOOLS = Object.freeze(
  MCP_TOOLS.map((tool) => ({
    ...tool,
    annotations: Object.freeze({ ...tool.annotations, openWorldHint: true }),
  }))
);

const TOOL_NAMES = new Set(MCP_TOOLS.map((t) => t.name));

function isPlainObject(value) {
  return Boolean(value && typeof value === "object" && !Array.isArray(value));
}

function isBlockedIpLiteral(rawHost) {
  const stripped = String(rawHost || "").replace(/^\[|\]$/g, "").split("%")[0];
  const ver = net.isIP(stripped);
  if (ver === 4) {
    const octets = stripped.split(".").map(Number);
    if (octets.length !== 4 || octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
    const [a, b, c] = octets;
    if (a === 0 || a === 10 || a === 127 || a >= 224) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && (b === 168 || (b === 0 && (c === 0 || c === 2)))) return true;
    if (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) return true;
    if (a === 203 && b === 0 && c === 113) return true;
    return false;
  }
  if (ver === 6) {
    const lower = stripped.toLowerCase();
    if (lower === "::" || lower === "::1") return true;
    if (lower.startsWith("::ffff:") || lower.startsWith("64:ff9b:") || lower.startsWith("fc") || lower.startsWith("fd")) return true;
    if (lower.startsWith("fe8") || lower.startsWith("fe9") || lower.startsWith("fea") || lower.startsWith("feb")) return true;
    if (lower.startsWith("fec") || lower.startsWith("fed") || lower.startsWith("fee") || lower.startsWith("fef")) return true;
    if (
      lower.startsWith("ff") ||
      lower.startsWith("2002:") ||
      lower.startsWith("2001:0:") ||
      lower.startsWith("2001:0000:") ||
      lower.startsWith("2001:db8:") ||
      lower.startsWith("100::")
    ) {
      return true;
    }
    return false;
  }
  return false;
}

export function formatCliHelp(binName = "ai-shield-mcp") {
  return [
    `${binName} v${MCP_SERVER_VERSION} — Zero-MCP-SDK Security & Privacy MCP Server (stdio JSON-RPC 2.0)`,
    "",
    "Usage:",
    `  npx -y @simultech369/ai-shield-mcp                 Start stdio MCP server (100% offline local mode, $0)`,
    `  npx -y @simultech369/ai-shield-mcp verify <file>   Verify a dizzy.*.v1 receipt JSON file offline (or '-' for stdin)`,
    `  ${binName} --help | -h                             Show this help message and exit`,
    `  ${binName} --version | -v                          Print server version and exit`,
    "",
    "Tools (8 offline $0 deterministic engines + 1 hosted SSRF-hardened extractor):",
    ...MCP_TOOLS.map((t) => `  - ${t.name.padEnd(28)} ${t.title}`),
    "",
    "Optional Environment Variables (Opt-In Remote HTTPS Gateway Mode):",
    "  AI_SHIELD_REMOTE_URL          HTTPS base URL (e.g. https://ai-shield-gateway-7zlt.onrender.com)",
    "  AI_SHIELD_API_KEY             Optional Bearer token for authenticated remote mode",
    "  AI_SHIELD_RAPIDAPI_SECRET     Optional RapidAPI proxy secret header",
    "  SESSION_SECRET                Optional >=16-char secret for persistent local PII recovery tokens",
    "",
    "Claude Desktop / Cursor / Windsurf / Cline / Antigravity config:",
    JSON.stringify(
      {
        mcpServers: {
          "ai-shield": {
            command: "npx",
            args: ["-y", "@simultech369/ai-shield-mcp"],
          },
        },
      },
      null,
      2
    ),
    "",
  ].join("\n");
}

const EAGAIN_WAIT_BUF = new Int32Array(new SharedArrayBuffer(4));

function readBoundedFdUtf8(fd, maxBytes) {
  const chunks = [];
  let total = 0;
  const buf = Buffer.alloc(16_384);
  while (true) {
    let bytesRead;
    try {
      bytesRead = fs.readSync(fd, buf, 0, buf.length, null);
    } catch (err) {
      if (err?.code === "EINTR") continue;
      if (err?.code === "EAGAIN") {
        Atomics.wait(EAGAIN_WAIT_BUF, 0, 0, 10);
        continue;
      }
      if (err?.code === "EOF") break;
      throw err;
    }
    if (bytesRead === 0) break;
    total += bytesRead;
    if (total > maxBytes) {
      throw new Error(`Input exceeds maximum ${maxBytes} byte cap.`);
    }
    chunks.push(Buffer.from(buf.subarray(0, bytesRead)));
  }
  return Buffer.concat(chunks, total).toString("utf8");
}

/**
 * Handles one-shot CLI flags (--help/-h, --version/-v) and offline subcommands (`verify <file.json | ->`).
 * Returns an exit code (0 or 1) if handled and stdio MCP transport should NOT start; returns null otherwise.
 */
export function handleCliFlags(argv = process.argv.slice(2), { stdout = process.stdout, stderr = process.stderr, stdinText = undefined } = {}) {
  if (!Array.isArray(argv) || argv.length === 0) return null;
  const cleaned = argv.map((a) => String(a || "").trim()).filter(Boolean);
  if (cleaned.length === 0) return null;
  if (cleaned[0] === "help" || cleaned.some((a) => a === "--help" || a === "-h")) {
    stdout.write(formatCliHelp());
    return 0;
  }
  if (cleaned[0] === "version" || cleaned.some((a) => a === "--version" || a === "-v")) {
    stdout.write(`${MCP_SERVER_NAME} ${MCP_SERVER_VERSION}\n`);
    return 0;
  }
  if (cleaned[0] === "verify") {
    if (cleaned.length !== 2) {
      stderr.write(
        JSON.stringify({ success: false, valid: false, error: "Usage: ai-shield-mcp verify <receipt.json | ->" }) + "\n"
      );
      return 1;
    }
    const target = cleaned[1];
    let rawText;
    try {
      if (target === "-") {
        rawText = typeof stdinText === "string" ? stdinText : readBoundedFdUtf8(0, MAX_FRAME_BYTES);
        if (Buffer.byteLength(rawText, "utf8") > MAX_FRAME_BYTES) {
          throw new Error(`Input exceeds maximum ${MAX_FRAME_BYTES} byte cap.`);
        }
      } else {
        const fd = fs.openSync(target, "r");
        try {
          const st = fs.fstatSync(fd);
          if (!st.isFile()) {
            throw new Error(`Target '${target}' is not a regular file.`);
          }
          if (st.size > MAX_FRAME_BYTES) {
            throw new Error(`File '${target}' exceeds maximum ${MAX_FRAME_BYTES} byte cap.`);
          }
          rawText = readBoundedFdUtf8(fd, MAX_FRAME_BYTES);
        } finally {
          fs.closeSync(fd);
        }
      }
    } catch (err) {
      stderr.write(JSON.stringify({ success: false, valid: false, error: `Failed to read receipt: ${err?.message || err}` }) + "\n");
      return 1;
    }
    let parsed;
    try {
      parsed = JSON.parse(rawText);
    } catch (err) {
      stderr.write(JSON.stringify({ success: false, valid: false, error: `Invalid JSON: ${err?.message || err}` }) + "\n");
      return 1;
    }
    const result = verifyDizzyReceipt(parsed);
    stdout.write(JSON.stringify(result, null, 2) + "\n");
    return result.valid ? 0 : 1;
  }
  const unknown = cleaned.find((a) => a !== "--stdio");
  if (unknown) {
    stderr.write(`[ai-shield-mcp] Unknown argument '${unknown}'. Run with --help for usage.\n`);
    return 1;
  }
  return null;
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

/**
 * Shared local & remote pre-flight argument validator enforcing required fields and size caps
 * before executing local engines or sending network payloads in remote mode.
 */
export function validateToolArguments(name, args) {
  switch (name) {
    case "shield_mask_pii": {
      const { text, messages } = args;
      if (text === undefined && messages === undefined) {
        return "Missing required parameter: provide 'text' (string) or 'messages' (array).";
      }
      if (text !== undefined && messages !== undefined) {
        return "Provide either 'text' or 'messages', not both.";
      }
      if (text !== undefined) {
        if (typeof text !== "string") return "'text' must be a string.";
        if (text.length > MAX_TOOL_TEXT_CHARS) {
          return `'text' exceeds maximum length of ${MAX_TOOL_TEXT_CHARS} chars.`;
        }
      }
      if (messages !== undefined) {
        if (!Array.isArray(messages)) return "'messages' must be an array.";
        let serialized;
        try {
          serialized = JSON.stringify(messages);
        } catch {
          return "'messages' must be JSON-serializable (no circular references).";
        }
        if (serialized.length > MAX_TOOL_TEXT_CHARS) {
          return `'messages' serialized length exceeds ${MAX_TOOL_TEXT_CHARS} chars.`;
        }
      }
      return null;
    }

    case "shield_unmask_pii": {
      const { text, recovery_token } = args;
      if (typeof text !== "string" || !text) {
        return "Missing required 'text' string to unmask.";
      }
      if (text.length > MAX_TOOL_TEXT_CHARS) {
        return `'text' exceeds maximum length of ${MAX_TOOL_TEXT_CHARS} chars.`;
      }
      if (typeof recovery_token !== "string" || !recovery_token) {
        return "Missing required 'recovery_token' string.";
      }
      if (recovery_token.length > MAX_FRAME_BYTES) {
        return "'recovery_token' exceeds maximum safe length.";
      }
      return null;
    }

    case "shield_scan_solidity": {
      const { code } = args;
      if (typeof code !== "string" || !code.trim()) {
        return "Missing required 'code' string containing Solidity source.";
      }
      if (code.length > MAX_TOOL_TEXT_CHARS) {
        return `'code' exceeds maximum length of ${MAX_TOOL_TEXT_CHARS} chars.`;
      }
      return null;
    }

    case "shield_verify_deposit": {
      if (typeof args.expected_recipient !== "string" || !args.expected_recipient.trim()) {
        return "Missing required 'expected_recipient' EVM address string.";
      }
      const hasReceipt = isPlainObject(args.receipt);
      const hasTxHash = typeof args.tx_hash === "string" && args.tx_hash.trim().length > 0;
      if (!hasReceipt && !hasTxHash) {
        return "Missing required parameters: provide 'expected_recipient' along with either 'receipt' (object) or 'tx_hash' (0x... for hosted live RPC mode).";
      }
      if (hasTxHash && !/^0x[0-9a-f]{64}$/i.test(args.tx_hash.trim())) {
        return "Invalid 'tx_hash': expected a 32-byte 0x-prefixed hex hash.";
      }
      return null;
    }

    case "shield_verify_treasury_flow": {
      if (!Array.isArray(args.events)) {
        return "Missing required 'events' array.";
      }
      return null;
    }

    case "shield_verify_citations": {
      const { citations, context_packets, options: verifyOptions } = args;
      if (!Array.isArray(citations) && !verifyOptions?.unverifiedExplanation && verifyOptions?.claimType !== "unverified_explanation") {
        return "Missing required 'citations' array.";
      }
      if (Array.isArray(citations) && citations.length > MAX_CITATIONS_COUNT) {
        return `'citations' length exceeds maximum of ${MAX_CITATIONS_COUNT} entries per call.`;
      }
      if (context_packets !== undefined && !isPlainObject(context_packets)) {
        return "'context_packets' must be an object mapping document names to text.";
      }
      if (isPlainObject(context_packets)) {
        let totalChars = 0;
        for (const val of Object.values(context_packets)) {
          if (typeof val === "string") totalChars += val.length;
          if (totalChars > MAX_FRAME_BYTES) {
            return `'context_packets' total text exceeds ${MAX_FRAME_BYTES} chars.`;
          }
        }
      }
      return null;
    }

    case "shield_council_review": {
      const { code } = args;
      if (typeof code !== "string" || !code.trim()) {
        return "Missing required 'code' string to audit.";
      }
      if (code.length > MAX_TOOL_TEXT_CHARS) {
        return `'code' exceeds maximum length of ${MAX_TOOL_TEXT_CHARS} chars.`;
      }
      return null;
    }

    case "shield_extract_url": {
      const { url, options: extractOptions } = args;
      if (typeof url !== "string" || !url.trim()) {
        return "Missing required 'url' string to extract.";
      }
      if (url.length > 4096) {
        return "'url' exceeds maximum length of 4096 chars.";
      }
      if (extractOptions !== undefined && !isPlainObject(extractOptions)) {
        return "'options' must be a JSON object.";
      }
      let parsed;
      try {
        parsed = new URL(url.trim());
      } catch {
        return "'url' must be a valid HTTP(S) URL.";
      }
      if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
        return "'url' must use http:// or https://.";
      }
      if (parsed.username || parsed.password) {
        return "'url' must not contain embedded credentials.";
      }
      const host = parsed.hostname.replace(/^\[|\]$/g, "").replace(/\.+$/, "").toLowerCase();
      if (
        host === "localhost" ||
        host.endsWith(".localhost") ||
        host.endsWith(".local") ||
        host.endsWith(".internal") ||
        isBlockedIpLiteral(host)
      ) {
        return "SSRF preflight blocked internal or private host.";
      }
      return null;
    }

    case "shield_verify_receipt": {
      if (!isPlainObject(args.receipt)) {
        return "Missing required 'receipt' JSON object (either a dizzy.*.v1 receipt or full response envelope).";
      }
      if (args.findings !== undefined && !Array.isArray(args.findings)) {
        return "'findings' must be an array when supplied.";
      }
      if (args.breaches !== undefined && !Array.isArray(args.breaches)) {
        return "'breaches' must be an array when supplied.";
      }
      if (args.suppressed_findings !== undefined && !Array.isArray(args.suppressed_findings)) {
        return "'suppressed_findings' must be an array when supplied.";
      }
      return null;
    }

    default:
      return `Unknown tool: '${name}'`;
  }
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
  if (/[\r\n]/.test(remoteApiKey) || /[\r\n]/.test(remoteRapidApiSecret)) {
    throw new Error("Remote API credentials must not contain CR/LF control characters.");
  }
  const expectedPayee = String(options.expectedPayee ?? DEFAULT_EXPECTED_PAYEE).trim();
  const fetchImpl = options.fetchImpl || globalThis.fetch;

  async function executeLocalTool(name, args) {
    const preflightError = validateToolArguments(name, args);
    if (preflightError) {
      return toolFailure(preflightError);
    }

    switch (name) {
      case "shield_mask_pii": {
        const { text, messages } = args;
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
        const tokenToOriginal = decryptSessionMap(recovery_token, cryptoOpts);
        if (!tokenToOriginal) {
          return toolFailure("Invalid, tampered, or unrecognized recovery_token.");
        }
        const { unmaskedText, restoredCount } = unmaskSurrogateTokens(text, tokenToOriginal);
        return toolSuccess({
          success: true,
          unmasked_text: unmaskedText,
          entities_restored: restoredCount,
        });
      }

      case "shield_scan_solidity": {
        const { code, options: scanOptions } = args;
        return toolSuccess(scanSolidityCode(code, isPlainObject(scanOptions) ? scanOptions : {}));
      }

      case "shield_verify_deposit": {
        if (!isPlainObject(args.receipt)) {
          return toolFailure(
            "Live 'tx_hash' RPC resolution requires hosted gateway mode. Set AI_SHIELD_REMOTE_URL=https://ai-shield-gateway-7zlt.onrender.com (x402 Base Mainnet $0.05 USDC or RapidAPI key), or pass a pre-fetched 'receipt' object for $0 offline verification.",
            {
              hosted_gateway_required: true,
              recommended_remote_url: "https://ai-shield-gateway-7zlt.onrender.com",
            }
          );
        }
        return toolSuccess(verifyDepositReceipt(args));
      }

      case "shield_verify_treasury_flow": {
        return toolSuccess(evaluateTreasuryFlowGuard(args));
      }

      case "shield_verify_citations": {
        const { claim_id, citations, context_packets, options: verifyOptions } = args;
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
        return toolSuccess(runCouncilCodeReview(args.code));
      }

      case "shield_extract_url": {
        return toolFailure(
          "'shield_extract_url' performs live pinned-DNS SSRF-hardened web extraction and requires hosted gateway mode. Set AI_SHIELD_REMOTE_URL=https://ai-shield-gateway-7zlt.onrender.com (x402 Base Mainnet $0.05 USDC or RapidAPI key) to enable it.",
          {
            hosted_gateway_required: true,
            recommended_remote_url: "https://ai-shield-gateway-7zlt.onrender.com",
          }
        );
      }

      case "shield_verify_receipt": {
        return toolSuccess(
          verifyDizzyReceipt(args.receipt, {
            findings: args.findings,
            breaches: args.breaches,
            suppressedFindings: args.suppressed_findings,
          })
        );
      }

      default:
        return null;
    }
  }

  async function executeRemoteTool(name, args) {
    const routePath = TOOL_TO_REMOTE_PATH[name];
    if (!routePath) return null;
    const preflightError = validateToolArguments(name, args);
    if (preflightError) {
      return toolFailure(preflightError);
    }

    const url = `${remoteBaseUrl}${routePath}`;
    const headers = { "Content-Type": "application/json" };
    if (remoteRapidApiSecret) {
      headers["X-RapidAPI-Proxy-Secret"] = remoteRapidApiSecret;
    } else if (remoteApiKey) {
      headers.Authorization = /^Bearer\s+/i.test(remoteApiKey) ? remoteApiKey : `Bearer ${remoteApiKey}`;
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
      return jsonRpcResult(id, { tools: remoteBaseUrl ? REMOTE_MCP_TOOLS : MCP_TOOLS });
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
 * and LSP Content-Length headers on raw Buffers, enforcing MAX_FRAME_BYTES and stream backpressure).
 */
export function attachStdioTransport(server, { input = process.stdin, output = process.stdout } = {}) {
  let buffer = Buffer.alloc(0);
  let replyFraming = "ndjson"; // "ndjson" | "content-length"
  let discardingOversizedLine = false;
  let discardBytesRemaining = 0;
  let framingCorrupted = false;
  let processingChain = Promise.resolve();

  function waitForDrain() {
    if (output.destroyed || output.writableEnded || output.writableFinished) return Promise.resolve();
    input.pause?.();
    return new Promise((resolve) => {
      const cleanup = () => {
        output.off("drain", onDone);
        output.off("finish", onDone);
        output.off("close", onDone);
        output.off("error", onDone);
      };
      const onDone = () => {
        cleanup();
        if (!framingCorrupted) input.resume?.();
        resolve();
      };
      output.once("drain", onDone);
      output.once("finish", onDone);
      output.once("close", onDone);
      output.once("error", onDone);
    });
  }

  async function writeFrameAsync(responseObj, framing = replyFraming) {
    if (!responseObj || output.writableEnded || output.destroyed) return;
    const json = JSON.stringify(responseObj);
    const payload =
      framing === "content-length"
        ? `Content-Length: ${Buffer.byteLength(json, "utf8")}\r\n\r\n${json}`
        : `${json}\n`;
    let canContinue = true;
    try {
      canContinue = output.write(payload);
    } catch {
      return;
    }
    if (!canContinue) {
      await waitForDrain();
    }
  }

  function enqueueFrameWrite(responseObj, framing = replyFraming) {
    processingChain = processingChain.then(() => writeFrameAsync(responseObj, framing)).catch(() => {});
  }

  function enqueueJsonText(rawText, framing = replyFraming) {
    processingChain = processingChain
      .then(async () => {
        try {
          let parsed;
          try {
            parsed = JSON.parse(rawText);
          } catch {
            await writeFrameAsync(jsonRpcError(null, -32700, "Parse error"), framing);
            return;
          }
          if (Array.isArray(parsed)) {
            await writeFrameAsync(jsonRpcError(null, -32600, "Invalid Request: batch arrays are not supported"), framing);
            return;
          }
          const reply = await server.handleMessage(parsed);
          if (reply !== null) {
            await writeFrameAsync(reply, framing);
          }
        } catch {
          await writeFrameAsync(jsonRpcError(null, -32603, "Internal error"), framing);
        }
      })
      .catch(() => {});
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
            enqueueFrameWrite(jsonRpcError(null, -32600, "Invalid Request: header exceeds 4 KiB"), "content-length");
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
          enqueueFrameWrite(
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
          enqueueFrameWrite(jsonRpcError(null, -32600, `Invalid Request: frame exceeds ${MAX_FRAME_BYTES} byte cap`), "content-length");
          continue;
        }
        const contentLength = Number(lenBig);
        if (buffer.length < bodyStart + contentLength) {
          awaitedBodyBytes = bodyStart + contentLength;
          return; // wait for more bytes without O(N^2) concat
        }
        awaitedBodyBytes = 0;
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
          enqueueFrameWrite(jsonRpcError(null, -32600, `Invalid Request: frame exceeds ${MAX_FRAME_BYTES} byte cap`), "ndjson");
        }
        return;
      }
      if (newlineIdx > MAX_FRAME_BYTES) {
        buffer = buffer.subarray(newlineIdx + 1);
        enqueueFrameWrite(jsonRpcError(null, -32600, `Invalid Request: frame exceeds ${MAX_FRAME_BYTES} byte cap`), "ndjson");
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

  let pendingChunks = [];
  let pendingBytes = 0;
  let awaitedBodyBytes = 0; // >0 when waiting for Content-Length body bytes

  function flushPendingIntoBuffer() {
    if (pendingChunks.length === 0) return;
    buffer = buffer.length === 0 ? Buffer.concat(pendingChunks, pendingBytes) : Buffer.concat([buffer, ...pendingChunks], buffer.length + pendingBytes);
    pendingChunks = [];
    pendingBytes = 0;
  }

  const onData = (chunk) => {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, "utf8");
    if (buf.length === 0) return;

    // Avoid O(N^2) Buffer.concat when hostile peers dribble tiny chunks for a large frame
    if (awaitedBodyBytes > 0 && buffer.length + pendingBytes + buf.length < awaitedBodyBytes) {
      pendingChunks.push(buf);
      pendingBytes += buf.length;
      return;
    }
    if (
      awaitedBodyBytes === 0 &&
      !discardingOversizedLine &&
      discardBytesRemaining === 0 &&
      buffer.length >= 64 &&
      (buffer[0] === 0x7b || buffer[0] === 0x5b) &&
      !buf.includes(0x0a)
    ) {
      if (buffer.length + pendingBytes + buf.length > MAX_FRAME_BYTES) {
        buffer = Buffer.alloc(0);
        pendingChunks = [];
        pendingBytes = 0;
        discardingOversizedLine = true;
        enqueueFrameWrite(jsonRpcError(null, -32600, `Invalid Request: frame exceeds ${MAX_FRAME_BYTES} byte cap`), "ndjson");
        return;
      }
      pendingChunks.push(buf);
      pendingBytes += buf.length;
      return;
    }

    awaitedBodyBytes = 0;
    flushPendingIntoBuffer();
    buffer = buffer.length === 0 ? buf : Buffer.concat([buffer, buf]);
    drainBuffer();
  };

  const onEnd = () => {
    awaitedBodyBytes = 0;
    flushPendingIntoBuffer();
    if (buffer.length > 0 && !discardingOversizedLine && discardBytesRemaining === 0 && !framingCorrupted) {
      const tail = buffer.toString("utf8").trim();
      buffer = Buffer.alloc(0);
      const lowerTail = tail.toLowerCase();
      if (tail && !lowerTail.startsWith("content-length:") && !lowerTail.startsWith("content-type:")) {
        if (Buffer.byteLength(tail, "utf8") > MAX_FRAME_BYTES) {
          enqueueFrameWrite(jsonRpcError(null, -32600, `Invalid Request: frame exceeds ${MAX_FRAME_BYTES} byte cap`), "ndjson");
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
