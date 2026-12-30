import crypto from "node:crypto";
import { paymentMiddleware, x402ResourceServer } from "@x402/express";
import { HTTPFacilitatorClient } from "@x402/core/server";
import { ExactEvmScheme } from "@x402/evm/exact/server";
import { bazaarResourceServerExtension, declareDiscoveryExtension } from "@x402/extensions/bazaar";
import { createFacilitatorConfig } from "@coinbase/x402";
import { isPlaceholderSecret } from "../engine/session_crypto.mjs";

// Base Mainnet receiving wallet (wallet #15 on basedbot)
export const DEFAULT_PAYEE = "0x487f865212902e176ba60ec0573b87859e59b271";
export const BASE_USDC_CONTRACT = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const BASE_SEPOLIA_USDC_CONTRACT = "0x036CbD53842c5426634e7929541eC2318f3dCF7e";
export const DEFAULT_PRICE_USDC = "0.05";
export const DEFAULT_X402_NETWORK = "eip155:8453";
export const DEFAULT_FACILITATOR_URL = "https://x402.org/facilitator";
export const CDP_FACILITATOR_URL = "https://api.cdp.coinbase.com/platform/v2/x402";

export const PROTECTED_ROUTES = [
  {
    route: "POST /v1/mask",
    description: "Mask PII and secrets with reversible surrogates and an AES-256-GCM recovery token",
    discovery: {
      bodyType: "json",
      input: {
        text: "Contact alice@example.com about 0x1111111111111111111111111111111111111111",
      },
      inputSchema: {
        type: "object",
        properties: {
          text: { type: "string", description: "Plaintext string to sanitize" },
          messages: { type: "array", description: "OpenAI-style chat messages array to sanitize" },
        },
      },
      output: {
        example: {
          success: true,
          masked_text: "Contact {{SURROGATE_EMAIL_1}} about {{SURROGATE_ETH_ADDRESS_1}}",
          recovery_token: "v2.<iv>.<tag>.<ciphertext>",
          entities_masked: 2,
          breakdown: { EMAIL: 1, ETH_ADDRESS: 1 },
          receipt: { schema_version: "dizzy.pii_inference_proxy_receipt.v1", evidence_sha256: "<sha256>" },
        },
        schema: {
          type: "object",
          properties: {
            success: { type: "boolean" },
            masked_text: { type: "string" },
            recovery_token: { type: "string" },
            entities_masked: { type: "number" },
            breakdown: { type: "object" },
            receipt: { type: "object" },
          },
          required: ["success", "recovery_token", "entities_masked", "receipt"],
        },
      },
    },
  },
  {
    route: "POST /v1/unmask",
    description: "Restore masked PII entities from an authenticated AES-256-GCM recovery token",
    discovery: {
      bodyType: "json",
      input: {
        text: "Reply sent to {{SURROGATE_EMAIL_1}}.",
        recovery_token: "v2.<iv>.<tag>.<ciphertext>",
      },
      inputSchema: {
        type: "object",
        properties: {
          text: { type: "string", description: "Masked completion text containing surrogate tokens" },
          recovery_token: { type: "string", description: "AES-256-GCM recovery token returned by /v1/mask" },
        },
        required: ["text", "recovery_token"],
      },
      output: {
        example: {
          success: true,
          unmasked_text: "Reply sent to alice@example.com.",
        },
        schema: {
          type: "object",
          properties: {
            success: { type: "boolean" },
            unmasked_text: { type: "string" },
          },
          required: ["success", "unmasked_text"],
        },
      },
    },
  },
  {
    route: "POST /v1/chat/completions",
    description: "Drop-in OpenAI privacy proxy with egress PII masking, upstream forwarding, and ingress unmasking",
    discovery: {
      bodyType: "json",
      input: {
        model: "gpt-4o-mini",
        provider: "openai",
        messages: [{ role: "user", content: "Draft a refund email for alice@acme.org." }],
      },
      inputSchema: {
        type: "object",
        properties: {
          model: { type: "string", description: "Upstream model identifier" },
          provider: { type: "string", enum: ["openai", "groq"], description: "Allowlisted upstream LLM provider" },
          messages: { type: "array", description: "OpenAI-compatible chat messages array" },
          temperature: { type: "number" },
          max_tokens: { type: "number" },
        },
        required: ["messages"],
      },
      output: {
        example: {
          id: "chatcmpl-pii-12345678",
          object: "chat.completion",
          model: "gpt-4o-mini",
          choices: [{ index: 0, message: { role: "assistant", content: "Refund drafted for alice@acme.org." }, finish_reason: "stop" }],
          pii_shield: { entities_masked: 1, breakdown: { EMAIL: 1 }, receipt: { evidence_sha256: "<sha256>" } },
        },
        schema: {
          type: "object",
          properties: {
            id: { type: "string" },
            choices: { type: "array" },
            pii_shield: { type: "object" },
          },
          required: ["choices", "pii_shield"],
        },
      },
    },
  },
  {
    route: "POST /v1/proxy",
    description: "Privacy-shielded LLM proxy for OpenAI or Groq with cryptographic PII audit receipt",
    discovery: {
      bodyType: "json",
      input: {
        model: "gpt-4o-mini",
        provider: "openai",
        prompt: "Summarize the contract for alice@acme.org.",
      },
      inputSchema: {
        type: "object",
        properties: {
          model: { type: "string" },
          provider: { type: "string", enum: ["openai", "groq"] },
          prompt: { type: "string", description: "Single-turn prompt string (alternative to messages)" },
          messages: { type: "array", description: "OpenAI-compatible chat messages array" },
        },
      },
      output: {
        example: {
          id: "chatcmpl-pii-12345678",
          choices: [{ index: 0, message: { role: "assistant", content: "Summary for alice@acme.org." }, finish_reason: "stop" }],
          pii_shield: { entities_masked: 1, breakdown: { EMAIL: 1 }, receipt: { evidence_sha256: "<sha256>" } },
        },
        schema: {
          type: "object",
          properties: {
            choices: { type: "array" },
            pii_shield: { type: "object" },
          },
          required: ["choices", "pii_shield"],
        },
      },
    },
  },
  {
    route: "POST /v1/extract",
    description: "SSRF-protected Web-to-Markdown extractor for AI agents",
    discovery: {
      bodyType: "json",
      input: {
        url: "https://example.com",
        options: { max_chars: 20000, include_images: false },
      },
      inputSchema: {
        type: "object",
        properties: {
          url: { type: "string", description: "Public HTTP(S) URL to extract" },
          options: {
            type: "object",
            properties: {
              max_chars: { type: "number" },
              include_images: { type: "boolean" },
            },
          },
        },
        required: ["url"],
      },
      output: {
        example: {
          success: true,
          url: "https://example.com",
          title: "Example Domain",
          markdown: "# Example Domain",
          word_count: 2,
          estimated_tokens: 4,
          content_sha256: "<sha256>",
        },
        schema: {
          type: "object",
          properties: {
            success: { type: "boolean" },
            url: { type: "string" },
            title: { type: "string" },
            markdown: { type: "string" },
            word_count: { type: "number" },
            estimated_tokens: { type: "number" },
            content_sha256: { type: "string" },
          },
          required: ["success", "url", "markdown"],
        },
      },
    },
  },
  {
    route: "POST /v1/verify-citations",
    description: "Cryptographic RAG citation grounding verifier against supplied context packets",
    discovery: {
      bodyType: "json",
      input: {
        claim_id: "claim_01",
        citations: [{ file_path: "policy.md", quote: "Net-30 payment terms apply.", lines: [1, 2] }],
        context_packets: { "policy.md": "Net-30 payment terms apply.\nLate fee is 1.5%." },
      },
      inputSchema: {
        type: "object",
        properties: {
          claim_id: { type: "string" },
          citations: { type: "array", description: "Quoted claims to verify against context_packets" },
          context_packets: { type: "object", description: "Map of document identifier to source text" },
        },
        required: ["citations", "context_packets"],
      },
      output: {
        example: {
          success: true,
          result: {
            schema_version: "dizzy.citation_grounding.v1",
            claim_id: "claim_01",
            accuracy_score: 1,
            grounding_verdict: "GROUNDING_VERIFIED_PASSED",
            citations: [{ status: "EXACT_MATCH", verified: true }],
            receipt_sha256: "<sha256>",
          },
        },
        schema: {
          type: "object",
          properties: {
            success: { type: "boolean" },
            result: { type: "object" },
          },
          required: ["success", "result"],
        },
      },
    },
  },
  {
    route: "POST /v1/scan-contract",
    description: "Solidity invariant and security static analyzer with signed SHA-256 receipt",
    discovery: {
      bodyType: "json",
      input: {
        code: "pragma solidity ^0.8.20;\ncontract Vault { function withdraw() public { require(tx.origin == msg.sender); } }",
        options: { strict: true },
      },
      inputSchema: {
        type: "object",
        properties: {
          code: { type: "string", description: "Solidity smart contract source code" },
          options: {
            type: "object",
            properties: {
              strict: { type: "boolean" },
            },
          },
        },
        required: ["code"],
      },
      output: {
        example: {
          success: true,
          security_score: 75,
          posture: "FAIL_HIGH_RISK",
          issues: [{ rule_id: "TX_ORIGIN_USAGE", severity: "HIGH", title: "Authorization through tx.origin" }],
          receipt: { evidence_sha256: "<sha256>" },
        },
        schema: {
          type: "object",
          properties: {
            success: { type: "boolean" },
            security_score: { type: "number" },
            posture: { type: "string" },
            issues: { type: "array" },
            receipt: { type: "object" },
          },
          required: ["success", "security_score", "posture", "issues", "receipt"],
        },
      },
    },
  },
  {
    route: "POST /v1/verify-deposit",
    description: "Deterministic fail-closed EVM ERC-20 deposit receipt verifier defending against spoofed token logs, reverted txs, ERC-721 transfer spoofs, reorgs, USDC/cbBTC decimal confusion, and replay credits",
    discovery: {
      bodyType: "json",
      input: {
        chain_id: "8453",
        asset: "USDC",
        expected_recipient: "0x487f865212902e176ba60ec0573b87859e59b271",
        min_confirmations: 12,
        current_block: 25000020,
        receipt: {
          transactionHash: "0x1111111111111111111111111111111111111111111111111111111111111111",
          blockNumber: "0x17d7840",
          status: "0x1",
          logs: [],
        },
      },
      inputSchema: {
        type: "object",
        properties: {
          chain_id: { type: "string", description: "EVM chain ID (e.g. 8453 for Base Mainnet, 1 for Ethereum)" },
          asset: { type: "string", description: "Canonical asset symbol (USDC, CBBTC) or custom symbol with expected_token_address + expected_decimals" },
          expected_token_address: { type: "string", description: "Optional explicit ERC-20 token contract address" },
          expected_decimals: { type: "number", description: "Optional explicit token decimals (0-18)" },
          expected_recipient: { type: "string", description: "Expected deposit recipient EVM address" },
          min_amount_atomic: { type: "string", description: "Optional minimum atomic units required" },
          min_confirmations: { type: "number", description: "Minimum block confirmations required (default 12)" },
          current_block: { type: "number", description: "Current finalized head block number for confirmation check" },
          consumed_idempotency_keys: { type: "array", description: "Previously credited chain:txHash:logIndex keys to reject replays" },
          tx_hash: { type: "string", description: "Optional 0x transaction hash for automatic live Base (8453) / Ethereum (1) RPC receipt & block-depth resolution (omit receipt when using tx_hash)" },
          receipt: { type: "object", description: "Optional pre-fetched EVM eth_getTransactionReceipt JSON object (required only if tx_hash is not supplied)" },
        },
        required: ["expected_recipient"],
      },
      output: {
        example: {
          success: true,
          verified: true,
          verdict: "DEPOSIT_VERIFIED",
          total_amount_atomic: "5000000",
          total_amount_formatted: "5",
          credits: [{ log_index: 0, asset: "USDC", decimals: 6, amount_atomic: "5000000", amount_formatted: "5", idempotency_key: "8453:0x1111:0" }],
          rejected_logs: [],
          failed_invariants: [],
          receipt: { schema_version: "dizzy.deposit_verification_receipt.v1", verdict: "DEPOSIT_VERIFIED", evidence_sha256: "<sha256>" },
        },
        schema: {
          type: "object",
          properties: {
            success: { type: "boolean" },
            verified: { type: "boolean" },
            verdict: { type: "string" },
            total_amount_atomic: { type: "string" },
            total_amount_formatted: { type: "string" },
            credits: { type: "array" },
            rejected_logs: { type: "array" },
            failed_invariants: { type: "array" },
            receipt: { type: "object" },
          },
          required: ["success", "verified", "verdict", "total_amount_atomic", "credits", "failed_invariants", "receipt"],
        },
      },
    },
  },
  {
    route: "POST /v1/verify-treasury-flow",
    description: "Layer 2 stateful treasury rehearsal and 99%-drain velocity circuit breaker enforcing onchain-delta conservation, drain-ratio thresholds, multi-day rehearsal detection, and rapid multi-wallet fan-out HITL guards",
    discovery: {
      bodyType: "json",
      input: {
        chain_id: "8453",
        asset: "USDC",
        starting_balance_atomic: "100000000",
        verified_onchain_inflow_atomic: "50000000",
        events: [
          {
            id: "evt_1",
            timestamp: "2026-12-25T10:00:00Z",
            type: "withdrawal",
            from: "0x1111111111111111111111111111111111111111",
            to: "0x2222222222222222222222222222222222222222",
            amount_atomic: "25000000",
            account_balance_before_atomic: "150000000",
          },
        ],
      },
      inputSchema: {
        type: "object",
        properties: {
          chain_id: { type: "string", description: "EVM chain ID (e.g. 8453 for Base Mainnet)" },
          asset: { type: "string", description: "Asset symbol (e.g. USDC, CBBTC)" },
          starting_balance_atomic: { type: "string", description: "Starting canonical treasury balance in atomic units" },
          verified_onchain_inflow_atomic: { type: "string", description: "Verified onchain canonical inflow in atomic units" },
          policy: { type: "object", description: "Optional thresholds (max_drain_ratio_bps, rehearsal_lookback_hours, max_unique_destinations)" },
          events: { type: "array", description: "Chronological or unordered credit/withdrawal/sweep ledger events" },
        },
        required: ["events"],
      },
      output: {
        example: {
          success: true,
          allowed: true,
          verdict: "ALLOW",
          hitl_required: false,
          hitl_state: "resumed",
          conservation: { conserved: true, unbacked_credit_excess_atomic: "0" },
          breaches: [],
          receipt: { schema_version: "dizzy.treasury_flow_guard_receipt.v1", verdict: "ALLOW", evidence_sha256: "<sha256>" },
        },
        schema: {
          type: "object",
          properties: {
            success: { type: "boolean" },
            allowed: { type: "boolean" },
            verdict: { type: "string" },
            hitl_required: { type: "boolean" },
            hitl_state: { type: "string" },
            conservation: { type: "object" },
            breaches: { type: "array" },
            receipt: { type: "object" },
          },
          required: ["success", "allowed", "verdict", "hitl_required", "conservation", "breaches", "receipt"],
        },
      },
    },
  },
];

// Track settled and in-flight legacy direct-tx hashes to prevent double-spending / concurrent races
const MAX_PROCESSED_TX_CACHE = 10_000;
const processedTransactions = new Set();
const inFlightTransactions = new Set();

function recordProcessedTransaction(normalizedHash) {
  if (processedTransactions.size >= MAX_PROCESSED_TX_CACHE) {
    const oldest = processedTransactions.values().next().value;
    if (oldest !== undefined) processedTransactions.delete(oldest);
  }
  processedTransactions.add(normalizedHash);
}

function isActiveSecret(secret) {
  if (typeof secret !== "string" || secret.trim().length === 0) return false;
  if (process.env.NODE_ENV === "production" && isPlaceholderSecret(secret)) return false;
  return true;
}

function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const digestA = crypto.createHash("sha256").update(a.trim(), "utf8").digest();
  const digestB = crypto.createHash("sha256").update(b.trim(), "utf8").digest();
  return crypto.timingSafeEqual(digestA, digestB);
}

function formatUsdPrice(rawPrice) {
  const cleaned = String(rawPrice ?? DEFAULT_PRICE_USDC).trim();
  return cleaned.startsWith("$") ? cleaned : `$${cleaned}`;
}

function chainIdFromNetwork(network) {
  const parts = String(network || DEFAULT_X402_NETWORK).split(":");
  return parts.length === 2 ? parts[1] : "8453";
}

export function usdcContractForNetwork(network) {
  return network === "eip155:84532" ? BASE_SEPOLIA_USDC_CONTRACT : BASE_USDC_CONTRACT;
}

/**
 * Resolves the x402 facilitator configuration:
 * - Uses Coinbase CDP managed facilitator (`@coinbase/x402` JWT auth) automatically
 *   when `CDP_API_KEY_ID` and `CDP_API_KEY_SECRET` are active (unless a custom
 *   non-default facilitator URL is explicitly configured).
 * - Otherwise uses `HTTPFacilitatorClient` against `X402_FACILITATOR_URL`
 *   (defaults to `https://x402.org/facilitator` for Base Sepolia staging).
 */
export function resolveFacilitatorSelection(options = {}) {
  const cdpApiKeyId = options.cdpApiKeyId ?? process.env.CDP_API_KEY_ID;
  const cdpApiKeySecret = options.cdpApiKeySecret ?? process.env.CDP_API_KEY_SECRET;
  const explicitUrl = options.facilitatorUrl ?? process.env.X402_FACILITATOR_URL;
  const facilitatorAuthHeader = options.facilitatorAuthHeader ?? process.env.X402_FACILITATOR_AUTH_HEADER;

  const hasCdpCredentials = isActiveSecret(cdpApiKeyId) && isActiveSecret(cdpApiKeySecret);
  const customNonDefaultUrl = Boolean(
    explicitUrl && explicitUrl !== DEFAULT_FACILITATOR_URL && explicitUrl !== CDP_FACILITATOR_URL
  );

  if (hasCdpCredentials && !customNonDefaultUrl) {
    const config = createFacilitatorConfig(cdpApiKeyId.trim(), cdpApiKeySecret.trim());
    return { mode: "coinbase-cdp", url: config.url, config };
  }

  const url = explicitUrl || DEFAULT_FACILITATOR_URL;
  return {
    mode: "http",
    url,
    config: {
      url,
      ...(facilitatorAuthHeader
        ? {
            createAuthHeaders: async () => ({
              verify: { Authorization: facilitatorAuthHeader },
              settle: { Authorization: facilitatorAuthHeader },
              supported: { Authorization: facilitatorAuthHeader },
            }),
          }
        : {}),
    },
  };
}

/**
 * Validates on-chain ERC-20 USDC transfer on Base via RPC for legacy X-Payment-Tx callers.
 */
async function verifyBaseTransaction(txHash, payeeAddress, minAmountUsdc, rpcUrl, network = DEFAULT_X402_NETWORK) {
  if (typeof txHash !== "string") {
    return { valid: false, reason: "Invalid transaction hash format" };
  }
  const isHermeticTestTx = process.env.NODE_ENV === "test" && txHash.startsWith("0xtest_valid_");
  if (!isHermeticTestTx && !/^0x[0-9a-f]{64}$/i.test(txHash)) {
    return { valid: false, reason: "Invalid transaction hash format (expected 32-byte 0x hex)" };
  }

  const normalizedHash = txHash.toLowerCase();
  if (processedTransactions.has(normalizedHash) || inFlightTransactions.has(normalizedHash)) {
    return { valid: false, reason: "Transaction hash already consumed or verification in flight (replay prevented)" };
  }

  // Reserve hash synchronously before any await so concurrent requests cannot race the RPC lookup
  inFlightTransactions.add(normalizedHash);

  try {
    // Hermetic test bypass mode for legacy X-Payment-Tx unit tests
    if (isHermeticTestTx) {
      recordProcessedTransaction(normalizedHash);
      return { valid: true, txHash, amountUsdc: minAmountUsdc };
    }

    const res = await fetch(rpcUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "eth_getTransactionReceipt",
        params: [txHash],
      }),
      signal: AbortSignal.timeout(10_000),
    });

    if (!res.ok) {
      return { valid: false, reason: `RPC request failed with HTTP ${res.status}` };
    }

    const data = await res.json();
    const receipt = data.result;

    if (!receipt) {
      return { valid: false, reason: "Transaction receipt not found or still pending" };
    }

    if (receipt.status !== "0x1") {
      return { valid: false, reason: "Transaction reverted on-chain" };
    }

    const canonicalHash = String(receipt.transactionHash || normalizedHash).toLowerCase();
    if (processedTransactions.has(canonicalHash)) {
      return { valid: false, reason: "Transaction hash already consumed (replay prevented)" };
    }

    // Transfer(address,address,uint256) topic
    const transferTopic = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
    const expectedContract = usdcContractForNetwork(network).toLowerCase();
    const normalizedPayee = payeeAddress.toLowerCase().replace("0x", "").padStart(64, "0");
    const numericPrice = Number.parseFloat(String(minAmountUsdc).replace(/^\$/, "").trim());
    if (!Number.isFinite(numericPrice) || numericPrice <= 0) {
      return { valid: false, reason: "Invalid configured minimum USDC price" };
    }
    const minRaw = BigInt(Math.round(numericPrice * 1_000_000));

    let transferFound = false;
    for (const log of receipt.logs || []) {
      const isUsdc = log.address?.toLowerCase() === expectedContract;
      const isTransfer = log.topics?.[0]?.toLowerCase() === transferTopic;
      const isRecipient = log.topics?.[2]?.toLowerCase() === `0x${normalizedPayee}`;

      if (isUsdc && isTransfer && isRecipient) {
        const rawValue = BigInt(log.data);
        if (rawValue >= minRaw) {
          transferFound = true;
          break;
        }
      }
    }

    if (!transferFound) {
      return { valid: false, reason: "No qualifying USDC transfer to payee address found in transaction logs" };
    }

    recordProcessedTransaction(canonicalHash);
    return { valid: true, txHash: canonicalHash, blockNumber: receipt.blockNumber };
  } catch (err) {
    return { valid: false, reason: `RPC error: ${err.message}` };
  } finally {
    inFlightTransactions.delete(normalizedHash);
  }
}

/**
 * Builds the @x402/express RoutesConfig for all protected AI Shield Gateway endpoints.
 */
export function createX402RoutesConfig({
  payee = DEFAULT_PAYEE,
  priceUsdc = DEFAULT_PRICE_USDC,
  network = DEFAULT_X402_NETWORK,
} = {}) {
  const price = formatUsdPrice(priceUsdc);
  const routes = {};

  for (const { route, description, discovery } of PROTECTED_ROUTES) {
    routes[route] = {
      accepts: [
        {
          scheme: "exact",
          price,
          network,
          payTo: payee,
          maxTimeoutSeconds: 60,
        },
      ],
      description,
      mimeType: "application/json",
      extensions: {
        ...declareDiscoveryExtension(discovery),
      },
    };
  }

  return routes;
}

/**
 * Builds the @x402/express resource server and payment middleware for Base USDC.
 */
export function createX402ExpressMiddleware(options = {}) {
  const payee = options.payee || process.env.BASE_PAYEE_ADDRESS || DEFAULT_PAYEE;
  const priceUsdc = options.priceUsdc || process.env.PRICE_USDC || DEFAULT_PRICE_USDC;
  const network = options.network || process.env.X402_NETWORK || DEFAULT_X402_NETWORK;

  const facilitatorSelection = resolveFacilitatorSelection(options);
  const facilitatorClient =
    options.facilitatorClient || new HTTPFacilitatorClient(facilitatorSelection.config);

  const resourceServer = new x402ResourceServer(facilitatorClient)
    .register(network, new ExactEvmScheme())
    .registerExtension(bazaarResourceServerExtension);
  const routes = createX402RoutesConfig({ payee, priceUsdc, network });
  const syncFacilitatorOnStart =
    options.syncFacilitatorOnStart ?? process.env.NODE_ENV !== "test";

  const paywallConfig = {
    appName: "AI Shield Gateway",
    testnet: network === "eip155:84532",
  };

  return paymentMiddleware(routes, resourceServer, paywallConfig, undefined, syncFacilitatorOnStart);
}

/**
 * Dual-Rail Paywall Middleware:
 * 1. RapidAPI Proxy Secret (Web2 developer channel)
 * 2. Admin Bearer Token (Direct enterprise channel)
 * 3. Official @x402/express Protocol on Base USDC (Autonomous AI agent channel)
 * 4. Legacy direct on-chain X-Payment-Tx fallback (optional compatibility)
 */
export function createPaywallMiddleware(options = {}) {
  const payee = options.payee || process.env.BASE_PAYEE_ADDRESS || DEFAULT_PAYEE;
  const priceUsdc = options.priceUsdc || process.env.PRICE_USDC || DEFAULT_PRICE_USDC;
  const network = options.network || process.env.X402_NETWORK || DEFAULT_X402_NETWORK;
  const baseRpcUrl = options.baseRpcUrl || process.env.BASE_RPC_URL || "https://mainnet.base.org";
  const builderCode = options.builderCode ?? process.env.BASE_BUILDER_CODE;
  // Legacy direct-tx rail is disabled by default on mainnet; opt in explicitly via LEGACY_TX_RAIL=1
  const enableLegacyTxRail = options.enableLegacyTxRail ?? process.env.LEGACY_TX_RAIL === "1";

  const x402Middleware = createX402ExpressMiddleware({
    ...options,
    payee,
    priceUsdc,
    network,
  });

  return async function paywall(req, res, next) {
    try {
      const rapidApiSecret = options.rapidApiSecret ?? process.env.RAPIDAPI_PROXY_SECRET;
      const adminApiKey = options.adminApiKey ?? process.env.ADMIN_API_KEY;

      // 1. Allow health, documentation, and free cryptographic receipt verification freely
      if (req.path === "/health" || req.path === "/openapi.json" || req.path === "/v1/verify-receipt" || req.path === "/") {
        return next();
      }

      // 2. Check RapidAPI Gateway
      const clientRapidSecret = req.headers["x-rapidapi-proxy-secret"];
      if (isActiveSecret(rapidApiSecret) && safeEqual(clientRapidSecret, rapidApiSecret)) {
        req.authContext = {
          method: "rapidapi",
          user: req.headers["x-rapidapi-user"] || "rapidapi_consumer",
          subscription: req.headers["x-rapidapi-subscription"] || "active",
        };
        return next();
      }

      // 3. Check Direct Bearer API Key
      const authHeader = req.headers.authorization;
      if (authHeader && authHeader.startsWith("Bearer ")) {
        const token = authHeader.slice(7).trim();
        if (isActiveSecret(adminApiKey) && safeEqual(token, adminApiKey)) {
          req.authContext = { method: "admin_token", user: "admin" };
          return next();
        }
      }

      // 4. Optional legacy direct on-chain tx hash rail (disabled by default; opt-in via LEGACY_TX_RAIL=1)
      const hasStandardX402Header = Boolean(req.headers["payment-signature"] || req.headers["x-payment"]);
      const paymentTx = req.headers["x-payment-tx"] || req.headers["x-tx-hash"];
      if (enableLegacyTxRail && paymentTx && !hasStandardX402Header) {
        const verification = await verifyBaseTransaction(paymentTx, payee, priceUsdc, baseRpcUrl, network);
        if (verification.valid) {
          req.authContext = {
            method: "x402_onchain_legacy",
            txHash: verification.txHash,
            network,
            amountUsdc: priceUsdc,
          };
          return next();
        }
        return res.status(400).json({
          status: 400,
          error: "Payment Verification Failed",
          reason: verification.reason,
        });
      }

      // 5. Attach discovery metadata headers alongside official @x402/express v2 challenge/settlement
      res.setHeader("X-Accept-Currency", "USDC");
      res.setHeader("X-Price", String(priceUsdc));
      res.setHeader("X-Pay-To", payee);
      res.setHeader("X-Chain-ID", chainIdFromNetwork(network));
      res.setHeader("X-Token-Contract", usdcContractForNetwork(network));
      if (builderCode) {
        res.setHeader("X-Base-Builder-Code", builderCode);
      }

      return await x402Middleware(req, res, (err) => {
        if (err) return next(err);
        req.authContext = {
          method: "x402",
          network,
          payee,
          amountUsdc: String(priceUsdc),
        };
        return next();
      });
    } catch (err) {
      return next(err);
    }
  };
}
