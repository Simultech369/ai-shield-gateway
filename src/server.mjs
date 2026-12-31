import express from "express";
import cors from "cors";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  PiiSafeInferenceProxy,
  unmaskSurrogateTokens,
  verifyPiiInferenceProxyReceipt,
} from "./engine/pii_safe_inference_proxy.mjs";
import { CitationGroundingVerifier } from "./engine/citation_grounding_verifier.mjs";
import { extractUrlToMarkdown } from "./engine/web_extractor.mjs";
import { scanSolidityCode } from "./engine/solidity_scanner.mjs";
import { verifyDepositReceipt } from "./engine/deposit_verifier.mjs";
import { fetchDepositReceiptByTxHash, DepositRpcError } from "./engine/deposit_rpc_fetcher.mjs";
import { evaluateTreasuryFlowGuard } from "./engine/treasury_flow_guard.mjs";
import { verifyDizzyReceipt } from "./engine/receipt_verifier.mjs";
import { renderVerifyClientScript, renderVerifyHtml, VERIFY_CSP_HEADER } from "./ui/verify_page.mjs";
import {
  ANTSEED_SKILL_MODELS,
  DETERMINISTIC_SKILL_IDS,
  executeDeterministicSkill,
} from "./engine/antseed_skills.mjs";
import { encryptSessionMap, decryptSessionMap, resolveSessionKey } from "./engine/session_crypto.mjs";
import {
  createPaywallMiddleware,
  DEFAULT_PAYEE,
  DEFAULT_PRICE_USDC,
  DEFAULT_X402_NETWORK,
  resolveFacilitatorSelection,
} from "./middleware/paywall.mjs";

const VERSION = "1.5.0";
const OPENAPI_SPEC_PATH = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "openapi.json");
let cachedOpenApiSpec = null;
try {
  cachedOpenApiSpec = JSON.parse(fs.readFileSync(OPENAPI_SPEC_PATH, "utf8"));
} catch {
  cachedOpenApiSpec = null;
}

const UPSTREAM_PROVIDER_URLS = Object.freeze({
  openai: "https://api.openai.com/v1/chat/completions",
  groq: "https://api.groq.com/openai/v1/chat/completions",
});

function bodyObject(req) {
  return req.body && typeof req.body === "object" && !Array.isArray(req.body) ? req.body : {};
}

export function createApp(options = {}) {
  const app = express();
  // Trust single reverse-proxy hop (Render TLS edge) so req.protocol resolves to "https"
  // and @x402/express emits canonical https:// resource.url in PAYMENT-REQUIRED / Bazaar.
  app.set("trust proxy", 1);
  const piiProxy = new PiiSafeInferenceProxy();

  const payee = options.payee || process.env.BASE_PAYEE_ADDRESS || DEFAULT_PAYEE;
  const priceUsdc = options.priceUsdc || process.env.PRICE_USDC || DEFAULT_PRICE_USDC;
  const network = options.network || process.env.X402_NETWORK || DEFAULT_X402_NETWORK;
  const builderCode = options.builderCode ?? process.env.BASE_BUILDER_CODE ?? null;
  const facilitatorMode = options.facilitatorClient ? "custom" : resolveFacilitatorSelection(options).mode;

  app.use(cors());

  // 2d. Public Cryptographic Receipt Verifier (mounted before global 1mb parser with tighter 256kb DoS cap, zero paywall)
  app.post("/v1/verify-receipt", express.json({ limit: "256kb" }), (req, res) => {
    try {
      const payload = bodyObject(req);
      if (Object.keys(payload).length === 0) {
        return res.status(400).json({
          success: false,
          error: "Provide a dizzy.*.v1 receipt object (or full response envelope with 'receipt').",
        });
      }
      const verification = verifyDizzyReceipt(payload);
      return res.json(verification);
    } catch (err) {
      return res.status(400).json({ success: false, error: err?.message || "Receipt verification failed" });
    }
  });

  // 2e. Interactive Zero-Dependency Receipt Verifier UI (free, CSP-hardened, no inline scripts)
  const setVerifySecurityHeaders = (res) => {
    res.setHeader("Content-Security-Policy", VERIFY_CSP_HEADER);
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader("Cache-Control", "no-store");
  };

  app.get("/verify", (req, res) => {
    setVerifySecurityHeaders(res);
    res.type("text/html; charset=utf-8").send(renderVerifyHtml({ version: VERSION }));
  });

  app.get("/verify.js", (req, res) => {
    setVerifySecurityHeaders(res);
    res.type("application/javascript; charset=utf-8").send(renderVerifyClientScript());
  });

  app.get("/verify/sample", (req, res) => {
    setVerifySecurityHeaders(res);
    const kind = typeof req.query?.kind === "string" ? req.query.kind.toLowerCase() : "solidity";
    if (kind === "treasury") {
      return res.json(
        evaluateTreasuryFlowGuard({
          chain_id: "8453",
          asset: "USDC",
          starting_balance_atomic: "100000000",
          verified_onchain_inflow_atomic: "0",
          events: [
            {
              id: "sample_rehearsal_1",
              timestamp: "2026-12-23T10:00:00Z",
              type: "withdrawal",
              from: "0x1111111111111111111111111111111111111111",
              to: "0x2222222222222222222222222222222222222222",
              amount_atomic: "99000000",
              account_balance_before_atomic: "100000000",
            },
          ],
        })
      );
    }
    return res.json(
      scanSolidityCode(
        "pragma solidity ^0.8.20;\ncontract SampleVault {\n  function withdraw() external {\n    require(tx.origin == msg.sender);\n  }\n}\n"
      )
    );
  });

  app.use(express.json({ limit: "1mb" }));

  // 1. Health Probe
  app.get("/health", (req, res) => {
    res.json({
      status: "ok",
      service: "ai-shield-gateway",
      version: VERSION,
      uptime_seconds: Math.floor(process.uptime()),
      timestamp: new Date().toISOString(),
    });
  });

  // 2. Root Overview
  app.get("/", (req, res) => {
    res.json({
      name: "AI Shield Gateway API",
      tagline: "Zero-Leak PII Surrogate Shield, Web Extractor & Cryptographic Grounding Verifier",
      version: VERSION,
      monetization: {
        rapidapi: "https://rapidapi.com/JoshDuncan-3Tl1QLZ2t/api/ai-shield-gateway",
        antseed_skills: ANTSEED_SKILL_MODELS.map((m) => m.id),
        x402_base: {
          protocol: "x402-v2 (@x402/express)",
          facilitator: facilitatorMode,
          bazaar_discovery: true,
          payee,
          price_usdc: String(priceUsdc),
          network,
          chain: network === "eip155:84532" ? "Base Sepolia (84532)" : "Base (8453)",
          ...(builderCode ? { builder_code: builderCode } : {}),
        },
      },
      endpoints: {
        "GET /v1/models": "OpenAI-compatible model/skill discovery (shield-pii-chat, shield-solidity-audit, shield-deposit-verify, council-code-review, shield-treasury-guard)",
        "POST /v1/chat/completions": "Drop-in OpenAI privacy proxy + deterministic Antseed skill router (shield-pii-chat, shield-solidity-audit, shield-deposit-verify, council-code-review, shield-treasury-guard)",
        "POST /v1/proxy": "Alias for /v1/chat/completions with flexible provider options (OpenAI, Groq)",
        "POST /v1/mask": "Mask sensitive PII/secrets with reversible surrogates before LLM egress",
        "POST /v1/unmask": "Re-hydrate original entities in LLM completions via recovery token",
        "POST /v1/extract": "Clean semantic Web-to-Markdown scraper for AI agents with SSRF protection",
        "POST /v1/verify-citations": "Verify RAG & LLM quote citations against ground-truth source text",
        "POST /v1/scan-contract": "Solidity invariant, deposit-processing & security linter",
        "POST /v1/verify-deposit": "Deterministic fail-closed EVM ERC-20 deposit receipt verifier (USDC/cbBTC canonical contracts, decimals, reorg, ERC-721 spoof & replay guards)",
        "POST /v1/verify-treasury-flow": "Layer 2 stateful treasury rehearsal & 99%-drain velocity circuit breaker (onchain-delta conservation, drain-ratio HITL gate, multi-day rehearsal & fan-out detection)",
        "POST /v1/verify-receipt": "Free public cryptographic SHA-256 verifier for all 10 dizzy.*.v1 receipt schemas",
        "GET /verify": "Interactive zero-dependency browser UI for verifying & tamper-testing dizzy.*.v1 receipts",
      },
    });
  });

  // 2b. OpenAI-compatible Model & Antseed Skill Discovery (unauthenticated for seller health/discovery)
  app.get("/v1/models", (req, res) => {
    res.json({
      object: "list",
      data: ANTSEED_SKILL_MODELS,
    });
  });

  // 2c. OpenAPI 3.0.3 Specification (unauthenticated)
  app.get("/openapi.json", (req, res) => {
    if (!cachedOpenApiSpec) {
      return res.status(404).json({ error: "OpenAPI specification not available." });
    }
    return res.json(cachedOpenApiSpec);
  });

  // Attach Paywall Middleware
  app.use(createPaywallMiddleware({ ...options, payee, priceUsdc, network, builderCode }));

// 3. POST /v1/mask - Sanitize text or chat messages
app.post("/v1/mask", (req, res) => {
  try {
    const { text, messages } = bodyObject(req);

    if (text === undefined && messages === undefined) {
      return res.status(400).json({
        error: "Missing required parameter: provide either 'text' (string) or 'messages' (array).",
      });
    }
    if (text !== undefined && typeof text !== "string") {
      return res.status(400).json({ error: "'text' must be a string." });
    }
    if (messages !== undefined && !Array.isArray(messages)) {
      return res.status(400).json({ error: "'messages' must be an array." });
    }

    const { maskedInput, session } = piiProxy.maskPrompt(text !== undefined ? text : messages);
    const recoveryToken = encryptSessionMap(session.tokenToOriginal);

    const receipt = piiProxy.generateReceipt({
      session,
      maskedInput,
      unmaskedResponse: "(pending_completion)",
    });

    if (typeof text === "string") {
      return res.json({
        success: true,
        masked_text: maskedInput,
        recovery_token: recoveryToken,
        entities_masked: session.totalEntitiesMasked,
        breakdown: session.categoryCounts,
        receipt,
      });
    }

    return res.json({
      success: true,
      masked_messages: maskedInput,
      recovery_token: recoveryToken,
      entities_masked: session.totalEntitiesMasked,
      breakdown: session.categoryCounts,
      receipt,
    });
  } catch (err) {
    return res.status(500).json({ error: "Masking failed." });
  }
});

// 4. POST /v1/unmask - Restore original PII into completion
app.post("/v1/unmask", (req, res) => {
  try {
    const { text, recovery_token } = bodyObject(req);

    if (!text || typeof text !== "string") {
      return res.status(400).json({ error: "Missing required 'text' string to unmask." });
    }

    if (!recovery_token || typeof recovery_token !== "string") {
      return res.status(400).json({ error: "Missing required 'recovery_token'." });
    }

    const tokenToOriginal = decryptSessionMap(recovery_token);
    if (!tokenToOriginal) {
      return res.status(400).json({ error: "Invalid or corrupted recovery_token." });
    }

    const { unmaskedText, restoredCount } = unmaskSurrogateTokens(text, tokenToOriginal);

    return res.json({
      success: true,
      unmasked_text: unmaskedText,
      entities_restored: restoredCount,
    });
  } catch (err) {
    return res.status(500).json({ error: "Unmasking failed." });
  }
});

function sendOpenAiSseCompletion(res, completionPayload) {
  if (res.writableEnded || res.destroyed || res.headersSent) {
    return res;
  }
  const content = completionPayload?.choices?.[0]?.message?.content ?? "";
  const id = completionPayload.id || `chatcmpl-${crypto.randomUUID().slice(0, 8)}`;
  const created = completionPayload.created || Math.floor(Date.now() / 1000);
  const model = completionPayload.model || "shield-pii-chat";

  res.status(200);
  res.setHeader("Content-Type", "text/event-stream; charset=utf-8");
  res.setHeader("Cache-Control", "no-cache, no-transform");
  res.setHeader("Connection", "keep-alive");

  const chunk1 = {
    id,
    object: "chat.completion.chunk",
    created,
    model,
    choices: [{ index: 0, delta: { role: "assistant", content }, finish_reason: null }],
  };
  const chunk2 = {
    id,
    object: "chat.completion.chunk",
    created,
    model,
    choices: [{ index: 0, delta: {}, finish_reason: "stop" }],
  };

  res.write(`data: ${JSON.stringify(chunk1)}\n\n`);
  res.write(`data: ${JSON.stringify(chunk2)}\n\n`);

  if (completionPayload.usage) {
    const usageChunk = {
      id,
      object: "chat.completion.chunk",
      created,
      model,
      choices: [],
      usage: completionPayload.usage,
      ...(completionPayload.skill_receipt ? { skill_receipt: completionPayload.skill_receipt } : {}),
      ...(completionPayload.pii_shield ? { pii_shield: completionPayload.pii_shield } : {}),
    };
    res.write(`data: ${JSON.stringify(usageChunk)}\n\n`);
  }

  res.write("data: [DONE]\n\n");
  return res.end();
}

// 5. POST /v1/chat/completions & POST /v1/proxy - Drop-in LLM Privacy Proxy
async function handleChatProxy(req, res) {
  try {
    const { messages, prompt, model, provider, provider_url, mock_completion, temperature, max_tokens, stream } = bodyObject(req);
    const wantsStream = stream === true;

    if (messages === undefined && prompt === undefined) {
      return res.status(400).json({
        error: "Missing required parameter: provide 'messages' array or 'prompt' string.",
      });
    }
    if (messages !== undefined && !Array.isArray(messages)) {
      return res.status(400).json({ error: "'messages' must be an array." });
    }
    if (prompt !== undefined && typeof prompt !== "string") {
      return res.status(400).json({ error: "'prompt' must be a string." });
    }

    if (provider_url !== undefined) {
      return res.status(400).json({
        error: "Custom 'provider_url' is disabled for SSRF protection. Use an allowlisted 'provider' ('openai' or 'groq').",
      });
    }

    const requestedModel = typeof model === "string" ? model.trim() : "";

    // 0. Deterministic Antseed Skill Router (zero upstream LLM key required)
    if (DETERMINISTIC_SKILL_IDS.has(requestedModel)) {
      const skillResult = executeDeterministicSkill(requestedModel, messages, prompt, {
        maxTokens: max_tokens,
      });
      if (skillResult.receiptHash) {
        res.setHeader("X-AI-Shield-Skill", requestedModel);
        res.setHeader("X-AI-Shield-Receipt-Hash", skillResult.receiptHash);
      }
      if (wantsStream && skillResult.status === 200) {
        return sendOpenAiSseCompletion(res, skillResult.body);
      }
      return res.status(skillResult.status).json(skillResult.body);
    }

    const providerKey = typeof provider === "string" ? provider.trim().toLowerCase() : "openai";
    const targetUrl = UPSTREAM_PROVIDER_URLS[providerKey];
    if (!targetUrl) {
      return res.status(400).json({
        error: `Unsupported provider '${provider}'. Allowed providers: ${Object.keys(UPSTREAM_PROVIDER_URLS).join(", ")}.`,
      });
    }

    // 1. Mask outbound input
    const inputToMask = messages || prompt;
    const { maskedInput, session } = piiProxy.maskPrompt(inputToMask);

    let rawUpstreamCompletion = "";
    let upstreamModel =
      requestedModel === "shield-pii-chat"
        ? process.env.SHIELD_PII_CHAT_UPSTREAM_MODEL || "gpt-4o-mini"
        : requestedModel || "gpt-4o";

    // 2. Handle Mock / Test Mode
    if (mock_completion) {
      rawUpstreamCompletion = typeof mock_completion === "object"
        ? (mock_completion.content || JSON.stringify(mock_completion))
        : String(mock_completion);
    } else if (process.env.NODE_ENV === "test" && !process.env.OPENAI_API_KEY) {
      // Hermetic fallback during unit tests
      rawUpstreamCompletion = `Acknowledged. Received masked payload with ${session.totalEntitiesMasked} surrogates.`;
    } else {
      // 3. Dispatch to Allowlisted Upstream Provider
      // Never forward the gateway's Authorization Bearer header upstream (prevents ADMIN_API_KEY leakage)
      // and never cross-send OPENAI_API_KEY to a different provider such as Groq.
      const callerDownstreamKey =
        typeof req.headers["x-downstream-api-key"] === "string"
          ? req.headers["x-downstream-api-key"].trim()
          : "";
      const serverFallbackKey =
        providerKey === "openai"
          ? process.env.OPENAI_API_KEY || ""
          : providerKey === "groq"
            ? process.env.GROQ_API_KEY || ""
            : "";
      const usingServerKey = !callerDownstreamKey && Boolean(serverFallbackKey);
      const downstreamKey = callerDownstreamKey || serverFallbackKey;

      if (!downstreamKey) {
        return res.status(401).json({
          error: `Missing downstream LLM API key for provider '${providerKey}'. Pass 'X-Downstream-Api-Key: <key>'.`,
        });
      }

      // Guard operator-owned fallback keys against unbounded model/token cost amplification
      let effectiveModel = upstreamModel;
      let effectiveMaxTokens = max_tokens;
      if (usingServerKey) {
        const defaultFallbackModel =
          providerKey === "groq"
            ? process.env.SHIELD_GROQ_FALLBACK_MODEL || "llama-3.1-8b-instant"
            : process.env.SHIELD_PII_CHAT_UPSTREAM_MODEL || "gpt-4o-mini";
        const allowedServerModels = new Set(
          String(process.env.SHIELD_ALLOWED_FALLBACK_MODELS || defaultFallbackModel)
            .split(",")
            .map((m) => m.trim())
            .filter(Boolean)
        );
        if (!allowedServerModels.has(effectiveModel)) {
          effectiveModel = defaultFallbackModel;
        }
        const maxFallbackTokens = Math.min(Math.max(Number(process.env.SHIELD_FALLBACK_MAX_TOKENS) || 1024, 64), 4096);
        effectiveMaxTokens =
          typeof max_tokens === "number" && Number.isFinite(max_tokens) && max_tokens > 0
            ? Math.min(Math.trunc(max_tokens), maxFallbackTokens)
            : maxFallbackTokens;
      }

      try {
        const upstreamPayload = {
          model: effectiveModel,
          messages: Array.isArray(maskedInput) ? maskedInput : [{ role: "user", content: maskedInput }],
          ...(temperature !== undefined ? { temperature } : {}),
          ...(effectiveMaxTokens !== undefined ? { max_tokens: effectiveMaxTokens } : {}),
        };

        const upstreamRes = await fetch(targetUrl, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "Authorization": `Bearer ${downstreamKey}`,
          },
          body: JSON.stringify(upstreamPayload),
          signal: AbortSignal.timeout(60_000),
        });

        if (!upstreamRes.ok) {
          // Do not reflect raw upstream response bodies to callers
          await upstreamRes.text().catch(() => "");
          return res.status(upstreamRes.status >= 400 && upstreamRes.status < 600 ? upstreamRes.status : 502).json({
            error: "Upstream LLM Provider Error",
            upstream_status: upstreamRes.status,
          });
        }

        const upstreamData = await upstreamRes.json();
        rawUpstreamCompletion = upstreamData.choices?.[0]?.message?.content || "";
      } catch (err) {
        return res.status(502).json({
          error: `Upstream gateway error: ${err.message}`,
        });
      }
    }

    // 4. Ingress Re-hydration
    const unmaskedCompletion = piiProxy.unmaskResponse(rawUpstreamCompletion, session);

    // 5. Sealed Receipt Generation
    const receipt = piiProxy.generateReceipt({
      session,
      maskedInput,
      unmaskedResponse: unmaskedCompletion,
      provider: providerKey,
    });

    res.setHeader("X-PII-Shield-Entities-Masked", session.totalEntitiesMasked);
    res.setHeader("X-PII-Shield-Receipt-Hash", receipt.evidence_sha256);

    // Format standard OpenAI chat completion response (buffered JSON or SSE stream)
    const responsePayload = {
      id: `chatcmpl-pii-${crypto.randomUUID().slice(0, 8)}`,
      object: "chat.completion",
      created: Math.floor(Date.now() / 1000),
      model: upstreamModel,
      choices: [
        {
          index: 0,
          message: {
            role: "assistant",
            content: unmaskedCompletion,
          },
          finish_reason: "stop",
        },
      ],
      usage: {
        prompt_tokens: Math.ceil(JSON.stringify(maskedInput).length / 4),
        completion_tokens: Math.ceil(unmaskedCompletion.length / 4),
        total_tokens: Math.ceil((JSON.stringify(maskedInput).length + unmaskedCompletion.length) / 4),
      },
      pii_shield: {
        entities_masked: session.totalEntitiesMasked,
        breakdown: session.categoryCounts,
        receipt,
      },
    };

    if (wantsStream) {
      return sendOpenAiSseCompletion(res, responsePayload);
    }
    return res.json(responsePayload);
  } catch (err) {
    if (!res.headersSent) {
      return res.status(500).json({ error: "Chat proxy execution failed." });
    }
  }
}

app.post("/v1/chat/completions", handleChatProxy);
app.post("/v1/proxy", handleChatProxy);

// 6. POST /v1/extract - AI Agent Web-to-Markdown Scraper
app.post("/v1/extract", async (req, res) => {
  try {
    const { url, options: extractOptions } = bodyObject(req);

    if (!url || typeof url !== "string") {
      return res.status(400).json({ error: "Missing required 'url' parameter string." });
    }

    // Explicitly whitelist public options so untrusted callers cannot inject internal test hooks
    const rawOpts = extractOptions && typeof extractOptions === "object" && !Array.isArray(extractOptions)
      ? extractOptions
      : {};
    const safeOpts = {};
    if (typeof rawOpts.include_images === "boolean") safeOpts.include_images = rawOpts.include_images;
    if (rawOpts.max_chars !== undefined) safeOpts.max_chars = rawOpts.max_chars;
    if (rawOpts.timeout_ms !== undefined) safeOpts.timeout_ms = rawOpts.timeout_ms;
    if (rawOpts.max_redirects !== undefined) safeOpts.max_redirects = rawOpts.max_redirects;
    if (rawOpts.max_bytes !== undefined) safeOpts.max_bytes = rawOpts.max_bytes;

    const result = await extractUrlToMarkdown(url, safeOpts);
    return res.json({
      success: true,
      ...result,
    });
  } catch (err) {
    const isSsrf = typeof err?.message === "string" && err.message.includes("SSRF Blocked");
    return res.status(isSsrf ? 403 : 502).json({
      success: false,
      error: isSsrf ? "SSRF Blocked: Target URL or resolved address is disallowed." : err?.message || "Extraction failed",
    });
  }
});

// 7. POST /v1/verify-citations - RAG Citation Grounding Verifier
app.post("/v1/verify-citations", (req, res) => {
  try {
    const { claim_id, citations, context_packets, options: verifyOptions } = bodyObject(req);

    if (!citations && !verifyOptions?.unverifiedExplanation) {
      return res.status(400).json({ error: "Missing required 'citations' array." });
    }

    const verifier = new CitationGroundingVerifier();
    const result = verifier.verifyCitations(claim_id, citations || [], context_packets || {}, verifyOptions || {});

    return res.json({
      success: true,
      result,
    });
  } catch (err) {
    return res.status(400).json({ success: false, error: err?.message || "Verification failed" });
  }
});

// 8. POST /v1/scan-contract - Solidity Invariant & Security Linter
app.post("/v1/scan-contract", (req, res) => {
  try {
    const { code, options: scanOptions } = bodyObject(req);

    if (!code || typeof code !== "string") {
      return res.status(400).json({ error: "Missing required 'code' parameter string containing Solidity code." });
    }

    const result = scanSolidityCode(code, scanOptions || {});
    return res.json(result);
  } catch (err) {
    return res.status(400).json({ success: false, error: err?.message || "Scan failed" });
  }
});

// 9. POST /v1/verify-deposit - Deterministic EVM ERC-20 Deposit Receipt Verifier
// Supports both manual `receipt` payloads AND hosted `tx_hash`-only live Base/ETH RPC lookup.
app.post("/v1/verify-deposit", async (req, res) => {
  try {
    const payload = bodyObject(req);
    if (payload.rpc_url !== undefined) {
      return res.status(400).json({
        success: false,
        error: "Custom 'rpc_url' is disallowed for SSRF protection. Specify canonical 'chain_id' ('8453', '1', or '84532').",
      });
    }
    if (!payload.expected_recipient || typeof payload.expected_recipient !== "string") {
      return res.status(400).json({
        success: false,
        error: "Missing required 'expected_recipient' EVM address.",
      });
    }

    const hasReceipt = payload.receipt !== undefined && payload.receipt !== null;
    const hasTxHash = payload.tx_hash !== undefined && payload.tx_hash !== null && String(payload.tx_hash).trim() !== "";
    if (hasReceipt && hasTxHash) {
      return res.status(400).json({
        success: false,
        error: "Provide either 'receipt' (offline mode) or 'tx_hash' (live RPC mode), not both.",
      });
    }

    let effectivePayload = payload;
    let rpcResolution = null;

    if (!hasReceipt) {
      if (!hasTxHash || typeof payload.tx_hash !== "string") {
        return res.status(400).json({
          success: false,
          error: "Missing required parameters: provide 'expected_recipient' along with either 'receipt' (JSON) or 'tx_hash' (0x... for live Base/ETH RPC resolution).",
        });
      }
      if (payload.current_block !== undefined) {
        return res.status(400).json({
          success: false,
          error: "Do not pass 'current_block' alongside 'tx_hash'; live RPC mode always enforces the authoritative onchain block head.",
        });
      }
      const resolved = await fetchDepositReceiptByTxHash(
        { chainId: payload.chain_id ?? "8453", txHash: payload.tx_hash },
        { fetchImpl: options.depositRpcFetchImpl || globalThis.fetch }
      );
      effectivePayload = {
        ...payload,
        receipt: resolved.receipt,
        // Always enforce authoritative live onchain head so callers cannot spoof confirmations
        current_block: resolved.current_block,
      };
      rpcResolution = resolved.rpc_resolution;
    }

    const result = verifyDepositReceipt(effectivePayload);
    return res.json(rpcResolution ? { ...result, rpc_resolution: rpcResolution } : result);
  } catch (err) {
    const status = err instanceof DepositRpcError ? err.statusCode : 400;
    return res.status(status).json({ success: false, error: err?.message || "Deposit verification failed" });
  }
});

// 10. POST /v1/verify-treasury-flow - Layer 2 Stateful Rehearsal & 99%-Drain Circuit Breaker
app.post("/v1/verify-treasury-flow", (req, res) => {
  try {
    const payload = bodyObject(req);
    if (!Array.isArray(payload.events)) {
      return res.status(400).json({
        success: false,
        error: "Missing required 'events' array.",
      });
    }

    const result = evaluateTreasuryFlowGuard(payload);
    return res.json(result);
  } catch (err) {
    return res.status(400).json({ success: false, error: err?.message || "Treasury flow verification failed" });
  }
});

  // Structured JSON error handler for malformed JSON / payload limits
  app.use((err, req, res, _next) => {
    if (res.headersSent) return;
    const status = err?.status || err?.statusCode || 500;
    return res.status(status >= 400 && status < 600 ? status : 500).json({
      error: status === 413 ? "Request payload too large" : status === 400 ? "Malformed JSON request body" : "Internal server error",
    });
  });

  return app;
}

const PORT = process.env.PORT || 3000;
const isMainModule = Boolean(
  process.argv[1] && process.argv[1].replace(/\\/g, "/").endsWith("src/server.mjs")
);
const app = createApp({ syncFacilitatorOnStart: isMainModule });

// Start Server
if (isMainModule) {
  // Fail fast in production if SESSION_SECRET is missing or too short
  resolveSessionKey();
  app.listen(PORT, () => {
    console.log(`[AI-Shield-Gateway] Listening on port ${PORT}`);
    console.log(`[AI-Shield-Gateway] RapidAPI: enabled | x402 Base USDC (${process.env.X402_NETWORK || DEFAULT_X402_NETWORK}): ${process.env.BASE_PAYEE_ADDRESS || DEFAULT_PAYEE}`);
  });
}

export { encryptSessionMap, decryptSessionMap, resolveSessionKey };
export default app;
