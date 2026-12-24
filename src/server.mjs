import express from "express";
import cors from "cors";
import crypto from "node:crypto";
import { PiiSafeInferenceProxy, verifyPiiInferenceProxyReceipt } from "./engine/pii_safe_inference_proxy.mjs";
import { CitationGroundingVerifier } from "./engine/citation_grounding_verifier.mjs";
import { extractUrlToMarkdown } from "./engine/web_extractor.mjs";
import { scanSolidityCode } from "./engine/solidity_scanner.mjs";
import { encryptSessionMap, decryptSessionMap, resolveSessionKey } from "./engine/session_crypto.mjs";
import { createPaywallMiddleware, DEFAULT_PAYEE, DEFAULT_PRICE_USDC, DEFAULT_X402_NETWORK } from "./middleware/paywall.mjs";

const VERSION = "1.2.0";

export function createApp(options = {}) {
  const app = express();
  const piiProxy = new PiiSafeInferenceProxy();

  const payee = options.payee || process.env.BASE_PAYEE_ADDRESS || DEFAULT_PAYEE;
  const priceUsdc = options.priceUsdc || process.env.PRICE_USDC || DEFAULT_PRICE_USDC;
  const network = options.network || process.env.X402_NETWORK || DEFAULT_X402_NETWORK;
  const builderCode = options.builderCode ?? process.env.BASE_BUILDER_CODE ?? null;

  app.use(cors());
  app.use(express.json({ limit: "10mb" }));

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
        rapidapi: "https://rapidapi.com/simultech/api/ai-shield-gateway",
        x402_base: {
          protocol: "x402-v2 (@x402/express)",
          payee,
          price_usdc: String(priceUsdc),
          network,
          chain: network === "eip155:84532" ? "Base Sepolia (84532)" : "Base (8453)",
          ...(builderCode ? { builder_code: builderCode } : {}),
        },
      },
      endpoints: {
        "POST /v1/chat/completions": "Drop-in OpenAI proxy. Egress PII masking, upstream forward, ingress re-hydration with cryptographic receipt",
        "POST /v1/proxy": "Alias for /v1/chat/completions with flexible provider options (OpenAI, Groq, Ollama)",
        "POST /v1/mask": "Mask sensitive PII/secrets with reversible surrogates before LLM egress",
        "POST /v1/unmask": "Re-hydrate original entities in LLM completions via recovery token",
        "POST /v1/extract": "Clean semantic Web-to-Markdown scraper for AI agents with SSRF protection",
        "POST /v1/verify-citations": "Verify RAG & LLM quote citations against ground-truth source text",
        "POST /v1/scan-contract": "Solidity invariant & security linter",
      },
    });
  });

  // Attach Paywall Middleware
  app.use(createPaywallMiddleware({ ...options, payee, priceUsdc, network, builderCode }));

// 3. POST /v1/mask - Sanitize text or chat messages
app.post("/v1/mask", (req, res) => {
  const { text, messages } = req.body;

  if (!text && !messages) {
    return res.status(400).json({
      error: "Missing required parameter: provide either 'text' (string) or 'messages' (array).",
    });
  }

  const { maskedInput, session } = piiProxy.maskPrompt(text || messages);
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
});

// 4. POST /v1/unmask - Restore original PII into completion
app.post("/v1/unmask", (req, res) => {
  const { text, recovery_token } = req.body;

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

  let unmasked = text;
  let restoredCount = 0;
  for (const [token, original] of tokenToOriginal.entries()) {
    if (unmasked.includes(token)) {
      unmasked = unmasked.split(token).join(original);
      restoredCount++;
    }
  }

  return res.json({
    success: true,
    unmasked_text: unmasked,
    entities_restored: restoredCount,
  });
});

// 5. POST /v1/chat/completions & POST /v1/proxy - Drop-in LLM Privacy Proxy
async function handleChatProxy(req, res) {
  const { messages, prompt, model, provider, provider_url, mock_completion, temperature, max_tokens } = req.body;

  if (!messages && !prompt) {
    return res.status(400).json({
      error: "Missing required parameter: provide 'messages' array or 'prompt' string.",
    });
  }

  // 1. Mask outbound input
  const inputToMask = messages || prompt;
  const { maskedInput, session } = piiProxy.maskPrompt(inputToMask);

  let rawUpstreamCompletion = "";
  let upstreamModel = model || "gpt-4o";

  // 2. Handle Mock / Test Mode
  if (mock_completion) {
    rawUpstreamCompletion = typeof mock_completion === "object"
      ? (mock_completion.content || JSON.stringify(mock_completion))
      : String(mock_completion);
  } else if (process.env.NODE_ENV === "test" && !process.env.OPENAI_API_KEY) {
    // Hermetic fallback during unit tests
    rawUpstreamCompletion = `Acknowledged. Received masked payload with ${session.totalEntitiesMasked} surrogates.`;
  } else {
    // 3. Dispatch to Upstream Provider
    const targetUrl = provider_url || (
      provider === "groq"
        ? "https://api.groq.com/openai/v1/chat/completions"
        : "https://api.openai.com/v1/chat/completions"
    );

    const downstreamKey = req.headers["x-downstream-api-key"] ||
      (req.headers.authorization && !req.headers.authorization.includes("test_admin")
        ? req.headers.authorization.replace(/^Bearer\s+/i, "")
        : process.env.OPENAI_API_KEY);

    if (!downstreamKey) {
      return res.status(401).json({
        error: "Missing downstream LLM API key. Pass 'X-Downstream-Api-Key: <key>' or 'Authorization: Bearer <key>'.",
      });
    }

    try {
      const upstreamPayload = {
        model: upstreamModel,
        messages: Array.isArray(maskedInput) ? maskedInput : [{ role: "user", content: maskedInput }],
        ...(temperature !== undefined ? { temperature } : {}),
        ...(max_tokens !== undefined ? { max_tokens } : {}),
      };

      const upstreamRes = await fetch(targetUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Authorization": `Bearer ${downstreamKey}`,
        },
        body: JSON.stringify(upstreamPayload),
      });

      if (!upstreamRes.ok) {
        const errorText = await upstreamRes.text();
        return res.status(upstreamRes.status).json({
          error: "Upstream LLM Provider Error",
          upstream_status: upstreamRes.status,
          upstream_body: errorText,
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
    provider: provider || "openai",
  });

  res.setHeader("X-PII-Shield-Entities-Masked", session.totalEntitiesMasked);
  res.setHeader("X-PII-Shield-Receipt-Hash", receipt.evidence_sha256);

  // Format standard OpenAI chat completion response
  return res.json({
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
  });
}

app.post("/v1/chat/completions", handleChatProxy);
app.post("/v1/proxy", handleChatProxy);

// 6. POST /v1/extract - AI Agent Web-to-Markdown Scraper
app.post("/v1/extract", async (req, res) => {
  const { url, options } = req.body;

  if (!url || typeof url !== "string") {
    return res.status(400).json({ error: "Missing required 'url' parameter string." });
  }

  try {
    const result = await extractUrlToMarkdown(url, options || {});
    return res.json({
      success: true,
      ...result,
    });
  } catch (err) {
    const isSsrf = err.message.includes("SSRF Blocked");
    return res.status(isSsrf ? 403 : 502).json({
      success: false,
      error: err.message,
    });
  }
});

// 7. POST /v1/verify-citations - RAG Citation Grounding Verifier
app.post("/v1/verify-citations", (req, res) => {
  const { claim_id, citations, context_packets, options } = req.body;

  if (!citations && !options?.unverifiedExplanation) {
    return res.status(400).json({ error: "Missing required 'citations' array." });
  }

  const verifier = new CitationGroundingVerifier();
  const result = verifier.verifyCitations(claim_id, citations || [], context_packets || {}, options || {});

  return res.json({
    success: true,
    result,
  });
});

// 8. POST /v1/scan-contract - Solidity Invariant & Security Linter
app.post("/v1/scan-contract", (req, res) => {
  const { code, options } = req.body;

  if (!code || typeof code !== "string") {
    return res.status(400).json({ error: "Missing required 'code' parameter string containing Solidity code." });
  }

  try {
    const result = scanSolidityCode(code, options || {});
    return res.json(result);
  } catch (err) {
    return res.status(400).json({ success: false, error: err.message });
  }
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
