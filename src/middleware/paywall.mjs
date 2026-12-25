import crypto from "node:crypto";
import { paymentMiddleware, x402ResourceServer } from "@x402/express";
import { HTTPFacilitatorClient } from "@x402/core/server";
import { ExactEvmScheme } from "@x402/evm/exact/server";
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
  { route: "POST /v1/mask", description: "Mask PII and secrets with reversible surrogates" },
  { route: "POST /v1/unmask", description: "Restore masked PII entities from an encrypted recovery token" },
  { route: "POST /v1/chat/completions", description: "Drop-in OpenAI privacy proxy with egress masking and ingress unmasking" },
  { route: "POST /v1/proxy", description: "Privacy-shielded LLM proxy with cryptographic receipt" },
  { route: "POST /v1/extract", description: "SSRF-protected Web-to-Markdown extractor for AI agents" },
  { route: "POST /v1/verify-citations", description: "Cryptographic RAG citation grounding verifier" },
  { route: "POST /v1/scan-contract", description: "Solidity invariant and security linter" },
];

// Track settled and in-flight legacy direct-tx hashes to prevent double-spending / concurrent races
const processedTransactions = new Set();
const inFlightTransactions = new Set();

function isActiveSecret(secret) {
  if (typeof secret !== "string" || secret.trim().length === 0) return false;
  if (process.env.NODE_ENV === "production" && isPlaceholderSecret(secret)) return false;
  return true;
}

function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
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
async function verifyBaseTransaction(txHash, payeeAddress, minAmountUsdc, rpcUrl) {
  if (!txHash || typeof txHash !== "string" || !txHash.startsWith("0x")) {
    return { valid: false, reason: "Invalid transaction hash format" };
  }

  const normalizedHash = txHash.toLowerCase();
  if (processedTransactions.has(normalizedHash) || inFlightTransactions.has(normalizedHash)) {
    return { valid: false, reason: "Transaction hash already consumed or verification in flight (replay prevented)" };
  }

  // Reserve hash synchronously before any await so concurrent requests cannot race the RPC lookup
  inFlightTransactions.add(normalizedHash);

  try {
    // Hermetic test bypass mode for legacy X-Payment-Tx unit tests
    if (process.env.NODE_ENV === "test" && txHash.startsWith("0xtest_valid_")) {
      processedTransactions.add(normalizedHash);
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

    // Transfer(address,address,uint256) topic
    const transferTopic = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
    const normalizedPayee = payeeAddress.toLowerCase().replace("0x", "").padStart(64, "0");

    let transferFound = false;
    for (const log of receipt.logs || []) {
      const isUsdc = log.address?.toLowerCase() === BASE_USDC_CONTRACT.toLowerCase();
      const isTransfer = log.topics?.[0]?.toLowerCase() === transferTopic;
      const isRecipient = log.topics?.[2]?.toLowerCase() === `0x${normalizedPayee}`;

      if (isUsdc && isTransfer && isRecipient) {
        const rawValue = BigInt(log.data);
        const minRaw = BigInt(Math.round(parseFloat(minAmountUsdc) * 1_000_000));
        if (rawValue >= minRaw) {
          transferFound = true;
          break;
        }
      }
    }

    if (!transferFound) {
      return { valid: false, reason: "No qualifying USDC transfer to payee address found in transaction logs" };
    }

    processedTransactions.add(normalizedHash);
    return { valid: true, txHash, blockNumber: receipt.blockNumber };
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

  for (const { route, description } of PROTECTED_ROUTES) {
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

  const resourceServer = new x402ResourceServer(facilitatorClient).register(network, new ExactEvmScheme());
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
    const rapidApiSecret = options.rapidApiSecret ?? process.env.RAPIDAPI_PROXY_SECRET;
    const adminApiKey = options.adminApiKey ?? process.env.ADMIN_API_KEY;

    // 1. Allow health and documentation endpoints freely
    if (req.path === "/health" || req.path === "/openapi.json" || req.path === "/") {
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
      const verification = await verifyBaseTransaction(paymentTx, payee, priceUsdc, baseRpcUrl);
      if (verification.valid) {
        req.authContext = {
          method: "x402_onchain_legacy",
          txHash: paymentTx,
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

    return x402Middleware(req, res, (err) => {
      if (err) return next(err);
      req.authContext = {
        method: "x402",
        network,
        payee,
        amountUsdc: String(priceUsdc),
      };
      return next();
    });
  };
}
