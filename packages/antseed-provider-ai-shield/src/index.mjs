/**
 * @simultech/antseed-provider-ai-shield
 *
 * Differentiated Antseed seller provider plugin wrapping `@antseed/provider-core`'s
 * `BaseProvider` to sell receipt-backed privacy and deterministic security skills
 * over standard `openai-chat-completions` (Base USDC P2P settlement):
 *
 *  - shield-pii-chat        : Zero-leak AES-256-GCM PII-masked LLM completions
 *  - shield-solidity-audit  : Linear-time Solidity & deposit-invariant scanner + SHA-256 receipt
 *  - shield-deposit-verify  : Fail-closed Base/ETH USDC & cbBTC deposit receipt verifier
 *  - council-code-review    : CouncilEngine offline AST/CWE & anti-wrapper static review
 */

export const DEFAULT_AI_SHIELD_BASE_URL = "https://ai-shield-gateway-7zlt.onrender.com";

export const DEFAULT_AI_SHIELD_SERVICES = Object.freeze([
  "shield-pii-chat",
  "shield-solidity-audit",
  "shield-deposit-verify",
  "council-code-review",
]);

function parseNonNegativeNumber(raw, key, fallback) {
  if (raw === undefined || raw === "") return fallback;
  const parsed = Number.parseFloat(String(raw));
  if (!Number.isFinite(parsed) || parsed < 0) {
    throw new Error(`${key} must be a non-negative number`);
  }
  return parsed;
}

function parseJsonMap(raw, key) {
  if (!raw || typeof raw !== "string" || !raw.trim()) return undefined;
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error(`${key} must be valid JSON`);
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(`${key} must be a JSON object`);
  }
  return parsed;
}

export function buildServiceApiProtocols(services) {
  if (!Array.isArray(services) || services.length === 0) return undefined;
  return Object.fromEntries(services.map((service) => [service, ["openai-chat-completions"]]));
}

export function buildAiShieldProviderConfig(config = {}) {
  const baseUrl = (config.AI_SHIELD_BASE_URL || DEFAULT_AI_SHIELD_BASE_URL).replace(/\/+$/, "");
  let parsedUrl;
  try {
    parsedUrl = new URL(baseUrl);
  } catch {
    throw new Error("AI_SHIELD_BASE_URL must be a valid URL.");
  }
  const isLocalHost = parsedUrl.hostname === "localhost" || parsedUrl.hostname === "127.0.0.1";
  if (parsedUrl.protocol !== "https:" && !(parsedUrl.protocol === "http:" && isLocalHost)) {
    throw new Error("AI_SHIELD_BASE_URL must use https:// (or http://localhost / http://127.0.0.1 for local testing).");
  }

  const authHeaderName = (config.AI_SHIELD_AUTH_HEADER || "authorization").trim().toLowerCase();
  const apiKey = (config.AI_SHIELD_API_KEY || "").trim();
  const downstreamApiKey = (config.AI_SHIELD_DOWNSTREAM_API_KEY || "").trim();

  if (!apiKey) {
    throw new Error("AI_SHIELD_API_KEY is required (set to your gateway ADMIN_API_KEY or RAPIDAPI_PROXY_SECRET).");
  }

  const authHeaderValue =
    authHeaderName === "authorization" && !/^Bearer\s+/i.test(apiKey)
      ? `Bearer ${apiKey}`
      : apiKey;

  const allowedServices = config.ANTSEED_ALLOWED_SERVICES
    ? config.ANTSEED_ALLOWED_SERVICES.split(",").map((s) => s.trim()).filter(Boolean)
    : [...DEFAULT_AI_SHIELD_SERVICES];

  const servicePricing = parseJsonMap(config.ANTSEED_SERVICE_PRICING_JSON, "ANTSEED_SERVICE_PRICING_JSON");
  const serviceRewriteMap = parseJsonMap(config.ANTSEED_SERVICE_ALIAS_MAP_JSON, "ANTSEED_SERVICE_ALIAS_MAP_JSON");
  const serviceCapabilities = parseJsonMap(config.ANTSEED_SERVICE_CAPABILITIES_JSON, "ANTSEED_SERVICE_CAPABILITIES_JSON");

  const maxConcurrency = Number.parseInt(config.ANTSEED_MAX_CONCURRENCY ?? "4", 10);
  if (!Number.isInteger(maxConcurrency) || maxConcurrency < 1) {
    throw new Error("ANTSEED_MAX_CONCURRENCY must be a positive integer");
  }

  const defaultHeaders = {};
  if (downstreamApiKey) {
    defaultHeaders["x-downstream-api-key"] = downstreamApiKey;
  }

  return {
    name: "ai-shield",
    services: allowedServices,
    pricing: {
      defaults: {
        inputUsdPerMillion: parseNonNegativeNumber(config.ANTSEED_INPUT_USD_PER_MILLION, "ANTSEED_INPUT_USD_PER_MILLION", 2.0),
        outputUsdPerMillion: parseNonNegativeNumber(config.ANTSEED_OUTPUT_USD_PER_MILLION, "ANTSEED_OUTPUT_USD_PER_MILLION", 6.0),
      },
      ...(servicePricing ? { services: servicePricing } : {}),
    },
    serviceApiProtocols: buildServiceApiProtocols(allowedServices),
    ...(serviceCapabilities ? { serviceCapabilities } : {}),
    relay: {
      baseUrl,
      authHeaderName,
      authHeaderValue,
      maxConcurrency,
      allowedServices,
      ...(serviceRewriteMap ? { serviceRewriteMap } : {}),
      ...(Object.keys(defaultHeaders).length > 0 ? { defaultHeaders } : {}),
    },
  };
}

/**
 * Factory accepting an injected `@antseed/provider-core` module for testing,
 * or dynamically loading `@antseed/provider-core` at runtime inside Antseed CLI.
 */
export function createAiShieldPlugin(providerCoreLoader = null) {
  return {
    name: "ai-shield",
    displayName: "AI Shield Gateway & Council Skills",
    version: "0.1.0",
    type: "provider",
    description:
      "Sell zero-leak PII-masked inference (shield-pii-chat) and deterministic Solidity, EVM deposit, and CouncilEngine review skills over Antseed.",
    configSchema: [
      {
        key: "AI_SHIELD_BASE_URL",
        label: "Gateway Base URL",
        type: "string",
        required: false,
        default: DEFAULT_AI_SHIELD_BASE_URL,
        description: "AI Shield Gateway HTTPS base URL",
      },
      {
        key: "AI_SHIELD_API_KEY",
        label: "Gateway Auth Key",
        type: "secret",
        required: true,
        description: "Gateway ADMIN_API_KEY (or RAPIDAPI_PROXY_SECRET if using x-rapidapi-proxy-secret)",
      },
      {
        key: "AI_SHIELD_AUTH_HEADER",
        label: "Auth Header Name",
        type: "string",
        required: false,
        default: "authorization",
        description: "Header used to authenticate with AI Shield Gateway (authorization for ADMIN_API_KEY Bearer token, or x-rapidapi-proxy-secret)",
      },
      {
        key: "AI_SHIELD_DOWNSTREAM_API_KEY",
        label: "Downstream LLM Key (Optional)",
        type: "secret",
        required: false,
        description: "Optional OpenAI/Groq key forwarded via x-downstream-api-key for shield-pii-chat (not needed for deterministic skills)",
      },
      {
        key: "ANTSEED_INPUT_USD_PER_MILLION",
        label: "Input Price ($ / 1M tokens)",
        type: "number",
        required: false,
        default: 2.0,
        description: "Default input price in USD per 1M tokens",
      },
      {
        key: "ANTSEED_OUTPUT_USD_PER_MILLION",
        label: "Output Price ($ / 1M tokens)",
        type: "number",
        required: false,
        default: 6.0,
        description: "Default output price in USD per 1M tokens",
      },
      {
        key: "ANTSEED_MAX_CONCURRENCY",
        label: "Max Concurrency",
        type: "number",
        required: false,
        default: 4,
        description: "Max concurrent buyer requests",
      },
      {
        key: "ANTSEED_ALLOWED_SERVICES",
        label: "Allowed Services",
        type: "string[]",
        required: false,
        default: DEFAULT_AI_SHIELD_SERVICES.join(","),
        description: "Comma-separated list of advertised skill service IDs",
      },
      {
        key: "ANTSEED_SERVICE_PRICING_JSON",
        label: "Per-Service Pricing JSON",
        type: "string",
        required: false,
        description: "Optional per-service USD pricing overrides",
      },
      {
        key: "ANTSEED_SERVICE_ALIAS_MAP_JSON",
        label: "Service Alias Map JSON",
        type: "string",
        required: false,
        description: "Optional public service ID -> upstream model rewrite map",
      },
    ],

    async createProvider(config) {
      const providerCore = providerCoreLoader
        ? await providerCoreLoader()
        : await import("@antseed/provider-core");
      const { BaseProvider, StaticTokenProvider } = providerCore;
      const spec = buildAiShieldProviderConfig(config);
      if (StaticTokenProvider) {
        // HttpRelay prepends "Bearer " automatically when authHeaderName === "authorization"
        // and tokenProvider is set, so always pass the unprefixed raw token to avoid "Bearer Bearer ...".
        const rawToken =
          spec.relay.authHeaderName === "authorization"
            ? spec.relay.authHeaderValue.replace(/^Bearer\s+/i, "")
            : spec.relay.authHeaderValue;
        spec.relay.tokenProvider = new StaticTokenProvider(rawToken);
      }
      return new BaseProvider(spec);
    },
  };
}

const plugin = createAiShieldPlugin();
export default plugin;
