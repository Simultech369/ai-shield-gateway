/**
 * @simultech369/antseed-provider-ai-shield
 *
 * Differentiated Antseed seller provider plugin wrapping `@antseed/provider-core`'s
 * `BaseProvider` to sell receipt-backed privacy and deterministic security skills
 * over standard `openai-chat-completions` (Base USDC P2P settlement):
 *
 *  - shield-pii-chat        : Zero-leak AES-256-GCM PII-masked LLM completions
 *  - shield-solidity-audit  : Linear-time Solidity & deposit-invariant scanner + SHA-256 receipt
 *  - shield-deposit-verify  : Fail-closed Base/ETH USDC & cbBTC deposit receipt verifier
 *  - shield-treasury-guard  : Layer 2 stateful rehearsal & 99%-drain velocity circuit breaker
 *  - council-code-review    : CouncilEngine offline AST/CWE & anti-wrapper static review
 *
 * Compatibility notes for Antseed CLI (`apps/cli/src/plugins/loader.ts` & `seller/start.ts`):
 *  - Built to `dist/index.js` because Antseed's plugin loader imports `node_modules/<pkg>/dist/index.js`.
 *  - Third-party plugins not in `PROVIDER_ENV_PREFIXES` receive `config.json` `baseUrl` and
 *    `apiKeyEnv` as `OPENAI_BASE_URL` and `OPENAI_API_KEY`; this plugin accepts both
 *    `AI_SHIELD_*` and `OPENAI_*` keys cleanly.
 */

export const DEFAULT_AI_SHIELD_BASE_URL = "https://ai-shield-gateway-7zlt.onrender.com";

export const DEFAULT_AI_SHIELD_SERVICES = Object.freeze([
  "shield-pii-chat",
  "shield-solidity-audit",
  "shield-deposit-verify",
  "shield-treasury-guard",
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

function parseAliasMap(raw, key) {
  const parsed = parseJsonMap(raw, key);
  if (!parsed) return undefined;
  const normalized = {};
  for (const [k, v] of Object.entries(parsed)) {
    const cleanKey = k.trim().toLowerCase();
    const cleanVal = typeof v === "string" ? v.trim() : String(v ?? "").trim();
    if (cleanKey && cleanVal) {
      normalized[cleanKey] = cleanVal;
    }
  }
  return Object.keys(normalized).length > 0 ? normalized : undefined;
}

export function buildServiceApiProtocols(services) {
  if (!Array.isArray(services) || services.length === 0) return undefined;
  return Object.fromEntries(services.map((service) => [service, ["openai-chat-completions"]]));
}

export function buildAiShieldProviderConfig(config = {}) {
  // OPENAI_BASE_URL / OPENAI_API_KEY are intentionally omitted from configSchema so
  // Antseed's buildPluginConfig never scrapes global shell OPENAI_* vars; they only appear
  // when explicitly injected from config.json's baseUrl / apiKeyEnv via mergeSellerRuntimeEnv.
  // Therefore config.json (OPENAI_*) takes precedence over fallback shell AI_SHIELD_* vars.
  const rawBaseUrl =
    (config.OPENAI_BASE_URL && config.OPENAI_BASE_URL.trim()) ||
    (config.AI_SHIELD_BASE_URL && config.AI_SHIELD_BASE_URL.trim()) ||
    DEFAULT_AI_SHIELD_BASE_URL;
  const baseUrl = rawBaseUrl.replace(/\/+$/, "");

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
  const apiKey = (config.OPENAI_API_KEY || config.AI_SHIELD_API_KEY || "").trim();
  const downstreamApiKey = (config.AI_SHIELD_DOWNSTREAM_API_KEY || "").trim();

  if (!apiKey) {
    throw new Error(
      "AI_SHIELD_API_KEY (or config.json apiKeyEnv -> OPENAI_API_KEY) is required (set to your gateway ADMIN_API_KEY or RAPIDAPI_PROXY_SECRET)."
    );
  }

  const authHeaderValue =
    authHeaderName === "authorization" && !/^Bearer\s+/i.test(apiKey)
      ? `Bearer ${apiKey}`
      : apiKey;

  const allowedServices = config.ANTSEED_ALLOWED_SERVICES
    ? config.ANTSEED_ALLOWED_SERVICES.split(",").map((s) => s.trim()).filter(Boolean)
    : [...DEFAULT_AI_SHIELD_SERVICES];

  const inputUsdPerMillion = parseNonNegativeNumber(
    config.ANTSEED_INPUT_USD_PER_MILLION,
    "ANTSEED_INPUT_USD_PER_MILLION",
    2.0
  );
  const outputUsdPerMillion = parseNonNegativeNumber(
    config.ANTSEED_OUTPUT_USD_PER_MILLION,
    "ANTSEED_OUTPUT_USD_PER_MILLION",
    6.0
  );
  const hasCachedInput =
    config.ANTSEED_CACHED_INPUT_USD_PER_MILLION !== undefined &&
    String(config.ANTSEED_CACHED_INPUT_USD_PER_MILLION).trim() !== "";
  const cachedInputUsdPerMillion = hasCachedInput
    ? parseNonNegativeNumber(
        config.ANTSEED_CACHED_INPUT_USD_PER_MILLION,
        "ANTSEED_CACHED_INPUT_USD_PER_MILLION",
        inputUsdPerMillion
      )
    : undefined;

  if (cachedInputUsdPerMillion !== undefined && cachedInputUsdPerMillion > inputUsdPerMillion) {
    throw new Error("ANTSEED_CACHED_INPUT_USD_PER_MILLION must be less than or equal to ANTSEED_INPUT_USD_PER_MILLION");
  }

  const servicePricing = parseJsonMap(config.ANTSEED_SERVICE_PRICING_JSON, "ANTSEED_SERVICE_PRICING_JSON");
  const serviceRewriteMap = parseAliasMap(config.ANTSEED_SERVICE_ALIAS_MAP_JSON, "ANTSEED_SERVICE_ALIAS_MAP_JSON");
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
        inputUsdPerMillion,
        outputUsdPerMillion,
        ...(cachedInputUsdPerMillion !== undefined ? { cachedInputUsdPerMillion } : {}),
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
    version: "0.1.1",
    type: "provider",
    description:
      "Sell zero-leak PII-masked inference (shield-pii-chat) and deterministic Solidity, EVM deposit, Layer 2 treasury drain guard, and CouncilEngine review skills over Antseed.",
    configSchema: [
      {
        key: "AI_SHIELD_BASE_URL",
        label: "Gateway Base URL",
        type: "string",
        required: false,
        default: DEFAULT_AI_SHIELD_BASE_URL,
        description: "AI Shield Gateway HTTPS base URL (falls back to OPENAI_BASE_URL from config.json)",
      },
      {
        key: "AI_SHIELD_API_KEY",
        label: "Gateway Auth Key",
        type: "secret",
        required: false,
        description: "Gateway ADMIN_API_KEY or RAPIDAPI_PROXY_SECRET (falls back to OPENAI_API_KEY from config.json apiKeyEnv)",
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
        key: "ANTSEED_CACHED_INPUT_USD_PER_MILLION",
        label: "Cached Input Price ($ / 1M tokens)",
        type: "number",
        required: false,
        description: "Optional cached input price in USD per 1M tokens (must be <= input price)",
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
      {
        key: "ANTSEED_SERVICE_CAPABILITIES_JSON",
        label: "Service Capabilities JSON",
        type: "string",
        required: false,
        description: "Optional per-service capability hints JSON",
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
