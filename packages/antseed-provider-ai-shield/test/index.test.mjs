import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import defaultPlugin, {
  DEFAULT_AI_SHIELD_BASE_URL,
  DEFAULT_AI_SHIELD_SERVICES,
  buildAiShieldProviderConfig,
  createAiShieldPlugin,
} from "../dist/index.js";

const pkgRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

async function runTests() {
  console.log("=== Testing @simultech369/antseed-provider-ai-shield Plugin (dist/index.js) ===");

  // 0. dist/index.js exists (required by Antseed apps/cli/src/plugins/loader.ts:39)
  assert.ok(fs.existsSync(path.join(pkgRoot, "dist", "index.js")), "dist/index.js must exist for Antseed loader");
  assert.ok(fs.existsSync(path.join(pkgRoot, "dist", "index.d.ts")), "dist/index.d.ts must exist");
  assert.equal(defaultPlugin.type, "provider");
  assert.equal(typeof defaultPlugin.createProvider, "function");

  // 1. Fails closed when API key is missing, remote URL is non-HTTPS, or cached price > input price
  assert.throws(() => buildAiShieldProviderConfig({}), /AI_SHIELD_API_KEY/);
  assert.throws(
    () => buildAiShieldProviderConfig({ AI_SHIELD_API_KEY: "secret", AI_SHIELD_BASE_URL: "http://evil.example.com" }),
    /must use https:\/\//
  );
  assert.throws(
    () =>
      buildAiShieldProviderConfig({
        AI_SHIELD_API_KEY: "secret",
        ANTSEED_INPUT_USD_PER_MILLION: "2",
        ANTSEED_CACHED_INPUT_USD_PER_MILLION: "3",
      }),
    /less than or equal/
  );

  // 2. Default config wires Bearer auth + all 4 differentiated services on openai-chat-completions
  const spec = buildAiShieldProviderConfig({
    AI_SHIELD_API_KEY: "secret_admin_token",
    AI_SHIELD_DOWNSTREAM_API_KEY: "sk-downstream-test",
    ANTSEED_CACHED_INPUT_USD_PER_MILLION: "0.5",
  });
  assert.equal(spec.name, "ai-shield");
  assert.deepEqual(spec.services, [...DEFAULT_AI_SHIELD_SERVICES]);
  assert.equal(spec.relay.baseUrl, DEFAULT_AI_SHIELD_BASE_URL);
  assert.equal(spec.relay.authHeaderName, "authorization");
  assert.equal(spec.relay.authHeaderValue, "Bearer secret_admin_token");
  assert.equal(spec.pricing.defaults.cachedInputUsdPerMillion, 0.5);
  assert.equal(spec.relay.defaultHeaders["x-downstream-api-key"], "sk-downstream-test");
  for (const svc of DEFAULT_AI_SHIELD_SERVICES) {
    assert.deepEqual(spec.serviceApiProtocols[svc], ["openai-chat-completions"]);
  }

  // 3. Antseed third-party runtimeEnv precedence: config.json baseUrl/apiKeyEnv (OPENAI_*) override stale shell AI_SHIELD_*
  const runtimeEnvSpec = buildAiShieldProviderConfig({
    AI_SHIELD_BASE_URL: "https://stale-shell.example.com",
    AI_SHIELD_API_KEY: "stale_shell_key",
    OPENAI_BASE_URL: "https://gateway.example.com/",
    OPENAI_API_KEY: "mapped_from_apiKeyEnv",
    ANTSEED_SERVICE_ALIAS_MAP_JSON: JSON.stringify({ " Shield-Audit ": "shield-solidity-audit" }),
  });
  assert.equal(runtimeEnvSpec.relay.baseUrl, "https://gateway.example.com");
  assert.equal(runtimeEnvSpec.relay.authHeaderValue, "Bearer mapped_from_apiKeyEnv");
  assert.deepEqual(runtimeEnvSpec.relay.serviceRewriteMap, { "shield-audit": "shield-solidity-audit" });

  // 3b. Package manifest pins @antseed/provider-core in dependencies (for legacy-peer-deps safety) and marks @antseed/node optional peer
  const pkgJson = JSON.parse(fs.readFileSync(path.join(pkgRoot, "package.json"), "utf8"));
  assert.ok(pkgJson.dependencies?.["@antseed/provider-core"], "@antseed/provider-core must be in dependencies");
  assert.equal(pkgJson.peerDependenciesMeta?.["@antseed/node"]?.optional, true, "@antseed/node peer must be optional");

  // 4. Security: configSchema must NOT list OPENAI_API_KEY so buildPluginConfig never scrapes unrelated global shell keys
  const schemaKeys = new Set(defaultPlugin.configSchema.map((f) => f.key));
  assert.equal(schemaKeys.has("OPENAI_API_KEY"), false, "configSchema must not scrape global OPENAI_API_KEY");
  assert.equal(schemaKeys.has("OPENAI_BASE_URL"), false, "configSchema must not scrape global OPENAI_BASE_URL");
  assert.equal(schemaKeys.has("AI_SHIELD_API_KEY"), true);

  // 5. RapidAPI secret header mode does not prepend Bearer
  const rapidSpec = buildAiShieldProviderConfig({
    AI_SHIELD_API_KEY: "rapid_secret_xyz",
    AI_SHIELD_AUTH_HEADER: "x-rapidapi-proxy-secret",
    ANTSEED_ALLOWED_SERVICES: "shield-solidity-audit,council-code-review",
    ANTSEED_MAX_CONCURRENCY: "8",
  });
  assert.equal(rapidSpec.relay.authHeaderName, "x-rapidapi-proxy-secret");
  assert.equal(rapidSpec.relay.authHeaderValue, "rapid_secret_xyz");
  assert.deepEqual(rapidSpec.services, ["shield-solidity-audit", "council-code-review"]);
  assert.equal(rapidSpec.relay.maxConcurrency, 8);

  // 6. Plugin instantiates BaseProvider via injected @antseed/provider-core mock with unprefixed StaticTokenProvider
  let capturedConfig = null;
  class MockStaticTokenProvider {
    constructor(token) {
      this.token = token;
    }
  }
  class MockBaseProvider {
    constructor(cfg) {
      capturedConfig = cfg;
      this.name = cfg.name;
      this.services = cfg.services;
      this.serviceApiProtocols = cfg.serviceApiProtocols;
    }
  }

  const plugin = createAiShieldPlugin(async () => ({
    BaseProvider: MockBaseProvider,
    StaticTokenProvider: MockStaticTokenProvider,
  }));

  const provider = await plugin.createProvider({
    OPENAI_API_KEY: "secret_admin_token",
  });
  assert.equal(provider.name, "ai-shield");
  assert.equal(capturedConfig.relay.tokenProvider.token, "secret_admin_token");
  assert.deepEqual(provider.services, [
    "shield-pii-chat",
    "shield-solidity-audit",
    "shield-deposit-verify",
    "shield-treasury-guard",
    "council-code-review",
  ]);

  console.log("✔ All @simultech369/antseed-provider-ai-shield dist/index.js plugin tests passed cleanly!");
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
