import assert from "node:assert/strict";
import {
  DEFAULT_AI_SHIELD_BASE_URL,
  DEFAULT_AI_SHIELD_SERVICES,
  buildAiShieldProviderConfig,
  createAiShieldPlugin,
} from "../src/index.mjs";

async function runTests() {
  console.log("=== Testing @simultech/antseed-provider-ai-shield Plugin ===");

  // 1. Fails closed when AI_SHIELD_API_KEY is missing or non-HTTPS remote URL is configured
  assert.throws(() => buildAiShieldProviderConfig({}), /AI_SHIELD_API_KEY is required/);
  assert.throws(
    () => buildAiShieldProviderConfig({ AI_SHIELD_API_KEY: "secret", AI_SHIELD_BASE_URL: "http://evil.example.com" }),
    /must use https:\/\//
  );

  // 2. Default config wires Bearer auth + all 4 differentiated services on openai-chat-completions
  const spec = buildAiShieldProviderConfig({
    AI_SHIELD_API_KEY: "secret_admin_token",
    AI_SHIELD_DOWNSTREAM_API_KEY: "sk-downstream-test",
  });
  assert.equal(spec.name, "ai-shield");
  assert.deepEqual(spec.services, [...DEFAULT_AI_SHIELD_SERVICES]);
  assert.equal(spec.relay.baseUrl, DEFAULT_AI_SHIELD_BASE_URL);
  assert.equal(spec.relay.authHeaderName, "authorization");
  assert.equal(spec.relay.authHeaderValue, "Bearer secret_admin_token");
  assert.equal(spec.relay.defaultHeaders["x-downstream-api-key"], "sk-downstream-test");
  for (const svc of DEFAULT_AI_SHIELD_SERVICES) {
    assert.deepEqual(spec.serviceApiProtocols[svc], ["openai-chat-completions"]);
  }

  // 3. RapidAPI secret header mode does not prepend Bearer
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

  // 4. Plugin instantiates BaseProvider via injected @antseed/provider-core mock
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

  assert.equal(plugin.name, "ai-shield");
  assert.equal(plugin.type, "provider");
  assert.ok(Array.isArray(plugin.configSchema) && plugin.configSchema.length >= 6);

  const provider = await plugin.createProvider({
    AI_SHIELD_API_KEY: "secret_admin_token",
  });
  assert.equal(provider.name, "ai-shield");
  // StaticTokenProvider receives raw unprefixed token so HttpRelay does not double-prefix "Bearer Bearer ..."
  assert.equal(capturedConfig.relay.tokenProvider.token, "secret_admin_token");
  assert.deepEqual(provider.services, [
    "shield-pii-chat",
    "shield-solidity-audit",
    "shield-deposit-verify",
    "council-code-review",
  ]);

  console.log("✔ All @simultech/antseed-provider-ai-shield plugin tests passed cleanly!");
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
