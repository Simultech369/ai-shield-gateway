import assert from "node:assert/strict";
import { validateDiscoveryExtension, validateDiscoveryExtensionSpec } from "@x402/extensions/bazaar";
import { createApp, encryptSessionMap, decryptSessionMap, resolveSessionKey } from "../src/server.mjs";
import {
  BASE_SEPOLIA_USDC_CONTRACT,
  BASE_USDC_CONTRACT,
  CDP_FACILITATOR_URL,
  DEFAULT_FACILITATOR_URL,
  DEFAULT_PAYEE,
  PROTECTED_ROUTES,
  resolveFacilitatorSelection,
  usdcContractForNetwork,
} from "../src/middleware/paywall.mjs";

process.env.NODE_ENV = "test";
process.env.RAPIDAPI_PROXY_SECRET = "test_rapidapi_secret_123";
process.env.BASE_PAYEE_ADDRESS = DEFAULT_PAYEE;
process.env.SESSION_SECRET = "test_session_secret_at_least_32_bytes_long!";

const EXPECTED_PAYEE = "0x487f865212902e176ba60ec0573b87859e59b271";
assert.equal(DEFAULT_PAYEE, EXPECTED_PAYEE);

const facilitatorCalls = { supported: 0, verify: 0, settle: 0 };

function createMockFacilitator() {
  return {
    async getSupported() {
      facilitatorCalls.supported++;
      return {
        kinds: [
          {
            x402Version: 2,
            scheme: "exact",
            network: "eip155:8453",
          },
        ],
        extensions: ["bazaar"],
        signers: {},
      };
    },
    async verify(paymentPayload, paymentRequirements) {
      facilitatorCalls.verify++;
      const sig = paymentPayload?.payload?.signature;
      if (sig === "0xvalid_mock_signature") {
        assert.equal(paymentRequirements.payTo, EXPECTED_PAYEE);
        assert.equal(paymentRequirements.network, "eip155:8453");
        return { isValid: true, payer: "0x1111111111111111111111111111111111111111" };
      }
      return { isValid: false, invalidReason: "invalid_signature" };
    },
    async settle(paymentPayload, paymentRequirements) {
      facilitatorCalls.settle++;
      return {
        success: true,
        transaction: "0xmock_base_settlement_tx_0001",
        network: paymentRequirements.network,
        payer: "0x1111111111111111111111111111111111111111",
      };
    },
  };
}

let server;
let baseUrl;

async function request(method, path, body = null, headers = {}) {
  const url = `${baseUrl}${path}`;
  const res = await fetch(url, {
    method,
    headers: {
      "Content-Type": "application/json",
      ...headers,
    },
    body: body ? JSON.stringify(body) : null,
  });

  const status = res.status;
  const resHeaders = Object.fromEntries(res.headers.entries());
  let data = null;
  try {
    data = await res.json();
  } catch {}

  return { status, headers: resHeaders, data };
}

async function runTests() {
  console.log("=== Running AI Shield Gateway API Tests ===");

  const app = createApp({
    facilitatorClient: createMockFacilitator(),
    syncFacilitatorOnStart: true,
    builderCode: "bc_test_ai_shield",
  });

  server = app.listen(0);
  const port = server.address().port;
  baseUrl = `http://localhost:${port}`;

  try {
    // 1. Health Probe, Root Metadata & Facilitator Selection
    {
      const cdpSel = resolveFacilitatorSelection({
        cdpApiKeyId: "organizations/org/apiKeys/key-123",
        cdpApiKeySecret: "secret-key-material-value",
      });
      assert.equal(cdpSel.mode, "coinbase-cdp");
      assert.equal(cdpSel.url, CDP_FACILITATOR_URL);
      assert.equal(typeof cdpSel.config.createAuthHeaders, "function");

      const httpSel = resolveFacilitatorSelection({
        cdpApiKeyId: "",
        cdpApiKeySecret: "",
      });
      assert.equal(httpSel.mode, "http");
      assert.equal(httpSel.url, DEFAULT_FACILITATOR_URL);

      assert.equal(usdcContractForNetwork("eip155:8453"), BASE_USDC_CONTRACT);
      assert.equal(usdcContractForNetwork("eip155:84532"), BASE_SEPOLIA_USDC_CONTRACT);

      const res = await request("GET", "/health");
      assert.equal(res.status, 200);
      assert.equal(res.data.status, "ok");
      assert.equal(res.data.service, "ai-shield-gateway");

      const root = await request("GET", "/");
      assert.equal(root.status, 200);
      assert.equal(root.data.monetization.x402_base.payee, EXPECTED_PAYEE);
      assert.equal(root.data.monetization.x402_base.network, "eip155:8453");
      assert.equal(root.data.monetization.x402_base.bazaar_discovery, true);
      assert.equal(root.data.monetization.x402_base.builder_code, "bc_test_ai_shield");
      const specRes = await request("GET", "/openapi.json");
      assert.equal(specRes.status, 200);
      assert.equal(specRes.data.openapi, "3.0.3");
      assert.ok(specRes.data.paths["/v1/verify-treasury-flow"]);
      console.log("✔ GET /health, GET /, and GET /openapi.json return 200 OK with wallet #15 metadata");
    }

    // 2. Unauthenticated request triggers official @x402/express v2 HTTP 402 Payment Required
    let paymentRequiredPayload;
    {
      const res = await request(
        "POST",
        "/v1/mask",
        {
          text: "My email is alice@example.com",
        },
        { "x-forwarded-proto": "https" }
      );
      assert.equal(res.status, 402);
      assert.equal(res.headers["x-accept-currency"], "USDC");
      assert.equal(res.headers["x-pay-to"], EXPECTED_PAYEE);
      assert.equal(res.headers["x-base-builder-code"], "bc_test_ai_shield");

      const encodedHeader = res.headers["payment-required"];
      assert(encodedHeader, "Expected standard x402 v2 PAYMENT-REQUIRED header");
      paymentRequiredPayload = JSON.parse(Buffer.from(encodedHeader, "base64").toString("utf8"));
      assert.equal(paymentRequiredPayload.x402Version, 2);
      assert.ok(
        String(paymentRequiredPayload.resource?.url || "").startsWith("https://"),
        `Expected canonical https:// resource.url behind TLS proxy, got ${paymentRequiredPayload.resource?.url}`
      );
      assert.equal(paymentRequiredPayload.accepts[0].scheme, "exact");
      assert.equal(paymentRequiredPayload.accepts[0].network, "eip155:8453");
      assert.equal(paymentRequiredPayload.accepts[0].payTo, EXPECTED_PAYEE);
      assert.equal(paymentRequiredPayload.accepts[0].asset.toLowerCase(), BASE_USDC_CONTRACT.toLowerCase());
      assert.equal(paymentRequiredPayload.accepts[0].amount, "50000");
      console.log("✔ Unauthenticated request returns official @x402/express v2 402 PAYMENT-REQUIRED challenge");

      // 2a. Verify all 7 protected routes emit valid x402 Bazaar discovery metadata
      for (const { route } of PROTECTED_ROUTES) {
        const [, routePath] = route.split(" ");
        const probe = await request("POST", routePath, {});
        assert.equal(probe.status, 402, `Expected 402 for ${route}`);
        const header = probe.headers["payment-required"];
        assert(header, `Expected PAYMENT-REQUIRED header for ${route}`);
        const payload = JSON.parse(Buffer.from(header, "base64").toString("utf8"));
        const bazaarExt = payload.extensions?.bazaar;
        assert(bazaarExt, `Expected extensions.bazaar on ${route}`);
        assert.equal(bazaarExt.info?.input?.type, "http", `Expected http discovery input on ${route}`);
        assert.equal(bazaarExt.info?.input?.method, "POST", `Expected POST method on ${route}`);
        assert.equal(bazaarExt.info?.input?.bodyType, "json", `Expected json bodyType on ${route}`);
        assert.equal(typeof bazaarExt.info?.output?.example, "object", `Expected output example on ${route}`);
        const specRes = validateDiscoveryExtensionSpec(bazaarExt);
        assert.equal(specRes.valid, true, `Bazaar spec validation failed on ${route}: ${specRes.errors?.join("; ")}`);
        const schemaRes = validateDiscoveryExtension(bazaarExt);
        assert.equal(schemaRes.valid, true, `Bazaar schema validation failed on ${route}: ${schemaRes.errors?.join("; ")}`);
      }
      console.log(`✔ All ${PROTECTED_ROUTES.length} protected routes emit schema-valid @x402/extensions/bazaar discovery metadata`);
    }

    // 2b. Official @x402/express v2 PAYMENT-SIGNATURE verification & settlement round-trip
    {
      const acceptedReq = paymentRequiredPayload.accepts[0];
      const validPaymentPayload = {
        x402Version: 2,
        resource: paymentRequiredPayload.resource,
        accepted: acceptedReq,
        payload: {
          signature: "0xvalid_mock_signature",
          authorization: {
            from: "0x1111111111111111111111111111111111111111",
            to: EXPECTED_PAYEE,
            value: acceptedReq.amount,
            validAfter: "0",
            validBefore: String(Math.floor(Date.now() / 1000) + 60),
            nonce: "0x" + "11".repeat(32),
          },
        },
      };
      const encodedSig = Buffer.from(JSON.stringify(validPaymentPayload)).toString("base64");

      const res = await request(
        "POST",
        "/v1/mask",
        { text: "Contact ops@based.org" },
        { "payment-signature": encodedSig }
      );
      assert.equal(res.status, 200);
      assert.equal(res.data.success, true);
      assert(res.data.masked_text.includes("{{SURROGATE_EMAIL_1}}"));
      assert(res.headers["payment-response"], "Expected x402 PAYMENT-RESPONSE settlement header");
      const settlement = JSON.parse(Buffer.from(res.headers["payment-response"], "base64").toString("utf8"));
      assert.equal(settlement.success, true);
      assert.equal(settlement.transaction, "0xmock_base_settlement_tx_0001");
      assert.equal(facilitatorCalls.verify, 1);
      assert.equal(facilitatorCalls.settle, 1);
      console.log("✔ @x402/express v2 PAYMENT-SIGNATURE verifies, settles, and returns PAYMENT-RESPONSE");

      // Invalid signature fails closed with 402 and does not settle
      const badPayload = { ...validPaymentPayload, payload: { ...validPaymentPayload.payload, signature: "0xbad" } };
      const badRes = await request(
        "POST",
        "/v1/mask",
        { text: "Contact ops@based.org" },
        { "payment-signature": Buffer.from(JSON.stringify(badPayload)).toString("base64") }
      );
      assert.equal(badRes.status, 402);
      assert.equal(facilitatorCalls.settle, 1, "Failed verification must never call settle()");
      console.log("✔ Invalid @x402/express PAYMENT-SIGNATURE fails closed with 402");
    }

    // 3. RapidAPI authenticated request masks sensitive data and generates authenticated AES-256-GCM token
    let recoveryToken;
    {
      const payload = {
        text: "Send $100 to 0x1111111111111111111111111111111111111111 and notify bob@acme.org with key sk-abcdef1234567890123456.",
      };
      const authHeaders = {
        "x-rapidapi-proxy-secret": "test_rapidapi_secret_123",
        "x-rapidapi-user": "test_user_42",
      };
      const res = await request("POST", "/v1/mask", payload, authHeaders);
      const res2 = await request("POST", "/v1/mask", payload, authHeaders);

      assert.equal(res.status, 200);
      assert.equal(res.data.success, true);
      assert(res.data.masked_text.includes("{{SURROGATE_ETH_ADDRESS_1}}"));
      assert(res.data.masked_text.includes("{{SURROGATE_EMAIL_1}}"));
      assert(res.data.masked_text.includes("{{SURROGATE_SECRET_KEY_1}}"));
      assert.equal(res.data.entities_masked, 3);
      assert(res.data.recovery_token.startsWith("v2."), "Recovery token must use v2 AES-256-GCM format");
      assert.notEqual(res.data.recovery_token, res2.data.recovery_token, "Random 12-byte IV must produce distinct ciphertexts");
      assert(res.data.receipt?.evidence_sha256);

      recoveryToken = res.data.recovery_token;
      console.log("✔ POST /v1/mask masks PII and emits distinct AES-256-GCM v2 recovery tokens");
    }

    // 4. Unmask restores original entities seamlessly and rejects tampered GCM tokens
    {
      const llmCompletion = `Processed transfer for {{SURROGATE_ETH_ADDRESS_1}}. Receipt sent to {{SURROGATE_EMAIL_1}}.`;
      const res = await request(
        "POST",
        "/v1/unmask",
        {
          text: llmCompletion,
          recovery_token: recoveryToken,
        },
        {
          "x-rapidapi-proxy-secret": "test_rapidapi_secret_123",
        }
      );

      assert.equal(res.status, 200);
      assert.equal(res.data.success, true);
      assert(res.data.unmasked_text.includes("0x1111111111111111111111111111111111111111"));
      assert(res.data.unmasked_text.includes("bob@acme.org"));
      assert.equal(res.data.entities_restored, 2);

      // Tamper ciphertext byte
      const parts = recoveryToken.split(".");
      const flippedChar = parts[3][0] === "0" ? "1" : "0";
      const tamperedCt = `${parts[0]}.${parts[1]}.${parts[2]}.${flippedChar}${parts[3].slice(1)}`;
      const tamperedRes = await request(
        "POST",
        "/v1/unmask",
        { text: llmCompletion, recovery_token: tamperedCt },
        { "x-rapidapi-proxy-secret": "test_rapidapi_secret_123" }
      );
      assert.equal(tamperedRes.status, 400);

      // Tamper auth tag byte
      const flippedTag = parts[2][0] === "0" ? "1" : "0";
      const tamperedTag = `${parts[0]}.${parts[1]}.${flippedTag}${parts[2].slice(1)}.${parts[3]}`;
      assert.equal(decryptSessionMap(tamperedTag), null);

      // Fail-closed in production without SESSION_SECRET or with placeholder secret
      assert.throws(
        () => resolveSessionKey({ nodeEnv: "production", secret: "" }),
        /SESSION_SECRET must be set/
      );
      assert.throws(
        () => resolveSessionKey({ nodeEnv: "production", secret: "replace_with_32_byte_random_hex_secret" }),
        /placeholder/i
      );
      // Direct crypto helper round-trip
      const directMap = new Map([["{{SURROGATE_EMAIL_1}}", "alice@example.com"]]);
      const tok = encryptSessionMap(directMap, { secret: "explicit_32_byte_unit_test_secret" });
      assert.equal(decryptSessionMap(tok, { secret: "explicit_32_byte_unit_test_secret" }).get("{{SURROGATE_EMAIL_1}}"), "alice@example.com");
      assert.equal(decryptSessionMap(tok, { secret: "wrong_32_byte_unit_test_secret_xx" }), null);

      console.log("✔ POST /v1/unmask restores PII and AES-256-GCM rejects tampered tokens & missing/placeholder prod secret");
    }

    // 5. Legacy x-payment-tx rail is disabled by default; only works when explicitly enabled
    {
      const blockedByDefault = await request(
        "POST",
        "/v1/mask",
        { text: "192.168.1.50" },
        { "x-payment-tx": "0xtest_valid_disabled_default" }
      );
      assert.equal(blockedByDefault.status, 402, "Legacy X-Payment-Tx rail must be disabled by default");

      const legacyApp = createApp({
        facilitatorClient: createMockFacilitator(),
        syncFacilitatorOnStart: true,
        enableLegacyTxRail: true,
      });
      const legacyServer = legacyApp.listen(0);
      try {
        const legacyPort = legacyServer.address().port;
        const legacyRes = await fetch(`http://localhost:${legacyPort}/v1/mask`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "x-payment-tx": "0xtest_valid_sample_hash_9876",
          },
          body: JSON.stringify({ text: "Secret server at 192.168.1.50 with path C:\\Users\\Alice\\keys.txt" }),
        });
        assert.equal(legacyRes.status, 200);
        const legacyData = await legacyRes.json();
        assert.equal(legacyData.success, true);
        assert(legacyData.masked_text.includes("{{SURROGATE_IP_ADDRESS_1}}"));

        // Replaying the same tx hash must fail
        const replayRes = await fetch(`http://localhost:${legacyPort}/v1/mask`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "x-payment-tx": "0xtest_valid_sample_hash_9876",
          },
          body: JSON.stringify({ text: "replay attempt" }),
        });
        assert.equal(replayRes.status, 400);
      } finally {
        legacyServer.close();
      }
      console.log("✔ Legacy X-Payment-Tx rail is disabled by default and prevents replay when explicitly opted in");
    }

    // 6. Verify Citations Grounding Verifier
    {
      const contextPackets = {
        "report.txt": "The quarterly gross revenue was $4.2M representing a 15% increase year-over-year.",
      };
      const citations = [
        {
          file: "report.txt",
          quote: "The quarterly gross revenue was $4.2M representing a 15% increase year-over-year.",
          lines: [1, 1],
        },
      ];

      const res = await request(
        "POST",
        "/v1/verify-citations",
        {
          claim_id: "claim_test_101",
          citations,
          context_packets: contextPackets,
        },
        {
          "x-rapidapi-proxy-secret": "test_rapidapi_secret_123",
        }
      );

      assert.equal(res.status, 200);
      assert.equal(res.data.success, true);
      assert.equal(res.data.result.exact_matches, 1);
      assert.equal(res.data.result.provenance_badge, "[PASSAGE_GROUNDED]");
      console.log("✔ POST /v1/verify-citations returns verified grounding receipt");
    }

    // 7. POST /v1/chat/completions (OpenAI Drop-In Privacy Proxy)
    {
      const res = await request(
        "POST",
        "/v1/chat/completions",
        {
          model: "gpt-4o",
          messages: [
            { role: "system", content: "You are a helpful assistant." },
            { role: "user", content: "My email is alice@cybercorp.com and my server is 10.0.0.4. What should I configure?" },
          ],
          mock_completion: "Your server {{SURROGATE_IP_ADDRESS_1}} is configured. Notification sent to {{SURROGATE_EMAIL_1}}.",
        },
        {
          "x-rapidapi-proxy-secret": "test_rapidapi_secret_123",
        }
      );

      assert.equal(res.status, 200);
      assert.equal(res.data.object, "chat.completion");
      assert(res.data.choices && res.data.choices.length > 0);
      const content = res.data.choices[0].message.content;

      assert(content.includes("10.0.0.4"), `Expected 10.0.0.4 in content, got: ${content}`);
      assert(content.includes("alice@cybercorp.com"), `Expected alice@cybercorp.com in content, got: ${content}`);
      assert(!content.includes("{{SURROGATE_"), "Surrogate tokens must not leak in final unmasked response");

      assert.equal(res.data.pii_shield.entities_masked, 2);
      assert(res.data.pii_shield.receipt.evidence_sha256);
      assert.equal(res.headers["x-pii-shield-entities-masked"], "2");
      console.log("✔ POST /v1/chat/completions masks on egress and re-hydrates on ingress with sealed receipt");
    }

    // 8. POST /v1/proxy (Alias endpoint) + security regressions (provider_url SSRF, multimodal masking, ReDoS, admin key isolation)
    {
      const res = await request(
        "POST",
        "/v1/proxy",
        {
          prompt: "Verify transfer to 0x2222222222222222222222222222222222222222",
          mock_completion: "Transfer confirmed to {{SURROGATE_ETH_ADDRESS_1}}.",
        },
        {
          "x-rapidapi-proxy-secret": "test_rapidapi_secret_123",
        }
      );

      assert.equal(res.status, 200);
      assert(res.data.choices[0].message.content.includes("0x2222222222222222222222222222222222222222"));

      // Custom provider_url must be rejected (prevents SSRF)
      const ssrfProxy = await request(
        "POST",
        "/v1/chat/completions",
        {
          messages: [{ role: "user", content: "hi" }],
          provider_url: "http://127.0.0.1:9999/latest/meta-data/",
        },
        { "x-rapidapi-proxy-secret": "test_rapidapi_secret_123" }
      );
      assert.equal(ssrfProxy.status, 400);
      assert.match(ssrfProxy.data.error, /provider_url/i);

      // Multimodal OpenAI array content parts must be masked too
      const multiRes = await request(
        "POST",
        "/v1/mask",
        {
          messages: [
            { role: "user", content: [{ type: "text", text: "Reach me at carol@based.org" }] },
          ],
        },
        { "x-rapidapi-proxy-secret": "test_rapidapi_secret_123" }
      );
      assert.equal(multiRes.status, 200);
      assert.equal(multiRes.data.entities_masked, 1);
      assert(multiRes.data.masked_messages[0].content[0].text.includes("{{SURROGATE_EMAIL_1}}"));

      // Admin Bearer token must NEVER be forwarded as downstream LLM key
      const prevAdmin = process.env.ADMIN_API_KEY;
      const prevOpenAi = process.env.OPENAI_API_KEY;
      const prevEnv = process.env.NODE_ENV;
      process.env.ADMIN_API_KEY = "real_admin_secret_token_xyz";
      delete process.env.OPENAI_API_KEY;
      process.env.NODE_ENV = "development";
      try {
        const noLeakRes = await request(
          "POST",
          "/v1/chat/completions",
          { messages: [{ role: "user", content: "hello" }] },
          { authorization: "Bearer real_admin_secret_token_xyz" }
        );
        assert.equal(noLeakRes.status, 401, "Admin Bearer token must not satisfy downstream LLM API key");
      } finally {
        if (prevAdmin === undefined) delete process.env.ADMIN_API_KEY; else process.env.ADMIN_API_KEY = prevAdmin;
        if (prevOpenAi === undefined) delete process.env.OPENAI_API_KEY; else process.env.OPENAI_API_KEY = prevOpenAi;
        process.env.NODE_ENV = prevEnv;
      }

      // Linear-time ReDoS check on 200 KB adversarial inputs
      const t0 = performance.now();
      const redosRes = await request(
        "POST",
        "/v1/mask",
        { text: "a".repeat(200_000) + " " + "ey".repeat(25_000) },
        { "x-rapidapi-proxy-secret": "test_rapidapi_secret_123" }
      );
      const elapsedMs = performance.now() - t0;
      assert.equal(redosRes.status, 200);
      assert(elapsedMs < 1000, `Expected linear-time masking (<1000ms), got ${elapsedMs.toFixed(1)}ms`);

      console.log(`✔ POST /v1/proxy, provider_url SSRF block, admin key isolation, multimodal masking, and ReDoS guard (${elapsedMs.toFixed(1)}ms) passed`);
    }

    // 9. POST /v1/extract (SSRF protection test)
    {
      const res = await request(
        "POST",
        "/v1/extract",
        {
          url: "http://127.0.0.1:8080/internal-metrics",
        },
        {
          "x-rapidapi-proxy-secret": "test_rapidapi_secret_123",
        }
      );

      assert.equal(res.status, 403);
      assert.equal(res.data.success, false);
      assert(res.data.error.includes("SSRF Blocked"));
      console.log("✔ POST /v1/extract enforces strict SSRF blocking on private IP ranges");
    }

    // 10. POST /v1/scan-contract (Solidity Invariant Linter)
    {
      const vulnerableSolidity = `
        pragma solidity ^0.8.20;
        contract Vulnerable {
          function kill() public {
            require(tx.origin == msg.sender);
            selfdestruct(payable(msg.sender));
          }
        }
      `;

      const res = await request(
        "POST",
        "/v1/scan-contract",
        {
          code: vulnerableSolidity,
        },
        {
          "x-rapidapi-proxy-secret": "test_rapidapi_secret_123",
        }
      );

      assert.equal(res.status, 200);
      assert.equal(res.data.success, true);
      assert.equal(res.data.posture, "FAIL_HIGH_RISK");
      assert(res.data.issues.length >= 2);
      assert(res.data.receipt?.evidence_sha256);

      // Verify /v1/verify-citations never falls back to reading server files outside context_packets
      const fsProbe = await request(
        "POST",
        "/v1/verify-citations",
        {
          claim_id: "fs_probe",
          citations: [{ file_path: "package.json", quote: "ai-shield-api" }],
          context_packets: {},
        },
        { "x-rapidapi-proxy-secret": "test_rapidapi_secret_123" }
      );
      assert.equal(fsProbe.status, 200);
      assert.equal(fsProbe.data.result.citations[0].status, "MISSING_TARGET_DOCUMENT");
      assert.equal(fsProbe.data.result.citations[0].verified, false);
      console.log("✔ POST /v1/scan-contract and citation verifier filesystem isolation passed");

      // 11. POST /v1/verify-deposit (EVM Deposit-Processing Guard)
      const depTx = "0x" + "cd".repeat(32);
      const depRes = await request(
        "POST",
        "/v1/verify-deposit",
        {
          chain_id: "8453",
          asset: "USDC",
          expected_recipient: EXPECTED_PAYEE,
          min_confirmations: 12,
          current_block: 100025,
          receipt: {
            transactionHash: depTx,
            blockNumber: 100000,
            status: "0x1",
            logs: [
              {
                address: BASE_USDC_CONTRACT,
                logIndex: 0,
                removed: false,
                topics: [
                  "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
                  "0x0000000000000000000000001111111111111111111111111111111111111111",
                  "0x000000000000000000000000" + EXPECTED_PAYEE.slice(2).toLowerCase(),
                ],
                data: "0x" + (5_000_000n).toString(16).padStart(64, "0"),
              },
            ],
          },
        },
        { "x-rapidapi-proxy-secret": "test_rapidapi_secret_123" }
      );
      assert.equal(depRes.status, 200);
      assert.equal(depRes.data.verified, true);
      assert.equal(depRes.data.verdict, "DEPOSIT_VERIFIED");
      assert.equal(depRes.data.total_amount_formatted, "5");

      // 11b. Hosted tx_hash-only live RPC resolution (no manual receipt needed) + SSRF rpc_url rejection
      const rpcTx = "0x" + "ef".repeat(32);
      const mockRpcApp = createApp({
        facilitatorClient: createMockFacilitator(),
        syncFacilitatorOnStart: true,
        depositRpcFetchImpl: async (_url, init) => {
          const body = JSON.parse(init.body);
          if (body.method === "eth_blockNumber") {
            return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x186b9" }), { status: 200 }); // 100025
          }
          if (body.method === "eth_getTransactionReceipt") {
            if (body.params[0] === "0x" + "00".repeat(32)) {
              return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: null }), { status: 200 });
            }
            return new Response(
              JSON.stringify({
                jsonrpc: "2.0",
                id: 1,
                result: {
                  transactionHash: rpcTx,
                  blockNumber: "0x186a0", // 100000
                  status: "0x1",
                  logs: [
                    {
                      address: BASE_USDC_CONTRACT,
                      logIndex: "0x0",
                      removed: false,
                      topics: [
                        "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
                        "0x0000000000000000000000001111111111111111111111111111111111111111",
                        "0x000000000000000000000000" + EXPECTED_PAYEE.slice(2).toLowerCase(),
                      ],
                      data: "0x" + (5_000_000n).toString(16).padStart(64, "0"),
                    },
                  ],
                },
              }),
              { status: 200 }
            );
          }
          throw new Error("Unexpected RPC method");
        },
      });
      const rpcServer = mockRpcApp.listen(0);
      try {
        const rpcPort = rpcServer.address().port;
        const liveTxRes = await fetch(`http://localhost:${rpcPort}/v1/verify-deposit`, {
          method: "POST",
          headers: { "Content-Type": "application/json", "x-rapidapi-proxy-secret": "test_rapidapi_secret_123" },
          body: JSON.stringify({
            chain_id: "8453",
            asset: "USDC",
            expected_recipient: EXPECTED_PAYEE,
            tx_hash: rpcTx,
          }),
        });
        assert.equal(liveTxRes.status, 200);
        const liveTxData = await liveTxRes.json();
        assert.equal(liveTxData.verified, true);
        assert.equal(liveTxData.verdict, "DEPOSIT_VERIFIED");
        assert.equal(liveTxData.total_amount_formatted, "5");
        assert.equal(liveTxData.rpc_resolution.source, "live_rpc");
        assert.equal(liveTxData.rpc_resolution.current_block, 100025);

        const pendingRes = await fetch(`http://localhost:${rpcPort}/v1/verify-deposit`, {
          method: "POST",
          headers: { "Content-Type": "application/json", "x-rapidapi-proxy-secret": "test_rapidapi_secret_123" },
          body: JSON.stringify({
            chain_id: "8453",
            expected_recipient: EXPECTED_PAYEE,
            tx_hash: "0x" + "00".repeat(32),
          }),
        });
        assert.equal(pendingRes.status, 404);

        const ssrfRpcRes = await fetch(`http://localhost:${rpcPort}/v1/verify-deposit`, {
          method: "POST",
          headers: { "Content-Type": "application/json", "x-rapidapi-proxy-secret": "test_rapidapi_secret_123" },
          body: JSON.stringify({
            chain_id: "8453",
            expected_recipient: EXPECTED_PAYEE,
            tx_hash: rpcTx,
            rpc_url: "http://169.254.169.254/",
          }),
        });
        assert.equal(ssrfRpcRes.status, 400);

        // Passing current_block alongside tx_hash must be rejected (prevents confirmation-depth spoofing)
        const spoofBlockRes = await fetch(`http://localhost:${rpcPort}/v1/verify-deposit`, {
          method: "POST",
          headers: { "Content-Type": "application/json", "x-rapidapi-proxy-secret": "test_rapidapi_secret_123" },
          body: JSON.stringify({
            chain_id: "8453",
            expected_recipient: EXPECTED_PAYEE,
            tx_hash: rpcTx,
            current_block: 999999999,
          }),
        });
        assert.equal(spoofBlockRes.status, 400);

        // Passing BOTH receipt and tx_hash must be rejected (eliminates mode ambiguity)
        const bothRes = await fetch(`http://localhost:${rpcPort}/v1/verify-deposit`, {
          method: "POST",
          headers: { "Content-Type": "application/json", "x-rapidapi-proxy-secret": "test_rapidapi_secret_123" },
          body: JSON.stringify({
            chain_id: "8453",
            expected_recipient: EXPECTED_PAYEE,
            tx_hash: rpcTx,
            receipt: {},
          }),
        });
        assert.equal(bothRes.status, 400);
      } finally {
        rpcServer.close();
      }
      console.log("✔ POST /v1/verify-deposit verifies manual receipts & hosted tx_hash-only Base RPC deposits end-to-end");

      // 12. POST /v1/verify-treasury-flow (Layer 2 Rehearsal & Drain-Ratio Circuit Breaker)
      const flowRes = await request(
        "POST",
        "/v1/verify-treasury-flow",
        {
          chain_id: "8453",
          asset: "USDC",
          starting_balance_atomic: "100000000",
          verified_onchain_inflow_atomic: "10000000",
          events: [
            { id: "c1", timestamp: "2026-12-25T01:00:00Z", type: "credit", amount_atomic: "90000000" },
            { id: "w1", timestamp: "2026-12-25T02:00:00Z", type: "sweep", from: "0xa", to: "0xb", amount_atomic: "99000000", account_balance_before_atomic: "100000000" },
          ],
        },
        { "X-RapidAPI-Proxy-Secret": "test_rapidapi_secret_123" }
      );
      assert.equal(flowRes.status, 200);
      assert.equal(flowRes.data.verdict, "HALT_CRITICAL_BREACH");
      assert.equal(flowRes.data.hitl_required, true);
      assert.equal(flowRes.data.conservation.conserved, false);
      console.log("✔ POST /v1/verify-treasury-flow halts unbacked credits and 99%-drain sweeps end-to-end");

      // 13. POST /v1/verify-receipt (Free unauthenticated public SHA-256 verifier — zero paywall)
      const verifyFlowOk = await request("POST", "/v1/verify-receipt", flowRes.data);
      assert.equal(verifyFlowOk.status, 200, "POST /v1/verify-receipt must bypass paywall ($0 public verifier)");
      assert.equal(verifyFlowOk.data.valid, true);
      assert.equal(verifyFlowOk.data.schema_version, "dizzy.treasury_flow_guard_receipt.v1");

      const tamperedFlow = structuredClone(flowRes.data);
      tamperedFlow.breaches[0].severity = "LOW";
      const verifyFlowBad = await request("POST", "/v1/verify-receipt", tamperedFlow);
      assert.equal(verifyFlowBad.status, 200);
      assert.equal(verifyFlowBad.data.valid, false);
      assert.match(verifyFlowBad.data.reason, /TAMPER DETECTED/);

      const emptyVerify = await request("POST", "/v1/verify-receipt", {});
      assert.equal(emptyVerify.status, 400);

      // Remote MCP 2-level wrapped envelope `{ receipt: flowRes.data }` verifies cleanly too
      const nestedVerify = await request("POST", "/v1/verify-receipt", { receipt: flowRes.data });
      assert.equal(nestedVerify.status, 200);
      assert.equal(nestedVerify.data.valid, true);

      // Tighter 256kb DoS limit on public unauthenticated /v1/verify-receipt rejects >256kb with HTTP 413
      const oversizedVerify = await request("POST", "/v1/verify-receipt", {
        schema_version: "dizzy.solidity_scan_receipt.v1",
        evidence_sha256: "a".repeat(64),
        padding: "x".repeat(300_000),
      });
      assert.equal(oversizedVerify.status, 413, "Public /v1/verify-receipt must reject >256kb payloads with 413");
      console.log("✔ POST /v1/verify-receipt verifies valid/nested receipts ($0 public), flags tampering, and enforces 256kb DoS cap");

      // 14. GET /verify, GET /verify.js, and GET /verify/sample (interactive CSP-hardened verifier UI)
      const htmlRes = await fetch(`${baseUrl}/verify`);
      assert.equal(htmlRes.status, 200);
      assert.match(htmlRes.headers.get("content-type") || "", /text\/html/);
      const csp = htmlRes.headers.get("content-security-policy") || "";
      assert.ok(csp.includes("script-src 'self'"), "CSP must lock scripts to 'self' with zero inline script execution");
      assert.equal(htmlRes.headers.get("x-content-type-options"), "nosniff");
      assert.equal(htmlRes.headers.get("x-frame-options"), "DENY");
      const htmlText = await htmlRes.text();
      assert.ok(htmlText.includes('<script src="/verify.js" defer></script>'));

      const jsRes = await fetch(`${baseUrl}/verify.js`);
      assert.equal(jsRes.status, 200);
      assert.match(jsRes.headers.get("content-type") || "", /javascript/);
      const jsText = await jsRes.text();
      assert.equal(jsText.includes("innerHTML"), false, "verify.js must use textContent only (zero innerHTML)");

      for (const kind of ["solidity", "treasury"]) {
        const sampleRes = await request("GET", `/verify/sample?kind=${kind}`);
        assert.equal(sampleRes.status, 200);
        const checkSample = await request("POST", "/v1/verify-receipt", sampleRes.data);
        assert.equal(checkSample.status, 200);
        assert.equal(checkSample.data.valid, true, `Live /verify/sample?kind=${kind} must verify valid`);
      }
      // P1-4 regression: Express qs object query parameter `?kind[toString]=x` must never 500
      const weirdKindRes = await request("GET", "/verify/sample?kind[toString]=x");
      assert.equal(weirdKindRes.status, 200);
      console.log("✔ GET /verify, /verify.js (CSP-hardened, zero innerHTML), and /verify/sample verified end-to-end");
    }

    console.log("\nALL API, AES-256-GCM & @x402/express v2 TEST SUITES PASSED CLEANLY!");
  } finally {
    server.close();
  }
}

runTests().catch((err) => {
  console.error("Test execution failed:", err);
  if (server) server.close();
  process.exit(1);
});
