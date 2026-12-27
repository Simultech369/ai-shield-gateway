import assert from "node:assert/strict";
import { createApp } from "../src/server.mjs";
import { BASE_USDC_CONTRACT, DEFAULT_PAYEE } from "../src/middleware/paywall.mjs";
import { runCouncilCodeReview } from "../src/engine/antseed_skills.mjs";

process.env.NODE_ENV = "test";
process.env.RAPIDAPI_PROXY_SECRET = "test_rapidapi_secret_123";
process.env.ADMIN_API_KEY = "test_admin_bearer_secret_456";
process.env.SESSION_SECRET = "test_session_secret_at_least_32_bytes_long!";

let server;
let baseUrl;

async function req(method, path, body = null, headers = {}) {
  const res = await fetch(`${baseUrl}${path}`, {
    method,
    headers: { "Content-Type": "application/json", ...headers },
    body: body ? JSON.stringify(body) : null,
  });
  const data = await res.json();
  return { status: res.status, headers: Object.fromEntries(res.headers.entries()), data };
}

async function runTests() {
  console.log("=== Testing Antseed Skill Services & /v1/models ===");
  const app = createApp({ syncFacilitatorOnStart: false });
  server = app.listen(0);
  baseUrl = `http://127.0.0.1:${server.address().port}`;
  const adminAuth = { Authorization: "Bearer test_admin_bearer_secret_456" };

  try {
    // 1. GET /v1/models is unauthenticated and lists all 4 differentiated services
    const modelsRes = await req("GET", "/v1/models");
    assert.equal(modelsRes.status, 200);
    assert.equal(modelsRes.data.object, "list");
    const ids = modelsRes.data.data.map((m) => m.id);
    assert.deepEqual(ids, [
      "shield-pii-chat",
      "shield-solidity-audit",
      "shield-deposit-verify",
      "council-code-review",
      "shield-treasury-guard",
    ]);
    console.log("✔ GET /v1/models advertises all 5 Antseed skill service IDs without paywall friction");

    // 2. shield-pii-chat routes through zero-leak PII proxy
    const piiRes = await req(
      "POST",
      "/v1/chat/completions",
      {
        model: "shield-pii-chat",
        messages: [{ role: "user", content: "Refund alice@acme.org right away." }],
        mock_completion: "Refund queued for {{SURROGATE_EMAIL_1}}.",
      },
      adminAuth
    );
    assert.equal(piiRes.status, 200);
    assert.equal(piiRes.data.choices[0].message.content, "Refund queued for alice@acme.org.");
    assert.equal(piiRes.data.pii_shield.entities_masked, 1);
    assert.ok(piiRes.data.pii_shield.receipt.evidence_sha256);
    console.log("✔ shield-pii-chat masks egress, re-hydrates ingress, and emits SHA-256 receipt");

    // 3. shield-solidity-audit runs deterministically with zero upstream LLM key
    const solRes = await req(
      "POST",
      "/v1/chat/completions",
      {
        model: "shield-solidity-audit",
        messages: [
          {
            role: "user",
            content:
              "Audit this:\n```solidity\npragma solidity ^0.8.20;\ncontract Vault { function withdraw() public { require(tx.origin == msg.sender); } }\n```",
          },
        ],
      },
      adminAuth
    );
    assert.equal(solRes.status, 200);
    assert.equal(solRes.data.model, "shield-solidity-audit");
    assert.equal(solRes.headers["x-ai-shield-skill"], "shield-solidity-audit");
    assert.ok(solRes.headers["x-ai-shield-receipt-hash"]);
    assert.ok(solRes.data.choices[0].message.content.includes("[HIGH] TX_ORIGIN_USAGE —"));
    assert.ok(!solRes.data.choices[0].message.content.includes("undefined"));
    assert.ok(solRes.data.skill_receipt.evidence_sha256);

    // Empty fenced block returns HTTP 400 (never 500 which triggers Antseed failover)
    const emptySolRes = await req(
      "POST",
      "/v1/chat/completions",
      {
        model: "shield-solidity-audit",
        messages: [{ role: "user", content: "```solidity\n\n```" }],
      },
      adminAuth
    );
    assert.equal(emptySolRes.status, 400);
    console.log("✔ shield-solidity-audit returns OpenAI-compatible completion + TX_ORIGIN_USAGE + SHA-256 receipt (400 on empty)");

    // 4. shield-deposit-verify verifies Base Mainnet USDC deposit deterministically
    const depositPayload = {
      chain_id: "8453",
      asset: "USDC",
      expected_recipient: DEFAULT_PAYEE,
      min_confirmations: 12,
      current_block: 25000025,
      receipt: {
        transactionHash: "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        blockNumber: "0x17d7840",
        status: "0x1",
        logs: [
          {
            address: BASE_USDC_CONTRACT,
            logIndex: "0x0",
            removed: false,
            topics: [
              "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
              "0x0000000000000000000000001111111111111111111111111111111111111111",
              `0x000000000000000000000000${DEFAULT_PAYEE.slice(2).toLowerCase()}`,
            ],
            data: "0x00000000000000000000000000000000000000000000000000000000004c4b40",
          },
        ],
      },
    };
    const depRes = await req(
      "POST",
      "/v1/chat/completions",
      {
        model: "shield-deposit-verify",
        messages: [{ role: "user", content: "```json\n" + JSON.stringify(depositPayload) + "\n```" }],
      },
      adminAuth
    );
    assert.equal(depRes.status, 200);
    assert.equal(depRes.headers["x-ai-shield-skill"], "shield-deposit-verify");
    assert.ok(depRes.data.choices[0].message.content.includes("DEPOSIT_VERIFIED"));
    assert.equal(depRes.data.skill_receipt.verdict, "DEPOSIT_VERIFIED");

    // Malformed deposit JSON fails closed with 400
    const badDepRes = await req(
      "POST",
      "/v1/chat/completions",
      {
        model: "shield-deposit-verify",
        messages: [{ role: "user", content: "not valid json" }],
      },
      adminAuth
    );
    assert.equal(badDepRes.status, 400);

    // Antseed ModelHealthChecker 1-token 'ping' probe passes with verified=false readiness pong
    const pingRes = await req(
      "POST",
      "/v1/chat/completions",
      {
        model: "shield-deposit-verify",
        max_tokens: 1,
        messages: [{ role: "user", content: "ping" }],
      },
      adminAuth
    );
    assert.equal(pingRes.status, 200);
    assert.equal(pingRes.data.choices[0].message.content, "pong");
    assert.equal(pingRes.data.skill_receipt.verified, false);
    assert.equal(pingRes.data.skill_receipt.verdict, "HEALTH_CHECK_READY");
    console.log("✔ shield-deposit-verify validates Base USDC deposits, answers Antseed ping health probes, and fails closed on invalid JSON");

    // 5. council-code-review catches critical CWE + anti-wrapper issues and passes clean code
    const revBadRes = await req(
      "POST",
      "/v1/chat/completions",
      {
        model: "council-code-review",
        messages: [
          {
            role: "user",
            content:
              "```python\nimport pickle, os\ndef handle(data, cmd):\n    obj = pickle.loads(data)\n    os.system(cmd)\n    try:\n        return obj\n    except Exception: pass\n```",
          },
        ],
      },
      adminAuth
    );
    assert.equal(revBadRes.status, 200);
    assert.equal(revBadRes.data.skill_receipt.schema_version, "dizzy.council_review_receipt.v1");
    assert.equal(revBadRes.data.skill_receipt.verdict, "REJECT_CRITICAL");
    assert.ok(revBadRes.data.choices[0].message.content.includes("CWE-502"));
    assert.ok(revBadRes.data.choices[0].message.content.includes("CWE-78"));
    assert.ok(revBadRes.data.choices[0].message.content.includes("COUNCIL-AW-01"));

    const revClean = runCouncilCodeReview("export function add(a, b) { return a + b; }\n");
    assert.equal(revClean.verdict, "APPROVE_PROMOTION");
    assert.equal(revClean.score, 100);
    console.log("✔ council-code-review detects CWE-502/CWE-78/anti-wrapper issues and approves clean code");

    // 6. Adversarial single-line ReDoS guards on council-code-review
    const redosSql = "SELECT " + "${".repeat(50_000) + "\n";
    const redosCatch = "catch(".repeat(25_000) + "\n";
    const t0 = Date.now();
    runCouncilCodeReview(redosSql);
    runCouncilCodeReview(redosCatch);
    const elapsedMs = Date.now() - t0;
    assert.ok(elapsedMs < 250, `Expected linear-time ReDoS scan <250ms, took ${elapsedMs}ms`);
    console.log(`✔ council-code-review adversarial single-line ReDoS guard passed (${elapsedMs}ms)`);

    // 7. OpenAI SSE streaming (stream: true) on deterministic skills and shield-pii-chat
    const sseSol = await fetch(`${baseUrl}/v1/chat/completions`, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...adminAuth },
      body: JSON.stringify({
        model: "shield-solidity-audit",
        stream: true,
        messages: [
          {
            role: "user",
            content: "pragma solidity ^0.8.20; contract V { function w() public { require(tx.origin == msg.sender); } }",
          },
        ],
      }),
    });
    assert.equal(sseSol.status, 200);
    assert.ok((sseSol.headers.get("content-type") || "").includes("text/event-stream"));
    assert.equal(sseSol.headers.get("x-ai-shield-skill"), "shield-solidity-audit");
    const sseText = await sseSol.text();
    assert.ok(sseText.includes('"object":"chat.completion.chunk"'));
    assert.ok(sseText.includes("TX_ORIGIN_USAGE"));
    assert.ok(sseText.includes('"usage":{"prompt_tokens":'));
    assert.ok(sseText.includes("data: [DONE]\n\n"));

    const ssePii = await fetch(`${baseUrl}/v1/chat/completions`, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...adminAuth },
      body: JSON.stringify({
        model: "shield-pii-chat",
        stream: true,
        messages: [{ role: "user", content: "Ping bob@example.com" }],
        mock_completion: "Sent to {{SURROGATE_EMAIL_1}}.",
      }),
    });
    assert.equal(ssePii.status, 200);
    assert.ok((ssePii.headers.get("content-type") || "").includes("text/event-stream"));
    const ssePiiText = await ssePii.text();
    assert.ok(ssePiiText.includes("Sent to bob@example.com."));
    assert.ok(ssePiiText.includes("data: [DONE]\n\n"));
    console.log("✔ OpenAI SSE streaming (stream: true) emits spec-compliant chunks, usage, and [DONE]");

    // 8. shield-treasury-guard Layer 2 rehearsal/drain-ratio skill + ping probe
    const guardPing = await req(
      "POST",
      "/v1/chat/completions",
      { model: "shield-treasury-guard", max_tokens: 1, messages: [{ role: "user", content: "ping" }] },
      adminAuth
    );
    assert.equal(guardPing.status, 200);
    assert.equal(guardPing.data.choices[0].message.content, "pong");

    const guardRes = await req(
      "POST",
      "/v1/chat/completions",
      {
        model: "shield-treasury-guard",
        messages: [
          {
            role: "user",
            content: JSON.stringify({
              chain_id: "8453",
              asset: "USDC",
              starting_balance_atomic: "100000000",
              verified_onchain_inflow_atomic: "0",
              events: [
                { id: "p1", timestamp: "2026-12-23T08:00:00Z", type: "sweep", from: "0xa", to: "0xb", amount_atomic: "9900000", account_balance_before_atomic: "10000000" },
                { id: "d1", timestamp: "2026-12-25T08:00:00Z", type: "sweep", from: "0xa", to: "0xb", amount_atomic: "99000000", account_balance_before_atomic: "100000000" },
              ],
            }),
          },
        ],
      },
      adminAuth
    );
    assert.equal(guardRes.status, 200);
    assert.equal(guardRes.data.skill_receipt.verdict, "HALT_CRITICAL_BREACH");
    assert.ok(guardRes.data.choices[0].message.content.includes("REHEARSAL_PATTERN_DETECTED"));
    console.log("✔ shield-treasury-guard detects multi-day rehearsal + 99% drain and answers ping probes");

    console.log("ALL ANTSEED SKILL SERVICE TESTS PASSED CLEANLY!");
  } finally {
    server.close();
  }
}

runTests().catch((err) => {
  console.error("Test failed:", err);
  process.exit(1);
});
