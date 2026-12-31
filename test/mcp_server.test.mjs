import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import { PassThrough } from "node:stream";
import { spawn } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  DEFAULT_EXPECTED_PAYEE,
  MAX_FRAME_BYTES,
  MCP_TOOLS,
  attachStdioTransport,
  createAiShieldMcpServer,
  validateRemoteBaseUrl,
} from "../src/mcp/server.mjs";
import { verifyDizzyReceipt } from "../src/engine/receipt_verifier.mjs";
import { runCouncilCodeReview } from "../src/engine/antseed_skills.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BIN_PATH = path.resolve(__dirname, "..", "bin", "ai-shield-mcp.mjs");
const BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";

async function runTests() {
  console.log("=== Testing Zero-Dependency AI Shield MCP Server ===");

  // 1. Handshake, protocol negotiation, ping, id: 0, notifications (zero output), and tools/list
  {
    const server = createAiShieldMcpServer();
    assert.equal(server.mode, "local");

    const init = await server.handleMessage({
      jsonrpc: "2.0",
      id: 0,
      method: "initialize",
      params: { protocolVersion: "2024-11-05", clientInfo: { name: "test", version: "1.0" } },
    });
    assert.equal(init.id, 0, "id: 0 must be preserved (never treated as falsy notification)");
    assert.equal(init.result.protocolVersion, "2024-11-05");
    assert.equal(init.result.serverInfo.name, "ai-shield-gateway");

    const notif = await server.handleMessage({
      jsonrpc: "2.0",
      method: "notifications/initialized",
    });
    assert.equal(notif, null, "Notifications must emit zero response");

    const pong = await server.handleMessage({ jsonrpc: "2.0", id: "", method: "ping" });
    assert.equal(pong.id, "");
    assert.deepEqual(pong.result, {});

    const listed = await server.handleMessage({ jsonrpc: "2.0", id: 2, method: "tools/list" });
    assert.equal(listed.result.tools.length, MCP_TOOLS.length);
    assert.equal(listed.result.tools.length, 9);
    assert.equal(listed.result.tools[0].annotations.readOnlyHint, true);
    assert.equal(listed.result.tools[0].annotations.openWorldHint, false);
    const extractTool = listed.result.tools.find((t) => t.name === "shield_extract_url");
    assert.ok(extractTool, "shield_extract_url must be advertised");
    assert.equal(extractTool.annotations.openWorldHint, true);

    const resources = await server.handleMessage({ jsonrpc: "2.0", id: 3, method: "resources/list" });
    assert.deepEqual(resources.result, { resources: [] });
    const prompts = await server.handleMessage({ jsonrpc: "2.0", id: 4, method: "prompts/list" });
    assert.deepEqual(prompts.result, { prompts: [] });
    const nullId = await server.handleMessage({ jsonrpc: "2.0", id: null, method: "ping" });
    assert.equal(nullId.error.code, -32600);
    console.log("✔ MCP handshake, id:0/empty-id/null-id guard, silent notifications, ping, and list methods passed");
  }

  // 2. All 7 local zero-egress deterministic tools work cleanly even when NODE_ENV=production without SESSION_SECRET
  {
    const prevNodeEnv = process.env.NODE_ENV;
    const prevSecret = process.env.SESSION_SECRET;
    process.env.NODE_ENV = "production";
    delete process.env.SESSION_SECRET;

    let server;
    try {
      server = createAiShieldMcpServer();
    } finally {
      if (prevNodeEnv === undefined) delete process.env.NODE_ENV;
      else process.env.NODE_ENV = prevNodeEnv;
      if (prevSecret === undefined) delete process.env.SESSION_SECRET;
      else process.env.SESSION_SECRET = prevSecret;
    }

    // 2a. Mask + Unmask round-trip (including modern key + labelled private key + same-session repeat)
    const fakeHex = "4c".repeat(32);
    const prompt = `DEPLOYER_PRIVATE_KEY=0x${fakeHex}\nRepeat 0x${fakeHex} and email alice@acme.org`;
    const maskRes = await server.handleMessage({
      jsonrpc: "2.0",
      id: 10,
      method: "tools/call",
      params: { name: "shield_mask_pii", arguments: { text: prompt } },
    });
    assert.equal(maskRes.result.isError, false);
    const maskData = JSON.parse(maskRes.result.content[0].text);
    assert.equal(maskData.success, true);
    assert.ok(!maskData.masked_text.includes(fakeHex));
    assert.ok(!maskData.masked_text.includes("alice@acme.org"));
    assert.ok(maskData.recovery_token.startsWith("v2."));

    const unmaskRes = await server.handleMessage({
      jsonrpc: "2.0",
      id: 11,
      method: "tools/call",
      params: {
        name: "shield_unmask_pii",
        arguments: { text: maskData.masked_text, recovery_token: maskData.recovery_token },
      },
    });
    assert.equal(unmaskRes.result.isError, false);
    const unmaskData = JSON.parse(unmaskRes.result.content[0].text);
    assert.equal(unmaskData.unmasked_text, prompt);

    // 2b. Solidity scanner
    const solRes = await server.handleMessage({
      jsonrpc: "2.0",
      id: 12,
      method: "tools/call",
      params: {
        name: "shield_scan_solidity",
        arguments: {
          code: "pragma solidity ^0.8.20;\ncontract Vault { function w() public { require(tx.origin == msg.sender); } }",
        },
      },
    });
    const solData = JSON.parse(solRes.result.content[0].text);
    assert.equal(solRes.result.isError, false);
    assert.ok(solData.issues.some((i) => i.rule_id === "TX_ORIGIN_USAGE"));

    // 2c. EVM Deposit verifier (canonical Base USDC)
    const depRes = await server.handleMessage({
      jsonrpc: "2.0",
      id: 13,
      method: "tools/call",
      params: {
        name: "shield_verify_deposit",
        arguments: {
          chain_id: "8453",
          asset: "USDC",
          expected_recipient: DEFAULT_EXPECTED_PAYEE,
          min_confirmations: 12,
          current_block: 25000025,
          receipt: {
            transactionHash: "0x" + "ab".repeat(32),
            blockNumber: "0x17d7840",
            status: "0x1",
            logs: [
              {
                address: BASE_USDC,
                logIndex: "0x0",
                removed: false,
                topics: [
                  "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
                  "0x0000000000000000000000001111111111111111111111111111111111111111",
                  `0x000000000000000000000000${DEFAULT_EXPECTED_PAYEE.slice(2).toLowerCase()}`,
                ],
                data: "0x00000000000000000000000000000000000000000000000000000000004c4b40",
              },
            ],
          },
        },
      },
    });
    const depData = JSON.parse(depRes.result.content[0].text);
    assert.equal(depRes.result.isError, false);
    assert.equal(depData.verdict, "DEPOSIT_VERIFIED");

    // 2d. Treasury flow guard
    const tfRes = await server.handleMessage({
      jsonrpc: "2.0",
      id: 14,
      method: "tools/call",
      params: {
        name: "shield_verify_treasury_flow",
        arguments: {
          chain_id: "8453",
          asset: "USDC",
          starting_balance_atomic: "100000000",
          verified_onchain_inflow_atomic: "0",
          events: [
            {
              id: "drain1",
              timestamp: "2026-12-25T10:00:00Z",
              type: "withdrawal",
              from: "0x2222222222222222222222222222222222222222",
              to: "0x3333333333333333333333333333333333333333",
              amount_atomic: "99500000",
              account_balance_before_atomic: "100000000",
            },
          ],
        },
      },
    });
    const tfData = JSON.parse(tfRes.result.content[0].text);
    assert.equal(tfRes.result.isError, false);
    assert.equal(tfData.verdict, "HALT_CRITICAL_BREACH");

    // 2e. Citation verifier (strictly allowFilesystem: false + malformed null citation safety)
    const citRes = await server.handleMessage({
      jsonrpc: "2.0",
      id: 15,
      method: "tools/call",
      params: {
        name: "shield_verify_citations",
        arguments: {
          claim_id: "mcp_cit_01",
          citations: [{ file_path: "package.json", quote: "ai-shield-api", lines: [1, 5] }, null],
          context_packets: {},
        },
      },
    });
    const citData = JSON.parse(citRes.result.content[0].text);
    assert.equal(citRes.result.isError, false);
    assert.equal(citData.result.missing_files, 1, "MCP citation verifier must never read host filesystem");
    assert.equal(citData.result.phantom_citations, 1, "Malformed null citation entry must fail closed without throwing");

    // O(N) large-document LINE_DRIFT performance & >100 citations cap
    const bigDocLines = Array.from({ length: 20_000 }, (_, i) => `Line ${i + 1}: routine ledger entry`);
    const bigQuote = bigDocLines.slice(15_000, 17_000).join("\n");
    const tCit0 = performance.now();
    const driftRes = await server.handleMessage({
      jsonrpc: "2.0",
      id: 151,
      method: "tools/call",
      params: {
        name: "shield_verify_citations",
        arguments: {
          claim_id: "mcp_drift_perf",
          citations: [{ file_path: "ledger.txt", quote: bigQuote, lines: [1, 10] }],
          context_packets: { "ledger.txt": bigDocLines.join("\n") },
        },
      },
    });
    const citElapsed = performance.now() - tCit0;
    const driftData = JSON.parse(driftRes.result.content[0].text);
    assert.equal(driftData.result.line_drifts, 1);
    assert.deepEqual(driftData.result.citations[0].actual_lines, [15001, 17000]);
    assert.ok(citElapsed < 250, `Expected O(N) LINE_DRIFT <250ms, took ${citElapsed.toFixed(1)}ms`);

    const tooManyCits = await server.handleMessage({
      jsonrpc: "2.0",
      id: 152,
      method: "tools/call",
      params: {
        name: "shield_verify_citations",
        arguments: {
          citations: Array.from({ length: 101 }, () => ({ file_path: "a", quote: "b" })),
          context_packets: {},
        },
      },
    });
    assert.equal(tooManyCits.result.isError, true);

    // 2f. CouncilEngine offline static review
    const revRes = await server.handleMessage({
      jsonrpc: "2.0",
      id: 16,
      method: "tools/call",
      params: {
        name: "shield_council_review",
        arguments: { code: "import pickle\ndata = pickle.loads(user_bytes)\n" },
      },
    });
    const revData = JSON.parse(revRes.result.content[0].text);
    assert.equal(revRes.result.isError, false);
    assert.ok(revData.findings.some((f) => f.id === "CWE-502"));

    // 2g. Hosted-only features fail closed cleanly in $0 offline mode with actionable remote guidance
    const offlineExtract = await server.handleMessage({
      jsonrpc: "2.0",
      id: 17,
      method: "tools/call",
      params: { name: "shield_extract_url", arguments: { url: "https://example.com" } },
    });
    assert.equal(offlineExtract.result.isError, true);
    assert.equal(JSON.parse(offlineExtract.result.content[0].text).hosted_gateway_required, true);

    const offlineTxHash = await server.handleMessage({
      jsonrpc: "2.0",
      id: 18,
      method: "tools/call",
      params: {
        name: "shield_verify_deposit",
        arguments: { expected_recipient: DEFAULT_EXPECTED_PAYEE, tx_hash: "0x" + "ab".repeat(32) },
      },
    });
    assert.equal(offlineTxHash.result.isError, true);
    assert.equal(JSON.parse(offlineTxHash.result.content[0].text).hosted_gateway_required, true);

    // 2h. Universal cryptographic receipt verifier (valid + tamper detection)
    const verifyOk = await server.handleMessage({
      jsonrpc: "2.0",
      id: 19,
      method: "tools/call",
      params: {
        name: "shield_verify_receipt",
        arguments: { receipt: maskData.receipt },
      },
    });
    assert.equal(verifyOk.result.isError, false);
    assert.equal(JSON.parse(verifyOk.result.content[0].text).valid, true);

    const verifyTampered = await server.handleMessage({
      jsonrpc: "2.0",
      id: 191,
      method: "tools/call",
      params: {
        name: "shield_verify_receipt",
        arguments: { receipt: { ...maskData.receipt, entities_masked_count: 999 } },
      },
    });
    assert.equal(verifyTampered.result.isError, false);
    assert.equal(JSON.parse(verifyTampered.result.content[0].text).valid, false);
    console.log("✔ All 8 local offline MCP tools + hosted-only fail-closed guards executed & passed");
  }

  // 3. Error boundaries: protocol errors vs MCP tool isError:true
  {
    const server = createAiShieldMcpServer();
    const unknownMethod = await server.handleMessage({ jsonrpc: "2.0", id: 20, method: "nope/method" });
    assert.equal(unknownMethod.error.code, -32601);

    const unknownTool = await server.handleMessage({
      jsonrpc: "2.0",
      id: 21,
      method: "tools/call",
      params: { name: "nonexistent_tool", arguments: {} },
    });
    assert.equal(unknownTool.error.code, -32602);

    const badArgsType = await server.handleMessage({
      jsonrpc: "2.0",
      id: 22,
      method: "tools/call",
      params: { name: "shield_mask_pii", arguments: "not-an-object" },
    });
    assert.equal(badArgsType.error.code, -32602);

    const domainErr = await server.handleMessage({
      jsonrpc: "2.0",
      id: 23,
      method: "tools/call",
      params: { name: "shield_unmask_pii", arguments: { text: "hi", recovery_token: "v2.bad.token.here" } },
    });
    assert.equal(domainErr.error, undefined);
    assert.equal(domainErr.result.isError, true);
    console.log("✔ Strict JSON-RPC error vs MCP isError:true boundaries verified");
  }

  // 4. Remote mode: URL validation, redirect:error, and x402 402 decoding via @simultech369/dizzy-control-plane
  {
    assert.throws(() => validateRemoteBaseUrl("http://evil.example.com"), /must use https/);
    assert.throws(() => validateRemoteBaseUrl("https://user:pass@evil.example.com"), /credentials/);
    assert.throws(() => createAiShieldMcpServer({ remoteApiKey: "bad\r\nHeader: 1" }), /CR\/LF/);
    assert.equal(validateRemoteBaseUrl("https://ai-shield-gateway-7zlt.onrender.com/"), "https://ai-shield-gateway-7zlt.onrender.com");

    let capturedRedirect = null;
    const challenge = {
      x402Version: 2,
      resource: { url: "https://ai-shield-gateway-7zlt.onrender.com/v1/mask" },
      accepts: [
        {
          scheme: "exact",
          network: "eip155:8453",
          asset: BASE_USDC,
          payTo: DEFAULT_EXPECTED_PAYEE,
          amount: "50000",
        },
      ],
      extensions: { bazaar: { info: { input: { type: "http" } } } },
    };

    const remoteServer = createAiShieldMcpServer({
      remoteBaseUrl: "https://ai-shield-gateway-7zlt.onrender.com",
      fetchImpl: async (_url, init) => {
        capturedRedirect = init?.redirect;
        return new Response(JSON.stringify({ error: "Payment Required" }), {
          status: 402,
          headers: {
            "PAYMENT-REQUIRED": Buffer.from(JSON.stringify(challenge), "utf8").toString("base64"),
          },
        });
      },
    });
    assert.equal(remoteServer.mode, "remote");

    const r402 = await remoteServer.handleMessage({
      jsonrpc: "2.0",
      id: 30,
      method: "tools/call",
      params: { name: "shield_mask_pii", arguments: { text: "alice@example.com" } },
    });
    assert.equal(capturedRedirect, "error", "Remote fetch must use redirect:'error' to block credential exfiltration");
    assert.equal(r402.result.isError, true);
    const body = JSON.parse(r402.result.content[0].text);
    assert.equal(body.http_status, 402);
    assert.equal(body.x402_policy_check.allowed_by_default_policy, true);
    assert.equal(body.x402_policy_check.estimated_usd, 0.05);
    assert.ok(body.x402_policy_check.receipt_sha256);

    // Remote mode tools/list sets openWorldHint: true, and oversized remote arguments fail locally before network egress
    const remoteList = await remoteServer.handleMessage({ jsonrpc: "2.0", id: 31, method: "tools/list" });
    assert.equal(remoteList.result.tools[0].annotations.openWorldHint, true);

    let fetchCalls = 0;
    const preflightServer = createAiShieldMcpServer({
      remoteBaseUrl: "https://ai-shield-gateway-7zlt.onrender.com",
      fetchImpl: async () => {
        fetchCalls++;
        return new Response("{}", { status: 200 });
      },
    });
    const oversizedRemote = await preflightServer.handleMessage({
      jsonrpc: "2.0",
      id: 32,
      method: "tools/call",
      params: { name: "shield_mask_pii", arguments: { text: "x".repeat(200_005) } },
    });
    assert.equal(oversizedRemote.result.isError, true);
    assert.equal(fetchCalls, 0, "Invalid/oversized remote tool call must fail locally with zero network egress");

    // shield_extract_url blocks localhost & cloud IMDS / private IP literals before egress, and forwards valid public URLs
    for (const badUrl of ["http://localhost:3000/secret", "http://169.254.169.254/latest/meta-data/", "http://[::ffff:127.0.0.1]/"]) {
      const ssrfLocalExtract = await preflightServer.handleMessage({
        jsonrpc: "2.0",
        id: 33,
        method: "tools/call",
        params: { name: "shield_extract_url", arguments: { url: badUrl } },
      });
      assert.equal(ssrfLocalExtract.result.isError, true, `${badUrl} must fail SSRF preflight`);
    }
    assert.equal(fetchCalls, 0, "Internal/private URLs must fail SSRF preflight before network egress");

    let lastRemoteUrl = null;
    const hostedOkServer = createAiShieldMcpServer({
      remoteBaseUrl: "https://ai-shield-gateway-7zlt.onrender.com",
      remoteApiKey: "test_key",
      fetchImpl: async (u) => {
        lastRemoteUrl = u;
        return new Response(JSON.stringify({ success: true, markdown: "# Clean" }), { status: 200 });
      },
    });
    const okExtract = await hostedOkServer.handleMessage({
      jsonrpc: "2.0",
      id: 34,
      method: "tools/call",
      params: { name: "shield_extract_url", arguments: { url: "https://example.com" } },
    });
    assert.equal(okExtract.result.isError, false);
    assert.equal(lastRemoteUrl, "https://ai-shield-gateway-7zlt.onrender.com/v1/extract");

    const okRemoteTx = await hostedOkServer.handleMessage({
      jsonrpc: "2.0",
      id: 35,
      method: "tools/call",
      params: {
        name: "shield_verify_deposit",
        arguments: { chain_id: "8453", expected_recipient: DEFAULT_EXPECTED_PAYEE, tx_hash: "0x" + "ab".repeat(32) },
      },
    });
    assert.equal(okRemoteTx.result.isError, false);
    assert.equal(lastRemoteUrl, "https://ai-shield-gateway-7zlt.onrender.com/v1/verify-deposit");

    // Remote-mode shield_verify_receipt forwarding full response envelope to /v1/verify-receipt verifies cleanly
    const remoteVerifyServer = createAiShieldMcpServer({
      remoteBaseUrl: "https://ai-shield-gateway-7zlt.onrender.com",
      fetchImpl: async (u, init) => {
        assert.equal(u, "https://ai-shield-gateway-7zlt.onrender.com/v1/verify-receipt");
        const parsedBody = JSON.parse(init.body);
        return new Response(JSON.stringify(verifyDizzyReceipt(parsedBody)), { status: 200 });
      },
    });
    const councilFullEnv = runCouncilCodeReview("import pickle\npickle.loads(x)\n");
    const remoteVerifyFull = await remoteVerifyServer.handleMessage({
      jsonrpc: "2.0",
      id: 36,
      method: "tools/call",
      params: { name: "shield_verify_receipt", arguments: { receipt: councilFullEnv } },
    });
    assert.equal(remoteVerifyFull.result.isError, false);
    assert.equal(JSON.parse(remoteVerifyFull.result.content[0].text).valid, true);
    console.log("✔ Remote mode HTTPS lock, redirect:'error', shield_extract_url, remote tx_hash, remote verify-receipt, & 402 decoding passed");
  }

  // 5. Dual-framing byte-accurate transport (UTF-8 multi-byte Content-Length + NDJSON + 1 MiB DoS cap)
  {
    const server = createAiShieldMcpServer();
    const input = new PassThrough();
    const output = new PassThrough();
    const chunks = [];
    output.on("data", (c) => chunks.push(Buffer.from(c)));

    const transport = attachStdioTransport(server, { input, output });

    // Multi-byte UTF-8 payload in Content-Length framing (byte length != UTF-16 string length!)
    const msgObj = {
      jsonrpc: "2.0",
      id: 40,
      method: "tools/call",
      params: { name: "shield_mask_pii", arguments: { text: "🔒 Contact bob@example.com — 日本語" } },
    };
    const msgJson = JSON.stringify(msgObj);
    const byteLen = Buffer.byteLength(msgJson, "utf8");
    assert.notEqual(byteLen, msgJson.length, "Test fixture must exercise multi-byte UTF-8 byte length");
    input.write(`Content-Length: ${byteLen}\r\n\r\n${msgJson}`);
    await transport.flush();

    const outStr = Buffer.concat(chunks).toString("utf8");
    assert.ok(outStr.startsWith("Content-Length: "), "Must reply in client's Content-Length framing");
    assert.ok(outStr.includes("{{SURROGATE_EMAIL_1}}"));

    // Multi-header LSP framing (Content-Type BEFORE Content-Length, split across chunks)
    chunks.length = 0;
    const pingJson = JSON.stringify({ jsonrpc: "2.0", id: 41, method: "ping" });
    const multiHeader = `Content-Type: application/vscode-jsonrpc; charset=utf-8\r\nContent-Length: ${Buffer.byteLength(pingJson, "utf8")}\r\n\r\n${pingJson}`;
    input.write(multiHeader.slice(0, 7)); // split right inside "Content"
    input.write(multiHeader.slice(7));
    await transport.flush();
    assert.ok(Buffer.concat(chunks).toString("utf8").includes('"id":41'));

    // Oversized Content-Length (> 1 MiB) containing a smuggled JSON-RPC line inside its body drains cleanly without executing id:999!
    chunks.length = 0;
    const smuggled = '\n{"jsonrpc":"2.0","id":999,"method":"ping"}\n';
    const bigLen = MAX_FRAME_BYTES + smuggled.length + 16;
    input.write(`Content-Length: ${bigLen}\r\n\r\n`);
    input.write(Buffer.from(smuggled, "utf8"));
    input.write(Buffer.alloc(bigLen - Buffer.byteLength(smuggled, "utf8"), 0x78));
    const afterPing = JSON.stringify({ jsonrpc: "2.0", id: 42, method: "ping" });
    input.write(`Content-Length: ${Buffer.byteLength(afterPing, "utf8")}\r\n\r\n${afterPing}`);
    await transport.flush();
    const afterStr = Buffer.concat(chunks).toString("utf8");
    assert.ok(afterStr.includes("-32600"), "Oversized Content-Length must return -32600");
    assert.ok(!afterStr.includes('"id":999'), "Smuggled JSON-RPC inside oversized body MUST NOT execute");
    assert.ok(afterStr.includes('"id":42'), "Next frame after drained oversized body must parse without desync");
    assert.ok(!afterStr.includes("-32700"), "Drained oversized body must not spray Parse errors");

    // Duplicate Content-Length header smuggling fails closed (framingCorrupted = true)
    chunks.length = 0;
    const dupInput = new PassThrough();
    const dupOut = new PassThrough();
    const dupChunks = [];
    dupOut.on("data", (c) => dupChunks.push(Buffer.from(c)));
    const dupTransport = attachStdioTransport(server, { input: dupInput, output: dupOut });
    dupInput.write(`Content-Length: 10\r\nContent-Length: 50\r\n\r\n${smuggled}`);
    await dupTransport.flush();
    const dupStr = Buffer.concat(dupChunks).toString("utf8");
    assert.ok(dupStr.includes("-32600"), "Duplicate Content-Length must fail closed with -32600");
    assert.ok(!dupStr.includes('"id":999'), "Trailing bytes after duplicate Content-Length must not smuggle NDJSON");
    dupTransport.detach();
    transport.detach();
    console.log("✔ Byte-accurate UTF-8 multi-header framing, anti-smuggling drain, & duplicate Content-Length guard passed");
  }

  // 6. Real child-process E2E smoke test of bin/ai-shield-mcp.mjs over NDJSON stdio (zero stdout pollution!)
  {
    const stdoutText = await new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [BIN_PATH], { stdio: ["pipe", "pipe", "pipe"] });
      let out = "";
      let err = "";
      child.stdout.on("data", (d) => (out += d.toString("utf8")));
      child.stderr.on("data", (d) => (err += d.toString("utf8")));
      child.on("error", reject);
      child.on("close", (code) => {
        if (code !== 0) reject(new Error(`MCP bin exited with ${code}: ${err}`));
        else resolve(out);
      });

      child.stdin.write(
        JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-03-26" } }) + "\n"
      );
      child.stdin.write(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) + "\n");
      child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }) + "\n");
      child.stdin.end();
    });

    const lines = stdoutText.trim().split("\n");
    assert.equal(lines.length, 2, "Exactly 2 JSON-RPC responses expected (notification must stay silent, zero log noise)");
    const r1 = JSON.parse(lines[0]);
    const r2 = JSON.parse(lines[1]);
    assert.equal(r1.id, 1);
    assert.equal(r1.result.protocolVersion, "2025-03-26");
    assert.equal(r2.id, 2);
    assert.equal(r2.result.tools.length, 9);

    // CLI --version and --help exit immediately with code 0 without waiting on stdin
    for (const flag of ["--version", "--help"]) {
      const cliOut = await new Promise((resolve, reject) => {
        const child = spawn(process.execPath, [BIN_PATH, flag], { stdio: ["ignore", "pipe", "pipe"] });
        let out = "";
        child.stdout.on("data", (d) => (out += d.toString("utf8")));
        child.on("error", reject);
        child.on("close", (code) => (code === 0 ? resolve(out) : reject(new Error(`${flag} exited ${code}`))));
      });
      assert.ok(cliOut.includes("ai-shield"), `${flag} output must describe ai-shield`);
    }

    // Offline CLI subcommand: `verify <receipt.json>` & `verify -` (stdin)
    const cliTmp = fs.mkdtempSync(path.join(os.tmpdir(), "ai-shield-cli-verify-"));
    try {
      const sampleEnvelope = runCouncilCodeReview("import pickle\npickle.loads(data)\n");
      const validFile = path.join(cliTmp, "valid-receipt.json");
      const tamperedFile = path.join(cliTmp, "tampered-receipt.json");
      fs.writeFileSync(validFile, JSON.stringify(sampleEnvelope), "utf8");
      const tamperedEnv = structuredClone(sampleEnvelope);
      tamperedEnv.findings[0].severity = "LOW";
      fs.writeFileSync(tamperedFile, JSON.stringify(tamperedEnv), "utf8");

      const runCliSub = (args, stdinStr = null) =>
        new Promise((resolve, reject) => {
          const child = spawn(process.execPath, [BIN_PATH, ...args], { stdio: ["pipe", "pipe", "pipe"] });
          let out = "";
          let err = "";
          child.stdout.on("data", (d) => (out += d.toString("utf8")));
          child.stderr.on("data", (d) => (err += d.toString("utf8")));
          child.on("error", reject);
          child.on("close", (code) => resolve({ code, out, err }));
          if (stdinStr !== null) child.stdin.write(stdinStr);
          child.stdin.end();
        });

      const okFileRun = await runCliSub(["verify", validFile]);
      assert.equal(okFileRun.code, 0, `verify valid file must exit 0: ${okFileRun.err}`);
      assert.equal(JSON.parse(okFileRun.out).valid, true);

      const badFileRun = await runCliSub(["verify", tamperedFile]);
      assert.equal(badFileRun.code, 1, "verify tampered file must exit 1");
      assert.equal(JSON.parse(badFileRun.out).valid, false);

      const okStdinRun = await runCliSub(["verify", "-"], JSON.stringify(sampleEnvelope));
      assert.equal(okStdinRun.code, 0, `verify stdin must exit 0: ${okStdinRun.err}`);
      assert.equal(JSON.parse(okStdinRun.out).valid, true);

      const missingRun = await runCliSub(["verify", path.join(cliTmp, "nope.json")]);
      assert.equal(missingRun.code, 1);

      // P2-8 regression: `verify help` must try to open file "help" (exit 1), NOT print help & exit 0
      const verifyHelpRun = await runCliSub(["verify", "help"]);
      assert.equal(verifyHelpRun.code, 1);
    } finally {
      fs.rmSync(cliTmp, { recursive: true, force: true });
    }

    // Backpressure drain test (tiny highWaterMark=32 stream paused until 15ms after write starts)
    const bpServer = createAiShieldMcpServer();
    const bpIn = new PassThrough();
    const bpOut = new PassThrough({ highWaterMark: 32 });
    const bpChunks = [];
    const bpTransport = attachStdioTransport(bpServer, { input: bpIn, output: bpOut });
    bpIn.write(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 77,
        method: "tools/call",
        params: { name: "shield_mask_pii", arguments: { text: "Contact alice@example.com " + "pad ".repeat(200) } },
      }) + "\n"
    );
    setTimeout(() => {
      bpOut.on("data", (c) => bpChunks.push(Buffer.from(c)));
    }, 15);
    await bpTransport.flush();
    bpTransport.detach();
    const bpParsed = JSON.parse(Buffer.concat(bpChunks).toString("utf8").trim());
    assert.equal(bpParsed.id, 77);

    // Dribbled 64-byte chunks (3,000 chunks = 192 KB) coalesce in O(N) without quadratic Buffer.concat stall
    const dribServer = createAiShieldMcpServer();
    const dribIn = new PassThrough();
    const dribOut = new PassThrough();
    const dribOutChunks = [];
    dribOut.on("data", (c) => dribOutChunks.push(Buffer.from(c)));
    const dribTransport = attachStdioTransport(dribServer, { input: dribIn, output: dribOut });
    const bigPingPayload =
      JSON.stringify({
        jsonrpc: "2.0",
        id: 88,
        method: "tools/call",
        params: { name: "shield_mask_pii", arguments: { text: "alice@acme.org " + "x".repeat(180_000) } },
      }) + "\n";
    const bigPingBuf = Buffer.from(bigPingPayload, "utf8");
    const tDrib0 = performance.now();
    for (let off = 0; off < bigPingBuf.length; off += 64) {
      dribIn.write(bigPingBuf.subarray(off, Math.min(bigPingBuf.length, off + 64)));
    }
    await dribTransport.flush();
    dribTransport.detach();
    const dribElapsed = performance.now() - tDrib0;
    const dribReply = JSON.parse(Buffer.concat(dribOutChunks).toString("utf8").trim());
    assert.equal(dribReply.id, 88);
    assert.ok(dribElapsed < 250, `Expected O(N) dribbled chunk coalescing <250ms, took ${dribElapsed.toFixed(1)}ms`);
    console.log("✔ Real child-process NDJSON E2E, --help/--version CLI flags, and stream backpressure drain passed");
  }

  console.log("ALL AI SHIELD MCP SERVER TESTS PASSED CLEANLY!");
}

runTests().catch((err) => {
  console.error("MCP SERVER TEST FAILED:", err);
  process.exit(1);
});
