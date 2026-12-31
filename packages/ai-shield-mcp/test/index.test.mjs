import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import {
  DEFAULT_EXPECTED_PAYEE,
  MCP_SERVER_NAME,
  MCP_SERVER_VERSION,
  MCP_TOOLS,
  createAiShieldMcpServer,
} from "../dist/index.js";

const pkgRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function walkFiles(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walkFiles(full));
    else out.push(full);
  }
  return out;
}

function runSpawn(binPath, args, { cwd, stdinLines = [] } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [binPath, ...args], {
      cwd,
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => (stdout += d.toString("utf8")));
    child.stderr.on("data", (d) => (stderr += d.toString("utf8")));
    child.on("error", reject);
    child.on("close", (code) => resolve({ code, stdout, stderr }));
    for (const line of stdinLines) {
      child.stdin.write(line + "\n");
    }
    child.stdin.end();
  });
}

async function runTests() {
  console.log("=== Testing @simultech369/ai-shield-mcp Standalone Package ===");

  // 1. Verify dist/, bin/, server.json, LICENSE, README.md, and Official MCP Registry metadata parity
  const pkgJson = JSON.parse(fs.readFileSync(path.join(pkgRoot, "package.json"), "utf8"));
  const serverJson = JSON.parse(fs.readFileSync(path.join(pkgRoot, "server.json"), "utf8"));
  assert.equal(pkgJson.name, "@simultech369/ai-shield-mcp");
  assert.equal(pkgJson.mcpName, "io.github.Simultech369/ai-shield-mcp");
  assert.equal(serverJson.name, pkgJson.mcpName, "server.json name must match package.json mcpName");
  assert.equal(serverJson.version, pkgJson.version, "server.json version must match package.json version");
  assert.equal(serverJson.packages[0].identifier, pkgJson.name);
  assert.equal(serverJson.packages[0].version, pkgJson.version);
  assert.equal(serverJson.packages[0].runtimeHint, "npx");
  assert.ok(
    serverJson.description.length <= 100,
    `Official MCP Registry server.json description must be <= 100 chars (got ${serverJson.description.length})`
  );

  // 2. Verify strict LF (zero 0x0d CRLF, zero UTF-8 BOM) across every packed file + Unix shebang on bin
  const binPath = path.join(pkgRoot, "bin", "ai-shield-mcp.js");
  const binBytes = fs.readFileSync(binPath);
  const expectedShebang = Buffer.from("#!/usr/bin/env node\n", "utf8");
  assert.ok(
    binBytes.subarray(0, expectedShebang.length).equals(expectedShebang),
    "bin/ai-shield-mcp.js must start with exact LF shebang '#!/usr/bin/env node\\n' (no \\r)"
  );

  const packedTargets = [
    path.join(pkgRoot, "package.json"),
    path.join(pkgRoot, "server.json"),
    path.join(pkgRoot, "README.md"),
    path.join(pkgRoot, "LICENSE"),
    ...walkFiles(path.join(pkgRoot, "bin")),
    ...walkFiles(path.join(pkgRoot, "dist")),
  ];
  for (const file of packedTargets) {
    const buf = fs.readFileSync(file);
    assert.equal(buf.includes(0x0d), false, `Packed file ${path.relative(pkgRoot, file)} must contain zero CRLF (0x0d) bytes`);
    assert.equal(
      buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf,
      false,
      `Packed file ${path.relative(pkgRoot, file)} must not contain UTF-8 BOM`
    );
    const textLower = buf.toString("utf8").toLowerCase();
    // Pseudonymity & canonical payee wallet hygiene check across every packed npm file
    const forbiddenIdentitySubstrings = ["josh" + "duncan", "0xea3a353fb3fc88db8f0fa1e6ea541fedc9f5f0e7"];
    for (const badIdent of forbiddenIdentitySubstrings) {
      assert.equal(
        textLower.includes(badIdent),
        false,
        `Packed file ${path.relative(pkgRoot, file)} must not contain forbidden identity/retired-wallet substring`
      );
    }
  }
  console.log(`✔ Strict LF line endings & Unix shebang verified across all ${packedTargets.length} packed files`);

  // 3. Verify zero forbidden heavy dependencies or parent-directory escaping imports in dist/ & bin/
  const jsFiles = [...walkFiles(path.join(pkgRoot, "bin")), ...walkFiles(path.join(pkgRoot, "dist"))].filter(
    (f) => f.endsWith(".js") || f.endsWith(".mjs")
  );
  const forbiddenSpecifiers = ["express", "cheerio", "cors", "dotenv", "@x402/", "@coinbase/", "../../"];
  for (const file of jsFiles) {
    const src = fs.readFileSync(file, "utf8");
    for (const bad of forbiddenSpecifiers) {
      assert.equal(
        src.includes(`"${bad}`) || src.includes(`'${bad}`),
        false,
        `${path.relative(pkgRoot, file)} must not import '${bad}'`
      );
    }
  }
  console.log("✔ Self-contained dist/ graph verified (zero heavy deps, zero escaping relative imports)");

  // 4. Programmatic ESM export smoke check
  assert.equal(MCP_SERVER_NAME, "ai-shield-gateway");
  assert.equal(MCP_SERVER_VERSION, "1.5.0");
  assert.equal(MCP_TOOLS.length, 9);
  const programmatic = createAiShieldMcpServer();
  const initReply = await programmatic.handleMessage({
    jsonrpc: "2.0",
    id: 1,
    method: "initialize",
    params: { protocolVersion: "2025-03-26" },
  });
  assert.equal(initReply.result.protocolVersion, "2025-03-26");

  // 5. Out-of-repo isolated temp directory simulation (copies ONLY packed files to os.tmpdir() with zero parent repo/node_modules!)
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ai-shield-mcp-isolated-"));
  try {
    fs.cpSync(path.join(pkgRoot, "bin"), path.join(tmpDir, "bin"), { recursive: true });
    fs.cpSync(path.join(pkgRoot, "dist"), path.join(tmpDir, "dist"), { recursive: true });
    fs.copyFileSync(path.join(pkgRoot, "package.json"), path.join(tmpDir, "package.json"));
    fs.copyFileSync(path.join(pkgRoot, "server.json"), path.join(tmpDir, "server.json"));
    fs.copyFileSync(path.join(pkgRoot, "LICENSE"), path.join(tmpDir, "LICENSE"));
    fs.copyFileSync(path.join(pkgRoot, "README.md"), path.join(tmpDir, "README.md"));

    const isolatedBin = path.join(tmpDir, "bin", "ai-shield-mcp.js");

    // 5a. CLI flags (--version, --help, invalid flag)
    const verRes = await runSpawn(isolatedBin, ["--version"], { cwd: tmpDir });
    assert.equal(verRes.code, 0);
    assert.equal(verRes.stdout.trim(), `${MCP_SERVER_NAME} ${MCP_SERVER_VERSION}`);

    const helpRes = await runSpawn(isolatedBin, ["--stdio", "--help"], { cwd: tmpDir });
    assert.equal(helpRes.code, 0);
    assert.ok(helpRes.stdout.includes("@simultech369/ai-shield-mcp"));

    const badFlagRes = await runSpawn(isolatedBin, ["--stdio", "--unknown-flag"], { cwd: tmpDir });
    assert.equal(badFlagRes.code, 1);

    // 5b. Full stdio JSON-RPC session across tools inside isolated temp dir (with explicit --stdio flag)
    const rpcRes = await runSpawn(isolatedBin, ["--stdio"], {
      cwd: tmpDir,
      stdinLines: [
        JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-03-26" } }),
        JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
        JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
        JSON.stringify({
          jsonrpc: "2.0",
          id: 3,
          method: "tools/call",
          params: { name: "shield_mask_pii", arguments: { text: "Email alice@acme.org and wallet " + DEFAULT_EXPECTED_PAYEE } },
        }),
        JSON.stringify({
          jsonrpc: "2.0",
          id: 4,
          method: "tools/call",
          params: {
            name: "shield_scan_solidity",
            arguments: { code: "pragma solidity ^0.8.20; contract V { function f() external { require(tx.origin == msg.sender); } }" },
          },
        }),
        JSON.stringify({
          jsonrpc: "2.0",
          id: 5,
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
                  id: "e1",
                  timestamp: "2026-12-25T10:00:00Z",
                  type: "withdrawal",
                  from: "0x1111111111111111111111111111111111111111",
                  to: "0x2222222222222222222222222222222222222222",
                  amount_atomic: "99000000",
                  account_balance_before_atomic: "100000000",
                },
              ],
            },
          },
        }),
      ],
    });
    assert.equal(rpcRes.code, 0, `Isolated MCP binary exited ${rpcRes.code}: ${rpcRes.stderr}`);
    assert.equal(rpcRes.stderr, "", "Isolated MCP binary must emit zero stderr on normal shutdown");

    const lines = rpcRes.stdout.trim().split("\n").map((l) => JSON.parse(l));
    assert.equal(lines.length, 5, "Expected 5 JSON-RPC replies (notification silent)");
    assert.equal(lines[1].result.tools.length, 9);
    const maskBody = JSON.parse(lines[2].result.content[0].text);
    assert.equal(maskBody.entities_masked, 2);
    const solBody = JSON.parse(lines[3].result.content[0].text);
    assert.ok(solBody.issues.some((i) => i.rule_id === "TX_ORIGIN_USAGE"));
    const tfBody = JSON.parse(lines[4].result.content[0].text);
    assert.equal(tfBody.verdict, "HALT_CRITICAL_BREACH");

    // 5c. Verify receipts end-to-end inside isolated temp dir via shield_verify_receipt
    const rvRes = await runSpawn(isolatedBin, ["--stdio"], {
      cwd: tmpDir,
      stdinLines: [
        JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name: "shield_verify_receipt", arguments: { receipt: tfBody } },
        }),
        JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: { name: "shield_verify_receipt", arguments: { receipt: { ...solBody.receipt, security_score: 100 } } },
        }),
      ],
    });
    assert.equal(rvRes.code, 0);
    const rvLines = rvRes.stdout.trim().split("\n").map((l) => JSON.parse(l));
    assert.equal(JSON.parse(rvLines[0].result.content[0].text).valid, true);
    assert.equal(JSON.parse(rvLines[1].result.content[0].text).valid, false);

    // 5d. Offline CLI `verify <file>` & `verify -` inside isolated temp directory
    const receiptPath = path.join(tmpDir, "tf-receipt.json");
    fs.writeFileSync(receiptPath, JSON.stringify(tfBody), "utf8");
    const cliVerifyOk = await runSpawn(isolatedBin, ["verify", receiptPath], { cwd: tmpDir });
    assert.equal(cliVerifyOk.code, 0, `Isolated CLI verify failed: ${cliVerifyOk.stderr}`);
    assert.equal(JSON.parse(cliVerifyOk.stdout).valid, true);

    const cliVerifyStdinBad = await runSpawn(isolatedBin, ["verify", "-"], {
      cwd: tmpDir,
      stdinLines: [JSON.stringify({ ...solBody.receipt, security_score: 100 })],
    });
    assert.equal(cliVerifyStdinBad.code, 1);
    assert.equal(JSON.parse(cliVerifyStdinBad.stdout).valid, false);
    console.log("✔ Isolated out-of-repo temp directory E2E (zero parent repo / zero node_modules) passed cleanly");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  console.log("✔ All @simultech369/ai-shield-mcp standalone package tests passed cleanly!");
}

runTests().catch((err) => {
  console.error("STANDALONE MCP PACKAGE TEST FAILED:", err);
  process.exit(1);
});
