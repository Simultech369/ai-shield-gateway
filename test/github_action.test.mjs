import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import {
  ACTION_RECEIPT_SCHEMA,
  formatMarkdownSummary,
  runAuditWorkspace,
} from "../scripts/github-action.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const ACTION_SCRIPT = path.join(REPO_ROOT, "scripts", "github-action.mjs");

function runActionChild(env) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [ACTION_SCRIPT], {
      env: { ...process.env, ...env },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => (stdout += d.toString("utf8")));
    child.stderr.on("data", (d) => (stderr += d.toString("utf8")));
    child.on("error", reject);
    child.on("close", (code) => resolve({ code, stdout, stderr }));
  });
}

async function runTests() {
  console.log("=== Testing Zero-Dependency AI Shield GitHub Action ===");

  // 1. Dogfood audit against ai-shield-gateway's own src/ passes with zero CRITICAL blockers
  {
    const selfReport = runAuditWorkspace({
      workspaceRoot: REPO_ROOT,
      scanPath: "src",
      changedOnly: false,
      failOn: "critical",
    });
    assert.equal(selfReport.shouldFail, false, `Self-audit of src/ must not fail on critical: ${JSON.stringify(selfReport.findings)}`);
    assert.ok(selfReport.filesScanned >= 10, `Expected >=10 files in src/, scanned ${selfReport.filesScanned}`);
    assert.equal(selfReport.receipt.schema_version, ACTION_RECEIPT_SCHEMA);
    assert.equal(selfReport.receipt.evidence_sha256.length, 64);
    console.log(`✔ Self-audit dogfood on src/ passed (${selfReport.filesScanned} files, verdict=${selfReport.verdict})`);
  }

  // 2. Path traversal outside workspace root fails closed
  assert.throws(
    () => runAuditWorkspace({ workspaceRoot: REPO_ROOT, scanPath: "../../outside" }),
    /escapes workspace root/
  );

  // 3. Full vulnerable temp workspace E2E (Solidity + CWE + Secret Leak with zero raw secret echo!)
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ai-shield-action-test-"));
  const fakeSecret = "sk-" + "proj-" + "AbCdEf1234567890_".repeat(3) + "XYZ";
  try {
    fs.writeFileSync(
      path.join(tmpDir, "Vault.sol"),
      [
        "pragma solidity 0.8.24;",
        "contract Vault {",
        "  mapping(address => uint256) public balances;",
        "  function deposit(address user, address token, uint256 amt) external {",
        "    require(tx.origin == user);",
        "    IERC20(token).transferFrom(msg.sender, address(this), amt);",
        "    balances[user] += amt;",
        "  }",
        "}",
      ].join("\n"),
      "utf8"
    );
    fs.writeFileSync(
      path.join(tmpDir, "worker.py"),
      "import pickle\ndef load_job(b):\n    return pickle.loads(b)\n",
      "utf8"
    );
    fs.writeFileSync(
      path.join(tmpDir, "config.js"),
      `export const KEY = "${fakeSecret}";\n`,
      "utf8"
    );
    // Minified >5000-char line containing a secret AND a .env file with a PEM private key header
    fs.writeFileSync(
      path.join(tmpDir, "minified.json"),
      `{"pad":"${"a".repeat(4500)}","tok":"${fakeSecret}"}\n`,
      "utf8"
    );
    fs.writeFileSync(
      path.join(tmpDir, "key.env"),
      "-----BEGIN " + "PRIVATE KEY-----\nfake_pem_body\n",
      "utf8"
    );

    const report = runAuditWorkspace({
      workspaceRoot: tmpDir,
      scanPath: ".",
      failOn: "critical",
    });
    assert.equal(report.verdict, "FAIL");
    assert.equal(report.shouldFail, true);
    assert.ok(report.findings.some((f) => f.rule_id === "ARBITRARY_TOKEN_DEPOSIT_UNALLOWLISTED"));
    assert.ok(report.findings.some((f) => f.rule_id === "TX_ORIGIN_USAGE"));
    assert.ok(report.findings.some((f) => f.rule_id === "CWE-502"));
    assert.ok(report.findings.some((f) => f.file === "config.js" && f.rule_id === "SECRET_LEAK_DETECTED"));
    assert.ok(report.findings.some((f) => f.file === "minified.json" && f.rule_id === "SECRET_LEAK_DETECTED"), "Secrets on >4096-char minified lines must be caught");
    assert.ok(report.findings.some((f) => f.file === "key.env" && f.rule_id === "SECRET_LEAK_DETECTED"), "PEM private keys in non-code files must be caught");

    const summary = formatMarkdownSummary(report);
    assert.ok(summary.includes("<!-- ai-shield-audit-comment -->"));
    assert.ok(summary.includes(report.receipt.evidence_sha256));
    assert.equal(summary.includes(fakeSecret), false, "Markdown summary MUST NEVER echo raw leaked secret values");
    assert.equal(JSON.stringify(report).includes(fakeSecret), false, "Audit report MUST NEVER contain raw secret values");

    // Child-process execution writing GITHUB_OUTPUT & GITHUB_STEP_SUMMARY
    const ghOutput = path.join(tmpDir, "github_output.txt");
    const ghSummary = path.join(tmpDir, "github_summary.md");
    fs.writeFileSync(ghOutput, "", "utf8");
    fs.writeFileSync(ghSummary, "", "utf8");

    const failRun = await runActionChild({
      GITHUB_WORKSPACE: tmpDir,
      GITHUB_OUTPUT: ghOutput,
      GITHUB_STEP_SUMMARY: ghSummary,
      "INPUT_SCAN-PATH": ".",
      "INPUT_CHANGED-ONLY": "false",
      "INPUT_FAIL-ON": "critical",
    });
    assert.equal(failRun.code, 1, "Action must exit 1 when CRITICAL findings exist and fail-on=critical");
    assert.equal(failRun.stdout.includes(fakeSecret), false, "stdout annotations MUST NEVER echo raw leaked secret values");
    const outText = fs.readFileSync(ghOutput, "utf8");
    const sumText = fs.readFileSync(ghSummary, "utf8");
    assert.ok(outText.includes("verdict<<EOF_"));
    assert.ok(outText.includes("\nFAIL\n"));
    assert.ok(outText.includes("receipt-sha256<<EOF_"));
    assert.ok(sumText.includes("SECRET_LEAK_DETECTED"));
    assert.equal(sumText.includes(fakeSecret), false, "GITHUB_STEP_SUMMARY MUST NEVER echo raw leaked secret values");

    // fail-on=none exits 0 cleanly even when findings exist
    const warnRun = await runActionChild({
      GITHUB_WORKSPACE: tmpDir,
      "INPUT_SCAN-PATH": ".",
      "INPUT_CHANGED-ONLY": "false",
      "INPUT_FAIL-ON": "none",
    });
    assert.equal(warnRun.code, 0, "Action must exit 0 when fail-on=none");
    assert.ok(warnRun.stdout.includes("Verdict=WARN"));
    console.log("✔ Vulnerable workspace E2E, GITHUB_OUTPUT/STEP_SUMMARY, fail-on gate, and zero-secret-echo verified");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  console.log("ALL AI SHIELD GITHUB ACTION TESTS PASSED CLEANLY!");
}

runTests().catch((err) => {
  console.error("GITHUB ACTION TEST FAILED:", err);
  process.exit(1);
});
