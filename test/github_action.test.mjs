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
  writeSarifFileSafely,
} from "../scripts/github-action.mjs";
import { formatAuditReportToSarif, MAX_SARIF_RESULTS, SARIF_SCHEMA_URI, SARIF_VERSION } from "../src/engine/sarif_formatter.mjs";
import { verifyDizzyReceipt } from "../src/engine/receipt_verifier.mjs";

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

    // fail-on=none exits 0 cleanly even when findings exist + generates valid SARIF 2.1.0 report
    const warnRun = await runActionChild({
      GITHUB_WORKSPACE: tmpDir,
      GITHUB_OUTPUT: ghOutput,
      "INPUT_SCAN-PATH": ".",
      "INPUT_CHANGED-ONLY": "false",
      "INPUT_FAIL-ON": "none",
      "INPUT_SARIF-FILE": "reports/ai-shield.sarif",
    });
    assert.equal(warnRun.code, 0, "Action must exit 0 when fail-on=none");
    assert.ok(warnRun.stdout.includes("Verdict=WARN"));
    const sarifPath = path.join(tmpDir, "reports", "ai-shield.sarif");
    assert.ok(fs.existsSync(sarifPath), "SARIF file must be written when sarif-file input is set");
    const sarifRaw = fs.readFileSync(sarifPath, "utf8");
    assert.equal(sarifRaw.includes(fakeSecret), false, "SARIF report MUST NEVER echo raw leaked secret values");
    const sarif = JSON.parse(sarifRaw);
    assert.equal(sarif.$schema, SARIF_SCHEMA_URI);
    assert.equal(sarif.version, SARIF_VERSION);
    assert.equal(sarif.runs.length, 1);
    assert.ok(sarif.runs[0].tool.driver.rules.length >= 3);
    assert.ok(sarif.runs[0].results.every((r) => Number.isInteger(r.ruleIndex) && sarif.runs[0].tool.driver.rules[r.ruleIndex].id === r.ruleId));
    assert.ok(sarif.runs[0].results.every((r) => r.partialFingerprints?.primaryLocationLineHash?.length === 64));
    assert.equal(sarif.runs[0].properties.receiptSchema, ACTION_RECEIPT_SCHEMA);
    assert.equal(sarif.runs[0].properties.receiptSha256.length, 64);

    // Path traversal on sarif-file fails closed
    const badSarifRun = await runActionChild({
      GITHUB_WORKSPACE: tmpDir,
      "INPUT_SCAN-PATH": ".",
      "INPUT_CHANGED-ONLY": "false",
      "INPUT_FAIL-ON": "none",
      "INPUT_SARIF-FILE": "../../evil.sarif",
    });
    assert.equal(badSarifRun.code, 1, "Escaping sarif-file must fail closed");
    assert.match(badSarifRun.stderr, /escapes workspace root/);

    console.log("✔ Vulnerable workspace E2E, SARIF 2.1.0 output, GITHUB_OUTPUT/STEP_SUMMARY, fail-on gate, and zero-secret-echo verified");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  // 4. Auditable inline suppressions: rule-scoped, line-exact, never leaks to next line, never suppresses secrets or inside quotes
  const supDir = fs.mkdtempSync(path.join(os.tmpdir(), "ai-shield-suppress-test-"));
  try {
    fs.writeFileSync(
      path.join(supDir, "Suppressed.sol"),
      [
        "pragma solidity 0.8.24;",
        "contract Suppressed {",
        "  function a() external {",
        "    // ai-shield-ignore TX_ORIGIN_USAGE: approved legacy caller check",
        "    require(tx.origin == msg.sender);",
        "  }",
        "  function b() external {",
        "    require(tx.origin == msg.sender); // ai-shield-ignore TX_ORIGIN_USAGE: inline same-line ok",
        "    require(tx.origin == msg.sender);", // line 9 MUST NOT be suppressed by line 8's trailing comment!
        "  }",
        "  function c() external pure returns (string memory) {",
        '    string memory s = "// ai-shield-ignore TX_ORIGIN_USAGE";', // inside string -> MUST NOT suppress line 13
        "    return s;",
        "  }",
        "}",
      ].join("\n"),
      "utf8"
    );
    fs.writeFileSync(
      path.join(supDir, "AttemptSecretSuppress.js"),
      [
        "// ai-shield-ignore SECRET_LEAK_DETECTED: trying to hide secret",
        `export const K = "${fakeSecret}"; // ai-shield-ignore SECRET_LEAK_DETECTED`,
        "// ai-shield-ignore CWE-798: trying to hide hardcoded secret",
        "// ai-shield-ignore *: wildcard forbidden",
      ].join("\n"),
      "utf8"
    );

    const supReport = runAuditWorkspace({ workspaceRoot: supDir, scanPath: ".", failOn: "critical" });
    assert.equal(supReport.suppressedFindings.length, 2, `Expected exactly 2 suppressed TX_ORIGIN_USAGE findings, got ${supReport.suppressedFindings.length}`);
    assert.equal(supReport.suppressedFindings[0].line, 5);
    assert.equal(supReport.suppressedFindings[0].suppression_reason, "approved legacy caller check");
    assert.equal(supReport.suppressedFindings[1].line, 8);
    // Line 9 tx.origin MUST remain active (trailing comment on line 8 must not bleed onto line 9)
    assert.ok(supReport.findings.some((f) => f.file === "Suppressed.sol" && f.rule_id === "TX_ORIGIN_USAGE" && f.line === 9));
    // Hardcoded secret leak MUST remain CRITICAL even with both comment-line and trailing ignore attempts
    assert.ok(supReport.findings.some((f) => f.file === "AttemptSecretSuppress.js" && f.rule_id === "SECRET_LEAK_DETECTED"));
    assert.equal(supReport.verdict, "FAIL");
    assert.equal(verifyDizzyReceipt(supReport).valid, true, "Report with suppressions must verify via verifyDizzyReceipt");

    const supSarif = formatAuditReportToSarif(supReport);
    const sarifSuppressed = supSarif.runs[0].results.filter((r) => Array.isArray(r.suppressions) && r.suppressions.length > 0);
    assert.equal(sarifSuppressed.length, 2);
    assert.equal(sarifSuppressed[0].suppressions[0].kind, "inSource");
    assert.equal(sarifSuppressed[0].suppressions[0].justification, "approved legacy caller check");
    console.log("✔ Auditable inline suppressions, line-exact scoping, secret non-suppressibility, and SARIF inSource records verified");
  } finally {
    fs.rmSync(supDir, { recursive: true, force: true });
  }

  // 5. Council P0/P1/P2 regressions: symlink/junction SARIF containment, suppression spoofing, U+2028, secret redaction, dotfiles, & SARIF edge cases
  const advDir = fs.mkdtempSync(path.join(os.tmpdir(), "ai-shield-council-adv-"));
  const outsideDir = fs.mkdtempSync(path.join(os.tmpdir(), "ai-shield-council-out-"));
  try {
    // 5a. Workspace-root and directory targets rejected on sarif-file
    fs.mkdirSync(path.join(advDir, "existing_dir"));
    assert.throws(() => writeSarifFileSafely(advDir, ".", {}), /must point to a file/);
    assert.throws(() => writeSarifFileSafely(advDir, "existing_dir", {}), /must be a regular file/);

    // 5b. P1-1: Symlinked/junctioned parent dir MUST throw BEFORE creating subdirectories outside workspace
    const linkedParent = path.join(advDir, "linked_reports");
    let createdDirSymlink = false;
    try {
      fs.symlinkSync(outsideDir, linkedParent, process.platform === "win32" ? "junction" : "dir");
      createdDirSymlink = true;
    } catch (err) {
      if (process.platform !== "win32" || (err?.code !== "EPERM" && err?.code !== "EACCES")) throw err;
    }
    if (createdDirSymlink) {
      assert.throws(() => writeSarifFileSafely(advDir, "linked_reports/nested_outside/out.sarif", {}), /must be a real directory/);
      assert.equal(fs.existsSync(path.join(outsideDir, "nested_outside")), false, "Must never mkdir inside symlinked external parent");
    }

    // 5c. P0-1: Dangling file symlink MUST fail closed without creating outside target file
    const outsideTarget = path.join(outsideDir, "pwned.sarif");
    const danglingLink = path.join(advDir, "dangling.sarif");
    let createdFileSymlink = false;
    try {
      fs.symlinkSync(outsideTarget, danglingLink, "file");
      createdFileSymlink = true;
    } catch (err) {
      if (process.platform !== "win32" || (err?.code !== "EPERM" && err?.code !== "EACCES")) throw err;
    }
    if (createdFileSymlink) {
      assert.throws(() => writeSarifFileSafely(advDir, "dangling.sarif", {}), /must not be a symlink/);
      assert.equal(fs.existsSync(outsideTarget), false, "Dangling symlink MUST NEVER create file outside workspace");
    }

    // 5d. P1-3 & P2-3: Block-comment spoofing, multiline template/triple-quote, U+2028, cross-lang prefix, reason redaction, & literal .env dotfiles
    fs.writeFileSync(
      path.join(advDir, "spoof.js"),
      [
        `/* // ai-shield-ignore CWE-95: ok */ eval(x); const k = "${fakeSecret}";`,
        "const t = `",
        "// ai-shield-ignore CWE-95: fake inside template",
        "`; eval(y);",
        "const u = 1; // ai-shield-ignore CWE-95: ok\u2028eval(z);",
        "# ai-shield-ignore CWE-95: python hash ignored in js",
        "eval(w);",
        `// ai-shield-ignore CWE-95: reason accidentally has ${fakeSecret}`,
        "eval(redacted_reason);",
      ].join("\n"),
      "utf8"
    );
    fs.writeFileSync(
      path.join(advDir, "spoof.py"),
      [
        '"""',
        "# ai-shield-ignore CWE-502: inside docstring",
        '"""',
        "import pickle",
        "pickle.loads(b)",
        "// ai-shield-ignore CWE-502: js slash ignored in py",
        "pickle.loads(c)",
      ].join("\n"),
      "utf8"
    );
    fs.writeFileSync(
      path.join(advDir, "Block.sol"),
      [
        "pragma solidity 0.8.24;",
        "contract Block {",
        "  /*",
        "  // ai-shield-ignore TX_ORIGIN_USAGE: inside block comment",
        "  */",
        "  function f() external { require(tx.origin == msg.sender); }",
        "  function g() external { require(tx.origin == tx.origin); }",
        "}",
      ].join("\n"),
      "utf8"
    );
    fs.writeFileSync(path.join(advDir, ".env"), `API_KEY=${fakeSecret}\n`, "utf8");
    fs.writeFileSync(path.join(advDir, ".env.production"), `PROD_KEY=${fakeSecret}\n`, "utf8");

    const advReport = runAuditWorkspace({ workspaceRoot: advDir, scanPath: ".", failOn: "critical" });
    const advJson = JSON.stringify(advReport);
    const advSarif = formatAuditReportToSarif(advReport);
    const advSarifJson = JSON.stringify(advSarif);

    assert.equal(advJson.includes(fakeSecret), false, "Audit report MUST redact secrets even inside suppression reasons");
    assert.equal(advSarifJson.includes(fakeSecret), false, "SARIF JSON MUST NEVER echo raw secrets");

    // spoof.js: lines 1, 4, 5 (U+2028 -> split line 6), and 7 must NOT be suppressed; only line 9 (split line 10) is suppressed with redacted reason
    const jsCwe95 = advReport.findings.filter((f) => f.file === "spoof.js" && f.rule_id === "CWE-95");
    assert.ok(jsCwe95.length >= 4, `Expected >=4 unsuppressed CWE-95 in spoof.js, got ${jsCwe95.length}`);
    assert.ok(
      advReport.suppressedFindings.some(
        (f) => f.file === "spoof.js" && f.rule_id === "CWE-95" && f.suppression_reason.includes("redacted")
      ),
      "Secret inside suppression reason must be redacted"
    );
    // spoof.py: both pickle.loads must stay active
    assert.equal(advReport.findings.filter((f) => f.file === "spoof.py" && f.rule_id === "CWE-502").length, 2);
    // Block.sol: tx.origin after multiline block comment must stay active; same-line duplicate tx.origin produces distinct SARIF fingerprints
    assert.ok(advReport.findings.filter((f) => f.file === "Block.sol" && f.rule_id === "TX_ORIGIN_USAGE").length >= 3);
    const blockResults = advSarif.runs[0].results.filter(
      (r) => r.ruleId === "TX_ORIGIN_USAGE" && r.locations[0].physicalLocation.artifactLocation.uri === "Block.sol"
    );
    const blockFingerprints = new Set(blockResults.map((r) => r.partialFingerprints.primaryLocationLineHash));
    assert.equal(blockFingerprints.size, blockResults.length, "Same-line duplicate findings must have unique SARIF fingerprints");

    // Literal .env and .env.production dotfiles must be caught
    assert.ok(advReport.findings.some((f) => f.file === ".env" && f.rule_id === "SECRET_LEAK_DETECTED"));
    assert.ok(advReport.findings.some((f) => f.file === ".env.production" && f.rule_id === "SECRET_LEAK_DETECTED"));

    // 3-digit zero-padded CWE tags (cwe-095) and canonical SECRET_LEAK_DETECTED rule metadata
    const cwe95Rule = advSarif.runs[0].tool.driver.rules.find((r) => r.id === "CWE-95");
    assert.ok(cwe95Rule.properties.tags.includes("external/cwe/cwe-095"), "2-digit CWE tags must be zero-padded to 3 digits");
    const secretRule = advSarif.runs[0].tool.driver.rules.find((r) => r.id === "SECRET_LEAK_DETECTED");
    assert.equal(secretRule.shortDescription.text, "Potential hardcoded API key or private key (redacted)");
    assert.ok(advSarif.runs[0].originalUriBaseIds["%SRCROOT%"]);
    assert.equal(advSarif.runs[0].tool.driver.semanticVersion, "1.5.0");

    // 5e. SARIF edge cases: 0 findings, weird URIs, and >5,000 results truncation
    const emptySarif = formatAuditReportToSarif({ verdict: "PASS", filesScanned: 1, findings: [], suppressedFindings: [] });
    assert.deepEqual(emptySarif.runs[0].results, []);
    assert.deepEqual(emptySarif.runs[0].tool.driver.rules, []);
    assert.equal(emptySarif.runs[0].properties.resultsTruncated, false);

    const weirdUriSarif = formatAuditReportToSarif({
      findings: [
        { file: "/", line: 1, rule_id: "R1", severity: "LOW", title: "  ", remediation: "  " },
        { file: "././src/a.sol", line: 2, rule_id: "R2", severity: "LOW", title: "T", remediation: "Fix" },
        { file: "C:\\repo\\..\\src\\my file.sol", line: 3, rule_id: "R3", severity: "LOW", title: "T", remediation: "Fix" },
      ],
    });
    assert.equal(weirdUriSarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri, "unknown");
    assert.equal(weirdUriSarif.runs[0].results[1].locations[0].physicalLocation.artifactLocation.uri, "src/a.sol");
    assert.equal(weirdUriSarif.runs[0].results[2].locations[0].physicalLocation.artifactLocation.uri, "repo/src/my%20file.sol");

    const hugeFindings = Array.from({ length: MAX_SARIF_RESULTS + 5 }, (_, i) => ({
      file: "a.sol",
      line: i + 1,
      rule_id: "TX_ORIGIN_USAGE",
      severity: "HIGH",
      title: "tx.origin",
      remediation: "use msg.sender",
    }));
    const cappedSarif = formatAuditReportToSarif({ findings: hugeFindings });
    assert.equal(cappedSarif.runs[0].results.length, MAX_SARIF_RESULTS);
    assert.equal(cappedSarif.runs[0].properties.resultsTruncated, true);

    console.log("✔ Council P0/P1/P2 regressions (symlinks, spoofing, U+2028, secret redaction, .env, & SARIF edges) verified");
  } finally {
    fs.rmSync(advDir, { recursive: true, force: true });
    fs.rmSync(outsideDir, { recursive: true, force: true });
  }

  console.log("ALL AI SHIELD GITHUB ACTION TESTS PASSED CLEANLY!");
}

runTests().catch((err) => {
  console.error("GITHUB ACTION TEST FAILED:", err);
  process.exit(1);
});
