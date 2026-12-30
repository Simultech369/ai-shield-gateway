#!/usr/bin/env node
/**
 * AI Shield Security & Solidity Audit — Zero-Dependency GitHub Action Runner
 *
 * Runs 100% locally on GitHub-hosted Node 20+ runners with zero `npm install` overhead:
 *   1. Linear-time Solidity & deposit-processing invariant scanner (`solidity_scanner.mjs`)
 *   2. CouncilEngine offline CWE & anti-wrapper reviewer (`antseed_skills.mjs`)
 *   3. Secret-leak scanner (OpenAI/Anthropic/Groq/GitHub keys & labelled EVM private keys)
 *
 * Security invariants:
 *   - Strictly contained within GITHUB_WORKSPACE (blocks `..` traversal & symlinks)
 *   - Uses execFileSync("git", [...], { shell: false }) — zero shell injection
 *   - NEVER prints raw secret values to stdout, annotations, step summaries, or PR comments
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { scanSolidityCode } from "../src/engine/solidity_scanner.mjs";
import { runCouncilCodeReview } from "../src/engine/antseed_skills.mjs";
import { PiiSafeInferenceProxy } from "../src/engine/pii_safe_inference_proxy.mjs";
import { formatAuditReportToSarif } from "../src/engine/sarif_formatter.mjs";

export const ACTION_RECEIPT_SCHEMA = "dizzy.github_action_audit_receipt.v1";
const MAX_FILE_BYTES = 200_000;
const MAX_FILES_HARD_CAP = 500;
const STICKY_COMMENT_MARKER = "<!-- ai-shield-audit-comment -->";

const IGNORED_DIRS = new Set([
  ".git",
  "node_modules",
  "dist",
  "build",
  "out",
  "coverage",
  ".next",
  ".nuxt",
  "vendor",
  "target",
  "__pycache__",
  ".venv",
  "venv",
]);

const CODE_EXTENSIONS = new Set([".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".sol"]);
const SECRET_SCAN_EXTENSIONS = new Set([
  ".js",
  ".mjs",
  ".cjs",
  ".ts",
  ".tsx",
  ".jsx",
  ".py",
  ".sol",
  ".json",
  ".yml",
  ".yaml",
  ".toml",
  ".env",
  ".sh",
  ".md",
]);

const SEVERITY_RANK = Object.freeze({
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
});

function sha256Hex(value) {
  const raw = typeof value === "string" ? value : JSON.stringify(value);
  return crypto.createHash("sha256").update(raw, "utf8").digest("hex");
}

function parseBoolInput(val, defaultVal) {
  if (val === undefined || val === null || String(val).trim() === "") return defaultVal;
  const s = String(val).trim().toLowerCase();
  if (s === "true" || s === "1" || s === "yes") return true;
  if (s === "false" || s === "0" || s === "no") return false;
  return defaultVal;
}

function parseFailOn(val) {
  const s = String(val ?? "critical").trim().toLowerCase();
  if (s === "critical" || s === "high" || s === "medium" || s === "none") return s;
  return "critical";
}

function escapeAnnotationValue(value) {
  return String(value ?? "")
    .replace(/%/g, "%25")
    .replace(/\r/g, "%0D")
    .replace(/\n/g, "%0A");
}

function escapeAnnotationProp(value) {
  return escapeAnnotationValue(value).replace(/:/g, "%3A").replace(/,/g, "%2C");
}

function isInsideWorkspace(workspaceRoot, candidatePath) {
  const rel = path.relative(workspaceRoot, candidatePath);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}

function resolveContainedRealPath(realWorkspace, candidatePath) {
  try {
    const realCandidate = fs.realpathSync(candidatePath);
    return isInsideWorkspace(realWorkspace, realCandidate) ? realCandidate : null;
  } catch {
    return null;
  }
}

function isSecretScanFile(filePath) {
  const ext = path.extname(filePath).toLowerCase();
  if (SECRET_SCAN_EXTENSIONS.has(ext)) return true;
  const base = path.basename(filePath);
  return /^\.env(?:\.[a-z0-9_.-]+)?$/i.test(base);
}

function collectWorkspaceFiles(realWorkspace, scanTarget, maxFiles) {
  const results = [];
  const stack = [scanTarget];

  while (stack.length > 0 && results.length < maxFiles) {
    const current = stack.pop();
    let stat;
    try {
      stat = fs.lstatSync(current);
    } catch {
      continue;
    }
    if (stat.isSymbolicLink()) continue;

    if (stat.isFile()) {
      if (isSecretScanFile(current) && stat.size > 0 && stat.size <= MAX_FILE_BYTES) {
        const realFile = resolveContainedRealPath(realWorkspace, current);
        if (realFile) results.push(realFile);
      }
      continue;
    }

    if (!stat.isDirectory()) continue;
    if (!resolveContainedRealPath(realWorkspace, current)) continue;
    let entries;
    try {
      entries = fs.readdirSync(current, { withFileTypes: true });
    } catch {
      continue;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (let i = entries.length - 1; i >= 0; i--) {
      const entry = entries[i];
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory() && IGNORED_DIRS.has(entry.name)) continue;
      if (entry.isFile() && (entry.name === "package-lock.json" || entry.name === "pnpm-lock.yaml" || entry.name === "yarn.lock")) {
        continue;
      }
      stack.push(path.join(current, entry.name));
    }
  }
  return results;
}

function getChangedFilesFromGit(realWorkspace, baseRef) {
  if (!baseRef || baseRef.includes("..") || !/^[a-zA-Z0-9._/-]{1,128}$/.test(baseRef)) return null;
  try {
    const out = execFileSync(
      "git",
      ["-c", "core.quotepath=false", "diff", "-z", "--name-only", "--diff-filter=ACMR", `origin/${baseRef}...HEAD`, "--"],
      { cwd: realWorkspace, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], timeout: 10_000 }
    );
    return out
      .split("\0")
      .map((l) => l.trim())
      .filter(Boolean)
      .map((rel) => resolveContainedRealPath(realWorkspace, path.resolve(realWorkspace, rel)))
      .filter(Boolean);
  } catch {
    return null;
  }
}

const PEM_PRIVATE_KEY_RE = /-----BEGIN [A-Z0-9 ]{0,32}PRIVATE KEY-----/;
// Auditable rule-scoped inline suppression (language-specific comment prefix, never wildcard, never secrets)
const C_STYLE_SUPPRESS_EXTS = new Set([".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".sol"]);
const SLASH_SUPPRESS_RE = /^[ \t]*\/\/[ \t]*ai-shield-ignore[ \t]+([A-Za-z0-9_-]{2,64})(?:[ \t]*:[ \t]*([^\r\n\u2028\u2029]{1,120}))?[ \t]*$/i;
const HASH_SUPPRESS_RE = /^[ \t]*#[ \t]*ai-shield-ignore[ \t]+([A-Za-z0-9_-]{2,64})(?:[ \t]*:[ \t]*([^\r\n\u2028\u2029]{1,120}))?[ \t]*$/i;

function sanitizeSuppressionReason(rawReason, ruleId, proxy) {
  const trimmed = String(rawReason || "").trim();
  if (!trimmed) return `Inline ai-shield-ignore ${ruleId}`;
  if (PEM_PRIVATE_KEY_RE.test(trimmed)) {
    return `Inline ai-shield-ignore ${ruleId} (reason redacted)`;
  }
  const { session } = proxy.maskPrompt(trimmed);
  if (session.categoryCounts.SECRET_KEY > 0) {
    return `Inline ai-shield-ignore ${ruleId} (reason redacted)`;
  }
  return trimmed;
}

/**
 * Extracts rule-scoped, line-exact inline suppressions with cross-line multiline-comment /
 * template-literal / triple-quoted-string tracking so directives inside comments, strings,
 * block comments, or U+2028/U+2029 lines can never spoof suppressions or leak secrets.
 */
function extractInlineSuppressions(content, ext = "") {
  const byLine = new Map();
  const normalizedExt = String(ext || "").toLowerCase();
  const isPython = normalizedExt === ".py";
  const isCStyle = C_STYLE_SUPPRESS_EXTS.has(normalizedExt);
  if (!isPython && !isCStyle) return byLine;

  const isJsLike = isCStyle && normalizedExt !== ".sol";
  const lines = content.split(/\r?\n/);
  const proxy = new PiiSafeInferenceProxy();
  const record = (targetLine, ruleId, rawReason) => {
    if (ruleId === "SECRET_LEAK_DETECTED" || ruleId === "CWE-798") return;
    const reason = sanitizeSuppressionReason(rawReason, ruleId, proxy);
    let ruleMap = byLine.get(targetLine);
    if (!ruleMap) {
      ruleMap = new Map();
      byLine.set(targetLine, ruleMap);
    }
    ruleMap.set(ruleId, reason);
  };

  let inBlockComment = false;
  let inTemplate = false;
  let pyTripleQuote = null; // '"""' | "'''" | null

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const lineNum = i + 1;
    // Reject ECMAScript Unicode line-separator smuggling lines from carrying any suppression
    const hasUnicodeSep = line.includes("\u2028") || line.includes("\u2029");

    if (isPython) {
      const startedInMultiline = pyTripleQuote !== null;
      let commentIdx = -1;
      let quote = null;
      let escaped = false;
      for (let j = 0; j < line.length; j++) {
        const ch = line[j];
        if (pyTripleQuote) {
          if (escaped) {
            escaped = false;
          } else if (ch === "\\") {
            escaped = true;
          } else if (line.startsWith(pyTripleQuote, j)) {
            pyTripleQuote = null;
            j += 2;
          }
          continue;
        }
        if (quote) {
          if (escaped) {
            escaped = false;
          } else if (ch === "\\") {
            escaped = true;
          } else if (ch === quote) {
            quote = null;
          }
          continue;
        }
        if (line.startsWith('"""', j) || line.startsWith("'''", j)) {
          pyTripleQuote = line.slice(j, j + 3);
          j += 2;
          continue;
        }
        if (ch === '"' || ch === "'") {
          quote = ch;
          continue;
        }
        if (ch === "#") {
          commentIdx = j;
          break;
        }
      }

      if (commentIdx !== -1 && !hasUnicodeSep) {
        const tail = line.slice(commentIdx);
        const m = tail.match(HASH_SUPPRESS_RE);
        if (m) {
          const isStandalone = !startedInMultiline && line.slice(0, commentIdx).trim() === "";
          record(isStandalone ? lineNum + 1 : lineNum, m[1].toUpperCase(), m[2]);
        }
      }
      continue;
    }

    // C-style (.js/.mjs/.cjs/.ts/.tsx/.jsx/.sol)
    const startedInMultiline = inBlockComment || inTemplate;
    let commentIdx = -1;
    let quote = null;
    let escaped = false;

    for (let j = 0; j < line.length; j++) {
      const ch = line[j];
      const next = line[j + 1];

      if (inBlockComment) {
        if (ch === "*" && next === "/") {
          inBlockComment = false;
          j++;
        }
        continue;
      }

      if (inTemplate) {
        if (escaped) {
          escaped = false;
        } else if (ch === "\\") {
          escaped = true;
        } else if (ch === "`") {
          inTemplate = false;
        }
        continue;
      }

      if (quote) {
        if (escaped) {
          escaped = false;
        } else if (ch === "\\") {
          escaped = true;
        } else if (ch === quote) {
          quote = null;
        }
        continue;
      }

      if (ch === "/" && next === "*") {
        inBlockComment = true;
        j++;
        continue;
      }
      if (ch === "/" && next === "/") {
        commentIdx = j;
        break;
      }
      if (isJsLike && ch === "`") {
        inTemplate = true;
        continue;
      }
      if (ch === '"' || ch === "'") {
        quote = ch;
        continue;
      }
    }

    if (commentIdx !== -1 && !hasUnicodeSep) {
      const tail = line.slice(commentIdx);
      const m = tail.match(SLASH_SUPPRESS_RE);
      if (m) {
        const isStandalone = !startedInMultiline && line.slice(0, commentIdx).trim() === "";
        record(isStandalone ? lineNum + 1 : lineNum, m[1].toUpperCase(), m[2]);
      }
    }
  }
  return byLine;
}

/**
 * Scans a file line-by-line (with overlapping 4096-char windows for minified/long lines)
 * for leaked API keys, labelled EVM private keys, or PEM private-key blocks without ever
 * returning or logging the raw secret string.
 */
function scanFileForSecretLeaks(content, relPath) {
  const proxy = new PiiSafeInferenceProxy();
  const findings = [];
  const lines = content.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!line) continue;

    let detectedCount = 0;
    let detectedPem = false;
    const windowSize = 4096;
    const stepSize = 3840;
    for (let offset = 0; offset < line.length; offset += stepSize) {
      const slice = line.slice(offset, offset + windowSize);
      if (PEM_PRIVATE_KEY_RE.test(slice)) {
        detectedPem = true;
      }
      const { session } = proxy.maskPrompt(slice);
      detectedCount += session.categoryCounts.SECRET_KEY;
      if (offset + windowSize >= line.length) break;
    }

    if (detectedCount > 0 || detectedPem) {
      findings.push({
        file: relPath,
        line: i + 1,
        scanner: "secret-leak",
        rule_id: "SECRET_LEAK_DETECTED",
        severity: "CRITICAL",
        title: detectedPem
          ? "Potential hardcoded PEM private key block (redacted)"
          : `Potential hardcoded API key or labelled private key (${detectedCount} redacted)`,
        remediation: "Remove the credential from source control, rotate it immediately, and load via runtime secrets/env.",
      });
    }
  }
  return findings;
}

/**
 * Audits a workspace directory deterministically and returns structured findings + signed SHA-256 receipt.
 */
export function runAuditWorkspace({
  workspaceRoot,
  scanPath = ".",
  changedOnly = false,
  baseRef = "",
  scanSolidity = true,
  scanCwe = true,
  scanSecrets = true,
  failOn = "critical",
  maxFiles = 200,
} = {}) {
  const absWorkspace = path.resolve(workspaceRoot || process.cwd());
  const realWorkspace = fs.realpathSync(absWorkspace);
  const absScanTarget = path.resolve(realWorkspace, scanPath || ".");
  if (!isInsideWorkspace(realWorkspace, absScanTarget)) {
    throw new Error(`scan-path '${scanPath}' escapes workspace root.`);
  }
  const realScanTarget = resolveContainedRealPath(realWorkspace, absScanTarget);
  if (!realScanTarget) {
    throw new Error(`scan-path '${scanPath}' does not resolve inside workspace root (missing or symlink escape).`);
  }
  const boundedMaxFiles = Math.min(Math.max(Math.trunc(Number(maxFiles) || 200), 1), MAX_FILES_HARD_CAP);

  let targetFiles = null;
  if (changedOnly && baseRef) {
    const changed = getChangedFilesFromGit(realWorkspace, baseRef);
    if (Array.isArray(changed)) {
      targetFiles = changed
        .filter((f) => isInsideWorkspace(realScanTarget, f))
        .filter((f) => {
          try {
            const st = fs.lstatSync(f);
            return !st.isSymbolicLink() && st.isFile() && st.size > 0 && st.size <= MAX_FILE_BYTES && isSecretScanFile(f);
          } catch {
            return false;
          }
        })
        .slice(0, boundedMaxFiles);
    }
  }

  if (targetFiles === null) {
    targetFiles = collectWorkspaceFiles(realWorkspace, realScanTarget, boundedMaxFiles);
  }

  const findings = [];
  const suppressedFindings = [];
  let filesScanned = 0;

  for (const absFile of targetFiles) {
    let rawBuf;
    try {
      rawBuf = fs.readFileSync(absFile);
    } catch {
      continue;
    }
    // Skip binary files containing NUL bytes
    if (rawBuf.includes(0x00)) continue;

    const content = rawBuf.toString("utf8");
    if (!content.trim()) continue;
    filesScanned++;

    const relPath = path.relative(realWorkspace, absFile).replace(/\\/g, "/");
    const ext = path.extname(absFile).toLowerCase();
    const suppressionsByLine = extractInlineSuppressions(content, ext);
    const fileCandidates = [];

    if (scanSolidity && ext === ".sol") {
      const solRes = scanSolidityCode(content, { strict: true });
      for (const issue of solRes.issues || []) {
        fileCandidates.push({
          file: relPath,
          line: issue.line || 1,
          scanner: "solidity",
          rule_id: issue.rule_id || "SOLIDITY_ISSUE",
          severity: issue.severity || "MEDIUM",
          title: issue.title || "Solidity invariant violation",
          remediation: issue.remediation || issue.description || "",
        });
      }
    }

    if (scanCwe && CODE_EXTENSIONS.has(ext) && ext !== ".sol") {
      const cweRes = runCouncilCodeReview(content);
      for (const f of cweRes.findings || []) {
        fileCandidates.push({
          file: relPath,
          line: f.line || 1,
          scanner: "council-cwe",
          rule_id: f.id || "CWE_FINDING",
          severity: f.severity || "MEDIUM",
          title: f.title || "Static security finding",
          remediation: f.remediation || "",
        });
      }
    }

    if (scanSecrets && isSecretScanFile(absFile)) {
      fileCandidates.push(...scanFileForSecretLeaks(content, relPath));
    }

    for (const item of fileCandidates) {
      const normalizedRule = String(item.rule_id || "").toUpperCase();
      const canSuppress = item.scanner !== "secret-leak" && normalizedRule !== "SECRET_LEAK_DETECTED" && normalizedRule !== "CWE-798";
      const lineRules = canSuppress ? suppressionsByLine.get(item.line) : null;
      if (lineRules && lineRules.has(normalizedRule)) {
        suppressedFindings.push({
          ...item,
          suppressed: true,
          suppression_reason: lineRules.get(normalizedRule),
        });
      } else {
        findings.push(item);
      }
    }
  }

  findings.sort((a, b) => (SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0) || a.file.localeCompare(b.file) || a.line - b.line);
  suppressedFindings.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line);

  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const f of findings) {
    if (counts[f.severity] !== undefined) counts[f.severity]++;
  }

  const normalizedFailOn = parseFailOn(failOn);
  const thresholdRank =
    normalizedFailOn === "critical"
      ? 4
      : normalizedFailOn === "high"
        ? 3
        : normalizedFailOn === "medium"
          ? 2
          : 99;

  const shouldFail = findings.some((f) => (SEVERITY_RANK[f.severity] || 0) >= thresholdRank);
  const verdict = shouldFail ? "FAIL" : findings.length > 0 ? "WARN" : "PASS";

  const receiptBody = {
    schema_version: ACTION_RECEIPT_SCHEMA,
    timestamp: new Date().toISOString(),
    files_scanned: filesScanned,
    counts,
    total_findings: findings.length,
    suppressions_count: suppressedFindings.length,
    fail_on: normalizedFailOn,
    verdict,
    zero_egress_offline: true,
  };

  const receipt = {
    ...receiptBody,
    evidence_sha256: sha256Hex({
      ...receiptBody,
      findings: findings.map((f) => ({
        file: f.file,
        line: f.line,
        scanner: f.scanner,
        rule_id: f.rule_id,
        severity: f.severity,
        title: f.title,
        remediation: f.remediation,
      })),
      suppressed_findings: suppressedFindings.map((f) => ({
        file: f.file,
        line: f.line,
        scanner: f.scanner,
        rule_id: f.rule_id,
        severity: f.severity,
        title: f.title,
        remediation: f.remediation,
        suppression_reason: f.suppression_reason,
      })),
    }),
  };

  return {
    verdict,
    shouldFail,
    filesScanned,
    counts,
    findings,
    suppressedFindings,
    receipt,
  };
}

export function formatMarkdownSummary(report) {
  const badge =
    report.verdict === "PASS" ? "✅ PASS" : report.verdict === "WARN" ? "⚠️ WARN" : "🛑 FAIL";
  const lines = [
    STICKY_COMMENT_MARKER,
    `## 🛡️ AI Shield Security & Solidity Audit — ${badge}`,
    "",
    `| Metric | Value |`,
    `| :--- | :--- |`,
    `| **Files Scanned** | ${report.filesScanned} |`,
    `| **Critical / High / Medium / Low** | ${report.counts.CRITICAL} / ${report.counts.HIGH} / ${report.counts.MEDIUM} / ${report.counts.LOW} |`,
    `| **Auditable Suppressions** | ${(report.suppressedFindings || []).length} |`,
    `| **Receipt SHA-256** | \`${report.receipt.evidence_sha256}\` |`,
    "",
  ];

  if (report.findings.length === 0) {
    lines.push("No Solidity deposit-bug, CWE, or secret-leak findings detected.");
  } else {
    lines.push("| Severity | Rule | Location | Summary |");
    lines.push("| :--- | :--- | :--- | :--- |");
    const escapeCell = (s) =>
      String(s ?? "")
        .replace(/[\r\n]+/g, " ")
        .replace(/([`|<>[\]\\])/g, "\\$1");
    for (const f of report.findings.slice(0, 50)) {
      const safeRule = escapeCell(f.rule_id);
      const safeFile = escapeCell(f.file);
      const safeTitle = escapeCell(f.title);
      lines.push(`| **${f.severity}** | \`${safeRule}\` | \`${safeFile}:${f.line}\` | ${safeTitle} |`);
    }
    if (report.findings.length > 50) {
      lines.push("", `_Showing top 50 of ${report.findings.length} findings._`);
    }
  }

  lines.push(
    "",
    "---",
    "_Powered by [AI Shield Gateway](https://github.com/Simultech369/ai-shield-gateway) (`npx -y @simultech369/ai-shield-mcp` · Live Base x402 & RapidAPI gateway for hosted `tx_hash` deposit verification & SSRF-hardened web extraction)._"
  );
  return lines.join("\n") + "\n";
}

function appendGithubOutput(outputPath, key, value) {
  if (!outputPath) return;
  const delim = `EOF_${crypto.randomBytes(8).toString("hex")}`;
  fs.appendFileSync(outputPath, `${key}<<${delim}\n${String(value)}\n${delim}\n`, "utf8");
}

async function postOrUpdatePrComment({ token, apiUrl, repo, prNumber, body, fetchImpl = globalThis.fetch }) {
  if (!token || !repo || !prNumber) return;
  const base = String(apiUrl || "https://api.github.com").replace(/\/+$/, "");
  const headers = {
    Authorization: `Bearer ${token}`,
    Accept: "application/vnd.github+json",
    "User-Agent": "ai-shield-github-action/1.5.0",
    "Content-Type": "application/json",
  };
  try {
    const listRes = await fetchImpl(`${base}/repos/${repo}/issues/${prNumber}/comments?per_page=100`, {
      headers,
      redirect: "error",
      signal: AbortSignal.timeout(10_000),
    });
    let existingId = null;
    if (listRes.ok) {
      const comments = await listRes.json();
      if (Array.isArray(comments)) {
        // Only update comments authored by github-actions[bot] so external commenters cannot hijack sticky updates
        const match = comments.find(
          (c) =>
            c?.user?.login === "github-actions[bot]" &&
            typeof c?.body === "string" &&
            c.body.includes(STICKY_COMMENT_MARKER)
        );
        if (match?.id) existingId = match.id;
      }
    } else {
      await listRes.body?.cancel?.().catch(() => {});
    }
    const targetUrl = existingId
      ? `${base}/repos/${repo}/issues/comments/${existingId}`
      : `${base}/repos/${repo}/issues/${prNumber}/comments`;
    const method = existingId ? "PATCH" : "POST";
    const postRes = await fetchImpl(targetUrl, {
      method,
      headers,
      body: JSON.stringify({ body }),
      redirect: "error",
      signal: AbortSignal.timeout(10_000),
    });
    if (!postRes.ok) {
      process.stderr.write(`[ai-shield-action] PR comment ${method} returned HTTP ${postRes.status}.\n`);
    }
    await postRes.body?.cancel?.().catch(() => {});
  } catch (err) {
    process.stderr.write(`[ai-shield-action] Skipping PR comment (${err?.message || "request_failed"}).\n`);
  }
}

/**
 * Safely writes a SARIF 2.1.0 report inside workspaceRoot without following symlinks
 * (blocks dangling symlinks, symlinked parent directories prior to mkdirSync, and workspace-root/directory targets).
 */
export function writeSarifFileSafely(workspaceRoot, sarifFileInput, sarifObj) {
  const realWorkspace = fs.realpathSync(path.resolve(workspaceRoot));
  const absSarif = path.resolve(realWorkspace, sarifFileInput);
  if (!isInsideWorkspace(realWorkspace, absSarif)) {
    throw new Error(`sarif-file '${sarifFileInput}' escapes workspace root.`);
  }
  if (absSarif === realWorkspace) {
    throw new Error(`sarif-file '${sarifFileInput}' must point to a file inside workspace root.`);
  }

  // Validate every parent directory segment BEFORE creating any missing directory
  const relParent = path.relative(realWorkspace, path.dirname(absSarif));
  let cursor = realWorkspace;
  for (const seg of relParent ? relParent.split(path.sep) : []) {
    cursor = path.join(cursor, seg);
    let st = null;
    try {
      st = fs.lstatSync(cursor);
    } catch (err) {
      if (err?.code !== "ENOENT") throw err;
    }
    if (st) {
      if (st.isSymbolicLink() || !st.isDirectory()) {
        throw new Error(`sarif-file parent directory '${seg}' must be a real directory (not a symlink or file).`);
      }
      if (!resolveContainedRealPath(realWorkspace, cursor)) {
        throw new Error(`sarif-file parent directory escapes workspace root via symlink.`);
      }
    } else {
      fs.mkdirSync(cursor);
    }
  }

  // Direct lstatSync catches dangling symlinks (unlike existsSync) and rejects directories/special files
  let existingStat = null;
  try {
    existingStat = fs.lstatSync(absSarif);
  } catch (err) {
    if (err?.code !== "ENOENT") throw err;
  }
  if (existingStat) {
    if (existingStat.isSymbolicLink()) {
      throw new Error(`sarif-file '${sarifFileInput}' must not be a symlink.`);
    }
    if (!existingStat.isFile()) {
      throw new Error(`sarif-file '${sarifFileInput}' must be a regular file path, not a directory or special file.`);
    }
  }

  const writeFlags =
    fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_TRUNC | (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(absSarif, writeFlags, 0o644);
  try {
    fs.writeFileSync(fd, JSON.stringify(sarifObj, null, 2) + "\n", "utf8");
  } finally {
    fs.closeSync(fd);
  }
  return path.relative(realWorkspace, absSarif).replace(/\\/g, "/");
}

async function runCli() {
  const workspaceRoot = process.env.GITHUB_WORKSPACE || process.cwd();
  const scanPath = process.env["INPUT_SCAN-PATH"] || process.env.INPUT_SCAN_PATH || ".";
  const changedOnly = parseBoolInput(process.env["INPUT_CHANGED-ONLY"] ?? process.env.INPUT_CHANGED_ONLY, true);
  const scanSolidity = parseBoolInput(process.env["INPUT_SCAN-SOLIDITY"] ?? process.env.INPUT_SCAN_SOLIDITY, true);
  const scanCwe = parseBoolInput(process.env["INPUT_SCAN-CWE"] ?? process.env.INPUT_SCAN_CWE, true);
  const scanSecrets = parseBoolInput(process.env["INPUT_SCAN-SECRETS"] ?? process.env.INPUT_SCAN_SECRETS, true);
  const failOn = parseFailOn(process.env["INPUT_FAIL-ON"] ?? process.env.INPUT_FAIL_ON ?? "critical");
  const maxFiles = Number(process.env["INPUT_MAX-FILES"] ?? process.env.INPUT_MAX_FILES ?? 200);
  const postPrComment = parseBoolInput(process.env["INPUT_POST-PR-COMMENT"] ?? process.env.INPUT_POST_PR_COMMENT, false);
  const sarifFileInput = String(process.env["INPUT_SARIF-FILE"] ?? process.env.INPUT_SARIF_FILE ?? "").trim();
  const githubToken = process.env["INPUT_GITHUB-TOKEN"] || process.env.INPUT_GITHUB_TOKEN || process.env.GITHUB_TOKEN || "";

  const isPr = process.env.GITHUB_EVENT_NAME === "pull_request";
  const baseRef = isPr ? process.env.GITHUB_BASE_REF || "" : "";

  const report = runAuditWorkspace({
    workspaceRoot,
    scanPath,
    changedOnly: isPr && changedOnly,
    baseRef,
    scanSolidity,
    scanCwe,
    scanSecrets,
    failOn,
    maxFiles,
  });

  // Emit GitHub Actions annotations (safely escaped)
  for (const f of report.findings.slice(0, 25)) {
    const level = f.severity === "CRITICAL" || f.severity === "HIGH" ? "error" : "warning";
    const fileProp = escapeAnnotationProp(f.file);
    const titleProp = escapeAnnotationProp(`${f.rule_id}: ${f.title}`);
    const msg = escapeAnnotationValue(f.remediation || f.title);
    process.stdout.write(`::${level} file=${fileProp},line=${f.line},title=${titleProp}::${msg}\n`);
  }

  const summaryMd = formatMarkdownSummary(report);
  process.stdout.write(
    `[ai-shield-action] Verdict=${report.verdict} files=${report.filesScanned} critical=${report.counts.CRITICAL} high=${report.counts.HIGH} total=${report.findings.length} receipt=${report.receipt.evidence_sha256}\n`
  );

  if (process.env.GITHUB_STEP_SUMMARY) {
    fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, summaryMd, "utf8");
  }

  let writtenSarifRel = "";
  if (sarifFileInput) {
    const sarifObj = formatAuditReportToSarif(report);
    writtenSarifRel = writeSarifFileSafely(workspaceRoot, sarifFileInput, sarifObj);
  }

  if (process.env.GITHUB_OUTPUT) {
    appendGithubOutput(process.env.GITHUB_OUTPUT, "verdict", report.verdict);
    appendGithubOutput(process.env.GITHUB_OUTPUT, "critical-count", report.counts.CRITICAL);
    appendGithubOutput(process.env.GITHUB_OUTPUT, "high-count", report.counts.HIGH);
    appendGithubOutput(process.env.GITHUB_OUTPUT, "total-findings", report.findings.length);
    appendGithubOutput(process.env.GITHUB_OUTPUT, "suppressed-count", (report.suppressedFindings || []).length);
    appendGithubOutput(process.env.GITHUB_OUTPUT, "files-scanned", report.filesScanned);
    appendGithubOutput(process.env.GITHUB_OUTPUT, "sarif-file", writtenSarifRel);
    appendGithubOutput(process.env.GITHUB_OUTPUT, "receipt-sha256", report.receipt.evidence_sha256);
  }

  if (postPrComment && isPr && githubToken && process.env.GITHUB_EVENT_PATH && process.env.GITHUB_REPOSITORY) {
    try {
      const ev = JSON.parse(fs.readFileSync(process.env.GITHUB_EVENT_PATH, "utf8"));
      const prNumber = ev?.pull_request?.number;
      if (Number.isInteger(prNumber) && prNumber > 0) {
        await postOrUpdatePrComment({
          token: githubToken,
          apiUrl: process.env.GITHUB_API_URL,
          repo: process.env.GITHUB_REPOSITORY,
          prNumber,
          body: summaryMd,
        });
      }
    } catch {
      // Never fail the audit because PR event payload couldn't be parsed
    }
  }

  if (report.shouldFail) {
    process.exitCode = 1;
  }
}

const isMain = Boolean(
  process.argv[1] && process.argv[1].replace(/\\/g, "/").endsWith("scripts/github-action.mjs")
);
if (isMain) {
  runCli().catch((err) => {
    process.stderr.write(`[ai-shield-action] Fatal error: ${err?.message || err}\n`);
    process.exitCode = 1;
  });
}
