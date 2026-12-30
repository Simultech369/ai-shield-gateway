import crypto from "node:crypto";
import { scanSolidityCode } from "./solidity_scanner.mjs";
import { verifyDepositReceipt } from "./deposit_verifier.mjs";
import { evaluateTreasuryFlowGuard } from "./treasury_flow_guard.mjs";

export const ANTSEED_SKILL_MODELS = Object.freeze([
  {
    id: "shield-pii-chat",
    object: "model",
    owned_by: "simultech369",
    category: "privacy-proxy",
    description: "Zero-leak AES-256-GCM PII-masked LLM completions with SHA-256 receipt",
  },
  {
    id: "shield-solidity-audit",
    object: "model",
    owned_by: "simultech369",
    category: "solidity-security",
    description: "Deterministic linear-time Solidity & deposit-invariant scanner with remediation and SHA-256 receipt",
  },
  {
    id: "shield-deposit-verify",
    object: "model",
    owned_by: "simultech369",
    category: "evm-deposit-verifier",
    description: "Fail-closed Base/ETH USDC & cbBTC ERC-20 deposit receipt verifier with BigInt credits and SHA-256 receipt",
  },
  {
    id: "council-code-review",
    object: "model",
    owned_by: "simultech369",
    category: "council-verifier",
    description: "CouncilEngine-aligned offline AST/CWE audit, anti-wrapper hygiene check, and typed SHA-256 review receipt",
  },
  {
    id: "shield-treasury-guard",
    object: "model",
    owned_by: "simultech369",
    category: "treasury-circuit-breaker",
    description: "Layer 2 stateful rehearsal & 99%-drain velocity circuit breaker enforcing onchain-delta conservation, drain-ratio HITL gates, and fan-out detection",
  },
]);

export const DETERMINISTIC_SKILL_IDS = new Set([
  "shield-solidity-audit",
  "shield-deposit-verify",
  "council-code-review",
  "shield-treasury-guard",
]);

const MAX_SKILL_INPUT_CHARS = 200_000;

function sha256Hex(value) {
  const payload = typeof value === "string" ? value : JSON.stringify(value);
  return crypto.createHash("sha256").update(payload, "utf8").digest("hex");
}

/**
 * Extracts the latest user content string from OpenAI-style messages or prompt.
 */
export function extractLatestUserText(messages, prompt) {
  if (typeof prompt === "string" && prompt.trim()) {
    return prompt;
  }
  if (!Array.isArray(messages) || messages.length === 0) {
    return "";
  }
  for (let i = messages.length - 1; i >= 0; i--) {
    const msg = messages[i];
    if (!msg || typeof msg !== "object") continue;
    if (msg.role && msg.role !== "user") continue;
    if (typeof msg.content === "string") return msg.content;
    if (Array.isArray(msg.content)) {
      const joined = msg.content
        .filter((part) => part && typeof part === "object" && typeof part.text === "string")
        .map((part) => part.text)
        .join("\n");
      if (joined) return joined;
    }
  }
  // Fallback to last message regardless of role
  const last = messages[messages.length - 1];
  if (last && typeof last.content === "string") return last.content;
  return "";
}

/**
 * Extracts the first fenced code block body if present, otherwise returns the trimmed text.
 * Uses linear-time indexOf scanning (zero regex backtracking).
 */
export function extractCodeBlock(text) {
  if (typeof text !== "string") return "";
  const openIdx = text.indexOf("```");
  if (openIdx === -1) return text.trim();
  const afterOpen = text.indexOf("\n", openIdx + 3);
  if (afterOpen === -1) return text.trim();
  const closeIdx = text.indexOf("```", afterOpen + 1);
  if (closeIdx === -1) return text.slice(afterOpen + 1).trim();
  return text.slice(afterOpen + 1, closeIdx).trim();
}

/**
 * Linear-time CouncilEngine-aligned offline CWE & anti-wrapper static review.
 * Zero code execution, zero external network egress, bounded line scanning.
 */
export function runCouncilCodeReview(code) {
  if (typeof code !== "string" || !code.trim()) {
    throw new Error("Missing source code to review.");
  }
  if (code.length > MAX_SKILL_INPUT_CHARS) {
    throw new Error(`Input exceeds maximum review size (${MAX_SKILL_INPUT_CHARS} chars).`);
  }

  const lines = code.split(/\r?\n/);
  const findings = [];

  const lineRules = [
    {
      id: "CWE-95",
      severity: "CRITICAL",
      title: "Dynamic code execution (eval / exec / new Function)",
      match: (line) => /\b(?:eval|exec)\s*\(/.test(line) || /\bnew\s+Function\s*\(/.test(line),
      remediation: "Replace dynamic evaluation with explicit parsers, allowlisted dispatch tables, or safe AST evaluation.",
    },
    {
      id: "CWE-78",
      severity: "HIGH",
      title: "Shell command execution sink",
      match: (line) =>
        /\bos\.system\s*\(/.test(line) ||
        /\bchild_process\.(?:exec|execSync)\s*\(/.test(line) ||
        (/\bsubprocess\./.test(line) && /shell\s*=\s*True/.test(line)),
      remediation: "Use argv arrays with shell=false (execFile/spawn or subprocess.run([...], shell=False)) and validate arguments.",
    },
    {
      id: "CWE-502",
      severity: "CRITICAL",
      title: "Unsafe deserialization (pickle / yaml.load)",
      match: (line) =>
        /\bpickle\.(?:load|loads)\s*\(/.test(line) ||
        (/\byaml\.load\s*\(/.test(line) && !/SafeLoader|CSafeLoader/.test(line)),
      remediation: "Use JSON, safetensors, or yaml.safe_load(); never deserialize untrusted pickle payloads.",
    },
    {
      id: "CWE-89",
      severity: "HIGH",
      title: "Potential SQL string interpolation",
      match: (line) =>
        (/\b(?:SELECT|INSERT|UPDATE|DELETE)\b/i.test(line) &&
          (/\$\{[^}]{1,256}\}/.test(line) || /f["'][^"']{0,256}\{/ .test(line) || /["']\s{0,8}\+\s{0,8}[a-zA-Z_]/.test(line))),
      remediation: "Use parameterized prepared statements / bind parameters instead of string concatenation.",
    },
    {
      id: "CWE-798",
      severity: "CRITICAL",
      title: "Potential hardcoded secret or private key",
      match: (line) =>
        /-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(line) ||
        /\bsk-[A-Za-z0-9]{20,}\b/.test(line) ||
        /\bgh[pousr]_[A-Za-z0-9]{20,}\b/.test(line) ||
        /\b(?:private_key|PRIVATE_KEY|secret_key|SECRET_KEY)\s*[:=]\s*["'](?:0x)?[0-9a-fA-F]{64}["']/.test(line),
      remediation: "Load secrets exclusively from runtime environment variables or a KMS; rotate exposed credentials immediately.",
    },
    {
      id: "CWE-79",
      severity: "MEDIUM",
      title: "Unsafe HTML injection sink",
      match: (line) => /\.innerHTML\s*=/.test(line) || /\bdangerouslySetInnerHTML\b/.test(line),
      remediation: "Prefer textContent / safe templating or sanitize HTML with a strict allowlist before rendering.",
    },
    {
      id: "COUNCIL-AW-01",
      severity: "MEDIUM",
      title: "Anti-wrapper smell: silent exception swallowing",
      match: (line) =>
        /^\s{0,32}except(?:\s{1,8}Exception)?\s{0,8}:\s{0,8}pass\s{0,32}$/.test(line) ||
        /catch\s{0,8}(?:\([^)]{0,128}\))?\s{0,8}\{\s{0,8}\}/.test(line),
      remediation: "Fail closed or emit structured error receipts instead of silently swallowing exceptions.",
    },
  ];

  for (let idx = 0; idx < lines.length; idx++) {
    // Evaluate ECMAScript U+2028/U+2029 segments separately so `// comment\u2028eval(x)` cannot hide code,
    // while preserving exact physical 1-based line numbers across the file.
    const segments = lines[idx].split(/[\u2028\u2029]/);
    const matchedRuleIdsOnLine = new Set();
    for (const seg of segments) {
      const trimmed = seg.trim();
      if (!trimmed || trimmed.startsWith("//") || trimmed.startsWith("#") || trimmed.startsWith("*")) {
        continue;
      }
      for (const rule of lineRules) {
        if (!matchedRuleIdsOnLine.has(rule.id) && rule.match(seg)) {
          matchedRuleIdsOnLine.add(rule.id);
          findings.push({
            id: rule.id,
            severity: rule.severity,
            title: rule.title,
            line: idx + 1,
            remediation: rule.remediation,
          });
        }
      }
    }
  }

  // Chain deterministic Solidity invariant checks when Solidity source is submitted
  if (code.includes("pragma solidity") || /\bcontract\s{1,8}[A-Za-z0-9_]{1,64}\s{0,8}\{/.test(code)) {
    const solResult = scanSolidityCode(code, { strict: true });
    for (const issue of solResult.issues || []) {
      findings.push({
        id: issue.rule_id || issue.id || "SOLIDITY_ISSUE",
        severity: issue.severity,
        title: issue.title,
        line: issue.line || null,
        remediation: issue.remediation || issue.recommendation || issue.description || "Resolve Solidity invariant violation.",
      });
    }
  }

  let penalty = 0;
  for (const f of findings) {
    if (f.severity === "CRITICAL") penalty += 35;
    else if (f.severity === "HIGH") penalty += 20;
    else if (f.severity === "MEDIUM") penalty += 10;
    else penalty += 5;
  }

  const score = Math.max(0, 100 - penalty);
  const hasCritical = findings.some((f) => f.severity === "CRITICAL");
  const hasHigh = findings.some((f) => f.severity === "HIGH");
  const verdict = hasCritical
    ? "REJECT_CRITICAL"
    : hasHigh || findings.length > 0
      ? "HOLD_FOR_HITL_REVIEW"
      : "APPROVE_PROMOTION";

  const receiptBody = {
    schema_version: "dizzy.council_review_receipt.v1",
    timestamp: new Date().toISOString(),
    lines_scanned: lines.length,
    input_sha256: sha256Hex(code),
    score,
    verdict,
    finding_count: findings.length,
    zero_egress_offline: true,
  };

  return {
    success: true,
    score,
    verdict,
    findings,
    receipt: {
      ...receiptBody,
      evidence_sha256: sha256Hex({ ...receiptBody, findings }),
    },
  };
}

function buildOpenAiCompletion(modelId, content, inputText, skillReceipt) {
  return {
    id: `chatcmpl-skill-${crypto.randomUUID().slice(0, 8)}`,
    object: "chat.completion",
    created: Math.floor(Date.now() / 1000),
    model: modelId,
    choices: [
      {
        index: 0,
        message: {
          role: "assistant",
          content,
        },
        finish_reason: "stop",
      },
    ],
    usage: {
      prompt_tokens: Math.max(1, Math.ceil(inputText.length / 4)),
      completion_tokens: Math.max(1, Math.ceil(content.length / 4)),
      total_tokens: Math.max(2, Math.ceil((inputText.length + content.length) / 4)),
    },
    skill_receipt: skillReceipt,
  };
}

/**
 * Executes one of the deterministic Antseed skill models and returns an
 * OpenAI-compatible Chat Completion payload + signed receipt metadata.
 */
export function executeDeterministicSkill(modelId, messages, prompt, options = {}) {
  const userText = extractLatestUserText(messages, prompt);
  if (!userText.trim()) {
    return { status: 400, body: { error: `Skill '${modelId}' requires input text in 'messages' or 'prompt'.` } };
  }
  if (userText.length > MAX_SKILL_INPUT_CHARS) {
    return { status: 413, body: { error: `Skill input exceeds ${MAX_SKILL_INPUT_CHARS} character limit.` } };
  }

  // Antseed ModelHealthChecker sends { model, max_tokens: 1, messages: [{ role: 'user', content: 'ping' }] }.
  // Answer with a non-verifying 200 readiness pong so DHT health checks pass without ever failing open on deposits.
  if (options.maxTokens === 1 && userText.trim().toLowerCase() === "ping") {
    const probeReceipt = {
      schema_version: "dizzy.health_probe_receipt.v1",
      skill: modelId,
      verified: false,
      verdict: "HEALTH_CHECK_READY",
      timestamp: new Date().toISOString(),
    };
    probeReceipt.evidence_sha256 = sha256Hex(probeReceipt);
    return {
      status: 200,
      receiptHash: probeReceipt.evidence_sha256,
      body: buildOpenAiCompletion(modelId, "pong", userText, probeReceipt),
    };
  }

  if (modelId === "shield-solidity-audit") {
    const code = extractCodeBlock(userText);
    if (!code) {
      return { status: 400, body: { error: "Skill 'shield-solidity-audit' requires non-empty Solidity source code." } };
    }
    let result;
    try {
      result = scanSolidityCode(code, { strict: true });
    } catch (err) {
      return { status: 400, body: { error: err?.message || "Invalid Solidity audit input." } };
    }
    const summaryLines = [
      `## Solidity Security & Deposit-Invariant Audit`,
      `- **Posture:** \`${result.posture}\` (Score: **${result.security_score}/100**)`,
      `- **Issues Found:** ${result.issues.length}`,
      `- **Receipt SHA-256:** \`${result.receipt.evidence_sha256}\``,
      "",
      ...(result.issues.length === 0
        ? ["No critical, high, or deposit-processing invariant violations detected."]
        : result.issues.map(
            (i) => `- **[${i.severity}] ${i.rule_id || i.id || "SOLIDITY_ISSUE"} — ${i.title}**: ${i.remediation || i.recommendation || i.description || ""}`
          )),
      "",
      "```json",
      JSON.stringify(result, null, 2),
      "```",
    ];
    return {
      status: 200,
      receiptHash: result.receipt.evidence_sha256,
      body: buildOpenAiCompletion(modelId, summaryLines.join("\n"), userText, result.receipt),
    };
  }

  if (modelId === "shield-deposit-verify") {
    const rawJson = extractCodeBlock(userText);
    let payload;
    try {
      payload = JSON.parse(rawJson);
    } catch {
      return {
        status: 400,
        body: {
          error:
            "Skill 'shield-deposit-verify' expects a valid JSON deposit payload ({ chain_id, asset, expected_recipient, receipt, ... }) in the user message.",
        },
      };
    }
    if (!payload || typeof payload !== "object" || Array.isArray(payload) || !payload.receipt || !payload.expected_recipient) {
      return {
        status: 400,
        body: {
          error: "Deposit JSON payload must include 'expected_recipient' and 'receipt'.",
        },
      };
    }

    let result;
    try {
      result = verifyDepositReceipt(payload);
    } catch (err) {
      return { status: 400, body: { error: err?.message || "Invalid deposit verification input." } };
    }
    const summaryLines = [
      `## Deterministic EVM Deposit Verification`,
      `- **Verdict:** \`${result.verdict}\` (\`verified: ${result.verified}\`)`,
      `- **Total Verified Amount:** ${result.total_amount_formatted} (${result.total_amount_atomic} atomic)`,
      `- **Credits:** ${result.credits.length} | **Failed Invariants:** ${result.failed_invariants.length}`,
      `- **Receipt SHA-256:** \`${result.receipt.evidence_sha256}\``,
      "",
      "```json",
      JSON.stringify(result, null, 2),
      "```",
    ];
    return {
      status: 200,
      receiptHash: result.receipt.evidence_sha256,
      body: buildOpenAiCompletion(modelId, summaryLines.join("\n"), userText, result.receipt),
    };
  }

  if (modelId === "council-code-review") {
    const code = extractCodeBlock(userText);
    if (!code) {
      return { status: 400, body: { error: "Skill 'council-code-review' requires non-empty source code." } };
    }
    let result;
    try {
      result = runCouncilCodeReview(code);
    } catch (err) {
      return { status: 400, body: { error: err?.message || "Invalid code review input." } };
    }
    const summaryLines = [
      `## CouncilEngine Offline Static Code Review`,
      `- **Verdict:** \`${result.verdict}\` (Score: **${result.score}/100**)`,
      `- **Findings:** ${result.findings.length}`,
      `- **Receipt SHA-256:** \`${result.receipt.evidence_sha256}\``,
      "",
      ...(result.findings.length === 0
        ? ["All offline CWE, anti-wrapper, and static security checks passed."]
        : result.findings.map(
            (f) => `- **[${f.severity}] ${f.id}${f.line ? ` (line ${f.line})` : ""} — ${f.title}**: ${f.remediation}`
          )),
      "",
      "```json",
      JSON.stringify(result, null, 2),
      "```",
    ];
    return {
      status: 200,
      receiptHash: result.receipt.evidence_sha256,
      body: buildOpenAiCompletion(modelId, summaryLines.join("\n"), userText, result.receipt),
    };
  }

  if (modelId === "shield-treasury-guard") {
    const rawJson = extractCodeBlock(userText);
    let payload;
    try {
      payload = JSON.parse(rawJson);
    } catch {
      return {
        status: 400,
        body: {
          error:
            "Skill 'shield-treasury-guard' expects a valid JSON treasury flow payload ({ chain_id, asset, verified_onchain_inflow_atomic, starting_balance_atomic, events: [...] }) in the user message.",
        },
      };
    }
    let result;
    try {
      result = evaluateTreasuryFlowGuard(payload);
    } catch (err) {
      return { status: 400, body: { error: err?.message || "Invalid treasury flow input." } };
    }
    const summaryLines = [
      `## Layer 2 Treasury Rehearsal & Drain-Ratio Circuit Breaker`,
      `- **Verdict:** \`${result.verdict}\` (\`hitl_required: ${result.hitl_required}\`, \`hitl_state: ${result.hitl_state}\`)`,
      `- **Onchain Conservation:** \`${result.conservation.conserved}\` (unbacked credit excess: ${result.conservation.unbacked_credit_excess_atomic})`,
      `- **Breaches:** ${result.breaches.length}`,
      `- **Receipt SHA-256:** \`${result.receipt.evidence_sha256}\``,
      "",
      ...(result.breaches.length === 0
        ? ["All conservation, drain-ratio, rehearsal, and fan-out invariants passed."]
        : result.breaches.map((b) => `- **[${b.severity}] ${b.id} — ${b.title}**: ${b.detail}`)),
      "",
      "```json",
      JSON.stringify(result, null, 2),
      "```",
    ];
    return {
      status: 200,
      receiptHash: result.receipt.evidence_sha256,
      body: buildOpenAiCompletion(modelId, summaryLines.join("\n"), userText, result.receipt),
    };
  }

  return { status: 400, body: { error: `Unknown deterministic skill '${modelId}'.` } };
}
