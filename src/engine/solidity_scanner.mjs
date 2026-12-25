import crypto from "node:crypto";

export const SOLIDITY_SCAN_RECEIPT_SCHEMA = "dizzy.solidity_scan_receipt.v1";

function sha256Hex(text) {
  return crypto.createHash("sha256").update(String(text ?? ""), "utf8").digest("hex");
}

const INVARIANT_RULES = [
  {
    id: "TX_ORIGIN_USAGE",
    severity: "HIGH",
    title: "Vulnerable Authorization via tx.origin",
    pattern: /tx\.origin/g,
    description: "tx.origin was detected in authorization logic. Use msg.sender instead to prevent phishing attacks.",
    remediation: "Replace tx.origin with msg.sender.",
  },
  {
    id: "UNCHECKED_ERC20_RETURN",
    severity: "MEDIUM",
    title: "Unchecked ERC-20 Transfer Return Value",
    pattern: /(?<!SafeERC20\.)(?<!IERC20\.)(?<!\b(?:bool\s+[a-zA-Z0-9_]+\s*=\s*))(?:\.[a-zA-Z0-9_]+\s*\.\s*(?:transfer|transferFrom)\s*\([^;)]+\);)/g,
    description: "ERC-20 transfer/transferFrom call without checking return value or using SafeERC20.",
    remediation: "Use OpenZeppelin's SafeERC20 (safeTransfer/safeTransferFrom) to handle non-standard tokens.",
  },
  {
    id: "DELEGATECALL_IN_LOOP",
    severity: "CRITICAL",
    title: "Delegatecall Inside Loop",
    pattern: /(?:for|while)\s*\([^)]*\)\s*\{[^}]*\.delegatecall\s*\(/gs,
    description: "Executing delegatecall inside a loop can lead to catastrophic state corruption or reentrancy.",
    remediation: "Avoid delegatecall in loops or strictly validate storage slot modifications.",
  },
  {
    id: "UNPROTECTED_SELFDESTRUCT",
    severity: "CRITICAL",
    title: "Deprecated / Dangerous selfdestruct Usage",
    pattern: /\b(?:selfdestruct|suicide)\s*\(/g,
    description: "selfdestruct is deprecated (EIP-6049 / EIP-6780) and can permanently freeze contract funds if unprotected.",
    remediation: "Remove selfdestruct or restrict to multisig governance.",
  },
  {
    id: "FLOATING_PRAGMA",
    severity: "LOW",
    title: "Floating Compiler Pragma",
    pattern: /pragma\s+solidity\s+\^/g,
    description: "Contracts should be deployed with the exact same compiler version they were tested against.",
    remediation: "Lock pragma to an exact version (e.g. pragma solidity 0.8.24;).",
  },
  {
    id: "DIVISION_BEFORE_MULTIPLICATION",
    severity: "MEDIUM",
    title: "Potential Precision Loss (Division Before Multiplication)",
    pattern: /\/\s*[a-zA-Z0-9_().]+\s*\*\s*[a-zA-Z0-9_().]+/g,
    description: "Integer division before multiplication discards the remainder, compounding rounding errors.",
    remediation: "Perform all multiplications before divisions where possible.",
  },
  {
    id: "MISSING_ZERO_ADDRESS_CHECK",
    severity: "LOW",
    title: "Potential Missing Zero Address Validation",
    pattern: /function\s+(?:set[A-Z][a-zA-Z0-9_]*|init[A-Z][a-zA-Z0-9_]*)\s*\([^)]*address\s+([a-zA-Z0-9_]+)[^)]*\)[^{]*\{(?![^}]*require\s*\(\s*\1\s*!=\s*address\s*\(\s*0\s*\))/gs,
    description: "Address setter function does not appear to check for address(0), risking black-holing governance or fees.",
    remediation: "Add require(newAddress != address(0), 'Zero address prohibited');",
  },
  {
    id: "INLINE_ASSEMBLY_USAGE",
    severity: "LOW",
    title: "Inline Assembly (assembly { ... })",
    pattern: /\bassembly\s*\{/g,
    description: "Inline assembly bypasses Solidity memory safety and type checking.",
    remediation: "Verify assembly memory safety annotations and ensure proper memory pointer management.",
  },
  {
    id: "HARDCODED_18_DECIMALS_MULTI_ASSET",
    severity: "HIGH",
    title: "Hardcoded 18-Decimal Scaling on Multi-Asset Token Math",
    pattern: /\b(?:usdc|usdt|cbbtc|wbtc)\w{0,64}[^;\n]{0,120}(?:1e18|10\s{0,8}\*\*\s{0,8}18|1000000000000000000)\b|(?:1e18|10\s{0,8}\*\*\s{0,8}18|1000000000000000000)[^;\n]{0,120}\b(?:usdc|usdt|cbbtc|wbtc)\w{0,64}/gi,
    description: "Hardcoded 18-decimal constant combined with non-18-decimal assets (USDC=6, cbBTC/WBTC=8) can cause 10^10x-10^12x accounting mis-crediting.",
    remediation: "Normalize amounts using the token's canonical decimals (6 for USDC, 8 for cbBTC) rather than assuming 1e18.",
  },
];

const FUNCTION_HEADER_RE = /\bfunction\s{1,8}([a-zA-Z_][a-zA-Z0-9_]{0,63})\s{0,8}\(/g;
const DEPOSIT_FUNCTION_RULES_COUNT = 3;

function extractBalancedSlice(source, openIndex, openChar, closeChar, maxLen) {
  let depth = 0;
  const endLimit = Math.min(source.length, openIndex + maxLen);
  for (let i = openIndex; i < endLimit; i++) {
    const ch = source[i];
    if (ch === openChar) depth++;
    else if (ch === closeChar) {
      depth--;
      if (depth === 0) return { text: source.slice(openIndex + 1, i), endIndex: i };
    }
  }
  return null;
}

/**
 * Linear-time function-level analyzer for deposit-processing invariants
 * (zero backtracking / ReDoS-immune even on 200 KB+ adversarial inputs).
 */
function scanDepositFunctions(sourceCode, lines) {
  const issues = [];
  for (const match of sourceCode.matchAll(FUNCTION_HEADER_RE)) {
    const fnName = match[1];
    const fnNameLower = fnName.toLowerCase();
    if (!fnNameLower.includes("deposit")) continue;

    const openParenIdx = match.index + match[0].length - 1;
    const paramsSlice = extractBalancedSlice(sourceCode, openParenIdx, "(", ")", 1024);
    if (!paramsSlice) continue;

    const braceStart = sourceCode.indexOf("{", paramsSlice.endIndex + 1);
    if (braceStart === -1 || braceStart - paramsSlice.endIndex > 256) continue;
    const bodySlice = extractBalancedSlice(sourceCode, braceStart, "{", "}", 8192);
    if (!bodySlice) continue;

    const lineNumber = sourceCode.slice(0, match.index).split("\n").length;
    const snippet = lines[lineNumber - 1] ? lines[lineNumber - 1].trim() : "";
    const params = paramsSlice.text;
    const body = bodySlice.text;

    // Rule A: transferFrom/safeTransferFrom in deposit handler without balanceOf(address(this)) delta check
    if (/\b(?:safeTransferFrom|transferFrom)\s{0,8}\(/.test(body) && !/balanceOf\s{0,8}\(\s{0,8}address\s{0,8}\(\s{0,8}this\s{0,8}\)\s{0,8}\)/.test(body)) {
      issues.push({
        rule_id: "DEPOSIT_UNVERIFIED_BALANCE_DELTA",
        severity: "HIGH",
        title: "Deposit Crediting Without Actual Balance Delta Check",
        line: lineNumber,
        snippet,
        description: "Deposit handler pulls ERC-20 tokens via transferFrom without measuring the actual balanceOf(address(this)) delta, risking phantom or fee-on-transfer ledger over-crediting.",
        remediation: "Record uint256 before = token.balanceOf(address(this)) before transferFrom and credit (token.balanceOf(address(this)) - before).",
      });
    }

    // Rule B: arbitrary token address parameter without allowlist/registry validation
    const tokenParamMatch = params.match(/\b(?:address|IERC20)\s{1,8}([a-zA-Z_][a-zA-Z0-9_]{0,63})/);
    if (tokenParamMatch && tokenParamMatch[1].toLowerCase().includes("token")) {
      const paramName = tokenParamMatch[1];
      const allowlistPattern = new RegExp(`(?:allowedTokens|supportedTokens|isAllowedToken|whitelist|allowlist|tokenRegistry)\\s{0,8}\\[\\s{0,8}${paramName}\\s{0,8}\\]`, "i");
      if (!allowlistPattern.test(body)) {
        issues.push({
          rule_id: "ARBITRARY_TOKEN_DEPOSIT_UNALLOWLISTED",
          severity: "CRITICAL",
          title: "Unvalidated Token Address in Deposit Handler",
          line: lineNumber,
          snippet,
          description: "Deposit function accepts an arbitrary token parameter without checking an explicit allowlist/registry, enabling spoofed fake-USDC or fake-cbBTC deposit crediting.",
          remediation: "Strictly require(allowedTokens[token], 'Unsupported token') against canonical token contract addresses before crediting balances.",
        });
      }
    }

    // Rule C: credit/finalize/process deposit function accepting txHash/depositId/nonce without consumed-ID mapping check
    if (/^(?:credit|finalize|process)/i.test(fnName)) {
      const idParamMatch = params.match(/\b(?:bytes32|uint256|string(?:\s{1,8}(?:memory|calldata))?)\s{1,8}([a-zA-Z_][a-zA-Z0-9_]{0,63})/);
      if (idParamMatch && /(?:txhash|depositid|nonce|id)/i.test(idParamMatch[1])) {
        const idName = idParamMatch[1];
        const consumedPattern = new RegExp(`\\[\\s{0,8}${idName}\\s{0,8}\\]`);
        if (!consumedPattern.test(body)) {
          issues.push({
            rule_id: "DEPOSIT_CREDIT_MISSING_REPLAY_GUARD",
            severity: "CRITICAL",
            title: "Deposit Credit / Finalization Missing Consumed-ID Replay Guard",
            line: lineNumber,
            snippet,
            description: "Deposit crediting function accepts a txHash/depositId/nonce without checking or marking it consumed in storage, risking repeated crediting of the same deposit.",
            remediation: "Check require(!processedDeposits[depositId], 'Already credited') and set processedDeposits[depositId] = true before mutating balances.",
          });
        }
      }
    }
  }
  return issues;
}

export function scanSolidityCode(sourceCode, options = {}) {
  if (typeof sourceCode !== "string" || !sourceCode.trim()) {
    throw new Error("Missing or empty Solidity source code string.");
  }

  const lines = sourceCode.split("\n");
  const issues = [];
  const checksRun = INVARIANT_RULES.length + DEPOSIT_FUNCTION_RULES_COUNT;

  for (const rule of INVARIANT_RULES) {
    const matches = sourceCode.matchAll(rule.pattern);
    for (const match of matches) {
      const matchIndex = match.index || 0;
      const lineNumber = sourceCode.slice(0, matchIndex).split("\n").length;
      const snippet = lines[lineNumber - 1] ? lines[lineNumber - 1].trim() : "";

      issues.push({
        rule_id: rule.id,
        severity: rule.severity,
        title: rule.title,
        line: lineNumber,
        snippet,
        description: rule.description,
        remediation: rule.remediation,
      });
    }
  }

  issues.push(...scanDepositFunctions(sourceCode, lines));

  // Calculate security score
  let score = 100;
  for (const issue of issues) {
    if (issue.severity === "CRITICAL") score -= 30;
    else if (issue.severity === "HIGH") score -= 15;
    else if (issue.severity === "MEDIUM") score -= 8;
    else if (issue.severity === "LOW") score -= 3;
  }
  score = Math.max(0, Math.min(100, score));

  // Determine overall posture
  let posture = "PASSED";
  if (score < 50 || issues.some(i => i.severity === "CRITICAL")) {
    posture = "FAIL_HIGH_RISK";
  } else if (score < 80 || issues.some(i => i.severity === "HIGH")) {
    posture = "NEEDS_REVIEW";
  }

  const contentSha256 = sha256Hex(sourceCode);
  const scanTimestamp = new Date().toISOString();

  const receipt = {
    schema_version: SOLIDITY_SCAN_RECEIPT_SCHEMA,
    timestamp: scanTimestamp,
    source_sha256: contentSha256,
    total_lines: lines.length,
    rules_evaluated: checksRun,
    issues_found: issues.length,
    security_score: score,
    posture,
  };

  receipt.evidence_sha256 = sha256Hex(JSON.stringify(receipt));

  return {
    success: true,
    posture,
    security_score: score,
    total_issues: issues.length,
    issues,
    receipt,
  };
}
