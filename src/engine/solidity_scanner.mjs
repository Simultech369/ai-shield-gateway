import crypto from "node:crypto";

export const SOLIDITY_SCAN_RECEIPT_SCHEMA = "dizzy.solidity_scan_receipt.v1";

function sha256Hex(text) {
  return crypto.createHash("sha256").update(String(text ?? ""), "utf8").digest("hex");
}

/**
 * Single linear-time O(N) Solidity comment & string literal masker that replaces comment
 * and string contents with ASCII spaces while preserving exact '\n' positions and quotes.
 * Eliminates inline block-comment evasion (`/* *\/ tx.origin`), multiline comment FPs,
 * URL-in-comment/string FPs, and brace-in-string/comment balanced-scanner spoofing.
 */
export function sanitizeSolidityPreserveLines(source) {
  const len = source.length;
  const out = new Array(len);
  let i = 0;
  while (i < len) {
    const ch = source.charCodeAt(i);
    // Line comment //...
    if (ch === 47 && i + 1 < len && source.charCodeAt(i + 1) === 47) {
      out[i] = " ";
      out[i + 1] = " ";
      i += 2;
      while (i < len && source.charCodeAt(i) !== 10) {
        out[i] = " ";
        i++;
      }
      continue;
    }
    // Block comment /* ... */
    if (ch === 47 && i + 1 < len && source.charCodeAt(i + 1) === 42) {
      out[i] = " ";
      out[i + 1] = " ";
      i += 2;
      while (i < len) {
        if (source.charCodeAt(i) === 42 && i + 1 < len && source.charCodeAt(i + 1) === 47) {
          out[i] = " ";
          out[i + 1] = " ";
          i += 2;
          break;
        }
        out[i] = source.charCodeAt(i) === 10 ? "\n" : " ";
        i++;
      }
      continue;
    }
    // Double-quoted or single-quoted string literal
    if (ch === 34 || ch === 39) {
      const quoteChar = ch;
      out[i] = source[i];
      i++;
      while (i < len) {
        const c = source.charCodeAt(i);
        if (c === 92 && i + 1 < len) {
          // Escaped char inside string
          out[i] = " ";
          out[i + 1] = source.charCodeAt(i + 1) === 10 ? "\n" : " ";
          i += 2;
          continue;
        }
        if (c === quoteChar) {
          out[i] = source[i];
          i++;
          break;
        }
        out[i] = c === 10 ? "\n" : " ";
        i++;
      }
      continue;
    }
    out[i] = source[i];
    i++;
  }
  return out.join("");
}

/**
 * Single O(N) stack pass precomputing matching ')' for every '(' and '}' for every '{'
 * on sanitized code, making all structural block lookups O(1) and immune to O(N * W) DoS.
 */
function buildBalancedPairTable(sanitized) {
  const pairIndex = new Int32Array(sanitized.length).fill(-1);
  const parenStack = [];
  const braceStack = [];
  for (let i = 0; i < sanitized.length; i++) {
    const code = sanitized.charCodeAt(i);
    if (code === 40) {
      parenStack.push(i);
    } else if (code === 41) {
      if (parenStack.length > 0) {
        pairIndex[parenStack.pop()] = i;
      }
    } else if (code === 123) {
      braceStack.push(i);
    } else if (code === 125) {
      if (braceStack.length > 0) {
        pairIndex[braceStack.pop()] = i;
      }
    }
  }
  return pairIndex;
}

function extractIndexedSlice(sanitized, openIndex, pairIndex, maxLen) {
  const closeIndex = pairIndex[openIndex];
  if (closeIndex === -1 || closeIndex - openIndex > maxLen) return null;
  return {
    text: sanitized.slice(openIndex + 1, closeIndex),
    endIndex: closeIndex,
  };
}

const INVARIANT_RULES = [
  {
    id: "TX_ORIGIN_USAGE",
    severity: "HIGH",
    title: "Vulnerable Authorization via tx.origin",
    pattern: /\btx\.origin\b/g,
    description: "tx.origin was detected in authorization logic. Use msg.sender instead to prevent phishing attacks.",
    remediation: "Replace tx.origin with msg.sender.",
  },
  {
    id: "UNCHECKED_ERC20_RETURN",
    severity: "MEDIUM",
    title: "Unchecked ERC-20 Transfer Return Value",
    // Requires >=2 comma-separated arguments so 1-arg native ETH `payable(to).transfer(wei);` never false-positives
    pattern:
      /^[ \t]{0,64}(?!(?:return|require|assert|if)\b)(?![^\n;=]{1,96}=[^=])(?:IERC20[ \t]{0,4}\([^;\n()]{1,64}\)|[a-zA-Z_$][a-zA-Z0-9_$.]{0,64})[ \t]{0,4}\.[ \t]{0,4}(?:transfer|transferFrom)[ \t]{0,4}\([^;\n,]{1,80},[^;\n]{1,120}\)[ \t]{0,4};/gm,
    description: "ERC-20 transfer/transferFrom call without checking return value or using SafeERC20.",
    remediation: "Use OpenZeppelin's SafeERC20 (safeTransfer/safeTransferFrom) to handle non-standard tokens.",
  },
  {
    id: "UNPROTECTED_SELFDESTRUCT",
    severity: "CRITICAL",
    title: "Deprecated / Dangerous selfdestruct Usage",
    pattern: /\b(?:selfdestruct|suicide)[ \t]{0,8}\(/g,
    description: "selfdestruct is deprecated (EIP-6049 / EIP-6780) and can permanently freeze contract funds if unprotected.",
    remediation: "Remove selfdestruct or restrict to multisig governance.",
  },
  {
    id: "FLOATING_PRAGMA",
    severity: "LOW",
    title: "Floating Compiler Pragma",
    pattern: /\bpragma[ \t]{1,8}solidity[ \t]{1,8}\^/g,
    description: "Contracts should be deployed with the exact same compiler version they were tested against.",
    remediation: "Lock pragma to an exact version (e.g. pragma solidity 0.8.24;).",
  },
  {
    id: "DIVISION_BEFORE_MULTIPLICATION",
    severity: "MEDIUM",
    title: "Potential Precision Loss (Division Before Multiplication)",
    pattern: /\/[ \t]{0,8}[a-zA-Z0-9_().]{1,64}[ \t]{0,8}\*[ \t]{0,8}[a-zA-Z0-9_().]{1,64}/g,
    description: "Integer division before multiplication discards the remainder, compounding rounding errors.",
    remediation: "Perform all multiplications before divisions where possible.",
  },
  {
    id: "INLINE_ASSEMBLY_USAGE",
    severity: "LOW",
    title: "Inline Assembly (assembly { ... })",
    pattern: /\bassembly[ \t\r\n]{0,16}(?:\([ \t"a-zA-Z0-9_-]{0,32}\)[ \t\r\n]{0,16})?\{/g,
    description: "Inline assembly bypasses Solidity memory safety and type checking.",
    remediation: "Verify assembly memory safety annotations and ensure proper memory pointer management.",
  },
  {
    id: "HARDCODED_18_DECIMALS_MULTI_ASSET",
    severity: "HIGH",
    title: "Hardcoded 18-Decimal Scaling on Multi-Asset Token Math",
    pattern:
      /\b(?:usdc|usdt|cbbtc|wbtc)\w{0,64}[^;\n]{0,120}(?:1e18|10[ \t]{0,8}\*\*[ \t]{0,8}18|1000000000000000000)\b|(?:1e18|10[ \t]{0,8}\*\*[ \t]{0,8}18|1000000000000000000)[^;\n]{0,120}\b(?:usdc|usdt|cbbtc|wbtc)\w{0,64}/gi,
    description:
      "Hardcoded 18-decimal constant combined with non-18-decimal assets (USDC=6, cbBTC/WBTC=8) can cause 10^10x-10^12x accounting mis-crediting.",
    remediation:
      "Normalize amounts using the token's canonical decimals (6 for USDC, 8 for cbBTC) rather than assuming 1e18.",
  },
];

const LOOP_HEADER_RE = /\b(?:for|while)[ \t]{0,8}\(/g;
const FUNCTION_HEADER_RE = /\bfunction[ \t]{1,8}([a-zA-Z_][a-zA-Z0-9_]{0,63})[ \t]{0,8}\(/g;
// 7 regex rules + 2 balanced structural rules (DELEGATECALL_IN_LOOP, MISSING_ZERO_ADDRESS_CHECK) + 3 deposit rules = 12
const STRUCTURAL_AND_DEPOSIT_RULES_COUNT = 5;

function buildNewlineOffsets(source) {
  const offsets = [0];
  for (let i = 0; i < source.length; i++) {
    if (source.charCodeAt(i) === 10) offsets.push(i + 1);
  }
  return offsets;
}

function lineNumberAt(offsets, index) {
  let lo = 0;
  let hi = offsets.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    if (offsets[mid] <= index) lo = mid + 1;
    else hi = mid - 1;
  }
  return Math.max(1, hi + 1);
}

/**
 * O(N) balanced scanner for delegatecall inside braced or single-statement braceless for/while loops.
 */
function scanLoopsForDelegatecall(sanitized, rawLines, lineOffsets, pairIndex) {
  const issues = [];
  for (const match of sanitized.matchAll(LOOP_HEADER_RE)) {
    const openParenIdx = match.index + match[0].length - 1;
    const condSlice = extractIndexedSlice(sanitized, openParenIdx, pairIndex, 512);
    if (!condSlice) continue;

    const afterCond = condSlice.endIndex + 1;
    const headWindow = sanitized.slice(afterCond, afterCond + 513);
    const relBrace = headWindow.indexOf("{");
    const relSemi = headWindow.indexOf(";");

    let loopBodyText = null;
    if (relBrace !== -1 && relBrace <= 64 && (relSemi === -1 || relBrace < relSemi)) {
      const bodySlice = extractIndexedSlice(sanitized, afterCond + relBrace, pairIndex, 16_384);
      if (bodySlice) loopBodyText = bodySlice.text;
    } else if (relSemi !== -1 && relSemi <= 512) {
      // Braceless single-statement loop: `for (...) target.delegatecall(data);`
      loopBodyText = headWindow.slice(0, relSemi);
    }

    if (loopBodyText && /\.delegatecall[ \t]{0,8}\(/.test(loopBodyText)) {
      const lineNumber = lineNumberAt(lineOffsets, match.index);
      const snippet = rawLines[lineNumber - 1] ? rawLines[lineNumber - 1].trim() : "";
      issues.push({
        rule_id: "DELEGATECALL_IN_LOOP",
        severity: "CRITICAL",
        title: "Delegatecall Inside Loop",
        line: lineNumber,
        snippet,
        description: "Executing delegatecall inside a loop can lead to catastrophic state corruption or reentrancy.",
        remediation: "Avoid delegatecall in loops or strictly validate storage slot modifications.",
      });
    }
  }
  return issues;
}

/**
 * O(N) function-level analyzer checking ALL typed parameters via matchAll and rejecting
 * semicolon-terminated interface signatures.
 */
function scanFunctions(sanitized, rawLines, lineOffsets, pairIndex) {
  const issues = [];
  for (const match of sanitized.matchAll(FUNCTION_HEADER_RE)) {
    const fnName = match[1];
    const fnNameLower = fnName.toLowerCase();
    const isSetterOrInit = /^(?:set|init)[A-Z]/.test(fnName);
    const isDepositFn = fnNameLower.includes("deposit");
    if (!isSetterOrInit && !isDepositFn) continue;

    const openParenIdx = match.index + match[0].length - 1;
    const paramsSlice = extractIndexedSlice(sanitized, openParenIdx, pairIndex, 1024);
    if (!paramsSlice) continue;

    const afterParams = paramsSlice.endIndex + 1;
    const headerTail = sanitized.slice(afterParams, afterParams + 257);
    const relBrace = headerTail.indexOf("{");
    if (relBrace === -1) continue;
    // Reject interface/abstract function declarations ending in `;` before `{`
    const relSemi = headerTail.indexOf(";");
    if (relSemi !== -1 && relSemi < relBrace) continue;
    const braceStart = afterParams + relBrace;

    const bodySlice = extractIndexedSlice(sanitized, braceStart, pairIndex, 16_384);
    if (!bodySlice) continue;

    const lineNumber = lineNumberAt(lineOffsets, match.index);
    const snippet = rawLines[lineNumber - 1] ? rawLines[lineNumber - 1].trim() : "";
    const params = paramsSlice.text;
    const body = bodySlice.text;

    if (isSetterOrInit) {
      const addrParams = params.matchAll(/\baddress[ \t]{1,8}(?:payable[ \t]{1,8})?([a-zA-Z_][a-zA-Z0-9_]{0,63})\b/g);
      for (const addrMatch of addrParams) {
        const addrParam = addrMatch[1];
        const zeroCheckPattern = new RegExp(
          `(?:\\b${addrParam}[ \\t]{0,8}(?:!=|==)[ \\t]{0,8}address[ \\t]{0,8}\\([ \\t]{0,8}0[ \\t]{0,8}\\)|address[ \\t]{0,8}\\([ \\t]{0,8}0[ \\t]{0,8}\\)[ \\t]{0,8}(?:!=|==)[ \\t]{0,8}\\b${addrParam}\\b)`
        );
        if (!zeroCheckPattern.test(body)) {
          issues.push({
            rule_id: "MISSING_ZERO_ADDRESS_CHECK",
            severity: "LOW",
            title: "Potential Missing Zero Address Validation",
            line: lineNumber,
            snippet,
            description:
              "Address setter function does not appear to check for address(0), risking black-holing governance or fees.",
            remediation: "Add require(newAddress != address(0), 'Zero address prohibited');",
          });
          break;
        }
      }
    }

    if (!isDepositFn) continue;

    // Rule A: transferFrom/safeTransferFrom in deposit handler without balanceOf(address(this)) delta check
    if (
      /\b(?:safeTransferFrom|transferFrom)[ \t]{0,8}\(/.test(body) &&
      !/balanceOf[ \t]{0,8}\([ \t]{0,8}address[ \t]{0,8}\([ \t]{0,8}this[ \t]{0,8}\)[ \t]{0,8}\)/.test(body)
    ) {
      issues.push({
        rule_id: "DEPOSIT_UNVERIFIED_BALANCE_DELTA",
        severity: "HIGH",
        title: "Deposit Crediting Without Actual Balance Delta Check",
        line: lineNumber,
        snippet,
        description:
          "Deposit handler pulls ERC-20 tokens via transferFrom without measuring the actual balanceOf(address(this)) delta, risking phantom or fee-on-transfer ledger over-crediting.",
        remediation:
          "Record uint256 before = token.balanceOf(address(this)) before transferFrom and credit (token.balanceOf(address(this)) - before).",
      });
    }

    // Rule B: arbitrary token address parameter (any param position) without allowlist/registry validation
    const tokenParamMatches = params.matchAll(/\b(?:address|IERC20)[ \t]{1,8}([a-zA-Z_][a-zA-Z0-9_]{0,63})\b/g);
    for (const tokenParamMatch of tokenParamMatches) {
      const paramName = tokenParamMatch[1];
      if (!paramName.toLowerCase().includes("token")) continue;
      const allowlistPattern = new RegExp(
        `(?:allowedTokens|supportedTokens|isAllowedToken|whitelist|allowlist|tokenRegistry)[ \\t]{0,8}\\[[ \\t]{0,8}${paramName}[ \\t]{0,8}\\]`,
        "i"
      );
      if (!allowlistPattern.test(body)) {
        issues.push({
          rule_id: "ARBITRARY_TOKEN_DEPOSIT_UNALLOWLISTED",
          severity: "CRITICAL",
          title: "Unvalidated Token Address in Deposit Handler",
          line: lineNumber,
          snippet,
          description:
            "Deposit function accepts an arbitrary token parameter without checking an explicit allowlist/registry, enabling spoofed fake-USDC or fake-cbBTC deposit crediting.",
          remediation:
            "Strictly require(allowedTokens[token], 'Unsupported token') against canonical token contract addresses before crediting balances.",
        });
        break;
      }
    }

    // Rule C: credit/finalize/process deposit function accepting txHash/depositId/nonce (any param position) without consumed-ID mapping check
    if (/^(?:credit|finalize|process)/i.test(fnName)) {
      const idParamMatches = params.matchAll(
        /\b(?:bytes32|uint256|string(?:[ \t]{1,8}(?:memory|calldata))?)[ \t]{1,8}([a-zA-Z_][a-zA-Z0-9_]{0,63})\b/g
      );
      for (const idParamMatch of idParamMatches) {
        const idName = idParamMatch[1];
        if (!/(?:txhash|depositid|nonce|id)/i.test(idName)) continue;
        const consumedPattern = new RegExp(`\\[[ \\t]{0,8}${idName}[ \\t]{0,8}\\]`);
        if (!consumedPattern.test(body)) {
          issues.push({
            rule_id: "DEPOSIT_CREDIT_MISSING_REPLAY_GUARD",
            severity: "CRITICAL",
            title: "Deposit Credit / Finalization Missing Consumed-ID Replay Guard",
            line: lineNumber,
            snippet,
            description:
              "Deposit crediting function accepts a txHash/depositId/nonce without checking or marking it consumed in storage, risking repeated crediting of the same deposit.",
            remediation:
              "Check require(!processedDeposits[depositId], 'Already credited') and set processedDeposits[depositId] = true before mutating balances.",
          });
          break;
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

  const rawLines = sourceCode.split("\n");
  const sanitized = sanitizeSolidityPreserveLines(sourceCode);
  const lineOffsets = buildNewlineOffsets(sanitized);
  const pairIndex = buildBalancedPairTable(sanitized);
  const issues = [];
  const checksRun = INVARIANT_RULES.length + STRUCTURAL_AND_DEPOSIT_RULES_COUNT;

  for (const rule of INVARIANT_RULES) {
    const matches = sanitized.matchAll(rule.pattern);
    for (const match of matches) {
      const matchIndex = match.index || 0;
      const lineNumber = lineNumberAt(lineOffsets, matchIndex);
      const snippet = rawLines[lineNumber - 1] ? rawLines[lineNumber - 1].trim() : "";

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

  issues.push(...scanLoopsForDelegatecall(sanitized, rawLines, lineOffsets, pairIndex));
  issues.push(...scanFunctions(sanitized, rawLines, lineOffsets, pairIndex));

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
  if (score < 50 || issues.some((i) => i.severity === "CRITICAL")) {
    posture = "FAIL_HIGH_RISK";
  } else if (score < 80 || issues.some((i) => i.severity === "HIGH")) {
    posture = "NEEDS_REVIEW";
  }

  const contentSha256 = sha256Hex(sourceCode);
  const scanTimestamp = new Date().toISOString();

  const receipt = {
    schema_version: SOLIDITY_SCAN_RECEIPT_SCHEMA,
    timestamp: scanTimestamp,
    source_sha256: contentSha256,
    total_lines: rawLines.length,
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
