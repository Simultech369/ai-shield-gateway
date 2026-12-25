import assert from "node:assert/strict";
import { scanSolidityCode, SOLIDITY_SCAN_RECEIPT_SCHEMA } from "../src/engine/solidity_scanner.mjs";

console.log("=== Testing Solidity Invariant Scanner Engine ===");

// 1. Scan vulnerable contract
const vulnerableCode = `
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract VulnerableBank {
    address public owner;
    
    function setOwner(address newOwner) external {
        owner = newOwner;
    }

    function withdraw() external {
        require(tx.origin == owner, "Not owner");
        selfdestruct(payable(owner));
    }
}
`;

const res = scanSolidityCode(vulnerableCode);
assert.equal(res.success, true);
assert(res.total_issues >= 3, `Expected at least 3 issues, got ${res.total_issues}`);
assert(res.issues.some(i => i.rule_id === "TX_ORIGIN_USAGE"));
assert(res.issues.some(i => i.rule_id === "UNPROTECTED_SELFDESTRUCT"));
assert(res.issues.some(i => i.rule_id === "FLOATING_PRAGMA"));
assert.equal(res.posture, "FAIL_HIGH_RISK");
assert.equal(res.receipt.schema_version, SOLIDITY_SCAN_RECEIPT_SCHEMA);
assert(res.receipt.evidence_sha256.length === 64);
console.log("✔ Detected critical and high severity Solidity vulnerabilities correctly");

// 2. Scan clean contract
const secureCode = `
// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract SecureVault {
    address public immutable owner;

    constructor() {
        owner = msg.sender;
    }

    function checkOwner() external view returns (bool) {
        return msg.sender == owner;
    }
}
`;

const secureRes = scanSolidityCode(secureCode);
assert.equal(secureRes.success, true);
assert.equal(secureRes.total_issues, 0);
assert.equal(secureRes.security_score, 100);
assert.equal(secureRes.posture, "PASSED");
console.log("✔ Clean contract awarded 100/100 score and PASSED posture");

// 3. Deposit-processing & multi-decimal USDC/cbBTC vulnerability detection
const vulnerableDepositCode = `
// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract VulnerableExchangeDeposit {
    mapping(address => uint256) public balances;

    function depositToken(address token, uint256 amount) external {
        IERC20(token).transferFrom(msg.sender, address(this), amount);
        balances[msg.sender] += amount;
    }

    function creditDeposit(bytes32 depositId, address user, uint256 usdcAmount) external {
        uint256 scaled = usdcAmount * 1e18;
        balances[user] += scaled;
    }
}
`;
const depRes = scanSolidityCode(vulnerableDepositCode);
assert.equal(depRes.success, true);
assert.equal(depRes.posture, "FAIL_HIGH_RISK");
assert(depRes.issues.some((i) => i.rule_id === "DEPOSIT_UNVERIFIED_BALANCE_DELTA"));
assert(depRes.issues.some((i) => i.rule_id === "ARBITRARY_TOKEN_DEPOSIT_UNALLOWLISTED"));
assert(depRes.issues.some((i) => i.rule_id === "HARDCODED_18_DECIMALS_MULTI_ASSET"));
assert(depRes.issues.some((i) => i.rule_id === "DEPOSIT_CREDIT_MISSING_REPLAY_GUARD"));
console.log("✔ Detected deposit-processing and multi-decimal USDC/cbBTC invariant flaws");

// 4. Adversarial ReDoS benchmark (200 KB repeated deposit/param tokens must scan in <500ms)
{
  const adversarial = [
    "function " + "creditDeposit".repeat(1500) + "!",
    "function creditDeposit(" + "uint256 id ".repeat(5000),
    "function depositToken(" + "address token ".repeat(5000),
    "uint256 usdc" + "a".repeat(50_000) + ";",
  ].join("\n");
  const t0 = performance.now();
  scanSolidityCode(adversarial);
  const elapsed = performance.now() - t0;
  assert(elapsed < 500, `Expected linear-time Solidity scan (<500ms), got ${elapsed.toFixed(1)}ms`);
  console.log(`✔ Linear-time Solidity scanner ReDoS guard passed (${elapsed.toFixed(1)}ms on ${(adversarial.length / 1024).toFixed(0)} KB adversarial input)`);
}

console.log("ALL SOLIDITY SCANNER TESTS PASSED CLEANLY!");
