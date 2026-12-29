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
assert(depRes.issues.some((i) => i.rule_id === "UNCHECKED_ERC20_RETURN"));
assert(depRes.issues.some((i) => i.rule_id === "ARBITRARY_TOKEN_DEPOSIT_UNALLOWLISTED"));
assert(depRes.issues.some((i) => i.rule_id === "HARDCODED_18_DECIMALS_MULTI_ASSET"));
assert(depRes.issues.some((i) => i.rule_id === "DEPOSIT_CREDIT_MISSING_REPLAY_GUARD"));
console.log("✔ Detected deposit-processing, unchecked ERC-20 return, and multi-decimal USDC/cbBTC invariant flaws");

// 3b. NatSpec docblocks with ratios/slashes and custom-error zero-address guards produce zero false positives
{
  const cleanModernSolidity = `
// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/**
 * @title ModernVault
 * @dev Computes share/asset ratio a/b
 * value scaled safely before division.
 */
contract ModernVault {
    error ZeroAddress();
    address public treasury;

    function setTreasury(address newTreasury) external {
        if (newTreasury == address(0)) revert ZeroAddress();
        treasury = newTreasury;
    }
}
`;
  const modRes = scanSolidityCode(cleanModernSolidity);
  assert.equal(modRes.total_issues, 0, `Expected 0 false positives, got ${JSON.stringify(modRes.issues)}`);

  // Interface declarations + 1-arg native ETH payable(to).transfer(wei) + multiline /* tx.origin */ comments must NOT false-positive
  const cleanEdgeSolidity = `
// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/*
  Historical note: never use tx.origin or selfdestruct(x) in production contracts.
*/
interface IDepositVault {
    function deposit(address token, uint256 amount) external;
}

contract NativeEthPayout {
    function payout(address payable recipient, uint256 weiAmount) external {
        recipient.transfer(weiAmount);
    }
}
`;
  const edgeCleanRes = scanSolidityCode(cleanEdgeSolidity);
  assert.equal(edgeCleanRes.total_issues, 0, `Expected 0 FPs on interface/ETH-transfer/comments, got ${JSON.stringify(edgeCleanRes.issues)}`);

  // Inline /* */ prefix evasion, string "}" brace spoofing, 2nd-param token/txHash, and braceless loop delegatecall MUST all be caught
  const evasionSolidity = `
// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract EvasionAttempt {
    mapping(address => uint256) public balances;

    function auth() external view {
        /* inline bypass attempt */ require(tx.origin == msg.sender);
    }

    function deposit(address recipient, address token, uint256 amount) external {
        string memory fakeClose = "}"; // }
        IERC20(token).safeTransferFrom(msg.sender, address(this), amount);
        balances[recipient] += amount;
    }

    function creditDeposit(uint256 amount, bytes32 txHash) external {
        string memory fakeBrace = "}";
        balances[msg.sender] += amount;
    }

    function runLoop(address target, bytes calldata data) external {
        for (uint256 i = 0; i < 2; i++) target.delegatecall(data);
    }
}
`;
  const evasionRes = scanSolidityCode(evasionSolidity);
  assert(evasionRes.issues.some((i) => i.rule_id === "TX_ORIGIN_USAGE"), "Inline /* */ comment prefix must not evade TX_ORIGIN_USAGE");
  assert(evasionRes.issues.some((i) => i.rule_id === "DEPOSIT_UNVERIFIED_BALANCE_DELTA"), "String '}' must not evade balance delta check");
  assert(evasionRes.issues.some((i) => i.rule_id === "ARBITRARY_TOKEN_DEPOSIT_UNALLOWLISTED"), "2nd-param token must be checked");
  assert(evasionRes.issues.some((i) => i.rule_id === "DEPOSIT_CREDIT_MISSING_REPLAY_GUARD"), "2nd-param txHash must be checked");
  assert(evasionRes.issues.some((i) => i.rule_id === "DELEGATECALL_IN_LOOP"), "Braceless loop delegatecall must be detected");
  console.log("✔ Comment/string sanitizer, multi-param deposit rules, interface/ETH-transfer FP guards, and braceless loops verified");
}

// 4. Adversarial ReDoS & O(N*W) balanced-slice DoS benchmark (500 KB+ hostile inputs including 33,333 'for(){' must scan in <250ms)
{
  const adversarial = [
    "function " + "creditDeposit".repeat(1500) + "!",
    "function creditDeposit(" + "uint256 id ".repeat(5000),
    "function depositToken(" + "address token ".repeat(5000),
    "function setOwner(" + "address x ".repeat(6000),
    "for(){".repeat(33_333),
    "function setA(){".repeat(8000),
    "uint256 usdc" + "a".repeat(50_000) + ";",
  ].join("\n");
  const t0 = performance.now();
  scanSolidityCode(adversarial);
  const elapsed = performance.now() - t0;
  assert(elapsed < 250, `Expected linear-time Solidity scan (<250ms), got ${elapsed.toFixed(1)}ms`);
  console.log(`✔ Linear-time O(N) Int32Array Solidity scanner DoS guard passed (${elapsed.toFixed(1)}ms on ${(adversarial.length / 1024).toFixed(0)} KB adversarial input)`);
}

console.log("ALL SOLIDITY SCANNER TESTS PASSED CLEANLY!");
