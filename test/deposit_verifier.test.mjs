import assert from "node:assert/strict";
import { CANONICAL_TOKENS, ERC20_TRANSFER_TOPIC, verifyDepositReceipt } from "../src/engine/deposit_verifier.mjs";

const RECIPIENT = "0x487f865212902e176ba60ec0573b87859e59b271";
const SENDER = "0x1111111111111111111111111111111111111111";
const TX_HASH = "0x" + "ab".repeat(32);

function padAddr(addr) {
  return "0x" + addr.toLowerCase().replace("0x", "").padStart(64, "0");
}

function encodeUint256(val) {
  return "0x" + BigInt(val).toString(16).padStart(64, "0");
}

function runTests() {
  console.log("=== Testing Deposit-Processing Receipt Verifier Engine ===");

  // 1. Valid Base Mainnet USDC deposit (6 decimals: 25.5 USDC = 25_500_000)
  {
    const res = verifyDepositReceipt({
      chain_id: "8453",
      asset: "USDC",
      expected_recipient: RECIPIENT,
      min_confirmations: 12,
      current_block: 100020,
      receipt: {
        transactionHash: TX_HASH,
        blockNumber: "0x186a0", // 100000 -> 21 confirmations
        status: "0x1",
        logs: [
          {
            address: CANONICAL_TOKENS["8453"].USDC.address,
            logIndex: "0x0",
            removed: false,
            topics: [ERC20_TRANSFER_TOPIC, padAddr(SENDER), padAddr(RECIPIENT)],
            data: encodeUint256(25_500_000n),
          },
        ],
      },
    });
    assert.equal(res.verified, true);
    assert.equal(res.verdict, "DEPOSIT_VERIFIED");
    assert.equal(res.total_amount_atomic, "25500000");
    assert.equal(res.total_amount_formatted, "25.5");
    assert.equal(res.credits[0].idempotency_key, `8453:${TX_HASH}:0`);
    assert(res.receipt.evidence_sha256);
    console.log("✔ Valid Base Mainnet USDC (6 decimals) deposit verified with exact BigInt formatting");
  }

  // 2. Valid Base Mainnet cbBTC deposit (8 decimals: 0.25 cbBTC = 25_000_000)
  {
    const res = verifyDepositReceipt({
      chain_id: "8453",
      asset: "cbBTC",
      expected_recipient: RECIPIENT,
      min_confirmations: 12,
      current_block: 100020,
      receipt: {
        transactionHash: TX_HASH,
        blockNumber: 100000,
        status: "0x1",
        logs: [
          {
            address: CANONICAL_TOKENS["8453"].CBBTC.address,
            logIndex: 3,
            topics: [ERC20_TRANSFER_TOPIC, padAddr(SENDER), padAddr(RECIPIENT)],
            data: encodeUint256(25_000_000n),
          },
        ],
      },
    });
    assert.equal(res.verified, true);
    assert.equal(res.total_amount_formatted, "0.25");
    assert.equal(res.credits[0].decimals, 8);
    console.log("✔ Valid Base Mainnet cbBTC (8 decimals) deposit verified without decimal confusion");
  }

  // 3. Rejects spoofed fake-USDC contract emitting identical Transfer log
  {
    const res = verifyDepositReceipt({
      chain_id: "8453",
      asset: "USDC",
      expected_recipient: RECIPIENT,
      receipt: {
        transactionHash: TX_HASH,
        blockNumber: 100000,
        status: "0x1",
        logs: [
          {
            address: "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
            logIndex: 0,
            topics: [ERC20_TRANSFER_TOPIC, padAddr(SENDER), padAddr(RECIPIENT)],
            data: encodeUint256(80_000_000_000_000n),
          },
        ],
      },
    });
    assert.equal(res.verified, false);
    assert.equal(res.verdict, "DEPOSIT_REJECTED");
    assert.equal(res.rejected_logs[0].reason, "SPOOFED_OR_NON_TARGET_TOKEN_CONTRACT");
    assert(res.failed_invariants.some((i) => i.code === "NO_QUALIFYING_CANONICAL_TRANSFER"));
    console.log("✔ Spoofed fake-USDC token contract Transfer log rejected");
  }

  // 4. Rejects reverted tx (status 0x0), ERC-721 4-topic spoof, reorged log, low confirmations, and replay credit
  {
    const reverted = verifyDepositReceipt({
      chain_id: "8453",
      asset: "USDC",
      expected_recipient: RECIPIENT,
      receipt: {
        transactionHash: TX_HASH,
        blockNumber: 100000,
        status: "0x0",
        logs: [
          {
            address: CANONICAL_TOKENS["8453"].USDC.address,
            logIndex: 0,
            topics: [ERC20_TRANSFER_TOPIC, padAddr(SENDER), padAddr(RECIPIENT)],
            data: encodeUint256(1_000_000n),
          },
        ],
      },
    });
    assert.equal(reverted.verified, false);
    assert(reverted.failed_invariants.some((i) => i.code === "TX_REVERTED_OR_UNKNOWN_STATUS"));

    const erc721Spoof = verifyDepositReceipt({
      chain_id: "8453",
      asset: "USDC",
      expected_recipient: RECIPIENT,
      receipt: {
        transactionHash: TX_HASH,
        blockNumber: 100000,
        status: "0x1",
        logs: [
          {
            address: CANONICAL_TOKENS["8453"].USDC.address,
            logIndex: 0,
            topics: [ERC20_TRANSFER_TOPIC, padAddr(SENDER), padAddr(RECIPIENT), encodeUint256(1n)],
            data: "0x",
          },
        ],
      },
    });
    assert.equal(erc721Spoof.verified, false);
    assert(erc721Spoof.failed_invariants.some((i) => i.code === "MALFORMED_OR_ERC721_TRANSFER_EVENT"));

    const reorged = verifyDepositReceipt({
      chain_id: "8453",
      asset: "USDC",
      expected_recipient: RECIPIENT,
      min_confirmations: 12,
      current_block: 100002,
      consumed_idempotency_keys: [`8453:${TX_HASH}:1`],
      receipt: {
        transactionHash: TX_HASH,
        blockNumber: 100000,
        status: "0x1",
        logs: [
          {
            address: CANONICAL_TOKENS["8453"].USDC.address,
            logIndex: 0,
            removed: true,
            topics: [ERC20_TRANSFER_TOPIC, padAddr(SENDER), padAddr(RECIPIENT)],
            data: encodeUint256(1_000_000n),
          },
          {
            address: CANONICAL_TOKENS["8453"].USDC.address,
            logIndex: 1,
            removed: false,
            topics: [ERC20_TRANSFER_TOPIC, padAddr(SENDER), padAddr(RECIPIENT)],
            data: encodeUint256(1_000_000n),
          },
        ],
      },
    });
    assert.equal(reorged.verified, false);
    assert(reorged.failed_invariants.some((i) => i.code === "INSUFFICIENT_CONFIRMATIONS"));
    assert(reorged.failed_invariants.some((i) => i.code === "REORGED_LOG_REMOVED"));
    assert(reorged.failed_invariants.some((i) => i.code === "REPLAYED_DEPOSIT_CREDIT"));
    assert.equal(reorged.credits.length, 0, "Rejected receipts must emit empty credits array");
    assert.equal(reorged.total_amount_atomic, "0", "Rejected receipts must report 0 credited atomic units");
    console.log("✔ Reverted tx, ERC-721 4-topic spoof, reorged log, low confirmations, and replay credit all fail closed");
  }

  // 5. Rejects malformed current_block, min_confirmations, malformed logIndex, and huge-hex DoS inputs
  {
    assert.throws(
      () =>
        verifyDepositReceipt({
          chain_id: "8453",
          asset: "USDC",
          expected_recipient: RECIPIENT,
          current_block: "not_a_block",
          receipt: { transactionHash: TX_HASH, blockNumber: 100000, status: "0x1", logs: [] },
        }),
      /Invalid current_block/
    );

    assert.throws(
      () =>
        verifyDepositReceipt({
          chain_id: "8453",
          asset: "USDC",
          expected_recipient: RECIPIENT,
          min_confirmations: "24",
          receipt: { transactionHash: TX_HASH, blockNumber: 100000, status: "0x1", logs: [] },
        }),
      /Invalid min_confirmations/
    );

    assert.throws(
      () =>
        verifyDepositReceipt({
          chain_id: "8453",
          asset: "USDC",
          expected_recipient: RECIPIENT,
          current_block: "0x" + "f".repeat(200),
          receipt: { transactionHash: TX_HASH, blockNumber: 100000, status: "0x1", logs: [] },
        }),
      /Invalid current_block/
    );

    const badLogIdx = verifyDepositReceipt({
      chain_id: "8453",
      asset: "USDC",
      expected_recipient: RECIPIENT,
      receipt: {
        transactionHash: TX_HASH,
        blockNumber: 100000,
        status: "0x1",
        logs: [
          {
            address: CANONICAL_TOKENS["8453"].USDC.address,
            logIndex: "0xZZZ",
            topics: [ERC20_TRANSFER_TOPIC, padAddr(SENDER), padAddr(RECIPIENT)],
            data: encodeUint256(1_000_000n),
          },
        ],
      },
    });
    assert.equal(badLogIdx.verified, false);
    assert.equal(badLogIdx.credits.length, 0);
    assert(badLogIdx.failed_invariants.some((i) => i.code === "INVALID_LOG_INDEX"));
    console.log("✔ Malformed current_block, min_confirmations, huge-hex, and invalid logIndex all fail closed");
  }

  console.log("ALL DEPOSIT VERIFIER TESTS PASSED CLEANLY!");
}

runTests();
