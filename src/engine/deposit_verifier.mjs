import crypto from "node:crypto";

export const DEPOSIT_VERIFICATION_RECEIPT_SCHEMA = "dizzy.deposit_verification_receipt.v1";
export const ERC20_TRANSFER_TOPIC = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";

export const CANONICAL_TOKENS = Object.freeze({
  "8453": Object.freeze({
    USDC: Object.freeze({ address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", decimals: 6 }),
    CBBTC: Object.freeze({ address: "0xcbB7C0000aB88B473b1f5aFd9ef808440eed33Bf", decimals: 8 }),
  }),
  "84532": Object.freeze({
    USDC: Object.freeze({ address: "0x036CbD53842c5426634e7929541eC2318f3dCF7e", decimals: 6 }),
  }),
  "1": Object.freeze({
    USDC: Object.freeze({ address: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", decimals: 6 }),
    CBBTC: Object.freeze({ address: "0xcbB7C0000aB88B473b1f5aFd9ef808440eed33Bf", decimals: 8 }),
  }),
});

const EVM_ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const TX_HASH_RE = /^0x[0-9a-fA-F]{64}$/;
const HEX_WORD_RE = /^0x[0-9a-fA-F]{64}$/;
const ZERO_12_BYTES_PREFIX = "0x000000000000000000000000";

function sha256Hex(value) {
  return crypto.createHash("sha256").update(String(value ?? ""), "utf8").digest("hex");
}

const MAX_HEX_UINT_LEN = 66; // 0x + 64 hex chars (uint256)
const MAX_DEC_UINT_LEN = 78; // uint256 max has 78 decimal digits

function parseBlockOrIndex(value) {
  if (typeof value === "number" && Number.isSafeInteger(value) && value >= 0) return BigInt(value);
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (trimmed.length <= MAX_HEX_UINT_LEN && /^0x[0-9a-fA-F]+$/.test(trimmed)) return BigInt(trimmed);
    if (trimmed.length <= MAX_DEC_UINT_LEN && /^\d+$/.test(trimmed)) return BigInt(trimmed);
  }
  return null;
}

function toSafeNumberOrString(bigVal) {
  return bigVal <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(bigVal) : bigVal.toString();
}

function formatAtomicUnits(amountAtomic, decimals) {
  const factor = 10n ** BigInt(decimals);
  const whole = amountAtomic / factor;
  const frac = amountAtomic % factor;
  if (decimals === 0) return whole.toString();
  const fracStr = frac.toString().padStart(decimals, "0").replace(/0+$/, "");
  return fracStr.length > 0 ? `${whole.toString()}.${fracStr}` : whole.toString();
}

function extractAddressFromTopic(topic) {
  if (typeof topic !== "string" || !HEX_WORD_RE.test(topic)) return null;
  const lower = topic.toLowerCase();
  if (!lower.startsWith(ZERO_12_BYTES_PREFIX)) return null;
  return `0x${lower.slice(26)}`;
}

/**
 * Deterministic, fail-closed EVM ERC-20 deposit receipt verifier defending against
 * exchange/bridge deposit-processing bugs (reverted tx, reorged logs, spoofed token
 * contracts, ERC-721 4-topic Transfer spoofing, multi-decimal USDC/cbBTC confusion,
 * zero-amount credits, insufficient confirmations, and duplicate log-index replay).
 */
export function verifyDepositReceipt({
  chain_id = "8453",
  asset = "USDC",
  expected_token_address = null,
  expected_decimals = null,
  expected_recipient,
  min_amount_atomic = null,
  min_confirmations = 12,
  current_block = null,
  consumed_idempotency_keys = [],
  receipt,
} = {}) {
  const chainId = String(chain_id ?? "8453").trim();
  const assetKey = String(asset ?? "USDC").trim().toUpperCase();
  const failedInvariants = [];
  const rejectedLogs = [];
  const credits = [];

  // 1. Resolve canonical token contract & decimals
  const canonical = CANONICAL_TOKENS[chainId]?.[assetKey] || null;
  let tokenAddress = canonical?.address ?? null;
  let tokenDecimals = canonical?.decimals ?? null;

  if (expected_token_address !== null && expected_token_address !== undefined) {
    if (typeof expected_token_address !== "string" || !EVM_ADDRESS_RE.test(expected_token_address.trim())) {
      throw new Error("Invalid expected_token_address: must be a 20-byte 0x hex EVM address.");
    }
    if (canonical && expected_token_address.trim().toLowerCase() !== canonical.address.toLowerCase()) {
      failedInvariants.push({
        code: "CANONICAL_TOKEN_MISMATCH",
        severity: "CRITICAL",
        detail: `expected_token_address (${expected_token_address}) does not match canonical ${assetKey} on chain ${chainId} (${canonical.address}).`,
      });
    }
    tokenAddress = expected_token_address.trim();
  }

  if (expected_decimals !== null && expected_decimals !== undefined) {
    if (!Number.isInteger(expected_decimals) || expected_decimals < 0 || expected_decimals > 18) {
      throw new Error("Invalid expected_decimals: must be an integer between 0 and 18.");
    }
    if (canonical && expected_decimals !== canonical.decimals) {
      failedInvariants.push({
        code: "CANONICAL_DECIMALS_MISMATCH",
        severity: "CRITICAL",
        detail: `expected_decimals (${expected_decimals}) does not match canonical ${assetKey} decimals (${canonical.decimals}).`,
      });
    }
    tokenDecimals = expected_decimals;
  }

  if (!tokenAddress || tokenDecimals === null) {
    throw new Error(`Unsupported asset "${assetKey}" on chain ${chainId}; provide both expected_token_address and expected_decimals.`);
  }

  if (typeof expected_recipient !== "string" || !EVM_ADDRESS_RE.test(expected_recipient.trim())) {
    throw new Error("Missing or invalid expected_recipient: must be a 20-byte 0x hex EVM address.");
  }
  const normalizedRecipient = expected_recipient.trim().toLowerCase();
  const normalizedToken = tokenAddress.toLowerCase();

  if (!receipt || typeof receipt !== "object" || Array.isArray(receipt)) {
    throw new Error("Missing required 'receipt' object.");
  }

  const txHash = typeof receipt.transactionHash === "string" ? receipt.transactionHash.trim() : "";
  if (!TX_HASH_RE.test(txHash)) {
    failedInvariants.push({
      code: "INVALID_TX_HASH",
      severity: "CRITICAL",
      detail: "Receipt transactionHash is missing or not a valid 32-byte 0x hex hash.",
    });
  }

  // 2. Enforce successful transaction execution status (blocks reverted tx log crediting)
  const isSuccessStatus =
    receipt.status === "0x1" || receipt.status === "0x01" || receipt.status === 1 || receipt.status === true;
  if (!isSuccessStatus) {
    failedInvariants.push({
      code: "TX_REVERTED_OR_UNKNOWN_STATUS",
      severity: "CRITICAL",
      detail: `Transaction status is ${JSON.stringify(receipt.status)}; only finalized status 0x1 receipts may be credited.`,
    });
  }

  // 3. Enforce confirmation depth when block numbers are available (fail closed on malformed inputs)
  if (min_confirmations !== null && min_confirmations !== undefined) {
    if (typeof min_confirmations !== "number" || !Number.isSafeInteger(min_confirmations) || min_confirmations < 1) {
      throw new Error("Invalid min_confirmations: must be a safe positive integer >= 1.");
    }
  }
  const minConf = min_confirmations !== null && min_confirmations !== undefined ? BigInt(min_confirmations) : 12n;
  const txBlock = parseBlockOrIndex(receipt.blockNumber);
  let headBlock = null;
  if (current_block !== null && current_block !== undefined) {
    headBlock = parseBlockOrIndex(current_block);
    if (headBlock === null) {
      throw new Error("Invalid current_block: must be a non-negative safe integer or bounded uint256 hex/decimal string.");
    }
  }
  let confirmations = null;
  if (txBlock === null) {
    failedInvariants.push({
      code: "MISSING_BLOCK_NUMBER",
      severity: "HIGH",
      detail: "Receipt blockNumber is missing or unparseable; pending transactions cannot be credited.",
    });
  } else if (headBlock !== null) {
    confirmations = headBlock >= txBlock ? headBlock - txBlock + 1n : 0n;
    if (confirmations < minConf) {
      failedInvariants.push({
        code: "INSUFFICIENT_CONFIRMATIONS",
        severity: "HIGH",
        detail: `Deposit has ${confirmations.toString()} confirmation(s), below required minimum ${minConf.toString()}.`,
      });
    }
  }

  // 4. Inspect every receipt log against strict ERC-20 Transfer + canonical token invariants
  const logs = Array.isArray(receipt.logs) ? receipt.logs : [];
  const consumedSet = new Set(
    Array.isArray(consumed_idempotency_keys)
      ? consumed_idempotency_keys.map((k) => String(k).toLowerCase())
      : []
  );
  const seenLogIndexes = new Set();
  let totalAtomic = 0n;

  for (let i = 0; i < logs.length; i++) {
    const log = logs[i];
    if (!log || typeof log !== "object") continue;

    const topics = Array.isArray(log.topics) ? log.topics : [];
    const topic0 = typeof topics[0] === "string" ? topics[0].toLowerCase() : "";
    if (topic0 !== ERC20_TRANSFER_TOPIC) continue;

    const logAddr = typeof log.address === "string" ? log.address.trim().toLowerCase() : "";
    if (logAddr !== normalizedToken) {
      rejectedLogs.push({
        index: i,
        reason: "SPOOFED_OR_NON_TARGET_TOKEN_CONTRACT",
        emitter: logAddr || null,
      });
      continue;
    }

    if (log.removed === true) {
      failedInvariants.push({
        code: "REORGED_LOG_REMOVED",
        severity: "CRITICAL",
        detail: `Transfer log at array index ${i} is marked removed=true (chain reorg).`,
      });
      continue;
    }

    // ERC-20 Transfer MUST have exactly 3 topics (topic0, indexed from, indexed to) and 32-byte uint256 data.
    // ERC-721 Transfer has 4 topics (tokenId indexed) and data="0x" — classic CEX fake-deposit spoof!
    if (topics.length !== 3 || typeof log.data !== "string" || !HEX_WORD_RE.test(log.data.trim())) {
      failedInvariants.push({
        code: "MALFORMED_OR_ERC721_TRANSFER_EVENT",
        severity: "CRITICAL",
        detail: `Transfer log at index ${i} has ${topics.length} topics and non-uint256 data; rejected to prevent ERC-721/abi spoofing.`,
      });
      continue;
    }

    const fromAddr = extractAddressFromTopic(topics[1]);
    const toAddr = extractAddressFromTopic(topics[2]);
    if (!fromAddr || !toAddr) {
      failedInvariants.push({
        code: "INVALID_INDEXED_ADDRESS_PADDING",
        severity: "CRITICAL",
        detail: `Transfer log at index ${i} has dirty upper bytes in indexed address topic.`,
      });
      continue;
    }

    if (toAddr !== normalizedRecipient) continue;

    const amountAtomic = BigInt(log.data.trim());
    if (amountAtomic <= 0n) {
      failedInvariants.push({
        code: "ZERO_VALUE_DEPOSIT_LOG",
        severity: "MEDIUM",
        detail: `Transfer log at index ${i} transfers 0 atomic units to recipient.`,
      });
      continue;
    }

    const hasExplicitLogIndex = log.logIndex !== undefined && log.logIndex !== null;
    const parsedLogIndex = hasExplicitLogIndex ? parseBlockOrIndex(log.logIndex) : BigInt(i);
    if (parsedLogIndex === null) {
      failedInvariants.push({
        code: "INVALID_LOG_INDEX",
        severity: "CRITICAL",
        detail: `Transfer log at array index ${i} has malformed logIndex (${JSON.stringify(log.logIndex)}); cannot safely construct idempotency key.`,
      });
      continue;
    }
    const logIndexStr = parsedLogIndex.toString();
    if (seenLogIndexes.has(logIndexStr)) {
      failedInvariants.push({
        code: "DUPLICATE_LOG_INDEX_IN_RECEIPT",
        severity: "CRITICAL",
        detail: `Duplicate logIndex ${logIndexStr} detected within the same receipt.`,
      });
      continue;
    }
    seenLogIndexes.add(logIndexStr);

    const idempotencyKey = `${chainId}:${txHash.toLowerCase()}:${logIndexStr}`;
    if (consumedSet.has(idempotencyKey)) {
      failedInvariants.push({
        code: "REPLAYED_DEPOSIT_CREDIT",
        severity: "CRITICAL",
        detail: `Deposit idempotency key ${idempotencyKey} was already consumed.`,
      });
      continue;
    }

    totalAtomic += amountAtomic;
    credits.push({
      log_index: toSafeNumberOrString(parsedLogIndex),
      from: fromAddr,
      to: toAddr,
      token_address: tokenAddress,
      asset: assetKey,
      decimals: tokenDecimals,
      amount_atomic: amountAtomic.toString(),
      amount_formatted: formatAtomicUnits(amountAtomic, tokenDecimals),
      idempotency_key: idempotencyKey,
    });
  }

  if (credits.length === 0) {
    failedInvariants.push({
      code: "NO_QUALIFYING_CANONICAL_TRANSFER",
      severity: "HIGH",
      detail: `No valid canonical ${assetKey} (${tokenAddress}) Transfer log to ${expected_recipient} found.`,
    });
  }

  if (min_amount_atomic !== null && min_amount_atomic !== undefined) {
    const minReq = parseBlockOrIndex(min_amount_atomic);
    if (minReq === null) {
      throw new Error("Invalid min_amount_atomic: must be a non-negative integer string/number.");
    }
    if (totalAtomic < minReq) {
      failedInvariants.push({
        code: "BELOW_MINIMUM_DEPOSIT_AMOUNT",
        severity: "HIGH",
        detail: `Credited atomic amount ${totalAtomic.toString()} is below minimum required ${minReq.toString()}.`,
      });
    }
  }

  const verified = failedInvariants.length === 0 && credits.length > 0;
  const verdict = verified ? "DEPOSIT_VERIFIED" : "DEPOSIT_REJECTED";
  const creditedAtomic = verified ? totalAtomic : 0n;
  const approvedCredits = verified ? credits : [];

  const verificationReceipt = {
    schema_version: DEPOSIT_VERIFICATION_RECEIPT_SCHEMA,
    timestamp: new Date().toISOString(),
    chain_id: chainId,
    tx_hash: txHash || null,
    asset: assetKey,
    token_address: tokenAddress,
    decimals: tokenDecimals,
    recipient: expected_recipient.trim(),
    confirmations: confirmations !== null ? toSafeNumberOrString(confirmations) : null,
    verdict,
    verified,
    total_amount_atomic: creditedAtomic.toString(),
    total_amount_formatted: formatAtomicUnits(creditedAtomic, tokenDecimals),
    credit_count: approvedCredits.length,
    failed_invariant_count: failedInvariants.length,
  };
  verificationReceipt.evidence_sha256 = sha256Hex(JSON.stringify(verificationReceipt));

  return {
    success: true,
    verified,
    verdict,
    total_amount_atomic: creditedAtomic.toString(),
    total_amount_formatted: formatAtomicUnits(creditedAtomic, tokenDecimals),
    credits: approvedCredits,
    rejected_logs: rejectedLogs,
    failed_invariants: failedInvariants,
    receipt: verificationReceipt,
  };
}
