/**
 * SSRF-Safe Live EVM RPC Deposit Receipt Fetcher
 *
 * Allows callers of hosted `POST /v1/verify-deposit` to submit just `{ chain_id, tx_hash, expected_recipient }`
 * without operating their own RPC node. Uses an operator-controlled allowlist of canonical chain RPC URLs
 * (never accepts caller-supplied `rpc_url`), enforces strict 10s timeouts, `redirect: "error"`, 2 MiB body cap,
 * shared sibling abort on fast failure, and verifies that the returned receipt's `transactionHash` matches `tx_hash`.
 */

const TX_HASH_RE = /^0x[0-9a-f]{64}$/i;
const HEX_UINT_RE = /^0x[0-9a-f]{1,16}$/i;
const MAX_RPC_RESPONSE_BYTES = 2 * 1024 * 1024; // 2 MiB
const DEFAULT_RPC_TIMEOUT_MS = 10_000;

export const DEFAULT_CHAIN_RPC_URLS = Object.freeze({
  "8453": "https://mainnet.base.org",
  "1": "https://ethereum-rpc.publicnode.com",
  "84532": "https://sepolia.base.org",
});

export class DepositRpcError extends Error {
  constructor(message, statusCode = 502) {
    super(message);
    this.name = "DepositRpcError";
    this.statusCode = statusCode;
  }
}

function validateConfiguredRpcUrl(rawUrl, chainId) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new DepositRpcError(`Invalid configured RPC URL for chain ${chainId}.`, 502);
  }
  const host = parsed.hostname.toLowerCase();
  const isLocal = host === "localhost" || host === "127.0.0.1" || host === "::1" || host === "[::1]";
  if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && isLocal)) {
    throw new DepositRpcError(`Configured RPC URL for chain ${chainId} must use https://.`, 502);
  }
  return parsed.toString();
}

export function resolveAllowedChainRpcUrl(chainId, env = process.env) {
  const key = String(chainId ?? "8453").trim();
  const pick = (envVal, fallback) => {
    const trimmed = typeof envVal === "string" ? envVal.trim() : "";
    return validateConfiguredRpcUrl(trimmed || fallback, key);
  };
  if (key === "8453") {
    return pick(env.BASE_RPC_URL, DEFAULT_CHAIN_RPC_URLS["8453"]);
  }
  if (key === "1") {
    return pick(env.ETH_RPC_URL, DEFAULT_CHAIN_RPC_URLS["1"]);
  }
  if (key === "84532") {
    return pick(env.BASE_SEPOLIA_RPC_URL, DEFAULT_CHAIN_RPC_URLS["84532"]);
  }
  throw new DepositRpcError(
    `Unsupported chain_id '${key}' for live RPC tx_hash lookup. Supported chains: ${Object.keys(DEFAULT_CHAIN_RPC_URLS).join(", ")}.`,
    400
  );
}

async function readBoundedRpcJson(response, maxBytes) {
  if (!response.body || typeof response.body.getReader !== "function") {
    let text;
    try {
      text = await response.text();
    } catch (err) {
      throw new DepositRpcError(`RPC stream read failed: ${err?.message || "read_error"}`, 502);
    }
    if (Buffer.byteLength(text, "utf8") > maxBytes) {
      throw new DepositRpcError("RPC response exceeded maximum allowed size.", 502);
    }
    try {
      return JSON.parse(text);
    } catch {
      throw new DepositRpcError("RPC node returned malformed JSON.", 502);
    }
  }
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      let step;
      try {
        step = await reader.read();
      } catch (err) {
        await reader.cancel().catch(() => {});
        throw new DepositRpcError(`RPC stream read failed: ${err?.message || "stream_error"}`, 502);
      }
      if (step.done) break;
      const buf = Buffer.from(step.value);
      total += buf.length;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new DepositRpcError("RPC response exceeded maximum allowed size.", 502);
      }
      chunks.push(buf);
    }
  } finally {
    reader.releaseLock?.();
  }
  const raw = Buffer.concat(chunks, total).toString("utf8");
  try {
    return JSON.parse(raw);
  } catch {
    throw new DepositRpcError("RPC node returned malformed JSON.", 502);
  }
}

async function callJsonRpc(rpcUrl, method, params, { fetchImpl, signal }) {
  let res;
  try {
    res = await fetchImpl(rpcUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      redirect: "error",
      signal,
    });
  } catch (err) {
    throw new DepositRpcError(`RPC ${method} request failed: ${err?.message || "network_error"}`, 502);
  }

  if (!res.ok) {
    await res.body?.cancel?.().catch(() => {});
    throw new DepositRpcError(`RPC ${method} returned HTTP ${res.status}.`, 502);
  }

  const parsed = await readBoundedRpcJson(res, MAX_RPC_RESPONSE_BYTES);
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new DepositRpcError(`RPC ${method} returned an invalid envelope.`, 502);
  }
  if (parsed.error) {
    throw new DepositRpcError(
      `RPC ${method} error: ${String(parsed.error.message || parsed.error.code || "unknown").slice(0, 200)}`,
      502
    );
  }
  return parsed.result;
}

/**
 * Resolves a transaction receipt and current chain head block number from the allowlisted
 * canonical EVM RPC for `chain_id`. Fails closed on unknown chains, malformed hashes,
 * missing/pending transactions, or mismatched receipt hashes.
 */
export async function fetchDepositReceiptByTxHash(
  { chainId = "8453", txHash },
  { fetchImpl = globalThis.fetch, env = process.env, timeoutMs = DEFAULT_RPC_TIMEOUT_MS } = {}
) {
  if (typeof txHash !== "string" || !TX_HASH_RE.test(txHash.trim())) {
    throw new DepositRpcError("Invalid 'tx_hash': expected a 32-byte 0x-prefixed hex transaction hash.", 400);
  }
  const normalizedTxHash = txHash.trim().toLowerCase();
  const normalizedChainId = String(chainId ?? "8453").trim();
  const rpcUrl = resolveAllowedChainRpcUrl(normalizedChainId, env);

  const sharedAbort = new AbortController();
  const timer = setTimeout(() => sharedAbort.abort(new Error(`RPC timeout after ${timeoutMs}ms`)), timeoutMs);
  timer.unref?.();

  let receipt;
  let blockHex;
  try {
    [receipt, blockHex] = await Promise.all([
      callJsonRpc(rpcUrl, "eth_getTransactionReceipt", [normalizedTxHash], { fetchImpl, signal: sharedAbort.signal }),
      callJsonRpc(rpcUrl, "eth_blockNumber", [], { fetchImpl, signal: sharedAbort.signal }),
    ]);
  } catch (err) {
    sharedAbort.abort();
    throw err;
  } finally {
    clearTimeout(timer);
  }

  if (receipt === null || receipt === undefined) {
    throw new DepositRpcError(
      `Transaction '${normalizedTxHash}' not found on chain ${normalizedChainId} (still pending or unknown).`,
      404
    );
  }
  if (typeof receipt !== "object" || Array.isArray(receipt)) {
    throw new DepositRpcError("RPC returned a non-object transaction receipt.", 502);
  }

  const returnedHash = String(receipt.transactionHash || "").trim().toLowerCase();
  if (returnedHash !== normalizedTxHash) {
    throw new DepositRpcError("RPC receipt transactionHash mismatch; failing closed.", 502);
  }

  if (typeof blockHex !== "string" || !HEX_UINT_RE.test(blockHex)) {
    throw new DepositRpcError("RPC returned malformed eth_blockNumber.", 502);
  }
  const currentBlockBig = BigInt(blockHex);
  if (currentBlockBig > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new DepositRpcError("RPC eth_blockNumber exceeds safe integer range.", 502);
  }
  const currentBlock = Number(currentBlockBig);

  return {
    receipt,
    current_block: currentBlock,
    rpc_resolution: {
      chain_id: normalizedChainId,
      tx_hash: normalizedTxHash,
      current_block: currentBlock,
      source: "live_rpc",
    },
  };
}
