#!/usr/bin/env node
/**
 * x402 Bazaar Auto-Indexing Helper for AI Shield Gateway
 *
 * Usage:
 *   npm run bazaar:check     # Free: verify live 402 + extensions.bazaar on Render
 *   npm run bazaar:dry-run   # Free: verify EIP-3009 signing locally (no tx sent)
 *   npm run bazaar:settle    # Paid ($0.05 USDC on Base Mainnet, $0 ETH gas):
 *                            #   settles 1 real call via Coinbase CDP facilitator
 *                            #   (recycles straight back to wallet #15)
 *   npm run bazaar:verify    # Free: query CDP Bazaar discovery catalog for our host
 *
 * Flags:
 *   --route /v1/mask         Target route (default: /v1/mask; also /v1/verify-deposit, etc.)
 *   --all                    Run across all 6 standalone routes (excludes /v1/chat/completions & /v1/proxy which need upstream LLM keys)
 *   --url https://...        Override gateway base URL
 *   --address 0x...          Optional Base wallet address to check USDC balance during --check
 */

import "dotenv/config";
import crypto from "node:crypto";
import { createRequire } from "node:module";
import { x402Client, x402HTTPClient } from "@x402/core/client";
import { registerExactEvmScheme } from "@x402/evm/exact/client";
import {
  BASE_MAINNET_NETWORK,
  CANONICAL_USDC_BY_NETWORK,
  createControlPlane,
  inspectX402Challenge,
} from "@simultech369/dizzy-control-plane";
import { DEFAULT_PAYEE, BASE_USDC_CONTRACT } from "../src/middleware/paywall.mjs";

const requireFromEvm = createRequire(import.meta.resolve("@x402/evm"));
const { privateKeyToAccount } = requireFromEvm("viem/accounts");

const DEFAULT_BASE_URL = process.env.GATEWAY_URL || "https://ai-shield-gateway-7zlt.onrender.com";
const DEFAULT_RPC_URL = process.env.BASE_RPC_URL || "https://mainnet.base.org";
const BAZAAR_DISCOVERY_URL = "https://api.cdp.coinbase.com/platform/v2/x402/discovery/resources";
const MAX_ATOMIC_PER_CALL = 50000n; // $0.05 USDC (6 decimals) hard safety cap

const ROUTE_PAYLOADS = {
  "/v1/mask": {
    text: "Contact alice@example.com about 0x1111111111111111111111111111111111111111",
  },
  "/v1/verify-deposit": {
    chain_id: "8453",
    asset: "USDC",
    expected_recipient: DEFAULT_PAYEE,
    min_confirmations: 12,
    current_block: 25000025,
    receipt: {
      transactionHash: "0xcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd",
      blockNumber: "0x17d7840",
      status: "0x1",
      logs: [
        {
          address: BASE_USDC_CONTRACT,
          logIndex: "0x0",
          removed: false,
          topics: [
            "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
            "0x0000000000000000000000001111111111111111111111111111111111111111",
            `0x000000000000000000000000${DEFAULT_PAYEE.slice(2).toLowerCase()}`,
          ],
          data: "0x00000000000000000000000000000000000000000000000000000000004c4b40",
        },
      ],
    },
  },
  "/v1/extract": {
    url: "https://example.com",
    options: { max_chars: 4000, include_images: false },
  },
  "/v1/verify-citations": {
    claim_id: "bazaar_probe_01",
    citations: [{ file_path: "policy.md", quote: "Net-30 payment terms apply.", lines: [1, 2] }],
    context_packets: { "policy.md": "Net-30 payment terms apply.\nLate fee is 1.5%." },
  },
  "/v1/scan-contract": {
    code: "pragma solidity ^0.8.20;\ncontract Vault { function withdraw() public { require(tx.origin == msg.sender); } }",
    options: { strict: true },
  },
  "/v1/verify-treasury-flow": {
    chain_id: "8453",
    asset: "USDC",
    starting_balance_atomic: "100000000",
    verified_onchain_inflow_atomic: "50000000",
    events: [
      {
        id: "c1",
        timestamp: "2026-12-25T10:00:00Z",
        type: "credit",
        from: "0x1111111111111111111111111111111111111111",
        to: "0x2222222222222222222222222222222222222222",
        amount_atomic: "50000000",
      },
      {
        id: "w1",
        timestamp: "2026-12-25T11:00:00Z",
        type: "withdrawal",
        from: "0x2222222222222222222222222222222222222222",
        to: "0x3333333333333333333333333333333333333333",
        amount_atomic: "25000000",
        account_balance_before_atomic: "150000000",
      },
    ],
  },
  "/v1/unmask": {
    text: "No surrogates present.",
    recovery_token: "",
  },
};

function parseArgs(argv) {
  const args = {
    mode: "check",
    routes: ["/v1/mask"],
    baseUrl: DEFAULT_BASE_URL.replace(/\/+$/, ""),
    address: null,
  };
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (token === "--check") args.mode = "check";
    else if (token === "--dry-run") args.mode = "dry-run";
    else if (token === "--settle") args.mode = "settle";
    else if (token === "--verify-bazaar") args.mode = "verify-bazaar";
    else if (token === "--all") {
      args.routes = [
        "/v1/mask",
        "/v1/verify-deposit",
        "/v1/verify-treasury-flow",
        "/v1/extract",
        "/v1/verify-citations",
        "/v1/scan-contract",
      ];
    } else if (token === "--route" && argv[i + 1]) {
      const r = argv[++i];
      args.routes = [r.startsWith("/") ? r : `/${r}`];
    } else if (token === "--url" && argv[i + 1]) {
      args.baseUrl = argv[++i].replace(/\/+$/, "");
    } else if (token === "--address" && argv[i + 1]) {
      args.address = argv[++i];
    }
  }
  return args;
}

function normalizePrivateKey(raw) {
  if (!raw || typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const hex = trimmed.startsWith("0x") ? trimmed : `0x${trimmed}`;
  if (!/^0x[0-9a-fA-F]{64}$/.test(hex)) {
    throw new Error("BUYER_PRIVATE_KEY must be a 32-byte hex string (64 hex chars, optional 0x prefix).");
  }
  return hex;
}

async function getBaseUsdcBalance(address) {
  const cleanAddr = address.toLowerCase().replace(/^0x/, "").padStart(64, "0");
  const res = await fetch(DEFAULT_RPC_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "eth_call",
      params: [{ to: BASE_USDC_CONTRACT, data: `0x70a08231${cleanAddr}` }, "latest"],
    }),
  });
  if (!res.ok) throw new Error(`Base RPC HTTP ${res.status}`);
  const data = await res.json();
  if (data.error) throw new Error(`Base RPC error: ${data.error.message}`);
  return BigInt(data.result || "0x0");
}

function formatUsdc(atomic) {
  const whole = atomic / 1_000_000n;
  const frac = (atomic % 1_000_000n).toString().padStart(6, "0").replace(/0+$/, "");
  return frac ? `${whole}.${frac}` : `${whole}`;
}

function buildDizzyPolicy(expectedResourceUrl = undefined) {
  return {
    allowedNetworks: [BASE_MAINNET_NETWORK],
    allowedAssetsByNetwork: CANONICAL_USDC_BY_NETWORK,
    allowedPayees: [DEFAULT_PAYEE],
    maxAmountAtomic: MAX_ATOMIC_PER_CALL,
    requireBazaarExtension: true,
    ...(expectedResourceUrl ? { expectedResourceUrl, enforceResourceUrlMatch: true } : {}),
  };
}

function buildHttpClient(privateKey, controlPlane) {
  const account = privateKeyToAccount(privateKey);
  const client = new x402Client();
  registerExactEvmScheme(client, { signer: account });
  if (controlPlane) {
    controlPlane.installOnX402Client(client, {
      policy: buildDizzyPolicy(),
    });
  }
  return { account, httpClient: new x402HTTPClient(client) };
}

async function probe402(baseUrl, route, body) {
  const url = `${baseUrl}${route}`;
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const text = await res.text();
  let parsedBody = null;
  try {
    parsedBody = text ? JSON.parse(text) : null;
  } catch {
    parsedBody = text;
  }
  return { url, res, parsedBody };
}

async function verifyBazaarIndex(baseUrl) {
  const host = new URL(baseUrl).host.toLowerCase();
  console.log(`Querying Coinbase CDP Bazaar discovery catalog for host: ${host}`);
  let offset = 0;
  const limit = 100;
  const matches = [];
  let totalScanned = 0;

  for (let page = 0; page < 10; page++) {
    const url = `${BAZAAR_DISCOVERY_URL}?limit=${limit}&offset=${offset}`;
    const res = await fetch(url, { headers: { Accept: "application/json" } });
    if (!res.ok) {
      console.error(`Bazaar discovery API returned HTTP ${res.status}`);
      const errText = await res.text();
      console.error(errText.slice(0, 400));
      process.exitCode = 1;
      return;
    }
    const json = await res.json();
    const items = Array.isArray(json.items) ? json.items : Array.isArray(json.resources) ? json.resources : [];
    totalScanned += items.length;
    for (const item of items) {
      const resourceUrl = String(item.resource || item.url || "").toLowerCase();
      if (resourceUrl.includes(host)) {
        matches.push(item);
      }
    }
    if (items.length < limit) break;
    offset += limit;
  }

  console.log(`Scanned ${totalScanned} Bazaar resources. Matches for ${host}: ${matches.length}`);
  if (matches.length > 0) {
    for (const m of matches) {
      console.log(`  - ${m.resource || m.url} (${m.type || "http"})`);
    }
  } else {
    console.log("Not indexed yet. Once 1 live Base Mainnet settlement completes, allow ~15 minutes and re-run `npm run bazaar:verify`.");
  }
}

async function main() {
  const args = parseArgs(process.argv.slice(2));

  if (args.mode === "verify-bazaar") {
    await verifyBazaarIndex(args.baseUrl);
    return;
  }

  const envKey = normalizePrivateKey(process.env.BUYER_PRIVATE_KEY);
  let activeKey = envKey;
  let usingEphemeral = false;

  if (args.mode === "dry-run" && !activeKey) {
    activeKey = `0x${crypto.randomBytes(32).toString("hex")}`;
    usingEphemeral = true;
  }

  if (args.mode === "settle" && !activeKey) {
    console.error("Missing BUYER_PRIVATE_KEY in your local .env file.");
    console.error("Add BUYER_PRIVATE_KEY=0x... to .env (never commit it) with at least $0.05 USDC on Base Mainnet (no ETH gas needed), then re-run `npm run bazaar:settle`.");
    process.exitCode = 1;
    return;
  }

  const controlPlane = createControlPlane({
    sessionId: `bazaar_${args.mode}`,
    maxCostPerRequestUsd: 0.05,
    maxCostPerSessionUsd: Number((Math.max(1, args.routes.length) * 0.05).toFixed(2)),
    maxCostPerHourUsd: 1.0,
  });

  const clientBundle = activeKey ? buildHttpClient(activeKey, controlPlane) : null;
  const checkAddress = args.address || (envKey && clientBundle ? clientBundle.account.address : null);

  console.log(`AI Shield Gateway x402 Bazaar Helper [mode=${args.mode}]`);
  console.log(`Client Guard   : @simultech369/dizzy-control-plane (resource.url + EIP-3009/Permit2 + $0.05 cap)`);
  console.log(`Target Gateway : ${args.baseUrl}`);
  console.log(`Expected Payee : ${DEFAULT_PAYEE}`);
  if (clientBundle) {
    console.log(`Buyer Signer   : ${clientBundle.account.address}${usingEphemeral ? " (ephemeral dry-run key)" : ""}`);
  }

  if (checkAddress) {
    try {
      const bal = await getBaseUsdcBalance(checkAddress);
      const needed = BigInt(args.routes.length) * MAX_ATOMIC_PER_CALL;
      console.log(`Base USDC Bal  : $${formatUsdc(bal)} USDC (${bal} atomic) on ${checkAddress}`);
      if (args.mode === "settle" && bal < needed) {
        console.error(
          `Insufficient Base Mainnet USDC: need $${formatUsdc(needed)} USDC for ${args.routes.length} call(s), found $${formatUsdc(bal)} USDC.`
        );
        console.error("Note: x402 uses EIP-3009 transferWithAuthorization, so $0.00 ETH gas is needed — only Base Mainnet USDC.");
        process.exitCode = 1;
        return;
      }
    } catch (err) {
      console.warn(`Could not fetch Base USDC balance: ${err.message}`);
    }
  }

  const decoder = new x402HTTPClient(new x402Client());

  for (const route of args.routes) {
    const body = ROUTE_PAYLOADS[route];
    if (!body) {
      console.error(`Unknown route "${route}". Available: ${Object.keys(ROUTE_PAYLOADS).join(", ")}`);
      process.exitCode = 1;
      continue;
    }

    console.log(`\n--- ${route} ---`);
    const { url, res, parsedBody } = await probe402(args.baseUrl, route, body);
    if (res.status !== 402) {
      console.error(`Expected HTTP 402 Payment Required from ${url}, got HTTP ${res.status}`);
      process.exitCode = 1;
      continue;
    }

    const paymentRequired = decoder.getPaymentRequiredResponse(
      (name) => res.headers.get(name),
      parsedBody
    );

    const exactReq = (paymentRequired.accepts || []).find((a) => a.scheme === "exact" && a.network === "eip155:8453");
    const hasBazaar = Boolean(paymentRequired.extensions && paymentRequired.extensions.bazaar);
    if (!exactReq) {
      console.error("Missing exact eip155:8453 payment requirement in 402 challenge.");
      process.exitCode = 1;
      continue;
    }

    const amountAtomic = BigInt(exactReq.amount || exactReq.maxAmountRequired || "0");
    console.log(`402 Challenge  : OK (x402 v${paymentRequired.x402Version})`);
    console.log(`Resource URL   : ${paymentRequired.resource?.url || "(missing)"}`);
    console.log(`Network / Asset: ${exactReq.network} / ${exactReq.asset}`);
    console.log(`PayTo / Price  : ${exactReq.payTo} / $${formatUsdc(amountAtomic)} USDC`);
    console.log(`Bazaar Schema  : ${hasBazaar ? "PRESENT (valid extensions.bazaar)" : "MISSING"}`);

    if (args.baseUrl.startsWith("https://") && !String(paymentRequired.resource?.url || "").startsWith("https://")) {
      console.error(`Safety abort: HTTPS gateway emitted non-HTTPS resource.url (${paymentRequired.resource?.url}). Ensure Express trust proxy is enabled.`);
      process.exitCode = 1;
      continue;
    }

    // Dogfood @simultech369/dizzy-control-plane pre-payment inspection (resource.url, canonical USDC, payee, $0.05 cap, Bazaar)
    const guardCheck = inspectX402Challenge(paymentRequired, buildDizzyPolicy(url));
    if (!guardCheck.allowed) {
      console.error(`Dizzy Guard BLOCKED (${url}): ${guardCheck.reasons.join(", ")}`);
      process.exitCode = 1;
      continue;
    }
    console.log(`Dizzy Guard    : ALLOW (receipt ${guardCheck.receipt.evidence_sha256.slice(0, 16)}...)`);

    if (args.mode === "check") {
      continue;
    }

    const paymentPayload = await clientBundle.httpClient.createPaymentPayload(paymentRequired);
    const paymentHeaders = clientBundle.httpClient.encodePaymentSignatureHeader(paymentPayload);
    const sigHeaderName = Object.keys(paymentHeaders)[0];
    const sigHeaderLen = sigHeaderName ? paymentHeaders[sigHeaderName].length : 0;
    const latestReceipt = controlPlane.receipts.at(-1);
    console.log(
      `EIP-3009 Signed: OK (${sigHeaderName}, ${sigHeaderLen} bytes | Dizzy hook: ${latestReceipt?.verdict || "SIGNED"} ${String(latestReceipt?.evidence_sha256 || "").slice(0, 12)}...)`
    );

    if (args.mode === "dry-run") {
      console.log("Dry-run complete — payment NOT sent.");
      continue;
    }

    // Live settlement mode (--settle)
    console.log("Sending paid request to trigger Coinbase CDP settlement + Bazaar indexing...");
    const paidRes = await fetch(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...paymentHeaders,
      },
      body: JSON.stringify(body),
    });

    const paidText = await paidRes.text();
    let paidJson = null;
    try {
      paidJson = JSON.parse(paidText);
    } catch {
      paidJson = paidText;
    }

    if (!paidRes.ok) {
      console.error(`Paid request failed with HTTP ${paidRes.status}:`, paidJson);
      process.exitCode = 1;
      continue;
    }

    let settle = null;
    try {
      settle = clientBundle.httpClient.getPaymentSettleResponse((name) => paidRes.headers.get(name));
    } catch {
      settle = null;
    }

    console.log(`Paid Response  : HTTP ${paidRes.status} OK`);
    if (settle?.transaction) {
      console.log(`Settlement Tx  : https://basescan.org/tx/${settle.transaction}`);
    } else if (settle) {
      console.log("Settle Header  :", JSON.stringify(settle));
    }
    console.log(`Response Keys  : ${paidJson && typeof paidJson === "object" ? Object.keys(paidJson).join(", ") : "text"}`);
    console.log("Next step: wait ~15 minutes, then run `npm run bazaar:verify` to confirm Bazaar auto-indexing.");
  }
}

main().catch((err) => {
  console.error("Fatal error:", err);
  process.exitCode = 1;
});
