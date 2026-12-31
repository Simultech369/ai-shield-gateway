# `@simultech369/ai-shield-mcp`

[![AI Shield MCP on Glama](https://glama.ai/mcp/servers/Simultech369/ai-shield-gateway/badges/score.svg)](https://glama.ai/mcp/servers/Simultech369/ai-shield-gateway)
[![Official MCP Registry](https://img.shields.io/badge/MCP_Registry-io.github.Simultech369%2Fai--shield--mcp-10b981?style=flat)](https://registry.modelcontextprotocol.io)
[![npm version](https://img.shields.io/npm/v/@simultech369/ai-shield-mcp?color=CB3837&logo=npm)](https://www.npmjs.com/package/@simultech369/ai-shield-mcp)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue?style=flat)](https://github.com/Simultech369/ai-shield-gateway/blob/master/LICENSE)

Zero-MCP-SDK **Model Context Protocol (MCP)** server exposing **9 deterministic security, privacy, and Web3 treasury verification tools** (8 offline `$0` + 1 hosted SSRF-hardened extractor) over `stdio` JSON-RPC 2.0 (`2025-03-26` & `2024-11-05`), with tamper-evident **SHA-256 evidence receipts**.

- **Glama Directory & MCP Inspector:** Browse tools, check the quality score, and test online using [MCP Inspector](https://glama.ai/mcp/inspector) via the [Glama MCP Server listing](https://glama.ai/mcp/servers/Simultech369/ai-shield-gateway). Published on the Official MCP Registry as `io.github.Simultech369/ai-shield-mcp`.
- **100% Offline Local Mode by Default (`$0`):** Zero network egress, zero host filesystem reads, zero heavy MCP SDK or third-party dependencies — installs and starts in ~1 second via `npx`.
- **Dual-Framing Transport:** Auto-detects both standard MCP newline-delimited JSON (NDJSON) and LSP `Content-Length` byte framing with strict 1 MiB anti-smuggling bounds and backpressure draining.
- **Opt-In Remote Gateway Mode (`AI_SHIELD_REMOTE_URL`):** Connect to a live [AI Shield Gateway](https://github.com/Simultech369/ai-shield-gateway) deployment over HTTPS (`redirect: "error"`) with automatic HTTP `402` x402 v2 Base Mainnet challenge policy verification via [`@simultech369/dizzy-control-plane`](https://www.npmjs.com/package/@simultech369/dizzy-control-plane) (listed in [`x402-foundation/community-tools`](https://github.com/x402-foundation/community-tools/pull/20); never auto-spends funds).

---

## Quick Start (Zero Config, `$0` Offline)

### Claude Desktop / Cursor / Windsurf / Cline / Antigravity

Add to your `claude_desktop_config.json` or `.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "ai-shield": {
      "command": "npx",
      "args": ["-y", "@simultech369/ai-shield-mcp"]
    }
  }
}
```

### Claude Code CLI

```bash
claude mcp add ai-shield -- npx -y @simultech369/ai-shield-mcp
```

### Direct CLI Verification

```bash
npx -y @simultech369/ai-shield-mcp --version
npx -y @simultech369/ai-shield-mcp --help
npx -y @simultech369/ai-shield-mcp verify receipt.json   # offline SHA-256 check (exit 0=valid, 1=invalid)
cat receipt.json | npx -y @simultech369/ai-shield-mcp verify -
```

---

## Available MCP Tools (9)

Every tool carries MCP `2025-03-26` read-only annotations (`readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`) and returns structured JSON + a cryptographic SHA-256 receipt:

| Tool | Purpose | Key Guarantees |
| :--- | :--- | :--- |
| `shield_mask_pii` | Bijective PII & secret surrogate masker | Masks OpenAI/Anthropic/Groq/OpenRouter/GitHub keys, labelled EVM private keys + session repeats, ETH addresses, emails, local paths, and private IPs; escapes untrusted `{{SURROGATE_*}}` literals to prevent prompt-injected secret exfiltration; returns `v2` AES-256-GCM `recovery_token` |
| `shield_unmask_pii` | Authenticated surrogate unmasker | Single-pass O(N) re-hydration using authenticated AES-256-GCM `recovery_token`; rejects tampered tokens |
| `shield_scan_solidity` | Solidity security & deposit-bug linter | Linear-time balanced scanner (`tx.origin`, unchecked ERC-20 returns, `delegatecall` in loops, missing zero-address checks, unallowlisted deposit tokens, missing replay guards, 18-decimal USDC/cbBTC scaling bugs) |
| `shield_verify_deposit` | Deterministic EVM ERC-20 deposit verifier | Exact `BigInt` verification against canonical Base (`8453`) & Ethereum (`1`) USDC (6-dec) and cbBTC (8-dec) contracts; pass `receipt` offline (`$0`) or `tx_hash` in hosted remote mode for live Base/ETH RPC resolution |
| `shield_verify_treasury_flow` | Layer 2 treasury 99%-drain circuit breaker | Stateful `BigInt` onchain-delta conservation (`totalCredited <= verifiedOnchainInflow`), single & cumulative drain-ratio HITL holds, multi-day rehearsal detection, and rapid multi-wallet fan-out guards |
| `shield_verify_citations` | Cryptographic RAG citation verifier | Verifies verbatim and whitespace-normalized quotes strictly against caller-supplied `context_packets` (`allowFilesystem: false` — zero host file probing) |
| `shield_council_review` | CouncilEngine offline static CWE reviewer | Offline CWE-95 (`eval`), CWE-78 (shell sinks), CWE-502 (`pickle`/unsafe YAML), CWE-89 (SQL interpolation), CWE-798 (hardcoded keys), CWE-79, and anti-wrapper silent-catch audit |
| `shield_verify_receipt` | Universal cryptographic SHA-256 receipt verifier | Independently recomputes and timing-safe verifies all 10 `dizzy.*.v1` receipts (PII proxy, Solidity scan, EVM deposit, treasury flow, citations, Council review, GitHub Action audit, health probe, x402 payment guard, cost kill switch) |
| `shield_extract_url` | Hosted SSRF-hardened Web-to-Markdown extractor | Pinned-DNS SSRF protection, redirect downgrade blocking, and read-only DOM serialization via hosted `AI_SHIELD_REMOTE_URL` gateway |

---

## Opt-In Remote HTTPS Gateway Mode

To route tool calls through a hosted [AI Shield Gateway](https://ai-shield-gateway-7zlt.onrender.com) deployment (Base Mainnet x402 v2 / Bearer / RapidAPI proxy secret):

```json
{
  "mcpServers": {
    "ai-shield-remote": {
      "command": "npx",
      "args": ["-y", "@simultech369/ai-shield-mcp"],
      "env": {
        "AI_SHIELD_REMOTE_URL": "https://ai-shield-gateway-7zlt.onrender.com",
        "AI_SHIELD_API_KEY": "<optional-bearer-token>"
      }
    }
  }
}
```

If called without an API key, remote mode inspects the gateway's HTTP `402 Payment Required` x402 v2 Base Mainnet USDC challenge via `@simultech369/dizzy-control-plane` (verifying network `eip155:8453`, canonical Base USDC `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`, payee, `$0.05` cap, and `resource.url` match) and returns a structured policy receipt without auto-spending funds.

---

## Programmatic ESM / TypeScript API

```ts
import { createAiShieldMcpServer, attachStdioTransport } from "@simultech369/ai-shield-mcp";

const server = createAiShieldMcpServer();
const reply = await server.handleMessage({
  jsonrpc: "2.0",
  id: 1,
  method: "tools/call",
  params: {
    name: "shield_mask_pii",
    arguments: { text: "Contact alice@acme.org" },
  },
});
```

## License

MIT © [Simultech369](https://github.com/Simultech369)
