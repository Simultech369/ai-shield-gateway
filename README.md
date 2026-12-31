<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./assets/banner-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="./assets/banner-light.svg">
  <img alt="AI Shield Gateway — Zero-Leak PII Proxy, EVM Deposit Verifier & Solidity Linter" src="./assets/banner-dark.svg" width="100%">
</picture>

<p align="left">
  <a href="https://github.com/Simultech369/ai-shield-gateway/actions/workflows/ci.yml"><img src="https://github.com/Simultech369/ai-shield-gateway/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://rapidapi.com/JoshDuncan-3Tl1QLZ2t/api/ai-shield-gateway"><img src="https://img.shields.io/badge/RapidAPI-Live_Marketplace-0055DA?style=flat&logo=rapidapi&logoColor=white" alt="RapidAPI Marketplace"></a>
  <a href="https://ai-shield-gateway-7zlt.onrender.com"><img src="https://img.shields.io/badge/x402_v2-Base_Mainnet_$0.05-10b981?style=flat" alt="Base Mainnet x402"></a>
  <a href="https://glama.ai/mcp/servers/Simultech369/ai-shield-gateway"><img src="https://glama.ai/mcp/servers/Simultech369/ai-shield-gateway/badge" alt="AI Shield MCP on Glama"></a>
  <img src="https://img.shields.io/badge/Base_Builder_Code-bc__uq3zsflx-0052FF?style=flat" alt="ERC-8021 Base Builder Code">
  <img src="https://img.shields.io/badge/license-MIT-blue?style=flat" alt="MIT License">
  <a href="https://render.com/deploy?repo=https://github.com/Simultech369/ai-shield-gateway"><img src="https://img.shields.io/badge/Deploy-Render-46E3B7?style=flat&logo=render&logoColor=000" alt="Deploy to Render"></a>
</p>

**Live Base Mainnet x402 Endpoint:** `https://ai-shield-gateway-7zlt.onrender.com`
**Live RapidAPI Marketplace (Free Tier + Playground):** https://rapidapi.com/JoshDuncan-3Tl1QLZ2t/api/ai-shield-gateway
**Base Builder Code (ERC-8021):** `bc_uq3zsflx`

---

## Endpoint Summary

Every protected route fails closed on malformed input and emits tamper-evident SHA-256 receipts:

| Endpoint | Purpose | Core Guarantee |
| :--- | :--- | :--- |
| `POST /v1/mask` | Bijective PII & secret surrogate masking | AES-256-GCM `v2` recovery tokens (12-byte random IV, HKDF key) + SHA-256 receipt |
| `POST /v1/unmask` | Restore masked entities from completions | Authenticated decryption; tampered tokens rejected |
| `POST /v1/chat/completions` | Drop-in OpenAI privacy proxy | Masks PII on egress, forwards to allowlisted `openai`/`groq`, re-hydrates on ingress |
| `POST /v1/proxy` | Prompt-string or messages privacy proxy | Same zero-leak boundary with cryptographic audit receipt |
| `POST /v1/verify-deposit` | Deterministic EVM ERC-20 deposit verifier | BigInt-exact Base/ETH USDC (6 dec) & cbBTC (8 dec); accepts manual `receipt` **or hosted `tx_hash`-only live Base/ETH RPC resolution**; blocks fake token logs, reverted txs, 4-topic ERC-721 spoofs, reorgs & replays |
| `POST /v1/verify-treasury-flow` | Layer 2 rehearsal & 99%-drain circuit breaker | Onchain-delta conservation, drain-ratio HITL gate (`HOLD_FOR_HITL_REVIEW` / `HALT_CRITICAL_BREACH`), multi-day rehearsal & rapid multi-wallet fan-out guards |
| `POST /v1/scan-contract` | Solidity invariant & deposit-bug linter | Linear-time balanced parser (~2 ms on 190 KB adversarial ReDoS inputs) |
| `POST /v1/extract` | AI-agent Web-to-Markdown extractor | SSRF guard blocking private IPv4/IPv6/CGNAT, DNS rebinding, unsafe redirects & >2 MB payloads |
| `POST /v1/verify-citations` | RAG citation grounding verifier | Verbatim verification against supplied `context_packets` (zero filesystem access by default) |
| `POST /v1/verify-receipt` | **Free public** SHA-256 receipt verifier | Independently recomputes & timing-safe verifies all 10 `dizzy.*.v1` receipt schemas (`$0`, no auth/paywall, resilient to `jsonb` / `jq -S` key reordering) |
| `GET /verify` | Interactive browser receipt verifier | Zero-dependency, CSP-locked UI for live SHA-256 verification & tamper demos (`https://ai-shield-gateway-7zlt.onrender.com/verify`) |

<details>
<summary><strong>Inspect live verified JSON responses (<code>/v1/mask</code> &amp; <code>/v1/verify-deposit</code>)</strong></summary>

**`POST /v1/mask`**
```json
{
  "success": true,
  "masked_text": "Contact {{SURROGATE_EMAIL_1}}",
  "recovery_token": "v2.<iv>.<tag>.<ciphertext>",
  "entities_masked": 1,
  "breakdown": { "SECRET_KEY": 0, "ETH_ADDRESS": 0, "EMAIL": 1, "LOCAL_PATH": 0, "IP_ADDRESS": 0 },
  "receipt": {
    "schema_version": "dizzy.pii_inference_proxy_receipt.v1",
    "zero_raw_pii_egress": true,
    "evidence_sha256": "<sha256>"
  }
}
```

**`POST /v1/verify-deposit`**
```json
{
  "success": true,
  "verified": true,
  "verdict": "DEPOSIT_VERIFIED",
  "total_amount_atomic": "5000000",
  "total_amount_formatted": "5",
  "credits": [
    {
      "log_index": 0,
      "asset": "USDC",
      "decimals": 6,
      "amount_atomic": "5000000",
      "amount_formatted": "5",
      "idempotency_key": "8453:0xcdcd...cdcd:0"
    }
  ],
  "failed_invariants": [],
  "receipt": {
    "schema_version": "dizzy.deposit_verification_receipt.v1",
    "chain_id": "8453",
    "verdict": "DEPOSIT_VERIFIED",
    "evidence_sha256": "<sha256>"
  }
}
```

</details>

---

## Multi-Rail Monetization Architecture

```mermaid
flowchart TB
    Caller["Caller (Human Dev, App, or Autonomous AI Agent)"]
    Caller -->|"Web2 API Key"| Rapid["Rail 1: RapidAPI Marketplace<br/>Credit card billing · X-RapidAPI-Proxy-Secret"]
    Caller -->|"HTTP 402 + EIP-3009 USDC"| X402["Rail 2: x402 v2 on Base Mainnet (eip155:8453)<br/>$0.05 USDC · Bazaar JSON schemas · CDP Facilitator"]
    Caller -->|"P2P OpenAI Skills (Base USDC)"| Antseed["Rail 3: Antseed P2P Seller Plugin<br/>@simultech369/antseed-provider-ai-shield · 5 Skills"]
    Caller -->|"MCP JSON-RPC 2.0 (stdio)"| Mcp["Rail 4: Standalone MCP Package<br/>npx -y @simultech369/ai-shield-mcp · 9 Tools"]
    Rapid --> Engine["AI Shield Gateway Engine<br/>PII Proxy · Deposit Verifier · Treasury Guard · Solidity Linter · Extractor · Grounding"]
    X402 --> Engine
    Antseed --> Engine
    Mcp --> Engine
    Engine --> Receipt["Signed SHA-256 Evidence Receipt"]
```

### Rail 1: Web2 Developers (RapidAPI Marketplace)
- Subscribe directly on [RapidAPI Hub (`ai-shield-gateway`)](https://rapidapi.com/JoshDuncan-3Tl1QLZ2t/api/ai-shield-gateway) with a Free tier and Pro/Ultra tiers.
- RapidAPI routes through `ai-shield-gateway.p.rapidapi.com`, handles credit-card billing, and validates `X-RapidAPI-Proxy-Secret` automatically.

### Rail 2: Web3 Autonomous AI Agents (x402 v2 via `@x402/express` + `@x402/extensions/bazaar`)
- Calling any protected endpoint without auth returns an x402 v2 `402 Payment Required` challenge (`PAYMENT-REQUIRED` header with `extensions.bazaar` input/output JSON schemas + discovery headers):
  ```http
  HTTP/1.1 402 Payment Required
  PAYMENT-REQUIRED: <base64-encoded x402 v2 PaymentRequirements + extensions.bazaar for eip155:8453>
  X-Accept-Currency: USDC
  X-Price: 0.05
  X-Pay-To: 0x487f865212902e176ba60ec0573b87859e59b271
  X-Chain-ID: 8453
  X-Token-Contract: 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913
  ```
- Autonomous AI agents (Coinbase AgentKit, LangChain, Eliza, `@x402/fetch`) discover schemas via Bazaar metadata, sign an exact Base Mainnet USDC EIP-3009 authorization (gasless for the buyer), attach `PAYMENT-SIGNATURE`, and `@x402/express` verifies and settles it via Coinbase CDP's managed x402 facilitator (`https://api.cdp.coinbase.com/platform/v2/x402`). The legacy direct `X-Payment-Tx` rail is disabled by default (opt-in via `LEGACY_TX_RAIL=1`).

### Rail 3: Antseed P2P Skill & Privacy Seller (`@simultech369/antseed-provider-ai-shield`)
- `GET /v1/models` advertises 5 differentiated, OpenAI-compatible services that Antseed sellers can serve over Base USDC P2P channels (via [`packages/antseed-provider-ai-shield`](./packages/antseed-provider-ai-shield) wrapping `@antseed/provider-core`'s `BaseProvider`):
  - **`shield-pii-chat`** — zero-leak AES-256-GCM PII-masked LLM completions + SHA-256 receipt
  - **`shield-solidity-audit`** — deterministic linear-time Solidity & deposit-invariant audit + SHA-256 receipt (no upstream LLM key needed)
  - **`shield-deposit-verify`** — fail-closed Base/ETH USDC & cbBTC deposit receipt verifier + SHA-256 receipt (no upstream LLM key needed)
  - **`shield-treasury-guard`** — Layer 2 stateful rehearsal & 99%-drain velocity circuit breaker + SHA-256 receipt (no upstream LLM key needed)
  - **`council-code-review`** — CouncilEngine-aligned offline CWE & anti-wrapper static review + SHA-256 receipt (no upstream LLM key needed)

### Rail 4: Zero-MCP-SDK Standalone MCP Server (`@simultech369/ai-shield-mcp`)
- Run via `npx -y @simultech369/ai-shield-mcp` (from [`packages/ai-shield-mcp`](./packages/ai-shield-mcp), or locally via `npm run mcp`) in Claude Desktop, Claude Code (`claude mcp add ai-shield -- npx -y @simultech369/ai-shield-mcp`), Cursor, Windsurf, Cline, or Antigravity to expose **9 deterministic security & privacy tools** over stdio JSON-RPC 2.0 (`2025-03-26` & `2024-11-05`, zero external MCP SDK deps, auto-detecting NDJSON and `Content-Length` framing):
  - **8 offline `$0` tools:** `shield_mask_pii`, `shield_unmask_pii`, `shield_scan_solidity`, `shield_verify_deposit` (receipt mode), `shield_verify_treasury_flow`, `shield_verify_citations` (zero filesystem access), `shield_council_review`, and `shield_verify_receipt` (universal cryptographic verifier for all 10 `dizzy.*.v1` schemas)
  - **Hosted-only capabilities (opt-in via `AI_SHIELD_REMOTE_URL`):** `shield_extract_url` (pinned-DNS SSRF-hardened Web-to-Markdown extractor) and `tx_hash`-only live Base/Ethereum RPC resolution in `shield_verify_deposit`

### Rail 5: Reusable Zero-Dependency GitHub Action (`action.yml`)
- Drop into any repo's `.github/workflows/ai-shield.yml` to run deterministic Solidity deposit-bug scanning, CouncilEngine CWE auditing, and secret-leak detection on every PR with signed SHA-256 receipts, **GitHub Code Scanning SARIF 2.1.0 export**, and **auditable inline suppressions** (`// ai-shield-ignore RULE_ID: reason` — never wildcards, never secrets; zero `npm install`, runs natively on `node24`):
```yaml
- uses: Simultech369/ai-shield-gateway@v1.5.0
  with:
    fail-on: critical        # critical | high | medium | none
    scan-solidity: true
    scan-cwe: true
    scan-secrets: true
    sarif-file: ai-shield-results.sarif
    post-pr-comment: true
- uses: github/codeql-action/upload-sarif@v4
  if: (success() || failure()) && hashFiles('ai-shield-results.sarif') != ''
  with:
    sarif_file: ai-shield-results.sarif
```
- Full copy-pasteable starter workflow: [`examples/github-code-scanning.yml`](./examples/github-code-scanning.yml).
- **Offline CLI receipt verification (`$0`):** verify any saved `dizzy.*.v1` JSON receipt from CI or terminal via `npx -y @simultech369/ai-shield-mcp verify receipt.json` (or pipe via `verify -`).
- **Offline by default ($0, zero network egress, zero third-party runtime imports):** executes all 8 local engines in-process.
- **Opt-in Remote Gateway Mode:** set `AI_SHIELD_REMOTE_URL=https://ai-shield-gateway-7zlt.onrender.com` (plus `AI_SHIELD_API_KEY` or `AI_SHIELD_RAPIDAPI_SECRET`); enforces HTTPS + `redirect: "error"` and decodes `402` x402 challenges via `@simultech369/dizzy-control-plane` without auto-spending funds.
- **Glama MCP Directory & Online Inspector:** View the live listing on [Glama (`Simultech369/ai-shield-gateway`)](https://glama.ai/mcp/servers/Simultech369/ai-shield-gateway) to browse all tools, check its quality score, or test the server online using [MCP Inspector](https://glama.ai/mcp/inspector) before installing. Also published on the Official MCP Registry (`io.github.Simultech369/ai-shield-mcp`).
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

---

## Quick Start

### Python — Drop-In OpenAI Privacy Proxy
```python
from openai import OpenAI
import os

client = OpenAI(
    base_url="https://ai-shield-gateway-7zlt.onrender.com/v1",
    api_key="unused-pass-downstream-key-via-header",
    default_headers={
        "X-RapidAPI-Proxy-Secret": os.environ["RAPIDAPI_PROXY_SECRET"],
        "X-Downstream-Api-Key": os.environ["OPENAI_API_KEY"],
    },
)

response = client.chat.completions.create(
    model="gpt-4o-mini",
    messages=[
        {"role": "system", "content": "You are a customer assistant."},
        {"role": "user", "content": "Send refund for alice@acme.org to 0x1111111111111111111111111111111111111111."},
    ],
)

print(response.choices[0].message.content)
```

### Python — SSRF-Hardened Web-to-Markdown Extractor
```python
import requests

res = requests.post(
    "https://ai-shield-gateway-7zlt.onrender.com/v1/extract",
    json={"url": "https://news.ycombinator.com"},
    headers={"X-RapidAPI-Proxy-Secret": "YOUR_SECRET"},
).json()

print(res["title"])
print(res["markdown"])
```

---

## Self-Hosting & Local Verification

```bash
git clone https://github.com/Simultech369/ai-shield-gateway.git
cd ai-shield-gateway
npm install
npm test
```

### Deploy to Render / Railway / Fly.io
1. Connect this repo (auto-detects `Dockerfile`).
2. Set environment variables for **Base Mainnet (`eip155:8453`)**:
   - `BASE_PAYEE_ADDRESS=0x487f865212902e176ba60ec0573b87859e59b271`
   - `X402_NETWORK=eip155:8453`
   - `BASE_RPC_URL=https://mainnet.base.org`
   - `CDP_API_KEY_ID=<coinbase_cdp_key_id>`
   - `CDP_API_KEY_SECRET=<coinbase_cdp_private_key>`
   - `SESSION_SECRET=<generate_32_byte_random_hex>`
   - *(Optional)* `RAPIDAPI_PROXY_SECRET`, `ADMIN_API_KEY`, `OPENAI_API_KEY`, `BASE_BUILDER_CODE`
3. Deploy *(for Base Sepolia staging without CDP keys, set `X402_NETWORK=eip155:84532`, `BASE_RPC_URL=https://sepolia.base.org`, and `X402_FACILITATOR_URL=https://x402.org/facilitator`)*.

### x402 Bazaar Discovery Helpers
```bash
npm run bazaar:check    # Free: verify live 402 + extensions.bazaar on all standalone routes
npm run bazaar:dry-run  # Free: verify EIP-3009 payment signing locally (no tx sent)
npm run bazaar:settle   # Paid ($0.05 Base USDC, $0 ETH gas): settle 1 call via CDP facilitator
npm run bazaar:verify   # Free: check whether CDP Bazaar has indexed the gateway
```
For `npm run bazaar:settle`, place `BUYER_PRIVATE_KEY=0x...` in your local `.env` (gitignored; never commit or share keys).

---

## License

MIT — see [LICENSE](./LICENSE).
