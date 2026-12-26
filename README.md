# AI Shield Gateway API

[![CI](https://github.com/Simultech369/ai-shield-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/Simultech369/ai-shield-gateway/actions/workflows/ci.yml)
[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/Simultech369/ai-shield-gateway)
[![Deploy on Railway](https://railway.com/button.svg)](https://railway.com/new)

**Zero-Leak PII Surrogate Shield, Drop-In OpenAI Privacy Proxy, AI Agent Web Extractor, Cryptographic Grounding Verifier & Solidity Invariant Scanner with Dual-Rail Monetization (RapidAPI + x402 Base Mainnet USDC & Bazaar Discovery).**

**Live Base Mainnet x402 Endpoint:** `https://ai-shield-gateway-7zlt.onrender.com`
**Live RapidAPI Marketplace Listing:** https://rapidapi.com/JoshDuncan-3Tl1QLZ2t/api/ai-shield-gateway
**Base Builder Code (ERC-8021):** `bc_uq3zsflx`

---

## 🚀 Overview

The **AI Shield Gateway** is an automated privacy, security, and verification infrastructure service designed for LLM applications, RAG pipelines, and autonomous AI agents:

1. **Drop-In OpenAI Privacy Proxy (`POST /v1/chat/completions` & `POST /v1/proxy`):**
   - Seamless drop-in replacement for OpenAI endpoints. Set `base_url="https://ai-shield-gateway-7zlt.onrender.com/v1"`.
   - Intercepts requests, bijectively masks emails, API keys, private keys, ETH/crypto addresses, IP addresses, and filesystem paths before egress to allowlisted upstream providers (`openai`, `groq`).
   - Forwards sanitized payload to upstream model provider (OpenAI/Groq never see your raw PII or secrets).
   - Re-hydrates completions on ingress and attaches cryptographic SHA-256 evidence receipts.

2. **Web-to-Markdown AI Agent Extractor (`POST /v1/extract`):**
   - High-speed web scraper specifically formatted for AI agents and LLMs.
   - Strips boilerplate, navigation, ads, footers, and scripts.
   - Emits clean, token-efficient semantic Markdown with headings, code blocks, links, tables, and structured metadata.
   - Built-in SSRF protection blocking private IPv4/IPv6/CGNAT ranges, DNS rebinding, unsafe redirects, and oversized payloads (2 MB cap).

3. **Reversible PII Shield (`POST /v1/mask` & `POST /v1/unmask`):**
   - Bijective surrogate masking (`{{SURROGATE_EMAIL_1}}`, etc.) with co-reference preservation.
   - Generates authenticated AES-256-GCM encrypted recovery tokens (random 12-byte IV, HKDF-derived key) for offline or custom pipeline unmasking.

4. **Cryptographic Citation Grounding Verifier (`POST /v1/verify-citations`):**
   - Verifies whether LLM citations exist verbatim in supplied `context_packets`.
   - Catches phantom hallucinations and emits tamper-evident SHA-256 evidence receipts.

5. **Solidity Invariant & Security Scanner (`POST /v1/scan-contract`):**
   - Static analyzer for Solidity smart contracts detecting `tx.origin`, reentrancy vectors, unchecked transfers, precision loss, dangerous opcodes, and deposit-processing flaws (missing `balanceOf` delta check, unallowlisted deposit token address, hardcoded `1e18` multi-asset USDC/cbBTC decimal scaling, missing deposit replay guard) with signed SHA-256 receipts.

6. **Deterministic EVM Deposit-Processing Verifier (`POST /v1/verify-deposit`):**
   - Fail-closed ERC-20 deposit receipt guard engineered to stop exchange & bridge deposit-processing exploits (such as spoofed fake-USDC/fake-cbBTC `Transfer` logs, reverted `status: 0x0` receipts, ERC-721 4-topic `Transfer` spoofing, reorged `removed: true` logs, 6-decimal USDC vs 8-decimal cbBTC normalization errors, insufficient confirmations, and duplicate `chain:txHash:logIndex` replay credits).
   - Emits BigInt-exact normalized credits and tamper-evident SHA-256 verification receipts (`dizzy.deposit_verification_receipt.v1`).

---

## 💳 Dual-Rail Monetization Architecture

The API operates two parallel payment rails so you capture revenue from both Web2 developers and autonomous on-chain agents:

```
                          ┌───────────────────────────┐
                          │ Caller (Agent, Dev, App)  │
                          └─────────────┬─────────────┘
                                        │
           ┌────────────────────────────┴───────────────────────────┐
           ▼                                                        ▼
 [ Rail 1: RapidAPI Gateway ]                             [ Rail 2: x402 Base USDC ]
 • RapidAPI handles credit cards                          • Returns HTTP 402 + Bazaar schema
 • Automatic monthly & per-call billing                   • Agent pays $0.05 USDC on Base
 • Validates X-RapidAPI-Proxy-Secret                      • Verified & settled via CDP x402
           │                                                        │
           └────────────────────────────┬───────────────────────────┘
                                        ▼
                            [ AI Shield Gateway Engine ]
```

### Rail 1: Web2 Developers (RapidAPI Marketplace)
- Subscribe directly on [RapidAPI Hub (`ai-shield-gateway`)](https://rapidapi.com/JoshDuncan-3Tl1QLZ2t/api/ai-shield-gateway) with a Free tier and Pro/Ultra tiers.
- RapidAPI routes through `ai-shield-gateway.p.rapidapi.com`, handles credit-card billing, and validates `X-RapidAPI-Proxy-Secret` automatically.

### Rail 2: Web3 Autonomous AI Agents (x402 v2 Protocol via `@x402/express` + `@x402/extensions/bazaar`)
- If no auth is provided, every protected endpoint returns an x402 v2 `402 Payment Required` challenge (`PAYMENT-REQUIRED` header with `extensions.bazaar` input/output JSON schemas + discovery headers):
  ```http
  HTTP/1.1 402 Payment Required
  PAYMENT-REQUIRED: <base64-encoded x402 v2 PaymentRequirements + extensions.bazaar for eip155:8453>
  X-Accept-Currency: USDC
  X-Price: 0.05
  X-Pay-To: 0x487f865212902e176ba60ec0573b87859e59b271
  X-Chain-ID: 8453
  X-Token-Contract: 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913
  ```
- Autonomous AI agents (Coinbase AgentKit, LangChain, Eliza, `@x402/fetch`) discover schemas via Bazaar metadata, sign an exact Base Mainnet USDC payment payload, attach the `PAYMENT-SIGNATURE` header, and `@x402/express` verifies and settles it via Coinbase CDP's managed x402 facilitator (`https://api.cdp.coinbase.com/platform/v2/x402`). The legacy direct `X-Payment-Tx` rail is disabled by default (opt-in via `LEGACY_TX_RAIL=1`).

---

## ⚡ 1-Line Drop-In OpenAI SDK Usage

### Python (Drop-In OpenAI Client)
```python
from openai import OpenAI
import os

# Point official OpenAI client to AI Shield Gateway
client = OpenAI(
    base_url="https://ai-shield-gateway-7zlt.onrender.com/v1",
    api_key="unused-pass-downstream-key-via-header",
    default_headers={
        "X-RapidAPI-Proxy-Secret": os.environ["RAPIDAPI_PROXY_SECRET"],
        "X-Downstream-Api-Key": os.environ["OPENAI_API_KEY"],
    },
)

# Call completions as normal - all PII is automatically masked on egress and unmasked on return!
response = client.chat.completions.create(
    model="gpt-4o",
    messages=[
        {"role": "system", "content": "You are a customer assistant."},
        {"role": "user", "content": "Send refund for alice@acme.org to 0x1111111111111111111111111111111111111111."}
    ],
)

print(response.choices[0].message.content)
```

### Python (Web-to-Markdown AI Agent Scraper)
```python
import requests

res = requests.post(
    "https://ai-shield-gateway-7zlt.onrender.com/v1/extract",
    json={"url": "https://news.ycombinator.com"},
    headers={"X-RapidAPI-Proxy-Secret": "YOUR_SECRET"},
).json()

print(res["title"])
print(res["markdown"]) # Clean markdown, boilerplate stripped, agent-ready!
```

---

## 📦 1-Click Deployment

### Deploy to Render / Railway / Fly.io:
1. Connect this repo to Render or Railway.
2. It detects the `Dockerfile` automatically.
3. Set environment variables for **Base Mainnet (`eip155:8453`)**:
   - `BASE_PAYEE_ADDRESS=0x487f865212902e176ba60ec0573b87859e59b271`
   - `X402_NETWORK=eip155:8453`
   - `BASE_RPC_URL=https://mainnet.base.org`
   - `CDP_API_KEY_ID=<coinbase_cdp_key_id>`
   - `CDP_API_KEY_SECRET=<coinbase_cdp_private_key>`
   - `SESSION_SECRET=<generate_32_byte_random_hex>`
   - *(Optional)* `RAPIDAPI_PROXY_SECRET`, `ADMIN_API_KEY`, `OPENAI_API_KEY`, `BASE_BUILDER_CODE`
4. Click **Deploy** (for Base Sepolia staging without CDP keys, set `X402_NETWORK=eip155:84532`, `BASE_RPC_URL=https://sepolia.base.org`, and `X402_FACILITATOR_URL=https://x402.org/facilitator`).

---

## 🌐 Live RapidAPI Hub & x402 Bazaar Discovery

- **RapidAPI Hub (Web2 / Credit Card):** Subscribe and test in the live Playground at https://rapidapi.com/JoshDuncan-3Tl1QLZ2t/api/ai-shield-gateway
- **x402 Base Mainnet (Autonomous Agents / USDC):** Every `POST /v1/*` route emits x402 v2 `PAYMENT-REQUIRED` headers with `extensions.bazaar` JSON schemas on `eip155:8453` (`$0.05` USDC per call, gasless EIP-3009 signing for buyers via Coinbase CDP facilitator).
- **Verify / Trigger Bazaar Indexing Locally:**
  ```bash
  npm run bazaar:check    # Free: verify live 402 + extensions.bazaar on all standalone routes
  npm run bazaar:dry-run  # Free: verify EIP-3009 payment signing locally (no tx sent)
  npm run bazaar:settle   # Paid ($0.05 Base USDC, $0 ETH gas): settle 1 call via CDP facilitator
  npm run bazaar:verify   # Free: check whether CDP Bazaar has indexed the gateway
  ```
  For `npm run bazaar:settle`, place `BUYER_PRIVATE_KEY=0x...` in your local `.env` (gitignored; never commit or share keys).
