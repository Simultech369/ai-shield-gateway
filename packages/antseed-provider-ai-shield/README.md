# `@simultech/antseed-provider-ai-shield`

Differentiated **Antseed seller provider plugin** wrapping `@antseed/provider-core`'s `BaseProvider` so sellers can monetize value-added privacy and deterministic verification skills for **Base USDC** over standard `openai-chat-completions` — instead of reselling naked API keys.

## Advertised Skill Services

| Service ID | Protocol | Description | Upstream LLM Key Needed? |
| :--- | :--- | :--- | :--- |
| `shield-pii-chat` | `openai-chat-completions` | Zero-leak AES-256-GCM PII-masked LLM completions + SHA-256 receipt | Yes (`AI_SHIELD_DOWNSTREAM_API_KEY` or gateway `OPENAI_API_KEY`) |
| `shield-solidity-audit` | `openai-chat-completions` | Linear-time Solidity & deposit-invariant scanner + remediation + SHA-256 receipt | **No (100% deterministic)** |
| `shield-deposit-verify` | `openai-chat-completions` | Fail-closed Base/ETH USDC (6 dec) & cbBTC (8 dec) deposit verifier + SHA-256 receipt | **No (100% deterministic)** |
| `council-code-review` | `openai-chat-completions` | CouncilEngine-aligned offline AST/CWE & anti-wrapper static review + SHA-256 receipt | **No (100% deterministic)** |

## Environment Configuration

```bash
AI_SHIELD_BASE_URL=https://ai-shield-gateway-7zlt.onrender.com
AI_SHIELD_API_KEY=<your_gateway_admin_api_key_or_rapidapi_secret>
AI_SHIELD_AUTH_HEADER=authorization
# Optional (only needed for shield-pii-chat if not set on the gateway):
AI_SHIELD_DOWNSTREAM_API_KEY=<openai_or_groq_key>
ANTSEED_ALLOWED_SERVICES=shield-pii-chat,shield-solidity-audit,shield-deposit-verify,council-code-review
```

## Zero-Plugin Immediate Seller Mode

Even before publishing this package to npm, any Antseed seller can immediately point Antseed's built-in `provider-openai` plugin at `https://ai-shield-gateway-7zlt.onrender.com` with `OPENAI_API_KEY=<your_gateway_ADMIN_API_KEY>` and advertise the 4 skill services via `ANTSEED_ALLOWED_SERVICES`.

## Run Tests

```bash
npm test
```
