# `@simultech369/antseed-provider-ai-shield`

Differentiated **Antseed seller provider plugin** wrapping `@antseed/provider-core`'s `BaseProvider` so sellers can monetize value-added privacy and deterministic verification skills for **Base USDC** over standard `openai-chat-completions` — instead of reselling naked API keys.

## Advertised Skill Services

| Service ID | Protocol | Description | Upstream LLM Key Needed? |
| :--- | :--- | :--- | :--- |
| `shield-pii-chat` | `openai-chat-completions` | Zero-leak AES-256-GCM PII-masked LLM completions + SHA-256 receipt | Yes (`AI_SHIELD_DOWNSTREAM_API_KEY` or gateway `OPENAI_API_KEY`) |
| `shield-solidity-audit` | `openai-chat-completions` | Linear-time Solidity & deposit-invariant scanner + remediation + SHA-256 receipt | **No (100% deterministic)** |
| `shield-deposit-verify` | `openai-chat-completions` | Fail-closed Base/ETH USDC (6 dec) & cbBTC (8 dec) deposit verifier + SHA-256 receipt | **No (100% deterministic)** |
| `shield-treasury-guard` | `openai-chat-completions` | Layer 2 stateful rehearsal & 99%-drain velocity circuit breaker + SHA-256 receipt | **No (100% deterministic)** |
| `council-code-review` | `openai-chat-completions` | CouncilEngine-aligned offline AST/CWE & anti-wrapper static review + SHA-256 receipt | **No (100% deterministic)** |

## Install into Antseed CLI

```bash
cd ~/.antseed/plugins
npm install --ignore-scripts @simultech369/antseed-provider-ai-shield
```

*(Note: Antseed CLI loads third-party plugins from `~/.antseed/plugins/node_modules/<pkg>/dist/index.js` and passes `config.json`'s `baseUrl` and `apiKeyEnv` automatically.)*

## Seller Configuration (`~/.antseed/config.json`)

```json
{
  "seller": {
    "providers": {
      "ai-shield": {
        "plugin": "@simultech369/antseed-provider-ai-shield",
        "baseUrl": "https://ai-shield-gateway-7zlt.onrender.com",
        "apiKeyEnv": "AI_SHIELD_API_KEY",
        "defaults": { "inputUsdPerMillion": 2.0, "outputUsdPerMillion": 6.0 },
        "services": {
          "shield-solidity-audit": { "categories": ["coding", "finance"] },
          "shield-deposit-verify": { "categories": ["finance"] },
          "council-code-review": { "categories": ["coding"] }
        }
      }
    }
  }
}
```

Then export your gateway key and start the seller:

```bash
export AI_SHIELD_API_KEY="<your_gateway_ADMIN_API_KEY>"
antseed seller start
```

## Optional Environment Overrides

- `AI_SHIELD_BASE_URL` — Overrides `baseUrl` (default: `https://ai-shield-gateway-7zlt.onrender.com`; must use `https://` for remote hosts)
- `AI_SHIELD_AUTH_HEADER` — Defaults to `authorization` (Bearer token for `ADMIN_API_KEY`); set to `x-rapidapi-proxy-secret` if authenticating via RapidAPI secret
- `AI_SHIELD_DOWNSTREAM_API_KEY` — Optional OpenAI/Groq key forwarded via `x-downstream-api-key` for `shield-pii-chat`

## Build & Test

```bash
npm run build
npm test
```
