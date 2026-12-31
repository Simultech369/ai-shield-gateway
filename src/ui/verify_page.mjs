/**
 * Zero-Dependency Interactive Receipt Verifier Page (`GET /verify` + `GET /verify.js`)
 *
 * Served directly by AI Shield Gateway with strict Content-Security-Policy (no inline scripts,
 * no external CDNs, textContent-only DOM updates) so auditors and grant reviewers can inspect
 * live cryptographic SHA-256 verification, tamper detection, and key-order resilience in 5 seconds.
 */

export const VERIFY_CSP_HEADER =
  "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'none'";

export function renderVerifyHtml({ version = "1.5.0" } = {}) {
  const safeVersion = String(version).replace(/[^0-9A-Za-z._-]/g, "");
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>AI Shield Gateway — Cryptographic Receipt Verifier</title>
  <style>
    :root {
      --bg: #0b1020;
      --panel: #121a2f;
      --panel-2: #0f1629;
      --border: #24304f;
      --text: #e6edf7;
      --muted: #93a3bd;
      --accent: #10b981;
      --accent-2: #3b82f6;
      --danger: #ef4444;
      --warn: #f59e0b;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      --sans: system-ui, -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: var(--sans);
      background: radial-gradient(circle at top right, #13223f 0%, var(--bg) 55%);
      color: var(--text);
      line-height: 1.5;
      min-height: 100vh;
    }
    .wrap { max-width: 960px; margin: 0 auto; padding: 28px 18px 48px; }
    header { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 20px; }
    h1 { font-size: 1.45rem; margin: 0; letter-spacing: -0.01em; }
    .sub { color: var(--muted); font-size: 0.92rem; margin-top: 4px; }
    .pills { display: flex; flex-wrap: wrap; gap: 8px; }
    .pill {
      font-size: 0.76rem; font-family: var(--mono); padding: 4px 9px;
      border-radius: 999px; border: 1px solid var(--border); background: var(--panel); color: var(--muted);
    }
    .pill.ok { border-color: rgba(16,185,129,0.45); color: #6ee7b7; }
    .card {
      background: var(--panel); border: 1px solid var(--border);
      border-radius: 12px; padding: 18px; margin-bottom: 16px;
    }
    .controls { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 12px; }
    button {
      cursor: pointer; border: 1px solid var(--border); border-radius: 8px;
      background: var(--panel-2); color: var(--text); font-size: 0.86rem; font-weight: 600;
      padding: 8px 13px; transition: border-color 0.15s, background 0.15s;
    }
    button:hover { border-color: var(--accent-2); }
    button.primary { background: var(--accent); border-color: var(--accent); color: #052e1e; }
    button.primary:hover { background: #34d399; }
    button.danger { border-color: rgba(239,68,68,0.55); color: #fca5a5; }
    button.danger:hover { background: rgba(239,68,68,0.14); }
    textarea {
      width: 100%; min-height: 270px; resize: vertical;
      background: #080d1a; color: #dbe7ff; border: 1px solid var(--border);
      border-radius: 8px; padding: 12px; font-family: var(--mono); font-size: 0.82rem; line-height: 1.45;
    }
    .result { display: none; border-radius: 10px; padding: 14px 16px; border: 1px solid var(--border); background: var(--panel-2); }
    .result.show { display: block; }
    .result.valid { border-color: rgba(16,185,129,0.6); background: rgba(16,185,129,0.08); }
    .result.invalid { border-color: rgba(239,68,68,0.6); background: rgba(239,68,68,0.09); }
    .verdict-row { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; margin-bottom: 10px; }
    .verdict-badge { font-family: var(--mono); font-weight: 700; font-size: 0.95rem; }
    .result.valid .verdict-badge { color: #34d399; }
    .result.invalid .verdict-badge { color: #f87171; }
    .kv { display: grid; grid-template-columns: 165px 1fr; gap: 6px 12px; font-size: 0.84rem; }
    .k { color: var(--muted); }
    .v { font-family: var(--mono); word-break: break-all; }
    .footer { color: var(--muted); font-size: 0.82rem; display: flex; flex-wrap: wrap; gap: 14px; justify-content: space-between; }
    a { color: #7dd3fc; text-decoration: none; }
    a:hover { text-decoration: underline; }
    @media (max-width: 600px) { .kv { grid-template-columns: 1fr; } }
  </style>
</head>
<body>
  <main class="wrap">
    <header>
      <div>
        <h1>AI Shield Gateway — Cryptographic Receipt Verifier</h1>
        <div class="sub">Free public SHA-256 verification across all 10 <code>dizzy.*.v1</code> receipt schemas (zero paywall, timing-safe).</div>
      </div>
      <div class="pills">
        <span class="pill ok">v${safeVersion}</span>
        <span class="pill">POST /v1/verify-receipt</span>
        <span class="pill">Base eip155:8453 · bc_uq3zsflx</span>
      </div>
    </header>

    <section class="card">
      <div class="controls">
        <button id="btn-sample-sol" type="button">Load Solidity Sample</button>
        <button id="btn-sample-treasury" type="button">Load Treasury Guard Sample</button>
        <button id="btn-sort" type="button">Sort Keys (jq -S / jsonb)</button>
        <button id="btn-tamper" class="danger" type="button">Tamper 1 Field</button>
        <button id="btn-verify" class="primary" type="button">Verify SHA-256 Receipt</button>
      </div>
      <textarea id="receipt-input" spellcheck="false" aria-label="Receipt JSON input" placeholder="Paste any dizzy.*.v1 receipt JSON or full API/MCP/GitHub Action response envelope..."></textarea>
    </section>

    <section id="result-box" class="result" aria-live="polite">
      <div class="verdict-row">
        <span id="res-badge" class="verdict-badge"></span>
        <span id="res-mode" class="pill"></span>
      </div>
      <div class="kv">
        <div class="k">Schema</div><div id="res-schema" class="v"></div>
        <div class="k">Reason</div><div id="res-reason" class="v"></div>
        <div class="k">Claimed SHA-256</div><div id="res-claimed" class="v"></div>
        <div class="k">Recomputed SHA-256</div><div id="res-recomputed" class="v"></div>
      </div>
    </section>

    <footer class="footer">
      <div>Offline CLI: <code>npx -y @simultech369/ai-shield-mcp verify receipt.json</code></div>
      <div>
        <a href="/openapi.json">OpenAPI 3.0.3</a> ·
        <a href="/v1/models">Models</a> ·
        <a href="https://github.com/Simultech369/ai-shield-gateway">GitHub (MIT)</a>
      </div>
    </footer>
  </main>
  <script src="/verify.js" defer></script>
</body>
</html>
`;
}

export function renderVerifyClientScript() {
  return `"use strict";
(function () {
  var input = document.getElementById("receipt-input");
  var box = document.getElementById("result-box");
  var badge = document.getElementById("res-badge");
  var mode = document.getElementById("res-mode");
  var schema = document.getElementById("res-schema");
  var reason = document.getElementById("res-reason");
  var claimed = document.getElementById("res-claimed");
  var recomputed = document.getElementById("res-recomputed");

  function renderResult(data) {
    box.className = "result show " + (data && data.valid ? "valid" : "invalid");
    badge.textContent = data && data.valid ? "VERIFIED — AUTHENTIC SHA-256 RECEIPT" : "INVALID — TAMPER OR SCHEMA FAILURE";
    mode.textContent = (data && data.canonicalization_mode) ? "mode: " + data.canonicalization_mode : "mode: n/a";
    schema.textContent = (data && data.schema_version) || "(unknown)";
    reason.textContent = (data && (data.reason || data.error)) || "Verification failed.";
    claimed.textContent = (data && data.claimed_sha256) || "(none)";
    recomputed.textContent = (data && data.recomputed_sha256) || "(none)";
  }

  function sortKeysDeep(val) {
    if (Array.isArray(val)) return val.map(sortKeysDeep);
    if (val && typeof val === "object") {
      var out = Object.create(null);
      Object.keys(val).sort().forEach(function (k) { out[k] = sortKeysDeep(val[k]); });
      return out;
    }
    return val;
  }

  async function verifyCurrent() {
    var parsed;
    try {
      parsed = JSON.parse(input.value);
    } catch (err) {
      renderResult({ valid: false, reason: "Invalid JSON: " + err.message });
      return;
    }
    try {
      var res = await fetch("/v1/verify-receipt", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(parsed)
      });
      var data = await res.json();
      renderResult(data);
    } catch (err) {
      renderResult({ valid: false, reason: "Network error: " + err.message });
    }
  }

  async function loadSample(kind) {
    try {
      var res = await fetch("/verify/sample?kind=" + encodeURIComponent(kind));
      var data = await res.json();
      input.value = JSON.stringify(data, null, 2);
      await verifyCurrent();
    } catch (err) {
      renderResult({ valid: false, reason: "Failed to load sample: " + err.message });
    }
  }

  document.getElementById("btn-sample-sol").addEventListener("click", function () { loadSample("solidity"); });
  document.getElementById("btn-sample-treasury").addEventListener("click", function () { loadSample("treasury"); });
  document.getElementById("btn-verify").addEventListener("click", function () { verifyCurrent(); });

  document.getElementById("btn-sort").addEventListener("click", function () {
    try {
      var parsed = JSON.parse(input.value);
      input.value = JSON.stringify(sortKeysDeep(parsed), null, 2);
      verifyCurrent();
    } catch (err) {
      renderResult({ valid: false, reason: "Invalid JSON: " + err.message });
    }
  });

  document.getElementById("btn-tamper").addEventListener("click", function () {
    try {
      var parsed = JSON.parse(input.value);
      if (parsed && parsed.receipt && typeof parsed.receipt.security_score === "number") {
        parsed.receipt.security_score = parsed.receipt.security_score === 100 ? 99 : 100;
      } else if (parsed && Array.isArray(parsed.breaches) && parsed.breaches[0] && typeof parsed.breaches[0] === "object") {
        parsed.breaches[0].severity = parsed.breaches[0].severity === "LOW" ? "HIGH" : "LOW";
      } else if (parsed && parsed.receipt && typeof parsed.receipt.verdict === "string") {
        parsed.receipt.verdict = "TAMPERED_VERDICT";
      } else if (parsed && typeof parsed.verdict === "string") {
        parsed.verdict = "TAMPERED_VERDICT";
      } else if (parsed && typeof parsed === "object") {
        parsed.tampered_field = true;
      }
      input.value = JSON.stringify(parsed, null, 2);
      verifyCurrent();
    } catch (err) {
      renderResult({ valid: false, reason: "Invalid JSON: " + err.message });
    }
  });

  loadSample("solidity");
})();
`;
}
