import assert from "node:assert/strict";
import http from "node:http";
import {
  extractUrlToMarkdown,
  fetchPinnedHttp,
  htmlToMarkdown,
  isBlockedIp,
  resolveAndValidateUrl,
  validateSafeUrl,
} from "../src/engine/web_extractor.mjs";

console.log("=== Testing Web-to-Markdown Extractor Engine ===");

// 1. SSRF prevention (IPv4, IPv6, IPv4-mapped IPv6, trailing dot, CGNAT, credentials)
const blockedUrls = [
  "http://localhost:3000/api",
  "http://localhost./",
  "http://sub.localhost/",
  "http://127.0.0.1:8000",
  "http://192.168.1.1",
  "http://10.0.0.1/",
  "http://169.254.169.254/latest/meta-data/",
  "http://0.1.2.3/",
  "http://100.64.0.1/",
  "http://[::1]/",
  "http://[::ffff:127.0.0.1]/",
  "http://[::ffff:169.254.169.254]/latest/meta-data/",
  "http://[fd00::1]/",
  "http://[fe80::1]/",
  "http://[64:ff9b:1::1]/",
  "http://[2002:7f00:1::1]/",
  "http://[2001::1]/",
  "http://[fec0::1]/",
  "http://user:pass@example.com/",
  "file:///etc/passwd",
];
for (const u of blockedUrls) {
  assert.equal(validateSafeUrl(u).valid, false, `Expected SSRF block for ${u}`);
}

assert.equal(isBlockedIp("93.184.216.34"), false);
assert.equal(isBlockedIp("2606:2800:220:1:248:1893:25c8:1946"), false);

const allowed = validateSafeUrl("https://news.ycombinator.com");
assert.equal(allowed.valid, true);

// 1b. DNS-based SSRF and redirect-to-internal SSRF prevention
await assert.rejects(
  () => resolveAndValidateUrl("http://evil.nip.io/", async () => [{ address: "127.0.0.1", family: 4 }]),
  /SSRF Blocked/
);
await assert.rejects(
  () => resolveAndValidateUrl("http://rebind.example/", async () => [
    { address: "93.184.216.34", family: 4 },
    { address: "169.254.169.254", family: 4 },
  ]),
  /SSRF Blocked/
);
await assert.rejects(
  () => extractUrlToMarkdown("https://public.example/start", {
    _lookup: async () => [{ address: "93.184.216.34", family: 4 }],
    _fetchPinned: async () => ({ status: 302, location: "http://169.254.169.254/latest/meta-data/", body: "" }),
  }),
  /SSRF Blocked/
);
await assert.rejects(
  () => extractUrlToMarkdown("https://public.example/start", {
    _lookup: async () => [{ address: "93.184.216.34", family: 4 }],
    _fetchPinned: async () => ({ status: 302, location: "http://public.example/downgraded", body: "" }),
  }),
  /protocol downgrade/i
);
await assert.rejects(
  () => extractUrlToMarkdown("https://public.example/loop", {
    _lookup: async () => [{ address: "93.184.216.34", family: 4 }],
    _fetchPinned: async () => ({ status: 302, location: "https://public.example/loop", body: "" }),
  }),
  /Redirect loop/i
);
console.log("✔ SSRF filters correctly block IPv4/IPv6/CGNAT/NAT64/6to4/Teredo/DNS/downgrade/loop bypasses");

// 2. HTML to Markdown parsing
const sampleHtml = `
<!DOCTYPE html>
<html>
<head>
  <title>Deep Dive into AI Agents</title>
  <meta name="description" content="An in-depth article on autonomous agent architectures.">
  <meta name="author" content="Simultech369">
</head>
<body>
  <nav><a href="/home">Home</a><a href="/about">About</a></nav>
  <article>
    <h1>Autonomous Agent Invariants</h1>
    <p>Agents must maintain deterministic state boundaries. See <a href="https://github.com/Simultech369">Simultech Repos</a>, <a href="https://example.com/a) [xss](javascript:alert(1)">Escaped Link</a>, <a href="  JAVASCRIPT:alert(1)">Unsafe</a> or <a href="data:text/html,xss">DataLink</a> for details.</p>
    <h2>Key Capabilities</h2>
    <ul>
      <li>Privacy Preserving LLM Proxy</li>
      <li>Cryptographic Citation Grounding</li>
    </ul>
    <pre><code>function verify&lt;T&gt;(x: Map&lt;string, number&gt;) { return true; }</code></pre>
    <p><a href="https://example.com/logo"><img alt="Shield Logo" src="https://example.com/logo.png"></a></p>
    <blockquote>Integrity is non-negotiable.</blockquote>
  </article>
  <footer>Copyright 2026</footer>
</body>
</html>
`;

const res = htmlToMarkdown(sampleHtml, { include_images: true });
assert.equal(res.title, "Deep Dive into AI Agents");
assert.equal(res.author, "Simultech369");
assert.equal(res.description, "An in-depth article on autonomous agent architectures.");
assert(res.markdown.includes("# Autonomous Agent Invariants"));
assert(res.markdown.includes("[Simultech Repos](https://github.com/Simultech369)"));
assert(!res.markdown.includes("](javascript:alert(1))"), "Markdown link ')' breakout injection must be percent-encoded");
assert(!res.markdown.includes("JAVASCRIPT:"), "Mixed-case javascript: links must be stripped");
assert(!res.markdown.includes("data:text/html"), "data: links must be stripped");
assert(res.markdown.includes("* Privacy Preserving LLM Proxy"));
assert(res.markdown.includes("Map<string, number>"), "Angle-bracketed generics inside <pre><code> must not be HTML-re-parsed");
assert(res.markdown.includes("![Shield Logo](https://example.com/logo.png)"), "<a><img></a> must preserve image when include_images:true");
assert(res.markdown.includes("> Integrity is non-negotiable."));
assert(!res.markdown.includes("Copyright 2026")); // Footer stripped
assert(!res.markdown.includes("Home")); // Nav stripped
assert(res.content_sha256.length === 64);
assert(res.word_count > 10);
assert(res.estimated_tokens > 5);

// 3. Real Node 20+ HTTP transport E2E through fetchPinnedHttp (exercises autoSelectFamily `{ all: true }` lookup + missing/binary Content-Type fail-closed)
{
  const srv = http.createServer((req, res) => {
    if (req.url === "/binary") {
      res.writeHead(200, { "Content-Type": "application/octet-stream" });
      res.end(Buffer.from([0x00, 0x01, 0x02, 0xff]));
      return;
    }
    if (req.url === "/no-ct") {
      res.writeHead(200);
      res.end("raw bytes without content-type");
      return;
    }
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end("<html><head><title>Pinned Live Test</title></head><body><main><h1>Node 20+ Lookup OK</h1></main></body></html>");
  });
  await new Promise((resolve) => srv.listen(0, "127.0.0.1", resolve));
  const { port } = srv.address();
  try {
    const okRes = await fetchPinnedHttp({
      parsed: new URL(`http://public.example:${port}/page`),
      host: "public.example",
      pinnedAddress: "127.0.0.1",
      family: 4,
      timeoutMs: 5000,
      maxBytes: 1024 * 1024,
    });
    assert.equal(okRes.status, 200);
    assert.ok(okRes.body.includes("Node 20+ Lookup OK"));

    for (const badPath of ["/binary", "/no-ct"]) {
      await assert.rejects(
        () =>
          fetchPinnedHttp({
            parsed: new URL(`http://public.example:${port}${badPath}`),
            host: "public.example",
            pinnedAddress: "127.0.0.1",
            family: 4,
            timeoutMs: 5000,
            maxBytes: 1024 * 1024,
          }),
        /Unsupported or missing upstream Content-Type/
      );
    }
  } finally {
    srv.close();
  }
  console.log("✔ Real Node 20+ autoSelectFamily pinned HTTP lookup & binary/missing Content-Type rejection passed");
}

console.log("✔ Clean semantic markdown extracted with metadata, XSS scheme guard & boilerplate stripped");
console.log("ALL EXTRACTOR TESTS PASSED CLEANLY!");
