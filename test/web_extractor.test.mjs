import assert from "node:assert/strict";
import {
  extractUrlToMarkdown,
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
console.log("✔ SSRF filters correctly block IPv4/IPv6/CGNAT/DNS/redirect bypasses");

// 2. HTML to Markdown parsing
const sampleHtml = `
<!DOCTYPE html>
<html>
<head>
  <title>Deep Dive into AI Agents</title>
  <meta name="description" content="An in-depth article on autonomous agent architectures.">
  <meta name="author" content="Josh">
</head>
<body>
  <nav><a href="/home">Home</a><a href="/about">About</a></nav>
  <article>
    <h1>Autonomous Agent Invariants</h1>
    <p>Agents must maintain deterministic state boundaries. See <a href="https://github.com/Simultech369">Simultech Repos</a> for details.</p>
    <h2>Key Capabilities</h2>
    <ul>
      <li>Privacy Preserving LLM Proxy</li>
      <li>Cryptographic Citation Grounding</li>
    </ul>
    <pre><code>function verify() { return true; }</code></pre>
    <blockquote>Integrity is non-negotiable.</blockquote>
  </article>
  <footer>Copyright 2026</footer>
</body>
</html>
`;

const res = htmlToMarkdown(sampleHtml);
assert.equal(res.title, "Deep Dive into AI Agents");
assert.equal(res.author, "Josh");
assert.equal(res.description, "An in-depth article on autonomous agent architectures.");
assert(res.markdown.includes("# Autonomous Agent Invariants"));
assert(res.markdown.includes("[Simultech Repos](https://github.com/Simultech369)"));
assert(res.markdown.includes("* Privacy Preserving LLM Proxy"));
assert(res.markdown.includes("```\nfunction verify() { return true; }\n```"));
assert(res.markdown.includes("> Integrity is non-negotiable."));
assert(!res.markdown.includes("Copyright 2026")); // Footer stripped
assert(!res.markdown.includes("Home")); // Nav stripped
assert(res.content_sha256.length === 64);
assert(res.word_count > 10);
assert(res.estimated_tokens > 5);

console.log("✔ Clean semantic markdown extracted with metadata & boilerplate stripped");
console.log("ALL EXTRACTOR TESTS PASSED CLEANLY!");
