import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const pkgRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const repoRoot = path.resolve(pkgRoot, "..", "..");

const ENGINE_MODULES = [
  "pii_safe_inference_proxy.mjs",
  "session_crypto.mjs",
  "solidity_scanner.mjs",
  "deposit_verifier.mjs",
  "treasury_flow_guard.mjs",
  "citation_grounding_verifier.mjs",
  "antseed_skills.mjs",
  "receipt_verifier.mjs",
];

function toStrictLf(content) {
  return String(content).replace(/^\uFEFF/, "").replace(/\r\n?/g, "\n");
}

function writeStrictLfFile(destPath, content, mode = undefined) {
  fs.mkdirSync(path.dirname(destPath), { recursive: true });
  const normalized = toStrictLf(content);
  fs.writeFileSync(destPath, normalized, { encoding: "utf8" });
  if (mode !== undefined) {
    fs.chmodSync(destPath, mode);
  }
  const raw = fs.readFileSync(destPath);
  assert.equal(raw.includes(0x0d), false, `CRLF byte (0x0d) detected in ${destPath}`);
}

const distDir = path.join(pkgRoot, "dist");
const distEngineDir = path.join(distDir, "engine");
const distMcpDir = path.join(distDir, "mcp");
const binDir = path.join(pkgRoot, "bin");

fs.rmSync(distDir, { recursive: true, force: true });
fs.rmSync(binDir, { recursive: true, force: true });

for (const engineFile of ENGINE_MODULES) {
  const srcPath = path.join(repoRoot, "src", "engine", engineFile);
  const srcText = fs.readFileSync(srcPath, "utf8");
  writeStrictLfFile(path.join(distEngineDir, engineFile), srcText);
}

const mcpServerSrc = fs.readFileSync(path.join(repoRoot, "src", "mcp", "server.mjs"), "utf8");
writeStrictLfFile(path.join(distMcpDir, "server.mjs"), mcpServerSrc);

writeStrictLfFile(
  path.join(distDir, "index.js"),
  'export * from "./mcp/server.mjs";\n'
);

const dtsSrc = fs.readFileSync(path.join(pkgRoot, "src", "index.d.ts"), "utf8");
writeStrictLfFile(path.join(distDir, "index.d.ts"), dtsSrc);

const rootBinSrc = fs.readFileSync(path.join(repoRoot, "bin", "ai-shield-mcp.mjs"), "utf8");
const pkgBinText = rootBinSrc.replace("../src/mcp/server.mjs", "../dist/mcp/server.mjs");
assert.ok(pkgBinText.includes("../dist/mcp/server.mjs"), "bin/ai-shield-mcp.js must import ../dist/mcp/server.mjs");
writeStrictLfFile(path.join(binDir, "ai-shield-mcp.js"), pkgBinText, 0o755);

const rootLicense = fs.readFileSync(path.join(repoRoot, "LICENSE"), "utf8");
writeStrictLfFile(path.join(pkgRoot, "LICENSE"), rootLicense);

// Normalize top-level package manifests & docs to LF so Windows `npm publish` packs 100% LF files
for (const metaFile of ["package.json", "server.json", "README.md"]) {
  const metaPath = path.join(pkgRoot, metaFile);
  if (fs.existsSync(metaPath)) {
    writeStrictLfFile(metaPath, fs.readFileSync(metaPath, "utf8"));
  }
}

console.log("Built @simultech369/ai-shield-mcp (bin/ai-shield-mcp.js, dist/index.js, dist/index.d.ts, 8 LF engines)");
