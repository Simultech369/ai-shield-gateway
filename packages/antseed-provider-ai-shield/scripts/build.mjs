import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const pkgRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const srcDir = path.join(pkgRoot, "src");
const distDir = path.join(pkgRoot, "dist");

fs.mkdirSync(distDir, { recursive: true });
fs.copyFileSync(path.join(srcDir, "index.mjs"), path.join(distDir, "index.js"));
fs.copyFileSync(path.join(srcDir, "index.d.ts"), path.join(distDir, "index.d.ts"));
console.log("Built dist/index.js and dist/index.d.ts");
