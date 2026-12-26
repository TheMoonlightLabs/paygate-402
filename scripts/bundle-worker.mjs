/**
 * Zero-dependency bundler that combines src/x402.js, src/stripe.js, src/middleware.js, and src/worker.js
 * into a single self-contained ES module at dist/worker.js for Cloudflare Workers deployment.
 */
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const files = ["src/x402.js", "src/stripe.js", "src/middleware.js", "src/worker.js"];

function stripLocalImportsAndExports(code, isEntry) {
  let out = code.replace(/^import\s+\{[\s\S]*?\}\s+from\s+["']\.\/[^"']+["'];?\s*$/gm, "");
  if (!isEntry) {
    out = out.replace(/^export\s+(?=(?:async\s+)?(?:function|const|let|var|class)\s)/gm, "");
  }
  return out.trim();
}

const chunks = files.map((rel, i) => {
  const raw = readFileSync(resolve(root, rel), "utf8");
  return `// --- ${rel} ---\n${stripLocalImportsAndExports(raw, i === files.length - 1)}`;
});

mkdirSync(resolve(root, "dist"), { recursive: true });
writeFileSync(resolve(root, "dist/worker.js"), chunks.join("\n\n") + "\n", "utf8");
console.log("Built dist/worker.js");
