#!/usr/bin/env node
// Maintainer script: copies the audit engines from sibling checkouts of the three CLI repositories
// into vendor/, unmodified. Usage: node scripts/vendor.mjs [--check] [directory with the checkouts]
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
const args = process.argv.slice(2);
const check = args.includes("--check");
const source = args.find((a) => a !== "--check") ?? join(root, "..");

const FILES = {
  "lib/safe-fetch.mjs": ["aeo-fixer-cli", "inboxfix-cli", "headerfix-cli"], // must be identical in all three
  "lib/scan.mjs": ["aeo-fixer-cli"],
  "bin/inboxfix.mjs": ["inboxfix-cli"],
  "bin/headerfix.mjs": ["headerfix-cli"],
};

let failed = false;
for (const [file, repos] of Object.entries(FILES)) {
  const target = join(root, "vendor", file);
  const [first, ...others] = repos.map((repo) => readFileSync(join(source, repo, file), "utf8"));
  if (others.some((text) => text !== first)) throw new Error(file + " differs between " + repos.join(", "));
  if (check) {
    let current = null;
    try { current = readFileSync(target, "utf8"); } catch { /* reported below */ }
    if (current !== first) { failed = true; console.error("out of date: vendor/" + file); }
  } else {
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, first);
    console.log("vendor/" + file);
  }
}
process.exitCode = failed ? 1 : 0;
