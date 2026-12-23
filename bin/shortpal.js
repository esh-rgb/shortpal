#!/usr/bin/env node
// npx entry point: forwards to the Python CLI (ShortPal itself is Python 3 stdlib only).
const { spawnSync } = require("child_process");
const path = require("path");
const candidates = process.platform === "win32" ? ["python", "py"] : ["python3", "python"];
const cli = path.join(__dirname, "..", "bin", "shortpal");
for (const py of candidates) {
  const r = spawnSync(py, [cli, ...process.argv.slice(2)], { stdio: "inherit" });
  if (!r.error || r.error.code !== "ENOENT") process.exit(r.status === null ? 1 : r.status);
}
console.error("ShortPal needs Python 3.9+ (python3 not found).");
process.exit(1);
