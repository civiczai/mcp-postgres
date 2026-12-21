#!/usr/bin/env node
import { spawn } from "node:child_process";
import { createMasker, maskJsonRpcLine } from "./masker.mjs";

const rawBin = process.env.MCP_POSTGRES_RAW_BIN || "/usr/local/bin/mcp-server-postgres-raw";
const args = process.argv.slice(2);
const masker = createMasker(process.env);

const child = spawn(rawBin, args, {
  stdio: masker.enabled ? ["inherit", "pipe", "inherit"] : "inherit",
});

for (const sig of ["SIGINT", "SIGTERM"]) {
  process.on(sig, () => {
    if (!child.killed) {
      child.kill(sig);
    }
  });
}

if (masker.enabled && child.stdout) {
  let buffer = "";
  child.stdout.setEncoding("utf8");
  child.stdout.on("data", (chunk) => {
    buffer += chunk;
    let idx;
    while ((idx = buffer.indexOf("\n")) !== -1) {
      const rawLine = buffer.slice(0, idx);
      buffer = buffer.slice(idx + 1);
      const hasCr = rawLine.endsWith("\r");
      const cleanLine = hasCr ? rawLine.slice(0, -1) : rawLine;
      const masked = maskJsonRpcLine(cleanLine, masker);
      process.stdout.write(masked + (hasCr ? "\r\n" : "\n"));
    }
  });
  child.stdout.on("end", () => {
    if (buffer.length > 0) {
      process.stdout.write(maskJsonRpcLine(buffer, masker));
      buffer = "";
    }
  });
}

child.on("error", (err) => {
  process.stderr.write(`[mcp-postgres-masker] failed to start ${rawBin}: ${err.message}\n`);
  process.exit(1);
});

child.on("exit", (code, signal) => {
  if (signal) {
    process.kill(process.pid, signal);
    return;
  }
  process.exit(code ?? 0);
});
