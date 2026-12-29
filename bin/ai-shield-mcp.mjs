#!/usr/bin/env node
import { createAiShieldMcpServer, attachStdioTransport, handleCliFlags } from "../src/mcp/server.mjs";

const cliExitCode = handleCliFlags(process.argv.slice(2));
if (cliExitCode !== null) {
  process.exitCode = cliExitCode;
} else {
  let server;
  try {
    server = createAiShieldMcpServer();
  } catch (err) {
    process.stderr.write(`[ai-shield-mcp] startup failed: ${err?.message || err}\n`);
    process.exit(1);
  }

  const transport = attachStdioTransport(server, {
    input: process.stdin,
    output: process.stdout,
  });

  let shuttingDown = false;
  async function shutdown(code = 0, forceExit = false) {
    if (shuttingDown) return;
    shuttingDown = true;
    process.exitCode = code;
    transport.detach();
    process.stdin.pause();
    try {
      await transport.flush();
      if (!process.stdout.destroyed && !process.stdout.writableEnded) {
        await new Promise((resolve) => {
          const timer = setTimeout(resolve, 150);
          timer.unref();
          process.stdout.write("", () => {
            clearTimeout(timer);
            resolve();
          });
        });
      }
    } finally {
      if (forceExit) {
        setTimeout(() => process.exit(code), 150).unref();
      }
    }
  }

  process.stdout.on("error", (err) => {
    if (err?.code === "EPIPE") {
      process.exit(0);
    } else {
      void shutdown(1, true);
    }
  });

  process.stdin.on("end", () => {
    void shutdown(0, false);
  });
  process.on("SIGINT", () => {
    void shutdown(0, true);
  });
  process.on("SIGTERM", () => {
    void shutdown(0, true);
  });
}
