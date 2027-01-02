import * as p from "@clack/prompts";
import { NodeStreamableHTTPServerTransport } from "@modelcontextprotocol/node";
import express, { type Request, type Response } from "express";
import { AuthStore, createBearerAuthMiddleware, registerOAuthRoutes } from "./auth.ts";
import { SmartClipboard } from "./clipboard.ts";
import { loadYamlConfig, parseCliArgs, resolveConfigPath } from "./config.ts";
import { loadBuiltInPresets } from "./presets.ts";
import { ProcessManager } from "./processes.ts";
import { createMcpServer } from "./tools.ts";
import { attachRuntimeHotkeys, createTerminalApprovalGate, runBootSetup } from "./tui.ts";

async function main() {
  const flags = parseCliArgs(process.argv.slice(2));
  if (flags["list-presets"]) {
    const configPath = resolveConfigPath(flags, process.env);
    const yaml = loadYamlConfig(configPath);
    const builtIns = loadBuiltInPresets();
    console.log("Built-in presets:");
    for (const preset of builtIns) {
      const desc = preset.description ? ` — ${preset.description}` : "";
      console.log(`  ${preset.name.padEnd(22)} ${preset.label}${desc}`);
    }
    const customEntries = Object.entries(yaml?.customPresets ?? {});
    if (customEntries.length > 0) {
      console.log("\nCustom presets (from config.yaml):");
      for (const [name, rules] of customEntries) {
        console.log(`  ${name.padEnd(22)} ${rules.join(", ")}`);
      }
    }
    process.exit(0);
  }

  const store = new AuthStore();
  const cfg = await runBootSetup(store);
  const processManager = new ProcessManager();
  const hotkeys = attachRuntimeHotkeys(cfg, store);
  const requestApproval = createTerminalApprovalGate(cfg, hotkeys);

  let keepAliveTimer: ReturnType<typeof setInterval> | null = null;
  let httpServer: ReturnType<typeof app.listen> | null = null;
  let cleanedUp = false;
  const cleanup = () => {
    if (cleanedUp) return;
    cleanedUp = true;
    if (keepAliveTimer) {
      clearInterval(keepAliveTimer);
      keepAliveTimer = null;
    }
    hotkeys.dispose();
    processManager.stopAll();
    cfg.tunnel?.stop();
  };
  const shutdown = (exitCode = 0) => {
    cleanup();
    if (httpServer && httpServer.listening) {
      httpServer.close(() => process.exit(exitCode));
      setTimeout(() => process.exit(exitCode), 3_000).unref();
    } else {
      process.exit(exitCode);
    }
  };
  process.on("exit", cleanup);
  process.on("SIGINT", () => shutdown(0));
  process.on("SIGTERM", () => shutdown(0));

  const app = express();
  app.disable("x-powered-by");
  app.use(express.json({ limit: "512kb" }));
  app.use(express.urlencoded({ extended: false }));

  const smartClipboard = new SmartClipboard(!cfg.headless && cfg.clipboard);
  const trustCloudflare =
    cfg.tunnel?.provider === "cloudflared" || cfg.publicUrl.toLowerCase().includes(".trycloudflare.com");
  registerOAuthRoutes(app, cfg.publicUrl, store, {
    trustCloudflare,
    onAuthorizePage({ pairingCode, clientName, hostname }) {
      void smartClipboard.copyPairingCodeOnce(pairingCode).then((copied) => {
        if (copied) {
          const who = clientName ? `${clientName} (${hostname})` : hostname;
          const msg = `[clipboard] Copied pairing code for ${who}`;
          console.log(process.stdout.isTTY ? `\x1b[2m${msg}\x1b[0m` : msg);
        }
      });
    },
  });
  const requireBearerAuth = createBearerAuthMiddleware(cfg.publicUrl, store);

  app.post("/mcp", requireBearerAuth, async (req: Request, res: Response) => {
    const requestAbort = new AbortController();
    const server = createMcpServer(cfg, requestApproval, processManager, {
      requestSignal: requestAbort.signal,
    });
    const transport = new NodeStreamableHTTPServerTransport({ sessionIdGenerator: undefined });
    res.on("close", () => {
      if (!res.writableEnded) {
        requestAbort.abort();
      }
      transport.close();
      server.close();
    });
    try {
      await server.connect(transport);
      await transport.handleRequest(req, res, req.body);
    } catch (err) {
      console.error("MCP request error:", err);
      if (!res.headersSent) {
        res.status(500).json({ jsonrpc: "2.0", error: { code: -32603, message: "Internal error" }, id: null });
      }
    }
  });

  app.get("/health", (_req, res) => {
    res.json({ ok: true });
  });

  app.get("/mcp", (_req, res) => {
    res.status(405).json({ error: "Method Not Allowed" });
  });
  app.delete("/mcp", (_req, res) => {
    res.status(405).json({ error: "Method Not Allowed" });
  });

  httpServer = app.listen(cfg.port, "127.0.0.1", () => {
    void (async () => {
      const wsList = [...cfg.workspaces.entries()]
        .map(([k, v]) => `  ${k}${k === cfg.defaultWorkspace ? " (default)" : ""}: ${v}`)
        .join("\n");

      const optParts = [
        `readCap=${cfg.maxReadLines === 0 ? "off" : `${cfg.maxReadLines}L`}`,
        `maxOut=${cfg.maxOutputChars}`,
        `gitignore=${cfg.respectGitignore ? "on" : "off"}`,
        `compact=${cfg.compactOutput ? "on" : "off"}`,
        `ansiStrip=${cfg.stripAnsi ? "on" : "off"}`,
        `activityLog=${cfg.activityLog ? "on" : "off"}`,
        `verbose=${cfg.verboseLog ? "on" : "off"}`,
        `clipboard=${cfg.clipboard ? "on" : "off"}`,
      ];
      if (cfg.allowSystemCommands) {
        optParts.push("sysCmds=on");
      }
      if (cfg.disabledTools.size > 0) {
        optParts.push(`disabled=[${[...cfg.disabledTools].join(",")}]`);
      }

      const endpointUrl = `${cfg.publicUrl}/mcp`;
      const shouldAutoCopyUrl = Boolean(store.bootPairingCode || cfg.tunnel?.provider === "cloudflared");
      const copiedUrl = shouldAutoCopyUrl && (await smartClipboard.copy(endpointUrl));

      const lines = [
        `Endpoint:   http://127.0.0.1:${cfg.port}/mcp`,
        `Public URL: ${endpointUrl}${cfg.tunnel ? ` (${cfg.tunnel.provider})` : ""}${copiedUrl ? " [copied to clipboard]" : ""}`,
        `Mode:       ${cfg.mode.toUpperCase()}`,
        `Sessions:   ${store.sessions.size} active`,
        `Options:    ${optParts.join(", ")}`,
        `Workspaces:\n${wsList}`,
      ];
      if (store.bootPairingCode) lines.push(`\nOne-time OAuth Pairing Code:\n  ${store.bootPairingCode}`);
      if (cfg.mode === "full") lines.push(`\n⚠ WARNING: FULL UNRESTRICTED ACCESS ENABLED`);
      if (cfg.allowSystemCommands) {
        lines.push(`\n⚠ WARNING: SYSTEM/DISK COMMANDS ENABLED (parted, fdisk, mkfs, dd, reboot...)`);
      }

      if (cfg.headless) {
        console.log(lines.join("\n"));
        keepAliveTimer = setInterval(() => {}, 60_000);
      } else {
        p.note(lines.join("\n"), "Server Running");
        const hint = process.stdin.isTTY
          ? " (press '?' for hotkeys, Ctrl+C to stop)."
          : " (Ctrl+C to stop).";
        p.outro(`Ready for connections${hint}`);
      }
    })();
  });

  httpServer.on("error", (err: NodeJS.ErrnoException) => {
    const code = err.code ?? "UNKNOWN";
    if (code === "EADDRINUSE") {
      console.error(`Failed to start: port ${cfg.port} on 127.0.0.1 is already in use (EADDRINUSE).`);
    } else {
      console.error(`Failed to start HTTP server (${code}): ${err.message}`);
    }
    cleanup();
    process.exit(1);
  });
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
