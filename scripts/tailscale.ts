import fs from "node:fs";
import { loadSavedConfig, parseCliArgs } from "../src/config.ts";

function findTailscale(): string {
  const inPath = Bun.which("tailscale");
  if (inPath) return inPath;
  const winDefault = "C:\\Program Files\\Tailscale\\tailscale.exe";
  if (process.platform === "win32" && fs.existsSync(winDefault)) return winDefault;
  console.error("Tailscale CLI not found. Install it from https://tailscale.com/download");
  process.exit(1);
}

const args = process.argv.slice(2);
const flags = parseCliArgs(args);
const saved = loadSavedConfig();
const port = Number(flags.port ?? process.env.PORT ?? saved.port ?? 3456);

const ts = findTailscale();
const status = Bun.spawnSync([ts, "status", "--json"], { stderr: "inherit" });
if (status.exitCode !== 0) process.exit(status.exitCode || 1);

const data = JSON.parse(status.stdout.toString()) as { Self?: { DNSName?: string } };
const host = data.Self?.DNSName?.replace(/\.$/, "");
if (!host) {
  console.error("Could not detect Tailscale DNSName. Make sure you are signed in to Tailscale.");
  process.exit(1);
}

const funnel = Bun.spawnSync([ts, "funnel", "--bg", String(port)], {
  stdout: "inherit",
  stderr: "inherit",
});
if (funnel.exitCode !== 0) process.exit(funnel.exitCode || 1);

if (args.includes("pair") || flags.pair) {
  process.env.MCP_FORCE_PAIR = "1";
}

process.argv.push("--yes", `--url=https://${host}`);
await import("../src/index.ts");
