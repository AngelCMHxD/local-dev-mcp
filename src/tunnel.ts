import { spawn } from "node:child_process";
import fs from "node:fs";
import type { TunnelProvider } from "./types.ts";

export interface TunnelHandle {
  provider: TunnelProvider;
  url: string;
  stop: () => void;
}

const CLOUDFLARED_URL_RE = /https:\/\/[a-z0-9-]+\.trycloudflare\.com/i;
const CLOUDFLARED_TIMEOUT_MS = 20_000;

export function parseTunnelProvider(raw: unknown): TunnelProvider | undefined {
  if (raw === undefined || raw === false || raw === "") return undefined;
  if (typeof raw !== "string") {
    throw new Error(`Invalid tunnel provider. Use "tailscale" or "cloudflared".`);
  }
  const normalized = raw.trim().toLowerCase();
  if (!normalized) return undefined;
  if (normalized === "tailscale" || normalized === "cloudflared") return normalized;
  throw new Error(`Invalid tunnel provider "${raw}". Use "tailscale" or "cloudflared".`);
}

export function extractCloudflaredUrl(text: string): string | null {
  const match = text.match(CLOUDFLARED_URL_RE);
  return match ? match[0].toLowerCase() : null;
}

function findTailscale(): string {
  const inPath = Bun.which("tailscale");
  if (inPath) return inPath;
  const winDefault = "C:\\Program Files\\Tailscale\\tailscale.exe";
  if (process.platform === "win32" && fs.existsSync(winDefault)) return winDefault;
  throw new Error("Tailscale CLI not found. Install it from https://tailscale.com/download");
}

function findCloudflared(): string {
  const inPath = Bun.which("cloudflared");
  if (inPath) return inPath;
  throw new Error("cloudflared CLI not found. Install it from https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/");
}

function startTailscaleTunnel(port: number): TunnelHandle {
  const ts = findTailscale();
  const status = Bun.spawnSync([ts, "status", "--json"], { stderr: "inherit" });
  if (status.exitCode !== 0) {
    throw new Error(`tailscale status failed (exit ${status.exitCode}). Make sure Tailscale is running.`);
  }

  let data: { Self?: { DNSName?: string } };
  try {
    data = JSON.parse(status.stdout.toString()) as { Self?: { DNSName?: string } };
  } catch {
    throw new Error("Could not parse `tailscale status --json` output.");
  }

  const host = data.Self?.DNSName?.replace(/\.$/, "");
  if (!host) {
    throw new Error("Could not detect Tailscale DNSName. Make sure you are signed in to Tailscale.");
  }

  const funnel = Bun.spawnSync([ts, "funnel", "--bg", String(port)], {
    stdout: "inherit",
    stderr: "inherit",
  });
  if (funnel.exitCode !== 0) {
    throw new Error(`tailscale funnel failed (exit ${funnel.exitCode}).`);
  }

  return {
    provider: "tailscale",
    url: `https://${host}`,
    stop: () => {
      // Tailscale Funnel runs with --bg so we avoid tearing down a user's existing HTTPS config on exit.
    },
  };
}

function startCloudflaredTunnel(port: number): Promise<TunnelHandle> {
  const bin = findCloudflared();
  const child = spawn(bin, ["tunnel", "--url", `http://127.0.0.1:${port}`], {
    stdio: ["ignore", "pipe", "pipe"],
  });

  let stopped = false;
  const stop = () => {
    if (stopped) return;
    stopped = true;
    if (!child.killed) {
      child.kill("SIGTERM");
    }
  };

  return new Promise<TunnelHandle>((resolve, reject) => {
    let settled = false;
    let buffered = "";

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      stop();
      reject(new Error(`Timed out waiting for cloudflared tunnel URL after ${CLOUDFLARED_TIMEOUT_MS / 1000}s.`));
    }, CLOUDFLARED_TIMEOUT_MS);

    const onChunk = (chunk: Buffer) => {
      if (settled) return;
      buffered += chunk.toString("utf8");
      const found = extractCloudflaredUrl(buffered);
      if (found) {
        settled = true;
        clearTimeout(timer);
        resolve({ provider: "cloudflared", url: found, stop });
      }
      if (buffered.length > 8192) {
        buffered = buffered.slice(-2048);
      }
    };

    child.stdout?.on("data", onChunk);
    child.stderr?.on("data", onChunk);

    child.once("error", (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(err);
    });

    child.once("exit", (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(new Error(`cloudflared exited before providing a URL (exit ${code ?? "unknown"}).`));
    });
  });
}

export async function startTunnel(provider: TunnelProvider, port: number): Promise<TunnelHandle> {
  if (provider === "tailscale") {
    return startTailscaleTunnel(port);
  }
  return startCloudflaredTunnel(port);
}
