import fsSync from "node:fs";
import path from "node:path";
import { CONFIG_STORE_PATH, type SavedConfig } from "./types.ts";

export type CliFlags = Record<string, string | boolean>;

export function parseCliArgs(argv: string[]): CliFlags {
  const flags: CliFlags = {};
  for (const arg of argv) {
    if (arg === "-y" || arg === "--yes") flags.yes = true;
    else if (arg === "--unsafe") flags.unsafe = true;
    else if (arg === "--revoke-all") flags.revokeAll = true;
    else if (arg === "--browser-prompts") flags.browserPrompts = true;
    else if (arg.startsWith("--")) {
      const eq = arg.indexOf("=");
      if (eq > 0) flags[arg.slice(2, eq)] = arg.slice(eq + 1);
      else flags[arg.slice(2)] = true;
    }
  }
  return flags;
}

export function parseWorkspaces(raw: string): Map<string, string> {
  const map = new Map<string, string>();
  for (const entry of raw.split(",").map((s) => s.trim()).filter(Boolean)) {
    const eqIdx = entry.indexOf("=");
    let name: string;
    let rawPath: string;
    if (eqIdx > 0) {
      name = entry.slice(0, eqIdx).trim();
      rawPath = entry.slice(eqIdx + 1).trim();
    } else {
      rawPath = entry;
      name = path.basename(path.resolve(rawPath)) || "default";
    }
    const real = fsSync.realpathSync(path.resolve(rawPath));
    if (map.has(name)) {
      throw new Error(`Duplicate workspace name "${name}". Use name=/path syntax.`);
    }
    map.set(name, real);
  }
  if (map.size === 0) throw new Error("At least one workspace root is required.");
  return map;
}

export function formatWorkspacesEnv(workspaces: Map<string, string>): string {
  return [...workspaces.entries()].map(([name, dir]) => `${name}=${dir}`).join(",");
}

export function loadSavedConfig(filePath = CONFIG_STORE_PATH): SavedConfig {
  if (!fsSync.existsSync(filePath)) return {};
  try {
    return JSON.parse(fsSync.readFileSync(filePath, "utf8")) as SavedConfig;
  } catch {
    return {};
  }
}

export function saveConfig(config: SavedConfig, filePath = CONFIG_STORE_PATH): void {
  fsSync.writeFileSync(filePath, JSON.stringify(config, null, 2), { mode: 0o600 });
}
