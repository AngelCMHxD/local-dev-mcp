import fsSync from "node:fs";
import path from "node:path";
import {
  CONFIG_STORE_PATH,
  DEFAULT_MAX_READ_LINES,
  MAX_OUTPUT_CHARS,
  type OptimizationConfig,
  type SavedConfig,
} from "./types.ts";

export type CliFlags = Record<string, string | boolean>;

export function parseCliArgs(argv: string[]): CliFlags {
  const flags: CliFlags = {};
  for (const arg of argv) {
    if (arg === "-y" || arg === "--yes") flags.yes = true;
    else if (arg === "--unsafe") flags.unsafe = true;
    else if (arg === "--revoke-all") flags.revokeAll = true;
    else if (arg === "--browser-prompts") flags.browserPrompts = true;
    else if (arg.startsWith("--no-") && !arg.includes("=")) {
      flags[arg.slice(5)] = false;
    } else if (arg.startsWith("--")) {
      const eq = arg.indexOf("=");
      if (eq > 0) flags[arg.slice(2, eq)] = arg.slice(eq + 1);
      else flags[arg.slice(2)] = true;
    }
  }
  return flags;
}

export function parseBoolValue(val: string | boolean | undefined): boolean | undefined {
  if (typeof val === "boolean") return val;
  if (typeof val !== "string") return undefined;
  const lower = val.trim().toLowerCase();
  if (["1", "true", "yes", "on"].includes(lower)) return true;
  if (["0", "false", "no", "off"].includes(lower)) return false;
  return undefined;
}

export function parseNonNegIntValue(
  val: string | boolean | number | undefined,
  min = 0
): number | undefined {
  if (typeof val === "boolean" || val === undefined) return undefined;
  const n = typeof val === "number" ? val : Number(String(val).trim());
  if (!Number.isInteger(n) || n < min) return undefined;
  return n;
}

export function parseCsvStrings(val: string | boolean | string[] | undefined): string[] | undefined {
  if (val === undefined || typeof val === "boolean") return undefined;
  if (Array.isArray(val)) return val.map((s) => s.trim()).filter(Boolean);
  return val
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

export function resolveOptimizationConfig(
  flags: CliFlags,
  env: NodeJS.ProcessEnv,
  saved: SavedConfig
): OptimizationConfig {
  const maxOutputChars =
    parseNonNegIntValue(flags["max-output-chars"], 500) ??
    parseNonNegIntValue(env.MCP_MAX_OUTPUT_CHARS, 500) ??
    parseNonNegIntValue(saved.maxOutputChars, 500) ??
    MAX_OUTPUT_CHARS;

  const maxReadLines =
    parseNonNegIntValue(flags["max-read-lines"], 0) ??
    parseNonNegIntValue(env.MCP_MAX_READ_LINES, 0) ??
    parseNonNegIntValue(saved.maxReadLines, 0) ??
    DEFAULT_MAX_READ_LINES;

  const respectGitignore =
    parseBoolValue(flags.gitignore) ??
    parseBoolValue(env.MCP_RESPECT_GITIGNORE) ??
    saved.respectGitignore ??
    true;

  const stripAnsi =
    parseBoolValue(flags["strip-ansi"]) ??
    parseBoolValue(env.MCP_STRIP_ANSI) ??
    saved.stripAnsi ??
    true;

  const compactOutput =
    parseBoolValue(flags.compact) ??
    parseBoolValue(env.MCP_COMPACT_OUTPUT) ??
    saved.compactOutput ??
    true;

  const batchTools =
    parseBoolValue(flags["batch-tools"]) ??
    parseBoolValue(env.MCP_BATCH_TOOLS) ??
    saved.batchTools ??
    false;

  const activityLog =
    parseBoolValue(flags["activity-log"]) ??
    parseBoolValue(env.MCP_ACTIVITY_LOG) ??
    saved.activityLog ??
    true;

  const disabledList =
    parseCsvStrings(flags["disable-tools"]) ??
    parseCsvStrings(env.MCP_DISABLE_TOOLS) ??
    parseCsvStrings(saved.disabledTools) ??
    [];

  return {
    maxOutputChars,
    maxReadLines,
    respectGitignore,
    stripAnsi,
    compactOutput,
    batchTools,
    activityLog,
    disabledTools: new Set(disabledList),
  };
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
