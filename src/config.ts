import crypto from "node:crypto";
import fsSync from "node:fs";
import path from "node:path";
import {
  CONFIG_STORE_PATH,
  DEFAULT_MAX_READ_LINES,
  MAX_OUTPUT_CHARS,
  YAML_CONFIG_PATH,
  type CommandPreset,
  type OptimizationConfig,
  type PermissionMode,
  type SavedConfig,
  type TunnelProvider,
  type WorkspaceOverride,
  type YamlConfig,
  type YamlWorkspaceEntry,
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

export function parsePort(raw: unknown, fallback = 3456): number {
  if (raw === undefined || raw === null || raw === "") return fallback;
  if (typeof raw === "boolean") {
    throw new Error(`Invalid port "${raw}". Expected an integer between 1 and 65535.`);
  }
  const n = typeof raw === "number" ? raw : Number(String(raw).trim());
  if (!Number.isInteger(n) || n < 1 || n > 65535) {
    throw new Error(`Invalid port "${raw}". Expected an integer between 1 and 65535.`);
  }
  return n;
}

const VALID_PERMISSION_MODES = new Set<PermissionMode>(["review", "auto", "turbo", "full"]);

export function parsePermissionMode(raw: unknown, fallback: PermissionMode = "auto"): PermissionMode {
  if (raw === undefined || raw === null || raw === "") return fallback;
  if (typeof raw === "string") {
    const normalized = raw.trim().toLowerCase() as PermissionMode;
    if (VALID_PERMISSION_MODES.has(normalized)) return normalized;
  }
  throw new Error(`Invalid mode "${raw}". Use review, auto, turbo, or full.`);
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

  const activityLog =
    parseBoolValue(flags["activity-log"]) ??
    parseBoolValue(env.MCP_ACTIVITY_LOG) ??
    saved.activityLog ??
    true;

  const verboseLog =
    parseBoolValue(flags.verbose) ??
    parseBoolValue(env.MCP_VERBOSE) ??
    saved.verboseLog ??
    false;

  const clipboard =
    parseBoolValue(flags.clipboard) ??
    parseBoolValue(env.MCP_CLIPBOARD) ??
    saved.clipboard ??
    true;

  const allowSystemCommands =
    parseBoolValue(flags["allow-system-commands"]) ??
    parseBoolValue(env.MCP_ALLOW_SYSTEM_COMMANDS) ??
    saved.allowSystemCommands ??
    false;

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
    activityLog,
    verboseLog,
    clipboard,
    allowSystemCommands,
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

export function resolveConfigPath(flags: CliFlags, env: NodeJS.ProcessEnv): string {
  const raw =
    (typeof flags.config === "string" && flags.config.trim()) ||
    (env.MCP_CONFIG && env.MCP_CONFIG.trim()) ||
    "";
  return raw ? path.resolve(process.cwd(), raw) : YAML_CONFIG_PATH;
}

export function normalizeYamlWorkspaces(raw: YamlConfig["workspaces"]): string | undefined {
  if (!raw) return undefined;
  if (Array.isArray(raw)) {
    const cleaned = raw.map((s) => String(s).trim()).filter(Boolean);
    return cleaned.length > 0 ? cleaned.join(",") : undefined;
  }
  const entries = Object.entries(raw)
    .map(([name, entry]) => {
      const dir = typeof entry === "string" ? entry : entry?.path;
      return dir ? `${name.trim()}=${String(dir).trim()}` : "";
    })
    .filter((s) => s.length > 1);
  return entries.length > 0 ? entries.join(",") : undefined;
}

export function extractWorkspaceOverrides(
  raw: YamlConfig["workspaces"]
): Record<string, WorkspaceOverride> | undefined {
  if (!raw || Array.isArray(raw)) return undefined;
  const overrides: Record<string, WorkspaceOverride> = {};
  for (const [name, entry] of Object.entries(raw)) {
    if (entry && typeof entry === "object" && (entry.mode !== undefined || entry.presets !== undefined)) {
      overrides[name.trim()] = {
        ...(entry.mode !== undefined ? { mode: entry.mode } : {}),
        ...(entry.presets !== undefined ? { presets: entry.presets } : {}),
      };
    }
  }
  return Object.keys(overrides).length > 0 ? overrides : undefined;
}

export function yamlToSavedConfig(yaml: YamlConfig): SavedConfig {
  const opt = yaml.options ?? {};
  const workspaceOverrides = extractWorkspaceOverrides(yaml.workspaces);
  return {
    ...(yaml.publicUrl !== undefined ? { publicUrl: yaml.publicUrl } : {}),
    ...(yaml.tunnel !== undefined ? { tunnel: yaml.tunnel } : {}),
    ...(yaml.port !== undefined ? { port: yaml.port } : {}),
    ...(yaml.mode !== undefined ? { mode: yaml.mode } : {}),
    ...(yaml.workspaces !== undefined ? { workspaces: normalizeYamlWorkspaces(yaml.workspaces) } : {}),
    ...(workspaceOverrides ? { workspaceOverrides } : {}),
    ...(yaml.presets !== undefined ? { presets: yaml.presets } : {}),
    ...(yaml.customPresets !== undefined ? { customPresets: yaml.customPresets } : {}),
    ...(opt.maxOutputChars !== undefined ? { maxOutputChars: opt.maxOutputChars } : {}),
    ...(opt.maxReadLines !== undefined ? { maxReadLines: opt.maxReadLines } : {}),
    ...(opt.respectGitignore !== undefined ? { respectGitignore: opt.respectGitignore } : {}),
    ...(opt.stripAnsi !== undefined ? { stripAnsi: opt.stripAnsi } : {}),
    ...(opt.compactOutput !== undefined ? { compactOutput: opt.compactOutput } : {}),
    ...(opt.activityLog !== undefined ? { activityLog: opt.activityLog } : {}),
    ...(opt.verbose !== undefined ? { verboseLog: opt.verbose } : {}),
    ...(opt.clipboard !== undefined ? { clipboard: opt.clipboard } : {}),
    ...(opt.allowSystemCommands !== undefined ? { allowSystemCommands: opt.allowSystemCommands } : {}),
    ...(opt.disabledTools !== undefined ? { disabledTools: opt.disabledTools } : {}),
  };
}

export function savedToYamlConfig(saved: SavedConfig, workspacesMap?: Map<string, string>): YamlConfig {
  let workspaces: Record<string, YamlWorkspaceEntry> | undefined;
  const applyOverride = (name: string, dir: string): YamlWorkspaceEntry => {
    const override = saved.workspaceOverrides?.[name];
    if (override && (override.mode !== undefined || override.presets !== undefined)) {
      return {
        path: dir,
        ...(override.mode !== undefined ? { mode: override.mode } : {}),
        ...(override.presets !== undefined ? { presets: override.presets } : {}),
      };
    }
    return dir;
  };
  if (workspacesMap && workspacesMap.size > 0) {
    workspaces = Object.fromEntries([...workspacesMap.entries()].map(([name, dir]) => [name, applyOverride(name, dir)]));
  } else if (saved.workspaces) {
    workspaces = {};
    for (const entry of saved.workspaces.split(",").map((s) => s.trim()).filter(Boolean)) {
      const eq = entry.indexOf("=");
      if (eq > 0) {
        const name = entry.slice(0, eq).trim();
        workspaces[name] = applyOverride(name, entry.slice(eq + 1).trim());
      } else {
        const name = path.basename(path.resolve(entry)) || "default";
        workspaces[name] = applyOverride(name, entry);
      }
    }
  }

  return {
    ...(saved.publicUrl ? { publicUrl: saved.publicUrl } : {}),
    ...(saved.tunnel ? { tunnel: saved.tunnel } : {}),
    ...(saved.port !== undefined ? { port: saved.port } : {}),
    ...(saved.mode ? { mode: saved.mode as PermissionMode } : {}),
    ...(workspaces ? { workspaces } : {}),
    ...(saved.presets ? { presets: saved.presets as CommandPreset[] } : {}),
    ...(saved.customPresets ? { customPresets: saved.customPresets } : {}),
    options: {
      ...(saved.maxOutputChars !== undefined ? { maxOutputChars: saved.maxOutputChars } : {}),
      ...(saved.maxReadLines !== undefined ? { maxReadLines: saved.maxReadLines } : {}),
      ...(saved.respectGitignore !== undefined ? { respectGitignore: saved.respectGitignore } : {}),
      ...(saved.stripAnsi !== undefined ? { stripAnsi: saved.stripAnsi } : {}),
      ...(saved.compactOutput !== undefined ? { compactOutput: saved.compactOutput } : {}),
      ...(saved.activityLog !== undefined ? { activityLog: saved.activityLog } : {}),
      ...(saved.verboseLog !== undefined ? { verbose: saved.verboseLog } : {}),
      ...(saved.clipboard !== undefined ? { clipboard: saved.clipboard } : {}),
      ...(saved.allowSystemCommands !== undefined ? { allowSystemCommands: saved.allowSystemCommands } : {}),
      ...(saved.disabledTools !== undefined ? { disabledTools: saved.disabledTools } : {}),
    },
  };
}

export function loadYamlConfig(filePath = YAML_CONFIG_PATH): SavedConfig | null {
  if (!fsSync.existsSync(filePath)) return null;
  const raw = fsSync.readFileSync(filePath, "utf8");
  const parsed = Bun.YAML.parse(raw);
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(`Invalid YAML config at ${filePath}: expected a mapping object.`);
  }
  return yamlToSavedConfig(parsed as YamlConfig);
}

export function writeFileAtomicSync(filePath: string, content: string, mode = 0o600): void {
  const tmpPath = `${filePath}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
  try {
    fsSync.writeFileSync(tmpPath, content, { mode });
    fsSync.renameSync(tmpPath, filePath);
  } catch (err) {
    try {
      fsSync.unlinkSync(tmpPath);
    } catch {
      // ignore cleanup errors
    }
    throw err;
  }
}

export function saveYamlConfig(yaml: YamlConfig, filePath = YAML_CONFIG_PATH): void {
  const header = "# Local Dev MCP configuration (CLI flags > env vars > config.yaml > defaults)\n";
  const body = Bun.YAML.stringify(yaml, null, 2);
  writeFileAtomicSync(filePath, `${header}${body}\n`, 0o600);
}

export function saveConfig(config: SavedConfig, filePath = CONFIG_STORE_PATH): void {
  writeFileAtomicSync(filePath, JSON.stringify(config, null, 2), 0o600);
}
