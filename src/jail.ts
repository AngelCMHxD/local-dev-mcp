import fs from "node:fs/promises";
import path from "node:path";
import { truncateText } from "./optimize.ts";
import { getBuiltInPresetMap } from "./presets.ts";
import {
  MAX_OUTPUT_CHARS,
  type CommandPreset,
  type CustomPresetsMap,
  type PermissionMode,
  type RuntimeConfig,
} from "./types.ts";

export function getEffectiveWorkspacePolicy(
  cfg: Pick<RuntimeConfig, "defaultWorkspace" | "mode" | "presets" | "workspaceOverrides">,
  workspaceName?: string
): { mode: PermissionMode; presets: Set<CommandPreset> } {
  const name = workspaceName || cfg.defaultWorkspace;
  const override = cfg.workspaceOverrides?.[name];
  return {
    mode: override?.mode ?? cfg.mode,
    presets: override?.presets ? new Set(override.presets) : cfg.presets,
  };
}

export function getWorkspaceRoot(cfg: Pick<RuntimeConfig, "workspaces" | "defaultWorkspace">, workspaceName?: string): string {
  const name = workspaceName || cfg.defaultWorkspace;
  const root = cfg.workspaces.get(name);
  if (!root) {
    throw new Error(`Unknown workspace "${name}". Available: ${[...cfg.workspaces.keys()].join(", ")}`);
  }
  return root;
}

export function isInsideRoot(targetRealPath: string, root: string): boolean {
  return targetRealPath === root || targetRealPath.startsWith(root + path.sep);
}

const SAFE_ENV_FILES = new Set([".env.example", ".env.sample", ".env.template"]);
const SENSITIVE_MCP_STATE_FILES = new Set([".mcp-tokens.json", ".mcp-config.json"]);

export function isSensitiveEnvFile(filePath: string): boolean {
  const base = path.basename(filePath).toLowerCase();
  if (SAFE_ENV_FILES.has(base)) return false;
  return base === ".env" || base.startsWith(".env.");
}

export function isSensitiveMcpStateFile(filePath: string): boolean {
  return SENSITIVE_MCP_STATE_FILES.has(path.basename(filePath).toLowerCase());
}

export async function resolveExistingPath(
  cfg: Pick<RuntimeConfig, "workspaces" | "defaultWorkspace" | "mode">,
  workspaceName: string | undefined,
  targetPath: string
): Promise<string> {
  if (targetPath.includes("\0")) throw new Error("Invalid path: null byte.");
  const root = getWorkspaceRoot(cfg, workspaceName);
  const candidate = path.resolve(root, targetPath);

  if (cfg.mode === "full") return fs.realpath(candidate);

  if (!isInsideRoot(candidate, root)) {
    throw new Error("Access denied: path escapes workspace root.");
  }
  if (isSensitiveEnvFile(candidate)) {
    throw new Error("Access denied: reading .env files is blocked.");
  }
  if (isSensitiveMcpStateFile(candidate)) {
    throw new Error("Access denied: reading internal MCP state files is blocked.");
  }
  const real = await fs.realpath(candidate);
  if (!isInsideRoot(real, root)) {
    throw new Error("Access denied: symlink escapes workspace root.");
  }
  if (isSensitiveEnvFile(real)) {
    throw new Error("Access denied: reading .env files is blocked.");
  }
  if (isSensitiveMcpStateFile(real)) {
    throw new Error("Access denied: reading internal MCP state files is blocked.");
  }
  return real;
}

export async function resolveWritablePath(
  cfg: Pick<RuntimeConfig, "workspaces" | "defaultWorkspace" | "mode">,
  workspaceName: string | undefined,
  targetPath: string
): Promise<string> {
  if (targetPath.includes("\0")) throw new Error("Invalid path: null byte.");
  const root = getWorkspaceRoot(cfg, workspaceName);
  const candidate = path.resolve(root, targetPath);

  if (cfg.mode === "full") return candidate;

  if (!isInsideRoot(candidate, root)) {
    throw new Error("Access denied: path escapes workspace root.");
  }
  const segments = path.relative(root, candidate).split(path.sep);
  if (segments.includes(".git")) {
    throw new Error("Access denied: writing inside .git is blocked.");
  }
  const base = path.basename(candidate).toLowerCase();
  if (base === ".env" || base.startsWith(".env.")) {
    throw new Error("Access denied: writing .env files is blocked.");
  }
  if (isSensitiveMcpStateFile(candidate)) {
    throw new Error("Access denied: writing internal MCP state files is blocked.");
  }

  try {
    const stat = await fs.lstat(candidate);
    if (stat.isSymbolicLink()) throw new Error("Access denied: refusing to write through symlink.");
    const real = await fs.realpath(candidate);
    if (!isInsideRoot(real, root)) throw new Error("Access denied: target escapes workspace root.");
    return real;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
  }

  let ancestor = path.dirname(candidate);
  while (true) {
    try {
      const realAncestor = await fs.realpath(ancestor);
      if (!isInsideRoot(realAncestor, root)) {
        throw new Error("Access denied: parent symlink escapes workspace root.");
      }
      break;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
      const next = path.dirname(ancestor);
      if (next === ancestor) throw new Error("Access denied: invalid parent.");
      ancestor = next;
    }
  }
  return candidate;
}

const READ_ONLY_GIT_SUBS = new Set(["status", "diff", "log", "branch", "show"]);
const READ_ONLY_BRANCH_FLAGS = new Set([
  "-a",
  "--all",
  "-r",
  "--remotes",
  "-v",
  "-vv",
  "--verbose",
  "--list",
  "--show-current",
  "--merged",
  "--no-merged",
]);

function hasDangerousGitFlag(args: string[]): boolean {
  return args.some(
    (a) =>
      a === "-c" ||
      a.startsWith("-c=") ||
      a === "--exec-path" ||
      a.startsWith("--exec-path=") ||
      a === "--output" ||
      a.startsWith("--output=") ||
      a === "--ext-diff" ||
      a === "--config-env" ||
      a.startsWith("--config-env=")
  );
}

export function isReadOnlyGit(cmd: string, args: string[]): boolean {
  if (cmd !== "git") return false;
  const sub = args[0] ?? "";
  if (!READ_ONLY_GIT_SUBS.has(sub)) return false;
  if (hasDangerousGitFlag(args)) return false;
  if (sub === "branch" && args.length > 1) {
    return args
      .slice(1)
      .every((a) => READ_ONLY_BRANCH_FLAGS.has(a) || a.startsWith("--format=") || a.startsWith("--sort="));
  }
  return true;
}

export function matchesCustomPresetRule(rule: string, cmd: string, args: string[]): boolean {
  const parts = rule.trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return false;
  if (cmd !== parts[0]) return false;
  const prefixArgs = parts.slice(1);
  if (args.length < prefixArgs.length) return false;
  return prefixArgs.every((expected, i) => args[i] === expected);
}

export function isCommandInPresets(
  presets: Set<CommandPreset>,
  cmd: string,
  args: string[],
  customPresets?: CustomPresetsMap
): boolean {
  if (args.some((a) => a.includes("\0") || a.includes(".."))) return false;
  if (cmd === "git" && hasDangerousGitFlag(args)) return false;

  const builtIn = getBuiltInPresetMap();
  for (const name of presets) {
    // Keep extra read-only flag validation for git-read (e.g. blocks `git branch -D`)
    if (name === "git-read") {
      if (isReadOnlyGit(cmd, args)) return true;
      continue;
    }

    const customRules = customPresets?.[name];
    if (Array.isArray(customRules) && customRules.some((rule) => matchesCustomPresetRule(rule, cmd, args))) {
      return true;
    }

    const def = builtIn.get(name);
    if (def && def.commands.some((rule) => matchesCustomPresetRule(rule, cmd, args))) {
      return true;
    }
  }
  return false;
}

export function truncate(text: string, maxChars = MAX_OUTPUT_CHARS): string {
  return truncateText(text, maxChars, "tail");
}
