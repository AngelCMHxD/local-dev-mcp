import fs from "node:fs/promises";
import path from "node:path";
import { truncateText } from "./optimize.ts";
import { MAX_OUTPUT_CHARS, type CommandPreset, type CustomPresetsMap, type RuntimeConfig } from "./types.ts";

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

export function isSensitiveEnvFile(filePath: string): boolean {
  const base = path.basename(filePath).toLowerCase();
  if (SAFE_ENV_FILES.has(base)) return false;
  return base === ".env" || base.startsWith(".env.");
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
  const real = await fs.realpath(candidate);
  if (!isInsideRoot(real, root)) {
    throw new Error("Access denied: symlink escapes workspace root.");
  }
  if (isSensitiveEnvFile(real)) {
    throw new Error("Access denied: reading .env files is blocked.");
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
  const sub = args[0] ?? "";
  if (args.some((a) => a.includes("\0") || a.includes(".."))) return false;
  if (cmd === "git" && hasDangerousGitFlag(args)) return false;

  if (presets.has("git-read") && isReadOnlyGit(cmd, args)) return true;
  if (
    presets.has("git-write") &&
    cmd === "git" &&
    ["add", "commit", "checkout", "switch", "restore"].includes(sub)
  ) {
    return true;
  }
  if (presets.has("pkg-run") && (cmd === "bun" || cmd === "npm")) {
    if (sub === "test") return true;
    if (sub === "run" && ["test", "lint", "build", "typecheck"].includes(args[1] ?? "")) return true;
  }
  if (
    presets.has("pkg-install") &&
    (cmd === "bun" || cmd === "npm") &&
    ["install", "add", "remove", "i"].includes(sub)
  ) {
    return true;
  }
  if (
    presets.has("linters") &&
    (cmd === "bunx" || cmd === "npx") &&
    ["tsc", "vitest", "jest", "eslint", "prettier"].includes(sub)
  ) {
    return true;
  }
  if (customPresets) {
    for (const name of presets) {
      const rules = customPresets[name];
      if (Array.isArray(rules) && rules.some((rule) => matchesCustomPresetRule(rule, cmd, args))) {
        return true;
      }
    }
  }
  return false;
}

export function truncate(text: string, maxChars = MAX_OUTPUT_CHARS): string {
  return truncateText(text, maxChars, "tail");
}
