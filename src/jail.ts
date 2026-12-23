import fs from "node:fs/promises";
import path from "node:path";
import { MAX_OUTPUT_CHARS, type CommandPreset, type RuntimeConfig } from "./types.ts";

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
  const real = await fs.realpath(candidate);
  if (!isInsideRoot(real, root)) {
    throw new Error("Access denied: symlink escapes workspace root.");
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

export function isReadOnlyGit(cmd: string, args: string[]): boolean {
  return (
    cmd === "git" &&
    READ_ONLY_GIT_SUBS.has(args[0] ?? "") &&
    !args.some((a) => a === "-c" || a.startsWith("--exec-path"))
  );
}

export function isCommandInPresets(presets: Set<CommandPreset>, cmd: string, args: string[]): boolean {
  const sub = args[0] ?? "";
  if (args.some((a) => a.includes("\0") || a.includes(".."))) return false;
  if (cmd === "git" && args.some((a) => a === "-c" || a.startsWith("--exec-path"))) return false;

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
  return false;
}

export function truncate(text: string): string {
  if (text.length <= MAX_OUTPUT_CHARS) return text;
  return `${text.slice(0, MAX_OUTPUT_CHARS)}\n\n...[truncated ${text.length - MAX_OUTPUT_CHARS} chars]`;
}
