import crypto from "node:crypto";
import fs from "node:fs/promises";
import os from "node:os";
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

type PathJailConfig = Pick<RuntimeConfig, "workspaces" | "defaultWorkspace" | "mode"> & {
  workspaceOverrides?: RuntimeConfig["workspaceOverrides"];
};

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

function getEffectiveWorkspaceMode(cfg: PathJailConfig, workspaceName?: string): PermissionMode {
  const name = workspaceName || cfg.defaultWorkspace;
  return cfg.workspaceOverrides?.[name]?.mode ?? cfg.mode;
}

export function getWorkspaceRoot(cfg: Pick<RuntimeConfig, "workspaces" | "defaultWorkspace">, workspaceName?: string): string {
  const name = workspaceName || cfg.defaultWorkspace;
  const root = cfg.workspaces.get(name);
  if (!root) {
    throw new Error(`Unknown workspace "${name}". Available: ${[...cfg.workspaces.keys()].join(", ")}`);
  }
  return root;
}

function normalizeForCompare(p: string): string {
  return process.platform === "win32" ? p.toLowerCase() : p;
}

export function isSamePath(a: string, b: string): boolean {
  return normalizeForCompare(path.resolve(a)) === normalizeForCompare(path.resolve(b));
}

export function isInsideRoot(targetRealPath: string, root: string): boolean {
  const normTarget = normalizeForCompare(targetRealPath);
  const normRoot = normalizeForCompare(root);
  if (normTarget === normRoot) return true;
  const prefix = normRoot.endsWith(path.sep) ? normRoot : normRoot + path.sep;
  return normTarget.startsWith(prefix);
}

export function normalizeSegmentName(segment: string): string {
  return segment.replace(/[. ]+$/, "").toLowerCase();
}

export function hasNtfsAlternateDataStream(targetPath: string): boolean {
  const withoutDrive = targetPath.replace(/^[a-zA-Z]:/, "");
  if (process.platform === "win32") {
    return withoutDrive.includes(":");
  }
  return /::\$DATA/i.test(withoutDrive);
}

export function hasGitSegment(absPath: string, root: string): boolean {
  const rel = path.relative(root, absPath);
  if (!rel || rel.startsWith("..") || path.isAbsolute(rel)) return false;
  return rel.split(path.sep).some((seg) => normalizeSegmentName(seg) === ".git");
}

const SAFE_ENV_FILES = new Set([".env.example", ".env.sample", ".env.template"]);
const SENSITIVE_MCP_STATE_FILES = new Set([".mcp-tokens.json", ".mcp-config.json"]);

export function isSensitiveEnvFile(filePath: string): boolean {
  const base = normalizeSegmentName(path.basename(filePath));
  if (SAFE_ENV_FILES.has(base)) return false;
  return base === ".env" || base.startsWith(".env.");
}

export function isSensitiveMcpStateFile(filePath: string): boolean {
  return SENSITIVE_MCP_STATE_FILES.has(normalizeSegmentName(path.basename(filePath)));
}

function assertNotBlockedWriteTarget(absPath: string, root: string): void {
  if (hasGitSegment(absPath, root)) {
    throw new Error("Access denied: writing inside .git is blocked.");
  }
  const base = normalizeSegmentName(path.basename(absPath));
  if (base === ".env" || base.startsWith(".env.")) {
    throw new Error("Access denied: writing .env files is blocked.");
  }
  if (isSensitiveMcpStateFile(absPath)) {
    throw new Error("Access denied: writing internal MCP state files is blocked.");
  }
}

export async function resolveExistingPath(
  cfg: PathJailConfig,
  workspaceName: string | undefined,
  targetPath: string
): Promise<string> {
  if (targetPath.includes("\0")) throw new Error("Invalid path: null byte.");
  const root = getWorkspaceRoot(cfg, workspaceName);
  const candidate = path.resolve(root, targetPath);
  const effectiveMode = getEffectiveWorkspaceMode(cfg, workspaceName);

  if (effectiveMode === "full") return fs.realpath(candidate);

  if (hasNtfsAlternateDataStream(targetPath)) {
    throw new Error("Access denied: NTFS alternate data streams are blocked.");
  }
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
  cfg: PathJailConfig,
  workspaceName: string | undefined,
  targetPath: string
): Promise<string> {
  if (targetPath.includes("\0")) throw new Error("Invalid path: null byte.");
  const root = getWorkspaceRoot(cfg, workspaceName);
  const candidate = path.resolve(root, targetPath);
  const effectiveMode = getEffectiveWorkspaceMode(cfg, workspaceName);

  if (effectiveMode === "full") return candidate;

  if (hasNtfsAlternateDataStream(targetPath)) {
    throw new Error("Access denied: NTFS alternate data streams are blocked.");
  }
  if (!isInsideRoot(candidate, root)) {
    throw new Error("Access denied: path escapes workspace root.");
  }
  if (isSamePath(candidate, root)) {
    throw new Error("Access denied: refusing to modify workspace root directly.");
  }
  assertNotBlockedWriteTarget(candidate, root);

  try {
    const stat = await fs.lstat(candidate);
    if (stat.isSymbolicLink()) throw new Error("Access denied: refusing to write through symlink.");
    const real = await fs.realpath(candidate);
    if (!isInsideRoot(real, root)) throw new Error("Access denied: target escapes workspace root.");
    if (isSamePath(real, root)) throw new Error("Access denied: refusing to modify workspace root directly.");
    assertNotBlockedWriteTarget(real, root);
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
      if (hasGitSegment(realAncestor, root)) {
        throw new Error("Access denied: writing inside .git is blocked.");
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

export function normalizeCmdName(raw: string): string {
  const unquoted = raw.replace(/^["']|["']$/g, "").replace(/\^/g, "");
  const base = path.basename(unquoted.replace(/\\/g, "/")).toLowerCase();
  return base.replace(/\.(exe|cmd|bat|com|ps1)$/i, "");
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
      (a.startsWith("-c") && a.length > 2 && a.includes("=")) ||
      a === "-C" ||
      (a.startsWith("-C") && a.length > 2) ||
      a === "--git-dir" ||
      a.startsWith("--git-dir=") ||
      a === "--work-tree" ||
      a.startsWith("--work-tree=") ||
      a === "--exec-path" ||
      a.startsWith("--exec-path=") ||
      a === "--output" ||
      a.startsWith("--output=") ||
      a === "--ext-diff" ||
      a === "--config-env" ||
      a.startsWith("--config-env=") ||
      a === "--upload-pack" ||
      a.startsWith("--upload-pack=") ||
      a === "--receive-pack" ||
      a.startsWith("--receive-pack=")
  );
}

export function isReadOnlyGit(cmd: string, args: string[]): boolean {
  if (normalizeCmdName(cmd) !== "git") return false;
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
  if (!prefixArgs.every((expected, i) => args[i] === expected)) return false;

  // For syntax-only shell checks (e.g. `bash -n`), block flags that re-enable execution (`+n`, `-c`, etc.)
  if (
    (parts[0] === "bash" || parts[0] === "sh" || parts[0] === "zsh") &&
    prefixArgs.length === 1 &&
    prefixArgs[0] === "-n"
  ) {
    const rest = args.slice(1);
    if (rest.some((a) => a.startsWith("+") || a.startsWith("-"))) {
      return false;
    }
  }
  return true;
}

export function isCommandInPresets(
  presets: Set<CommandPreset>,
  cmd: string,
  args: string[],
  customPresets?: CustomPresetsMap
): boolean {
  if (args.some((a) => a.includes("\0") || a.includes(".."))) return false;
  if (normalizeCmdName(cmd) === "git" && hasDangerousGitFlag(args)) return false;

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

export const DEFAULT_TRASH_MAX_AGE_MS = 14 * 24 * 60 * 60 * 1000;
export const DEFAULT_TRASH_MAX_ENTRIES = 200;

export function getDefaultTrashDir(): string {
  const fromEnv = process.env.MCP_TRASH_DIR?.trim();
  return fromEnv ? path.resolve(fromEnv) : path.join(os.homedir(), ".local-dev-mcp", "trash");
}

export function resolveTrashDir(override?: string): string | null {
  const raw = (override ?? process.env.MCP_TRASH_DIR)?.trim();
  if (raw !== undefined && raw !== "") {
    if (/^(?:0|false|off|none)$/i.test(raw)) return null;
    return path.resolve(raw);
  }
  return path.join(os.homedir(), ".local-dev-mcp", "trash");
}

export async function pruneTrashDir(
  wsTrashDir: string,
  opts?: { maxAgeMs?: number; maxEntries?: number; nowMs?: number }
): Promise<number> {
  const maxAgeMs = opts?.maxAgeMs ?? DEFAULT_TRASH_MAX_AGE_MS;
  const maxEntries = opts?.maxEntries ?? DEFAULT_TRASH_MAX_ENTRIES;
  const nowMs = opts?.nowMs ?? Date.now();

  let entries: Array<{ fullPath: string; mtimeMs: number }> = [];
  try {
    const names = await fs.readdir(wsTrashDir);
    const stats = await Promise.all(
      names.map(async (name) => {
        const fullPath = path.join(wsTrashDir, name);
        try {
          const st = await fs.stat(fullPath);
          return { fullPath, mtimeMs: st.mtimeMs };
        } catch {
          return null;
        }
      })
    );
    entries = stats.filter((e): e is { fullPath: string; mtimeMs: number } => e !== null);
  } catch {
    return 0;
  }

  let removed = 0;
  const kept: Array<{ fullPath: string; mtimeMs: number }> = [];
  for (const entry of entries) {
    if (nowMs - entry.mtimeMs > maxAgeMs) {
      await fs.rm(entry.fullPath, { recursive: true, force: true }).catch(() => {});
      removed++;
    } else {
      kept.push(entry);
    }
  }

  if (kept.length > maxEntries) {
    kept.sort((a, b) => a.mtimeMs - b.mtimeMs);
    const excess = kept.length - maxEntries;
    for (let i = 0; i < excess; i++) {
      await fs.rm(kept[i]!.fullPath, { recursive: true, force: true }).catch(() => {});
      removed++;
    }
  }

  return removed;
}

export async function moveFileToTrash(
  targetPath: string,
  workspaceRoot: string,
  workspaceName: string,
  trashRoot = getDefaultTrashDir()
): Promise<string> {
  const safeWs = workspaceName.replace(/[^a-zA-Z0-9._-]/g, "_") || "workspace";
  const now = new Date();
  const pad = (n: number) => String(n).padStart(2, "0");
  const stamp = `${now.getFullYear()}${pad(now.getMonth() + 1)}${pad(now.getDate())}-${pad(now.getHours())}${pad(now.getMinutes())}${pad(now.getSeconds())}`;
  const nonce = crypto.randomBytes(3).toString("hex");

  const rel = path.relative(workspaceRoot, targetPath);
  const safeRel =
    !rel || rel.startsWith("..") || path.isAbsolute(rel)
      ? path.basename(targetPath)
      : rel;

  const wsTrashDir = path.join(trashRoot, safeWs);
  const trashDest = path.join(wsTrashDir, `${stamp}-${nonce}`, safeRel);
  await fs.mkdir(path.dirname(trashDest), { recursive: true, mode: 0o700 });

  try {
    await fs.rename(targetPath, trashDest);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "EXDEV") {
      await fs.copyFile(targetPath, trashDest);
      await fs.unlink(targetPath);
    } else {
      throw err;
    }
  }

  // Best-effort cleanup of aged/excess trash entries so disk usage stays bounded
  void pruneTrashDir(wsTrashDir).catch(() => {});

  return trashDest;
}
