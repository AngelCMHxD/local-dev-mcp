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
const SENSITIVE_MCP_FILES = new Set([".mcp-tokens.json"]);

export function isSensitiveEnvFile(filePath: string): boolean {
  const base = path.basename(filePath).toLowerCase();
  if (SAFE_ENV_FILES.has(base)) return false;
  return base === ".env" || base.startsWith(".env.") || SENSITIVE_MCP_FILES.has(base);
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
    const isMcp = SENSITIVE_MCP_FILES.has(path.basename(candidate).toLowerCase());
    throw new Error(
      isMcp ? "Access denied: reading .mcp-tokens.json is blocked." : "Access denied: reading .env files is blocked."
    );
  }
  const real = await fs.realpath(candidate);
  if (!isInsideRoot(real, root)) {
    throw new Error("Access denied: symlink escapes workspace root.");
  }
  if (isSensitiveEnvFile(real)) {
    const isMcp = SENSITIVE_MCP_FILES.has(path.basename(real).toLowerCase());
    throw new Error(
      isMcp ? "Access denied: reading .mcp-tokens.json is blocked." : "Access denied: reading .env files is blocked."
    );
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
  if (SENSITIVE_MCP_FILES.has(base)) {
    throw new Error("Access denied: writing .mcp-tokens.json is blocked.");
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

const DISK_DESTRUCTIVE_CMDS = new Set([
  "diskpart",
  "fdisk",
  "sfdisk",
  "parted",
  "wipefs",
  "bcdedit",
  "shutdown",
  "reboot",
  "halt",
  "poweroff",
]);

const DELETE_CMDS = new Set([
  "rm",
  "rmdir",
  "rd",
  "del",
  "erase",
  "remove-item",
  "ri",
  "unlink",
  "shred",
]);

const SHELL_WRAPPERS = new Set(["cmd", "powershell", "pwsh", "sh", "bash", "zsh"]);

const CRITICAL_ENV_RE =
  /^(~([\\/].*)?|\$\{?HOME\}?|%USERPROFILE%|%HOMEDRIVE%|%SYSTEMDRIVE%|%SYSTEMROOT%|%WINDIR%|%PROGRAMFILES(\(X86\))?%|%APPDATA%|\$env:(USERPROFILE|HOME|SYSTEMROOT|WINDIR|PROGRAMFILES))([\\/].*)?$/i;

const CRITICAL_UNIX_PATHS = new Set([
  "/",
  "/home",
  "/users",
  "/etc",
  "/usr",
  "/var",
  "/bin",
  "/sbin",
  "/lib",
  "/lib64",
  "/boot",
  "/root",
  "/dev",
  "/proc",
  "/sys",
  "/opt",
]);

const CRITICAL_WIN_PATHS = new Set([
  "windows",
  "program files",
  "program files (x86)",
  "users",
  "programdata",
  "system32",
]);

function normalizeCmdName(raw: string): string {
  const unquoted = raw.replace(/^["']|["']$/g, "");
  const base = path.basename(unquoted.replace(/\\/g, "/")).toLowerCase();
  return base.replace(/\.(exe|cmd|bat|com|ps1)$/i, "");
}

function splitShellSegments(input: string): string[][] {
  const segments: string[][] = [];
  let currentTokens: string[] = [];
  let current = "";
  let quote: "'" | '"' | null = null;

  const pushToken = () => {
    if (current.length > 0) {
      currentTokens.push(current);
      current = "";
    }
  };
  const pushSegment = () => {
    pushToken();
    if (currentTokens.length > 0) {
      segments.push(currentTokens);
      currentTokens = [];
    }
  };

  for (let i = 0; i < input.length; i++) {
    const ch = input[i]!;
    if (quote) {
      if (ch === quote) {
        quote = null;
      } else {
        current += ch;
      }
      continue;
    }

    if (ch === "'" || ch === '"') {
      quote = ch;
      continue;
    }

    if (ch === ";" || ch === "\n" || ch === "\r") {
      pushSegment();
      continue;
    }

    if (ch === "&" || ch === "|") {
      pushSegment();
      if (input[i + 1] === ch) i++;
      continue;
    }

    if (/\s/.test(ch)) {
      pushToken();
      continue;
    }

    current += ch;
  }
  pushSegment();
  return segments;
}

function isFlagToken(token: string, cmdName: string): boolean {
  if (token.startsWith("-")) return true;
  if (
    (cmdName === "rmdir" || cmdName === "rd" || cmdName === "del" || cmdName === "erase") &&
    /^\/[a-zA-Z](?::.*)?$/.test(token)
  ) {
    return true;
  }
  return false;
}

function isCatastrophicPath(rawArg: string): boolean {
  const cleaned = rawArg.trim().replace(/^["']|["']$/g, "");
  if (!cleaned) return false;

  // Root paths: /, /*, \, \*, C:, C:\, C:/, C:\*
  if (/^[\\/]+\*?$/.test(cleaned)) return true;
  if (/^[a-zA-Z]:[\\/]?(\*)?$/.test(cleaned)) return true;

  // Home / critical OS environment variables
  if (CRITICAL_ENV_RE.test(cleaned)) return true;

  // Critical Unix top-level directories
  const unixNorm = cleaned.replace(/\/+$/, "") || "/";
  if (CRITICAL_UNIX_PATHS.has(unixNorm.toLowerCase())) return true;

  // Critical Windows top-level directories (e.g. C:\Windows, C:\Users, C:\Program Files)
  const winMatch = cleaned.match(/^[a-zA-Z]:[\\/]([^\\/]+)[\\/]?(\*)?$/);
  if (winMatch?.[1] && CRITICAL_WIN_PATHS.has(winMatch[1].toLowerCase())) {
    return true;
  }

  return false;
}

function isInsideRootNormalized(targetPath: string, rootPath: string): boolean {
  const normTarget = process.platform === "win32" ? targetPath.toLowerCase() : targetPath;
  const normRoot = process.platform === "win32" ? rootPath.toLowerCase() : rootPath;
  return normTarget === normRoot || normTarget.startsWith(normRoot + path.sep);
}

function validateSegment(
  tokens: string[],
  safeCwd: string,
  workspaceRoot: string,
  mode: RuntimeConfig["mode"],
  depth = 0
): void {
  if (tokens.length === 0 || depth > 3) return;
  const cmdName = normalizeCmdName(tokens[0]!);
  const cmdArgs = tokens.slice(1);

  // Inspect nested shell invocations like `cmd /c "..."` or `powershell -Command "..."`
  if (SHELL_WRAPPERS.has(cmdName)) {
    const flagIdx = cmdArgs.findIndex((a) =>
      ["/c", "/k", "-c", "-command", "-cmd"].includes(a.toLowerCase())
    );
    if (flagIdx !== -1) {
      const payload = cmdArgs.slice(flagIdx + 1).join(" ");
      for (const nested of splitShellSegments(payload)) {
        validateSegment(nested, safeCwd, workspaceRoot, mode, depth + 1);
      }
    }
    return;
  }

  // Always block disk/partition/system-level destructive executables
  if (DISK_DESTRUCTIVE_CMDS.has(cmdName) || cmdName.startsWith("mkfs")) {
    throw new Error(`Blocked dangerous command: "${tokens[0]}" is not allowed.`);
  }

  if (cmdName === "format" && cmdArgs.some((a) => /^[a-zA-Z]:$/.test(a) || /^\/fs:/i.test(a))) {
    throw new Error(`Blocked dangerous command: formatting drives is not allowed.`);
  }

  if (cmdName === "dd" && cmdArgs.some((a) => /^of=(\/dev\/|\\\\\.\\)/i.test(a))) {
    throw new Error(`Blocked dangerous command: raw device writes with dd are not allowed.`);
  }

  if (cmdName === "cipher" && cmdArgs.some((a) => /^\/w/i.test(a))) {
    throw new Error(`Blocked dangerous command: disk wiping with cipher /w is not allowed.`);
  }

  // Guard recursive permission/ownership changes on catastrophic roots
  if (["chmod", "chown", "icacls", "takeown"].includes(cmdName)) {
    for (const arg of cmdArgs) {
      if (!arg.startsWith("-") && isCatastrophicPath(arg)) {
        throw new Error(`Blocked dangerous command: refusing to modify permissions on "${arg}".`);
      }
    }
  }

  // Guard delete commands
  if (DELETE_CMDS.has(cmdName)) {
    const pathArgs = cmdArgs.filter((a) => !isFlagToken(a, cmdName));
    for (const rawArg of pathArgs) {
      if (isCatastrophicPath(rawArg)) {
        throw new Error(`Blocked dangerous command: refusing to delete critical path "${rawArg}".`);
      }

      if (mode !== "full") {
        // Strip trailing wildcards when resolving the parent/target path
        const withoutGlob = rawArg.replace(/[\\/]\*+$/, "") || rawArg;
        const resolved = path.resolve(safeCwd, withoutGlob);
        if (!isInsideRootNormalized(resolved, workspaceRoot)) {
          throw new Error(
            `Blocked dangerous command: delete target "${rawArg}" escapes workspace root.`
          );
        }

        const normResolved = process.platform === "win32" ? resolved.toLowerCase() : resolved;
        const normRoot =
          process.platform === "win32" ? workspaceRoot.toLowerCase() : workspaceRoot;
        if (normResolved === normRoot) {
          throw new Error(
            `Blocked dangerous command: refusing to delete workspace root ("${rawArg}").`
          );
        }

        const relSegments = path.relative(workspaceRoot, resolved).split(path.sep);
        if (relSegments.includes(".git")) {
          throw new Error(
            `Blocked dangerous command: refusing to delete inside .git ("${rawArg}").`
          );
        }
      }
    }
  }
}

export function assertSafeCommand(
  command: string,
  args: string[],
  safeCwd: string,
  workspaceRoot: string,
  mode: RuntimeConfig["mode"]
): void {
  const segments = args.length > 0 ? [[command, ...args]] : splitShellSegments(command);
  for (const segment of segments) {
    validateSegment(segment, safeCwd, workspaceRoot, mode);
  }
}
