import crypto from "node:crypto";
import fsSync from "node:fs";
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

function isSamePath(a: string, b: string): boolean {
  return normalizeForCompare(path.resolve(a)) === normalizeForCompare(path.resolve(b));
}

export function isInsideRoot(targetRealPath: string, root: string): boolean {
  const normTarget = normalizeForCompare(targetRealPath);
  const normRoot = normalizeForCompare(root);
  if (normTarget === normRoot) return true;
  const prefix = normRoot.endsWith(path.sep) ? normRoot : normRoot + path.sep;
  return normTarget.startsWith(prefix);
}

function normalizeSegmentName(segment: string): string {
  return segment.replace(/[. ]+$/, "").toLowerCase();
}

function hasNtfsAlternateDataStream(targetPath: string): boolean {
  const withoutDrive = targetPath.replace(/^[a-zA-Z]:/, "");
  if (process.platform === "win32") {
    return withoutDrive.includes(":");
  }
  return /::\$DATA/i.test(withoutDrive);
}

function hasGitSegment(absPath: string, root: string): boolean {
  const rel = path.relative(root, absPath);
  if (!rel || rel.startsWith("..") || path.isAbsolute(rel)) return false;
  return rel.split(path.sep).some((seg) => normalizeSegmentName(seg) === ".git");
}

const SAFE_ENV_FILES = new Set([".env.example", ".env.sample", ".env.template"]);
const SENSITIVE_MCP_FILES = new Set([".mcp-tokens.json"]);

export function isSensitiveEnvFile(filePath: string): boolean {
  const base = normalizeSegmentName(path.basename(filePath));
  if (SAFE_ENV_FILES.has(base)) return false;
  return base === ".env" || base.startsWith(".env.") || SENSITIVE_MCP_FILES.has(base);
}

function isSensitiveWriteFile(filePath: string): boolean {
  const base = normalizeSegmentName(path.basename(filePath));
  return base === ".env" || base.startsWith(".env.") || SENSITIVE_MCP_FILES.has(base);
}

function assertNotBlockedWriteTarget(absPath: string, root: string): void {
  if (hasGitSegment(absPath, root)) {
    throw new Error("Access denied: writing inside .git is blocked.");
  }
  const base = normalizeSegmentName(path.basename(absPath));
  if (base === ".env" || base.startsWith(".env.")) {
    throw new Error("Access denied: writing .env files is blocked.");
  }
  if (SENSITIVE_MCP_FILES.has(base)) {
    throw new Error("Access denied: writing .mcp-tokens.json is blocked.");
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
    const isMcp = SENSITIVE_MCP_FILES.has(normalizeSegmentName(path.basename(candidate)));
    throw new Error(
      isMcp ? "Access denied: reading .mcp-tokens.json is blocked." : "Access denied: reading .env files is blocked."
    );
  }
  const real = await fs.realpath(candidate);
  if (!isInsideRoot(real, root)) {
    throw new Error("Access denied: symlink escapes workspace root.");
  }
  if (isSensitiveEnvFile(real)) {
    const isMcp = SENSITIVE_MCP_FILES.has(normalizeSegmentName(path.basename(real)));
    throw new Error(
      isMcp ? "Access denied: reading .mcp-tokens.json is blocked." : "Access denied: reading .env files is blocked."
    );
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
  "sdelete",
  "cleanmgr",
  "vssadmin",
  "wbadmin",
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
  "rimraf",
  "del-cli",
  "srm",
  "wipe",
  "clear-content",
  "clc",
  "truncate",
]);

const MOVE_CMDS = new Set([
  "mv",
  "move",
  "move-item",
  "mi",
  "ren",
  "rename",
  "rename-item",
]);

const CD_CMDS = new Set(["cd", "chdir", "pushd", "set-location", "sl"]);

const SHELL_WRAPPERS = new Set(["cmd", "powershell", "pwsh", "sh", "bash", "zsh", "wsl"]);

const PREFIX_WRAPPERS = new Set([
  "sudo",
  "env",
  "nohup",
  "nice",
  "time",
  "command",
  "builtin",
  "exec",
  "call",
  "start",
  "timeout",
]);

const INLINE_SCRIPT_DESTRUCTIVE_RE =
  /\b(?:rmSync|rmdirSync|unlinkSync|fs\.rm|fs\.rmdir|fs\.unlink|promises\.rm|promises\.rmdir|promises\.unlink|shutil\.rmtree|os\.remove|os\.unlink|os\.rmdir|Remove-Item)\b/i;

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

const SAFE_REDIRECT_SINKS = new Set(["/dev/null", "nul", "nul:"]);

function normalizeCmdName(raw: string): string {
  // Strip quotes and cmd.exe caret escapes (e.g. r^m^d^i^r -> rmdir)
  const unquoted = raw.replace(/^["']|["']$/g, "").replace(/\^/g, "");
  const base = path.basename(unquoted.replace(/\\/g, "/")).toLowerCase();
  return base.replace(/\.(exe|cmd|bat|com|ps1)$/i, "");
}

interface ParsedSegment {
  tokens: string[];
  redirects: string[];
}

function splitShellSegments(input: string): ParsedSegment[] {
  const segments: ParsedSegment[] = [];
  let currentTokens: string[] = [];
  let currentRedirects: string[] = [];
  let current = "";
  let quote: "'" | '"' | null = null;
  let expectingRedirectTarget = false;

  const pushToken = () => {
    if (current.length > 0) {
      if (expectingRedirectTarget) {
        if (!current.startsWith("&")) {
          currentRedirects.push(current);
        }
        expectingRedirectTarget = false;
      } else {
        currentTokens.push(current);
      }
      current = "";
    }
  };

  const pushSegment = () => {
    pushToken();
    expectingRedirectTarget = false;
    if (currentTokens.length > 0 || currentRedirects.length > 0) {
      segments.push({ tokens: currentTokens, redirects: currentRedirects });
      currentTokens = [];
      currentRedirects = [];
    }
  };

  for (let i = 0; i < input.length; i++) {
    const ch = input[i]!;

    if (quote === "'") {
      if (ch === "'") quote = null;
      else current += ch;
      continue;
    }

    if (quote === '"') {
      if (ch === '"') {
        quote = null;
        continue;
      }
      // Extract command substitutions $(...) and `...` inside double quotes
      if (ch === "$" && input[i + 1] === "(") {
        const closeIdx = findMatchingParen(input, i + 1);
        if (closeIdx !== -1) {
          const inner = input.slice(i + 2, closeIdx);
          segments.push(...splitShellSegments(inner));
          i = closeIdx;
          continue;
        }
      }
      if (ch === "`") {
        const closeIdx = input.indexOf("`", i + 1);
        if (closeIdx !== -1) {
          const inner = input.slice(i + 1, closeIdx);
          segments.push(...splitShellSegments(inner));
          i = closeIdx;
          continue;
        }
      }
      current += ch;
      continue;
    }

    if (ch === "'" || ch === '"') {
      quote = ch;
      continue;
    }

    // Command substitution $(...)
    if (ch === "$" && input[i + 1] === "(") {
      const closeIdx = findMatchingParen(input, i + 1);
      if (closeIdx !== -1) {
        pushToken();
        const inner = input.slice(i + 2, closeIdx);
        segments.push(...splitShellSegments(inner));
        i = closeIdx;
        continue;
      }
    }

    // Backtick command substitution
    if (ch === "`") {
      const closeIdx = input.indexOf("`", i + 1);
      if (closeIdx !== -1) {
        pushToken();
        const inner = input.slice(i + 1, closeIdx);
        segments.push(...splitShellSegments(inner));
        i = closeIdx;
        continue;
      }
    }

    // Subshell delimiters and command separators
    if (ch === ";" || ch === "\n" || ch === "\r" || ch === "(" || ch === ")") {
      pushSegment();
      continue;
    }

    if (ch === "&" && input[i + 1] === ">") {
      pushToken();
      expectingRedirectTarget = true;
      i++;
      if (input[i + 1] === ">") i++;
      continue;
    }

    if (ch === "&" || ch === "|") {
      pushSegment();
      if (input[i + 1] === ch) i++;
      continue;
    }

    // Output redirections: >, >>, >|, 1>, 2>, 2>>
    if (ch === ">") {
      // Strip pure fd prefix like "1" or "2" attached to ">"
      if (/^[0-9]$/.test(current)) {
        current = "";
      } else {
        pushToken();
      }
      expectingRedirectTarget = true;
      if (input[i + 1] === ">" || input[i + 1] === "|") i++;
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

function findMatchingParen(input: string, openIdx: number): number {
  let depth = 0;
  let quote: "'" | '"' | null = null;
  for (let i = openIdx; i < input.length; i++) {
    const ch = input[i]!;
    if (quote) {
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      continue;
    }
    if (ch === "(") depth++;
    else if (ch === ")") {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

function isFlagToken(token: string, cmdName: string): boolean {
  if (token.startsWith("-")) return true;
  if (
    (cmdName === "rmdir" ||
      cmdName === "rd" ||
      cmdName === "del" ||
      cmdName === "erase" ||
      cmdName === "move" ||
      cmdName === "ren" ||
      cmdName === "rename") &&
    /^\/[a-zA-Z](?::.*)?$/.test(token)
  ) {
    return true;
  }
  return false;
}

function extractPathArgs(cmdArgs: string[], cmdName: string): string[] {
  const out: string[] = [];
  let afterDoubleDash = false;
  for (const arg of cmdArgs) {
    if (!afterDoubleDash && arg === "--") {
      afterDoubleDash = true;
      continue;
    }
    if (!afterDoubleDash && isFlagToken(arg, cmdName)) {
      // Extract attached path values from flags like -Path:C:\, -LiteralPath=.., --path=/
      const attached = arg.match(/^-{1,2}(?:path|literalpath|target|file|dir|dest|destination)[:=](.+)$/i);
      if (attached?.[1]) {
        out.push(attached[1]);
      }
      continue;
    }
    out.push(arg);
  }
  return out;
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

function checkExistingRealPathJail(resolved: string, workspaceRoot: string, rawArg: string, verb: string): void {
  // Resolve symlinks on the target or its nearest existing ancestor
  let probe = resolved;
  while (true) {
    try {
      const real = fsSync.realpathSync(probe);
      if (!isInsideRoot(real, workspaceRoot)) {
        throw new Error(`Blocked dangerous command: ${verb} target "${rawArg}" resolves outside workspace root.`);
      }
      if (hasGitSegment(real, workspaceRoot)) {
        throw new Error(`Blocked dangerous command: refusing to ${verb} inside .git ("${rawArg}").`);
      }
      if (probe === resolved && isSamePath(real, workspaceRoot)) {
        throw new Error(`Blocked dangerous command: refusing to ${verb} workspace root ("${rawArg}").`);
      }
      if (probe === resolved && isSensitiveWriteFile(real)) {
        throw new Error(`Blocked dangerous command: refusing to ${verb} sensitive file ("${rawArg}").`);
      }
      break;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === "ENOENT" || code === "ENOTDIR") {
        const next = path.dirname(probe);
        if (next === probe) break;
        probe = next;
        continue;
      }
      throw err;
    }
  }
}

function validateTargetPath(
  rawArg: string,
  currentCwd: string,
  workspaceRoot: string,
  mode: RuntimeConfig["mode"],
  verb: "delete" | "modify" | "redirect to"
): void {
  const cleaned = rawArg.trim().replace(/^["']|["']$/g, "");
  if (!cleaned) return;
  if (verb === "redirect to" && SAFE_REDIRECT_SINKS.has(cleaned.toLowerCase())) return;

  if (isCatastrophicPath(cleaned)) {
    throw new Error(`Blocked dangerous command: refusing to ${verb} critical path "${rawArg}".`);
  }

  if (mode === "full") return;

  if (hasNtfsAlternateDataStream(cleaned)) {
    throw new Error(`Blocked dangerous command: NTFS alternate data streams are not allowed ("${rawArg}").`);
  }

  // Block bare top-level wildcard wipes like `rm -rf *`, `del *.*`, `rm -rf .*` in workspace root
  if (/^\*+(?:\.\*+)?$|^\.\*+$|^\?+$/.test(cleaned) && isSamePath(currentCwd, workspaceRoot)) {
    throw new Error(`Blocked dangerous command: refusing to ${verb} workspace root with wildcard ("${rawArg}").`);
  }

  const withoutGlob = cleaned.replace(/[\\/]\*+(?:\.\*+)?$/, "") || cleaned;
  const resolved = path.resolve(currentCwd, withoutGlob);

  if (!isInsideRoot(resolved, workspaceRoot)) {
    throw new Error(`Blocked dangerous command: ${verb} target "${rawArg}" escapes workspace root.`);
  }

  if (isSamePath(resolved, workspaceRoot)) {
    throw new Error(`Blocked dangerous command: refusing to ${verb} workspace root ("${rawArg}").`);
  }

  if (hasGitSegment(resolved, workspaceRoot)) {
    throw new Error(`Blocked dangerous command: refusing to ${verb} inside .git ("${rawArg}").`);
  }

  if (isSensitiveWriteFile(resolved)) {
    throw new Error(`Blocked dangerous command: refusing to ${verb} sensitive file ("${rawArg}").`);
  }

  checkExistingRealPathJail(resolved, workspaceRoot, rawArg, verb);
}

function stripLeadingEnvAssignments(tokens: string[]): string[] {
  let i = 0;
  while (i < tokens.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(tokens[i]!)) {
    i++;
  }
  return tokens.slice(i);
}

function unwrapPrefixWrapper(cmdName: string, cmdArgs: string[]): string[] | null {
  let i = 0;
  if (cmdName === "timeout") {
    while (i < cmdArgs.length && cmdArgs[i]!.startsWith("-")) {
      const f = cmdArgs[i]!;
      i++;
      if ((f === "-k" || f === "-s" || f === "--kill-after" || f === "--signal") && i < cmdArgs.length) i++;
    }
    // Skip duration argument
    if (i < cmdArgs.length) i++;
    return cmdArgs.slice(i);
  }
  if (cmdName === "env") {
    while (i < cmdArgs.length) {
      const tok = cmdArgs[i]!;
      if (tok.startsWith("-") || /^[A-Za-z_][A-Za-z0-9_]*=/.test(tok)) {
        i++;
        if ((tok === "-u" || tok === "-C") && i < cmdArgs.length) i++;
      } else {
        break;
      }
    }
    return cmdArgs.slice(i);
  }
  if (cmdName === "sudo" || cmdName === "nice" || cmdName === "start") {
    while (i < cmdArgs.length && (cmdArgs[i]!.startsWith("-") || (cmdName === "start" && cmdArgs[i]!.startsWith("/")))) {
      const f = cmdArgs[i]!;
      i++;
      if ((f === "-u" || f === "-g" || f === "-n") && i < cmdArgs.length) i++;
    }
    return cmdArgs.slice(i);
  }
  while (i < cmdArgs.length && cmdArgs[i]!.startsWith("-")) i++;
  return cmdArgs.slice(i);
}

function validateGitSegment(
  cmdArgs: string[],
  currentCwd: string,
  workspaceRoot: string,
  mode: RuntimeConfig["mode"]
): void {
  if (mode === "full") return;

  // Validate -C, --git-dir, --work-tree paths stay inside workspace
  let subcommand: string | null = null;
  let subIdx = -1;
  for (let i = 0; i < cmdArgs.length; i++) {
    const arg = cmdArgs[i]!;
    if (arg === "-C" && cmdArgs[i + 1]) {
      const target = path.resolve(currentCwd, cmdArgs[i + 1]!);
      if (!isInsideRoot(target, workspaceRoot)) {
        throw new Error(`Blocked dangerous command: git -C target "${cmdArgs[i + 1]}" escapes workspace root.`);
      }
      i++;
      continue;
    }
    if (arg.startsWith("-C") && arg.length > 2) {
      const target = path.resolve(currentCwd, arg.slice(2));
      if (!isInsideRoot(target, workspaceRoot)) {
        throw new Error(`Blocked dangerous command: git ${arg} escapes workspace root.`);
      }
      continue;
    }
    if (arg === "--git-dir" || arg === "--work-tree") {
      if (cmdArgs[i + 1]) {
        const target = path.resolve(currentCwd, cmdArgs[i + 1]!);
        if (!isInsideRoot(target, workspaceRoot)) {
          throw new Error(`Blocked dangerous command: git ${arg} target escapes workspace root.`);
        }
        i++;
      }
      continue;
    }
    if (arg.startsWith("--git-dir=") || arg.startsWith("--work-tree=")) {
      const val = arg.slice(arg.indexOf("=") + 1);
      const target = path.resolve(currentCwd, val);
      if (!isInsideRoot(target, workspaceRoot)) {
        throw new Error(`Blocked dangerous command: git ${arg} escapes workspace root.`);
      }
      continue;
    }
    if (arg === "-c" || arg === "--namespace" || arg === "--config-env") {
      i++;
      continue;
    }
    if (!arg.startsWith("-")) {
      subcommand = arg.toLowerCase();
      subIdx = i;
      break;
    }
  }

  if (!subcommand) return;
  const subArgs = cmdArgs.slice(subIdx + 1);

  if (subcommand === "clean") {
    const isDryRun = subArgs.some((a) => a === "-n" || a === "--dry-run");
    const hasForce = subArgs.some(
      (a) => a === "-f" || a === "--force" || (/^-[a-zA-Z]+$/.test(a) && a.includes("f"))
    );
    if (hasForce && !isDryRun) {
      throw new Error("Blocked dangerous command: git clean with force permanently deletes untracked files.");
    }
  }

  if (subcommand === "reset" && subArgs.includes("--hard")) {
    throw new Error("Blocked dangerous command: git reset --hard permanently discards uncommitted changes.");
  }

  if (subcommand === "push" && subArgs.some((a) => a === "-f" || a === "--force")) {
    throw new Error("Blocked dangerous command: git push --force can overwrite remote history.");
  }
}

function validateSegment(
  segment: ParsedSegment,
  currentCwd: string,
  workspaceRoot: string,
  mode: RuntimeConfig["mode"],
  depth = 0
): string {
  if (depth > 3) {
    throw new Error("Blocked dangerous command: excessive shell nesting is not allowed.");
  }

  // Validate all shell redirection targets (e.g. `> ../outside.txt`, `> .git/config`)
  for (const redir of segment.redirects) {
    validateTargetPath(redir, currentCwd, workspaceRoot, mode, "redirect to");
  }

  const tokens = stripLeadingEnvAssignments(segment.tokens);
  if (tokens.length === 0) return currentCwd;

  const cmdName = normalizeCmdName(tokens[0]!);
  const cmdArgs = tokens.slice(1);

  // Track directory changes across chained segments (e.g. `cd .. && rm -rf app`)
  if (CD_CMDS.has(cmdName)) {
    const dirArg = cmdArgs.find((a) => !a.startsWith("-") && !/^\/[a-zA-Z]$/.test(a));
    if (!dirArg || CRITICAL_ENV_RE.test(dirArg)) {
      return path.resolve(workspaceRoot, "..", "__OUTSIDE_WORKSPACE__");
    }
    return path.resolve(currentCwd, dirArg);
  }

  // Unwrap prefix wrappers (`sudo`, `env`, `nohup`, `nice`, `timeout`, `call`, `start`, etc.)
  if (PREFIX_WRAPPERS.has(cmdName)) {
    const inner = unwrapPrefixWrapper(cmdName, cmdArgs);
    if (inner && inner.length > 0) {
      return validateSegment({ tokens: inner, redirects: [] }, currentCwd, workspaceRoot, mode, depth + 1);
    }
    return currentCwd;
  }

  // Inspect nested shell invocations like `cmd /c "..."`, `bash -lc "..."`, `powershell -Command "..."`
  if (SHELL_WRAPPERS.has(cmdName)) {
    if (
      (cmdName === "powershell" || cmdName === "pwsh") &&
      mode !== "full" &&
      cmdArgs.some((a) => /^-(?:e|ec|enc|encodedcommand)$/i.test(a))
    ) {
      throw new Error("Blocked dangerous command: encoded PowerShell commands are not allowed.");
    }

    for (let i = 0; i < cmdArgs.length; i++) {
      const arg = cmdArgs[i]!;
      const lower = arg.toLowerCase();
      // Handle glued cmd /c"..." or /k"..."
      const gluedCmd = lower.match(/^\/[ck](.+)$/);
      if (cmdName === "cmd" && gluedCmd?.[1]) {
        const payload = [arg.slice(2), ...cmdArgs.slice(i + 1)].join(" ");
        let nestedCwd = currentCwd;
        for (const nested of splitShellSegments(payload)) {
          nestedCwd = validateSegment(nested, nestedCwd, workspaceRoot, mode, depth + 1);
        }
        return currentCwd;
      }
      if (
        ["/c", "/k", "-c", "-command", "-cmd"].includes(lower) ||
        /^-[a-z]*c[a-z]*$/i.test(arg)
      ) {
        const payload = cmdArgs.slice(i + 1).join(" ");
        let nestedCwd = currentCwd;
        for (const nested of splitShellSegments(payload)) {
          nestedCwd = validateSegment(nested, nestedCwd, workspaceRoot, mode, depth + 1);
        }
        return currentCwd;
      }
    }
    return currentCwd;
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

  // Guard robocopy /MIR and /PURGE
  if (cmdName === "robocopy") {
    if (mode !== "full" && cmdArgs.some((a) => /^\/(?:mir|purge)$/i.test(a))) {
      throw new Error("Blocked dangerous command: robocopy /MIR and /PURGE can wipe destination directories.");
    }
    for (const arg of cmdArgs) {
      if (!arg.startsWith("/") && !arg.startsWith("-")) {
        if (isCatastrophicPath(arg)) {
          throw new Error(`Blocked dangerous command: refusing to robocopy critical path "${arg}".`);
        }
      }
    }
  }

  // Guard rsync --delete* and --remove-source-files
  if (cmdName === "rsync") {
    if (
      mode !== "full" &&
      cmdArgs.some((a) => a === "--delete" || a.startsWith("--delete-") || a === "--remove-source-files")
    ) {
      throw new Error("Blocked dangerous command: rsync --delete can wipe destination directories.");
    }
  }

  // Guard recursive permission/ownership changes on catastrophic roots
  if (["chmod", "chown", "icacls", "takeown"].includes(cmdName)) {
    for (const arg of cmdArgs) {
      if (!arg.startsWith("-") && isCatastrophicPath(arg)) {
        throw new Error(`Blocked dangerous command: refusing to modify permissions on "${arg}".`);
      }
    }
  }

  // Guard `find -delete` and `find -exec ...`
  if (cmdName === "find") {
    const hasDelete = cmdArgs.includes("-delete");
    if (hasDelete) {
      const roots: string[] = [];
      for (const a of cmdArgs) {
        if (a.startsWith("-") || a === "!" || a === "(" || a === ")") break;
        roots.push(a);
      }
      for (const r of roots.length > 0 ? roots : ["."]) {
        validateTargetPath(r, currentCwd, workspaceRoot, mode, "delete");
      }
    }
    for (let i = 0; i < cmdArgs.length; i++) {
      if (cmdArgs[i] === "-exec" || cmdArgs[i] === "-execdir") {
        const end = cmdArgs.findIndex((a, idx) => idx > i && (a === ";" || a === "\\;" || a === "+"));
        const innerTokens = cmdArgs.slice(i + 1, end === -1 ? undefined : end);
        if (innerTokens.length > 0) {
          const innerCmd = normalizeCmdName(innerTokens[0]!);
          if (mode !== "full" && DELETE_CMDS.has(innerCmd)) {
            throw new Error(`Blocked dangerous command: find ${cmdArgs[i]} ${innerTokens[0]} is not allowed.`);
          }
          validateSegment({ tokens: innerTokens, redirects: [] }, currentCwd, workspaceRoot, mode, depth + 1);
        }
      }
    }
  }

  // Guard `xargs` invoking delete commands
  if (cmdName === "xargs") {
    let i = 0;
    while (i < cmdArgs.length && cmdArgs[i]!.startsWith("-")) {
      const f = cmdArgs[i]!;
      i++;
      if (["-I", "-L", "-n", "-P", "-d", "-E", "-s"].includes(f) && i < cmdArgs.length) i++;
    }
    const innerTokens = cmdArgs.slice(i);
    if (innerTokens.length > 0) {
      const innerCmd = normalizeCmdName(innerTokens[0]!);
      if (mode !== "full" && DELETE_CMDS.has(innerCmd)) {
        throw new Error(`Blocked dangerous command: xargs ${innerTokens[0]} is not allowed.`);
      }
      validateSegment({ tokens: innerTokens, redirects: [] }, currentCwd, workspaceRoot, mode, depth + 1);
    }
  }

  // Guard destructive git operations
  if (cmdName === "git") {
    validateGitSegment(cmdArgs, currentCwd, workspaceRoot, mode);
  }

  // Guard inline script runners (`node -e`, `bun -e`, `python -c`, etc.) doing destructive deletes
  if (["node", "bun", "python", "python3", "perl", "ruby", "php", "deno"].includes(cmdName) && mode !== "full") {
    const evalIdx = cmdArgs.findIndex((a) => ["-e", "--eval", "-c", "-r", "eval"].includes(a.toLowerCase()));
    if (evalIdx !== -1) {
      const code = cmdArgs.slice(evalIdx + 1).join(" ");
      if (INLINE_SCRIPT_DESTRUCTIVE_RE.test(code)) {
        throw new Error(
          `Blocked dangerous command: destructive filesystem deletion via inline ${cmdName} script is not allowed.`
        );
      }
    }
  }

  // Guard delete commands
  if (DELETE_CMDS.has(cmdName)) {
    const pathArgs = extractPathArgs(cmdArgs, cmdName);
    for (const rawArg of pathArgs) {
      validateTargetPath(rawArg, currentCwd, workspaceRoot, mode, "delete");
    }
  }

  // Guard move / rename commands
  if (MOVE_CMDS.has(cmdName)) {
    const pathArgs = extractPathArgs(cmdArgs, cmdName);
    for (const rawArg of pathArgs) {
      validateTargetPath(rawArg, currentCwd, workspaceRoot, mode, "modify");
    }
  }

  return currentCwd;
}

export function getDefaultTrashDir(): string {
  const fromEnv = process.env.MCP_TRASH_DIR?.trim();
  return fromEnv ? path.resolve(fromEnv) : path.join(os.homedir(), ".local-dev-mcp", "trash");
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

  const trashDest = path.join(trashRoot, safeWs, `${stamp}-${nonce}`, safeRel);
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

  return trashDest;
}

export function assertSafeCommand(
  command: string,
  args: string[],
  safeCwd: string,
  workspaceRoot: string,
  mode: RuntimeConfig["mode"]
): void {
  const segments: ParsedSegment[] =
    args.length > 0 ? [{ tokens: [command, ...args], redirects: [] }] : splitShellSegments(command);
  let currentCwd = safeCwd;
  for (const segment of segments) {
    currentCwd = validateSegment(segment, currentCwd, workspaceRoot, mode);
  }
}
