import fsSync from "node:fs";
import path from "node:path";
import {
  hasGitSegment,
  hasNtfsAlternateDataStream,
  isInsideRoot,
  isSamePath,
  isSensitiveMcpStateFile,
  normalizeCmdName,
  normalizeSegmentName,
} from "./jail.ts";
import type { PermissionMode } from "./types.ts";

export type CommandSafetyVerdict =
  | { action: "allow" }
  | { action: "block"; reason: string }
  | { action: "confirm"; category: string; reason: string };

export interface CommandSafetyOptions {
  allowSystemCommands?: boolean;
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

// Matches ONLY exact critical roots/env vars (optional trailing slash or `/*`),
// NOT arbitrary subpaths like `~/project/tmp.log`.
const CRITICAL_ENV_ROOT_RE =
  /^(?:~|\$\{?HOME\}?|%USERPROFILE%|%HOMEDRIVE%|%SYSTEMDRIVE%|%SYSTEMROOT%|%WINDIR%|%PROGRAMFILES(?:\(X86\))?%|%APPDATA%|\$env:(?:USERPROFILE|HOME|SYSTEMROOT|WINDIR|PROGRAMFILES))(?:[\\/]\*?)?$/i;

const CRITICAL_ENV_PREFIX_RE =
  /^(?:~|\$\{?HOME\}?|%USERPROFILE%|%HOMEDRIVE%|%SYSTEMDRIVE%|%SYSTEMROOT%|%WINDIR%|%PROGRAMFILES(?:\(X86\))?%|%APPDATA%|\$env:(?:USERPROFILE|HOME|SYSTEMROOT|WINDIR|PROGRAMFILES))(?:[\\/].*)?$/i;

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

const FIND_FILTER_FLAGS = new Set([
  "-name",
  "-iname",
  "-path",
  "-ipath",
  "-wholename",
  "-iwholename",
  "-regex",
  "-iregex",
  "-type",
  "-empty",
  "-mtime",
  "-mmin",
  "-size",
  "-newer",
]);

type ParsedNode =
  | { kind: "cmd"; tokens: string[]; redirects: string[] }
  | { kind: "subshell"; children: ParsedNode[] };

function isSensitiveWriteTarget(filePath: string): boolean {
  const base = normalizeSegmentName(path.basename(filePath));
  return base === ".env" || base.startsWith(".env.") || isSensitiveMcpStateFile(filePath);
}

function findMatchingParen(input: string, openIdx: number): number {
  let depth = 0;
  let quote: "'" | '"' | null = null;
  for (let i = openIdx; i < input.length; i++) {
    const ch = input[i]!;
    if (quote === "'") {
      if (ch === "'") quote = null;
      continue;
    }
    if (quote === '"') {
      if (ch === "\\" && i + 1 < input.length) {
        i++;
        continue;
      }
      if (ch === '"') quote = null;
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

function parseShellNodes(input: string): ParsedNode[] {
  const nodes: ParsedNode[] = [];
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

  const pushCmd = () => {
    pushToken();
    expectingRedirectTarget = false;
    if (currentTokens.length > 0 || currentRedirects.length > 0) {
      nodes.push({ kind: "cmd", tokens: currentTokens, redirects: currentRedirects });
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
      if (ch === "\\" && i + 1 < input.length) {
        const next = input[i + 1]!;
        if (next === '"' || next === "\\" || next === "$" || next === "`") {
          current += next;
          i++;
          continue;
        }
      }
      if (ch === '"') {
        quote = null;
        continue;
      }
      if (ch === "$" && input[i + 1] === "(") {
        const closeIdx = findMatchingParen(input, i + 1);
        if (closeIdx !== -1) {
          nodes.push({ kind: "subshell", children: parseShellNodes(input.slice(i + 2, closeIdx)) });
          i = closeIdx;
          continue;
        }
      }
      if (ch === "`") {
        const closeIdx = input.indexOf("`", i + 1);
        if (closeIdx !== -1) {
          nodes.push({ kind: "subshell", children: parseShellNodes(input.slice(i + 1, closeIdx)) });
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
        nodes.push({ kind: "subshell", children: parseShellNodes(input.slice(i + 2, closeIdx)) });
        i = closeIdx;
        continue;
      }
    }

    // Backtick command substitution
    if (ch === "`") {
      const closeIdx = input.indexOf("`", i + 1);
      if (closeIdx !== -1) {
        pushToken();
        nodes.push({ kind: "subshell", children: parseShellNodes(input.slice(i + 1, closeIdx)) });
        i = closeIdx;
        continue;
      }
    }

    // Scoped subshell (...)
    if (ch === "(" && current.length === 0 && currentTokens.length === 0 && currentRedirects.length === 0) {
      const closeIdx = findMatchingParen(input, i);
      if (closeIdx !== -1) {
        nodes.push({ kind: "subshell", children: parseShellNodes(input.slice(i + 1, closeIdx)) });
        i = closeIdx;
        continue;
      }
    }

    if (ch === ";" || ch === "\n" || ch === "\r") {
      pushCmd();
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
      pushCmd();
      if (input[i + 1] === ch) i++;
      continue;
    }

    // Output redirections: >, >>, >|, 1>, 2>, 2>>, 2>&1
    if (ch === ">") {
      if (/^[0-9]$/.test(current)) {
        current = "";
      } else {
        pushToken();
      }
      if (input[i + 1] === "&") {
        // fd duplication like 2>&1 or >&2: skip &<fd> cleanly without splitting
        i += 1;
        while (i + 1 < input.length && /[0-9-]/.test(input[i + 1]!)) i++;
        continue;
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

  pushCmd();
  return nodes;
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

  // Exact home / OS env roots only (NOT subpaths like ~/project/tmp.log)
  if (CRITICAL_ENV_ROOT_RE.test(cleaned)) return true;

  // Critical Unix top-level directories (exact or /*)
  const unixNorm = cleaned.replace(/\/\*?$/, "").replace(/\/+$/, "") || "/";
  if (CRITICAL_UNIX_PATHS.has(unixNorm.toLowerCase())) return true;

  // Critical Windows top-level directories (e.g. C:\Windows, C:\Users, C:\Program Files)
  const winMatch = cleaned.match(/^[a-zA-Z]:[\\/]([^\\/]+)[\\/]?(\*)?$/);
  if (winMatch?.[1] && CRITICAL_WIN_PATHS.has(winMatch[1].toLowerCase())) {
    return true;
  }

  return false;
}

function checkExistingRealPathJail(
  resolved: string,
  workspaceRoot: string,
  rawArg: string,
  verb: string,
  allowWorkspaceRoot: boolean
): string | null {
  let probe = resolved;
  while (true) {
    try {
      const real = fsSync.realpathSync(probe);
      if (!isInsideRoot(real, workspaceRoot)) {
        return `${verb} target "${rawArg}" resolves outside workspace root.`;
      }
      if (hasGitSegment(real, workspaceRoot)) {
        return `refusing to ${verb} inside .git ("${rawArg}").`;
      }
      if (!allowWorkspaceRoot && probe === resolved && isSamePath(real, workspaceRoot)) {
        return `refusing to ${verb} workspace root ("${rawArg}").`;
      }
      if (probe === resolved && isSensitiveWriteTarget(real)) {
        return `refusing to ${verb} sensitive file ("${rawArg}").`;
      }
      return null;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === "ENOENT" || code === "ENOTDIR") {
        const next = path.dirname(probe);
        if (next === probe) return null;
        probe = next;
        continue;
      }
      return null;
    }
  }
}

function checkTargetPath(
  rawArg: string,
  currentCwd: string,
  workspaceRoot: string,
  mode: PermissionMode,
  verb: "delete" | "modify" | "redirect to",
  opts?: { allowWorkspaceRoot?: boolean }
): string | null {
  const cleaned = rawArg.trim().replace(/^["']|["']$/g, "");
  if (!cleaned) return null;
  if (verb === "redirect to" && SAFE_REDIRECT_SINKS.has(cleaned.toLowerCase())) return null;

  if (isCatastrophicPath(cleaned)) {
    return `refusing to ${verb} critical path "${rawArg}".`;
  }

  if (mode === "full") return null;

  if (CRITICAL_ENV_PREFIX_RE.test(cleaned)) {
    return `${verb} target "${rawArg}" escapes workspace root.`;
  }

  if (hasNtfsAlternateDataStream(cleaned)) {
    return `NTFS alternate data streams are not allowed ("${rawArg}").`;
  }

  const allowWorkspaceRoot = opts?.allowWorkspaceRoot ?? false;

  if (!allowWorkspaceRoot && /^\*+(?:\.\*+)?$|^\.\*+$|^\?+$/.test(cleaned) && isSamePath(currentCwd, workspaceRoot)) {
    return `refusing to ${verb} workspace root with wildcard ("${rawArg}").`;
  }

  const withoutGlob = cleaned.replace(/[\\/]\*+(?:\.\*+)?$/, "") || cleaned;
  const resolved = path.resolve(currentCwd, withoutGlob);

  if (!isInsideRoot(resolved, workspaceRoot)) {
    return `${verb} target "${rawArg}" escapes workspace root.`;
  }
  if (!allowWorkspaceRoot && isSamePath(resolved, workspaceRoot)) {
    return `refusing to ${verb} workspace root ("${rawArg}").`;
  }
  if (hasGitSegment(resolved, workspaceRoot)) {
    return `refusing to ${verb} inside .git ("${rawArg}").`;
  }
  if (isSensitiveWriteTarget(resolved)) {
    return `refusing to ${verb} sensitive file ("${rawArg}").`;
  }

  return checkExistingRealPathJail(resolved, workspaceRoot, rawArg, verb, allowWorkspaceRoot);
}

function stripLeadingEnvAssignments(tokens: string[]): string[] {
  let i = 0;
  while (i < tokens.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(tokens[i]!)) {
    i++;
  }
  return tokens.slice(i);
}

function unwrapPrefixWrapper(cmdName: string, cmdArgs: string[]): string[] {
  let i = 0;
  if (cmdName === "timeout") {
    while (i < cmdArgs.length && cmdArgs[i]!.startsWith("-")) {
      const f = cmdArgs[i]!;
      i++;
      if ((f === "-k" || f === "-s" || f === "--kill-after" || f === "--signal") && i < cmdArgs.length) i++;
    }
    if (i < cmdArgs.length) i++; // duration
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
    while (
      i < cmdArgs.length &&
      (cmdArgs[i]!.startsWith("-") || (cmdName === "start" && cmdArgs[i]!.startsWith("/")))
    ) {
      const f = cmdArgs[i]!;
      i++;
      if ((f === "-u" || f === "-g" || f === "-n") && i < cmdArgs.length) i++;
    }
    return cmdArgs.slice(i);
  }
  while (i < cmdArgs.length && cmdArgs[i]!.startsWith("-")) i++;
  return cmdArgs.slice(i);
}

function evaluateGitCommand(
  cmdArgs: string[],
  currentCwd: string,
  workspaceRoot: string,
  mode: PermissionMode
): CommandSafetyVerdict {
  if (mode === "full") return { action: "allow" };

  let subcommand: string | null = null;
  let subIdx = -1;
  for (let i = 0; i < cmdArgs.length; i++) {
    const arg = cmdArgs[i]!;
    if (arg === "-C" && cmdArgs[i + 1]) {
      const target = path.resolve(currentCwd, cmdArgs[i + 1]!);
      if (!isInsideRoot(target, workspaceRoot)) {
        return { action: "block", reason: `git -C target "${cmdArgs[i + 1]}" escapes workspace root.` };
      }
      i++;
      continue;
    }
    if (arg.startsWith("-C") && arg.length > 2) {
      const target = path.resolve(currentCwd, arg.slice(2));
      if (!isInsideRoot(target, workspaceRoot)) {
        return { action: "block", reason: `git ${arg} escapes workspace root.` };
      }
      continue;
    }
    if (arg === "--git-dir" || arg === "--work-tree") {
      if (cmdArgs[i + 1]) {
        const target = path.resolve(currentCwd, cmdArgs[i + 1]!);
        if (!isInsideRoot(target, workspaceRoot)) {
          return { action: "block", reason: `git ${arg} target escapes workspace root.` };
        }
        i++;
      }
      continue;
    }
    if (arg.startsWith("--git-dir=") || arg.startsWith("--work-tree=")) {
      const target = path.resolve(currentCwd, arg.slice(arg.indexOf("=") + 1));
      if (!isInsideRoot(target, workspaceRoot)) {
        return { action: "block", reason: `git ${arg} escapes workspace root.` };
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

  if (!subcommand) return { action: "allow" };
  const subArgs = cmdArgs.slice(subIdx + 1);

  if (subcommand === "clean") {
    const isDryRun = subArgs.some((a) => a === "-n" || a === "--dry-run");
    const hasForce = subArgs.some(
      (a) => a === "-f" || a === "--force" || (/^-[a-zA-Z]+$/.test(a) && a.includes("f"))
    );
    if (hasForce && !isDryRun) {
      return {
        action: "confirm",
        category: "git-clean",
        reason: "git clean with force permanently deletes untracked files",
      };
    }
  }

  if (subcommand === "reset" && subArgs.includes("--hard")) {
    return {
      action: "confirm",
      category: "git-reset-hard",
      reason: "git reset --hard discards uncommitted changes",
    };
  }

  if (subcommand === "push" && subArgs.some((a) => a === "-f" || a === "--force")) {
    return {
      action: "confirm",
      category: "git-push-force",
      reason: "git push --force can overwrite remote history",
    };
  }

  return { action: "allow" };
}

function mergeVerdicts(a: CommandSafetyVerdict, b: CommandSafetyVerdict): CommandSafetyVerdict {
  if (a.action === "block") return a;
  if (b.action === "block") return b;
  if (a.action === "confirm") return a;
  return b;
}

function evaluateCmdNode(
  tokens: string[],
  redirects: string[],
  currentCwd: string,
  workspaceRoot: string,
  mode: PermissionMode,
  depth: number,
  allowSystemCommands: boolean
): { verdict: CommandSafetyVerdict; nextCwd: string } {
  if (depth > 4) {
    return {
      verdict: { action: "block", reason: "excessive shell nesting is not allowed." },
      nextCwd: currentCwd,
    };
  }

  let verdict: CommandSafetyVerdict = { action: "allow" };

  for (const redir of redirects) {
    const err = checkTargetPath(redir, currentCwd, workspaceRoot, mode, "redirect to");
    if (err) return { verdict: { action: "block", reason: err }, nextCwd: currentCwd };
  }

  const stripped = stripLeadingEnvAssignments(tokens);
  if (stripped.length === 0) return { verdict, nextCwd: currentCwd };

  const cmdName = normalizeCmdName(stripped[0]!);
  const cmdArgs = stripped.slice(1);

  if (CD_CMDS.has(cmdName)) {
    const dirArg = cmdArgs.find((a) => !a.startsWith("-") && !/^\/[a-zA-Z]$/.test(a));
    if (!dirArg || CRITICAL_ENV_PREFIX_RE.test(dirArg)) {
      return { verdict, nextCwd: path.resolve(workspaceRoot, "..", "__OUTSIDE_WORKSPACE__") };
    }
    return { verdict, nextCwd: path.resolve(currentCwd, dirArg) };
  }

  if (PREFIX_WRAPPERS.has(cmdName)) {
    const inner = unwrapPrefixWrapper(cmdName, cmdArgs);
    if (inner.length > 0) {
      return evaluateCmdNode(inner, [], currentCwd, workspaceRoot, mode, depth + 1, allowSystemCommands);
    }
    return { verdict, nextCwd: currentCwd };
  }

  if (SHELL_WRAPPERS.has(cmdName)) {
    if (
      (cmdName === "powershell" || cmdName === "pwsh") &&
      mode !== "full" &&
      cmdArgs.some((a) => /^-(?:e|ec|enc|encodedcommand)$/i.test(a))
    ) {
      return {
        verdict: { action: "block", reason: "encoded PowerShell commands are not allowed." },
        nextCwd: currentCwd,
      };
    }

    for (let i = 0; i < cmdArgs.length; i++) {
      const arg = cmdArgs[i]!;
      const lower = arg.toLowerCase();
      const gluedCmd = lower.match(/^\/[ck](.+)$/);
      if (cmdName === "cmd" && gluedCmd?.[1]) {
        const payload = [arg.slice(2), ...cmdArgs.slice(i + 1)].join(" ");
        const nestedVerdict = evaluateNodes(
          parseShellNodes(payload),
          currentCwd,
          workspaceRoot,
          mode,
          depth + 1,
          allowSystemCommands
        );
        return { verdict: mergeVerdicts(verdict, nestedVerdict), nextCwd: currentCwd };
      }
      if (["/c", "/k", "-c", "-command", "-cmd"].includes(lower) || /^-[a-z]*c[a-z]*$/i.test(arg)) {
        const payload = cmdArgs.slice(i + 1).join(" ");
        const nestedVerdict = evaluateNodes(
          parseShellNodes(payload),
          currentCwd,
          workspaceRoot,
          mode,
          depth + 1,
          allowSystemCommands
        );
        return { verdict: mergeVerdicts(verdict, nestedVerdict), nextCwd: currentCwd };
      }
    }
    return { verdict, nextCwd: currentCwd };
  }

  const systemDiskReason =
    DISK_DESTRUCTIVE_CMDS.has(cmdName) || cmdName.startsWith("mkfs")
      ? `"${stripped[0]}" is not allowed.`
      : cmdName === "format" && cmdArgs.some((a) => /^[a-zA-Z]:$/.test(a) || /^\/fs:/i.test(a))
        ? "formatting drives is not allowed."
        : cmdName === "dd" && cmdArgs.some((a) => /^of=(\/dev\/|\\\\\.\\)/i.test(a))
          ? "raw device writes with dd are not allowed."
          : cmdName === "cipher" && cmdArgs.some((a) => /^\/w/i.test(a))
            ? "disk wiping with cipher /w is not allowed."
            : null;

  if (systemDiskReason) {
    if (!allowSystemCommands) {
      return { verdict: { action: "block", reason: systemDiskReason }, nextCwd: currentCwd };
    }
    if (mode !== "full") {
      verdict = mergeVerdicts(verdict, {
        action: "confirm",
        category: "system-disk",
        reason: `system/disk command "${stripped[0]}" requires approval`,
      });
    }
  }

  if (cmdName === "robocopy") {
    for (const arg of cmdArgs) {
      if (!arg.startsWith("/") && !arg.startsWith("-") && isCatastrophicPath(arg)) {
        return { verdict: { action: "block", reason: `refusing to robocopy critical path "${arg}".` }, nextCwd: currentCwd };
      }
    }
    if (mode !== "full" && cmdArgs.some((a) => /^\/(?:mir|purge)$/i.test(a))) {
      verdict = mergeVerdicts(verdict, {
        action: "confirm",
        category: "robocopy-mirror",
        reason: "robocopy /MIR or /PURGE can wipe destination files",
      });
    }
  }

  if (
    cmdName === "rsync" &&
    mode !== "full" &&
    cmdArgs.some((a) => a === "--delete" || a.startsWith("--delete-") || a === "--remove-source-files")
  ) {
    verdict = mergeVerdicts(verdict, {
      action: "confirm",
      category: "rsync-delete",
      reason: "rsync --delete can wipe destination files",
    });
  }

  if (["chmod", "chown", "icacls", "takeown"].includes(cmdName)) {
    for (const arg of cmdArgs) {
      if (!arg.startsWith("-") && isCatastrophicPath(arg)) {
        return { verdict: { action: "block", reason: `refusing to modify permissions on "${arg}".` }, nextCwd: currentCwd };
      }
    }
  }

  if (cmdName === "find") {
    const roots: string[] = [];
    for (const a of cmdArgs) {
      if (a.startsWith("-") || a === "!" || a === "(" || a === ")") break;
      roots.push(a);
    }
    const effectiveRoots = roots.length > 0 ? roots : ["."];
    const hasFilter = cmdArgs.some((a) => FIND_FILTER_FLAGS.has(a));

    if (cmdArgs.includes("-delete")) {
      for (const r of effectiveRoots) {
        const err = checkTargetPath(r, currentCwd, workspaceRoot, mode, "delete", {
          allowWorkspaceRoot: hasFilter,
        });
        if (err) return { verdict: { action: "block", reason: err }, nextCwd: currentCwd };
      }
    }

    for (let i = 0; i < cmdArgs.length; i++) {
      if (cmdArgs[i] === "-exec" || cmdArgs[i] === "-execdir") {
        const end = cmdArgs.findIndex((a, idx) => idx > i && (a === ";" || a === "\\;" || a === "+"));
        const innerTokens = cmdArgs.slice(i + 1, end === -1 ? undefined : end);
        if (innerTokens.length > 0) {
          const innerCmd = normalizeCmdName(innerTokens[0]!);
          if (DELETE_CMDS.has(innerCmd)) {
            for (const r of effectiveRoots) {
              const err = checkTargetPath(r, currentCwd, workspaceRoot, mode, "delete", {
                allowWorkspaceRoot: true,
              });
              if (err) return { verdict: { action: "block", reason: err }, nextCwd: currentCwd };
            }
            if (mode !== "full") {
              verdict = mergeVerdicts(verdict, {
                action: "confirm",
                category: "find-exec-delete",
                reason: `find ${cmdArgs[i]} ${innerTokens[0]} deletes matched paths`,
              });
            }
          }
          const innerRes = evaluateCmdNode(
            innerTokens,
            [],
            currentCwd,
            workspaceRoot,
            mode,
            depth + 1,
            allowSystemCommands
          );
          verdict = mergeVerdicts(verdict, innerRes.verdict);
          if (verdict.action === "block") return { verdict, nextCwd: currentCwd };
        }
      }
    }
  }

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
        verdict = mergeVerdicts(verdict, {
          action: "confirm",
          category: "xargs-delete",
          reason: `xargs ${innerTokens[0]} deletes piped paths`,
        });
      }
      const innerRes = evaluateCmdNode(
        innerTokens,
        [],
        currentCwd,
        workspaceRoot,
        mode,
        depth + 1,
        allowSystemCommands
      );
      verdict = mergeVerdicts(verdict, innerRes.verdict);
      if (verdict.action === "block") return { verdict, nextCwd: currentCwd };
    }
  }

  if (cmdName === "git") {
    verdict = mergeVerdicts(verdict, evaluateGitCommand(cmdArgs, currentCwd, workspaceRoot, mode));
    if (verdict.action === "block") return { verdict, nextCwd: currentCwd };
  }

  if (DELETE_CMDS.has(cmdName)) {
    const pathArgs = extractPathArgs(cmdArgs, cmdName);
    for (const rawArg of pathArgs) {
      const err = checkTargetPath(rawArg, currentCwd, workspaceRoot, mode, "delete");
      if (err) return { verdict: { action: "block", reason: err }, nextCwd: currentCwd };
    }
  }

  if (MOVE_CMDS.has(cmdName)) {
    const pathArgs = extractPathArgs(cmdArgs, cmdName);
    for (let i = 0; i < pathArgs.length; i++) {
      const isDestination = pathArgs.length >= 2 && i === pathArgs.length - 1;
      const err = checkTargetPath(pathArgs[i]!, currentCwd, workspaceRoot, mode, "modify", {
        allowWorkspaceRoot: isDestination,
      });
      if (err) return { verdict: { action: "block", reason: err }, nextCwd: currentCwd };
    }
  }

  return { verdict, nextCwd: currentCwd };
}

function evaluateNodes(
  nodes: ParsedNode[],
  initialCwd: string,
  workspaceRoot: string,
  mode: PermissionMode,
  depth: number,
  allowSystemCommands: boolean
): CommandSafetyVerdict {
  let verdict: CommandSafetyVerdict = { action: "allow" };
  let currentCwd = initialCwd;

  for (const node of nodes) {
    if (node.kind === "subshell") {
      // Subshell directory changes are scoped and do not leak to sibling commands
      const subVerdict = evaluateNodes(
        node.children,
        currentCwd,
        workspaceRoot,
        mode,
        depth + 1,
        allowSystemCommands
      );
      verdict = mergeVerdicts(verdict, subVerdict);
      if (verdict.action === "block") return verdict;
    } else {
      const res = evaluateCmdNode(
        node.tokens,
        node.redirects,
        currentCwd,
        workspaceRoot,
        mode,
        depth,
        allowSystemCommands
      );
      verdict = mergeVerdicts(verdict, res.verdict);
      if (verdict.action === "block") return verdict;
      currentCwd = res.nextCwd;
    }
  }
  return verdict;
}

export function evaluateCommandSafety(
  command: string,
  args: string[],
  safeCwd: string,
  workspaceRoot: string,
  mode: PermissionMode,
  opts?: CommandSafetyOptions
): CommandSafetyVerdict {
  const nodes: ParsedNode[] =
    args.length > 0 ? [{ kind: "cmd", tokens: [command, ...args], redirects: [] }] : parseShellNodes(command);
  return evaluateNodes(nodes, safeCwd, workspaceRoot, mode, 0, Boolean(opts?.allowSystemCommands));
}
