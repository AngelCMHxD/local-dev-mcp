import fs from "node:fs/promises";
import path from "node:path";
import {
  BINARY_EXTENSIONS,
  IGNORED_SEARCH_FILES,
  type PermissionMode,
} from "./types.ts";

// Matches ANSI CSI, OSC, and 2-byte escape sequences
const ANSI_ESCAPE_RE = /\x1b(?:\][^\x07\x1b]*(?:\x07|\x1b\\)|\[[0-9;?]*[ -/]*[@-~]|[@-Z\\-_])/g;

export function cleanCommandOutput(text: string, stripAnsi: boolean): string {
  if (!stripAnsi) return text;
  const cleaned = text.replace(ANSI_ESCAPE_RE, "").replace(/\r\n/g, "\n");
  const lines = cleaned.split("\n").map((line) => {
    if (!line.includes("\r")) return line;
    const segments = line.split("\r");
    for (let i = segments.length - 1; i >= 0; i--) {
      const seg = segments[i]!;
      if (seg.length > 0) return seg;
    }
    return "";
  });
  return lines.join("\n").replace(/\n{3,}/g, "\n\n");
}

export function truncateText(
  text: string,
  maxChars: number,
  mode: "tail" | "middle" = "tail"
): string {
  if (maxChars <= 0 || text.length <= maxChars) return text;

  if (mode === "tail") {
    return `${text.slice(0, maxChars)}\n\n...[truncated ${text.length - maxChars} chars]`;
  }

  const headBudget = Math.max(1, Math.floor(maxChars * 0.25));
  const tailBudget = Math.max(1, maxChars - headBudget);

  let headEnd = headBudget;
  const headSearchFloor = Math.floor(headBudget * 0.7);
  const headNl = text.lastIndexOf("\n", headBudget);
  if (headNl >= headSearchFloor) headEnd = headNl;

  let tailStart = text.length - tailBudget;
  const tailSearchCeil = tailStart + Math.floor(tailBudget * 0.3);
  const tailNl = text.indexOf("\n", tailStart);
  if (tailNl !== -1 && tailNl <= tailSearchCeil) tailStart = tailNl + 1;

  if (headEnd >= tailStart) return text;

  const omitted = text.slice(headEnd, tailStart);
  const omittedLines = omitted.split("\n").length;
  return `${text.slice(0, headEnd)}\n\n...[omitted ${omitted.length} chars (~${omittedLines} lines)]...\n\n${text.slice(tailStart)}`;
}

export function isBinaryExtension(fileName: string): boolean {
  const ext = path.extname(fileName).toLowerCase();
  return ext.length > 0 && BINARY_EXTENSIONS.has(ext);
}

export function isNoisySearchFile(fileName: string): boolean {
  if (IGNORED_SEARCH_FILES.has(fileName)) return true;
  const lower = fileName.toLowerCase();
  return lower.endsWith(".min.js") || lower.endsWith(".min.css") || lower.endsWith(".js.map") || lower.endsWith(".css.map");
}

export function isBinaryBuffer(buf: Buffer): boolean {
  const sampleLen = Math.min(buf.length, 8192);
  for (let i = 0; i < sampleLen; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}

function expandSimpleBraces(pattern: string): string[] {
  const match = /\{([^{}]+)\}/.exec(pattern);
  if (!match) return [pattern];
  const prefix = pattern.slice(0, match.index);
  const suffix = pattern.slice(match.index + match[0].length);
  const parts = match[1]!.split(",");
  const expanded: string[] = [];
  for (const part of parts) {
    for (const sub of expandSimpleBraces(`${prefix}${part}${suffix}`)) {
      expanded.push(sub);
    }
  }
  return expanded;
}

export function globToRegExp(glob: string): RegExp {
  let out = "^";
  let i = 0;
  while (i < glob.length) {
    const ch = glob[i]!;
    if (ch === "*") {
      if (glob[i + 1] === "*") {
        if (glob[i + 2] === "/") {
          out += "(?:.*/)?";
          i += 3;
        } else {
          out += ".*";
          i += 2;
        }
      } else {
        out += "[^/]*";
        i += 1;
      }
    } else if (ch === "?") {
      out += "[^/]";
      i += 1;
    } else if (ch === "[") {
      const close = glob.indexOf("]", i + 1);
      if (close > i + 1) {
        const inner = glob.slice(i + 1, close).replace(/^!/, "^");
        out += `[${inner}]`;
        i = close + 1;
      } else {
        out += "\\[";
        i += 1;
      }
    } else if ("\\^$.|+(){}".includes(ch)) {
      out += `\\${ch}`;
      i += 1;
    } else {
      out += ch;
      i += 1;
    }
  }
  out += "$";
  return new RegExp(out, "i");
}

function splitTopLevelCommas(input: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (ch === "{") depth++;
    else if (ch === "}" && depth > 0) depth--;
    else if (ch === "," && depth === 0) {
      parts.push(input.slice(start, i));
      start = i + 1;
    }
  }
  parts.push(input.slice(start));
  return parts;
}

export function compileIncludeFilter(include?: string): ((relPosixPath: string) => boolean) | null {
  if (!include || !include.trim()) return null;
  const rawTokens = splitTopLevelCommas(include)
    .map((s) => s.trim().replace(/\\/g, "/"))
    .filter(Boolean);
  if (rawTokens.length === 0) return null;

  const matchers: Array<{ hasSlash: boolean; re: RegExp }> = [];
  for (const token of rawTokens) {
    for (const expanded of expandSimpleBraces(token)) {
      const cleaned = expanded.replace(/^\.\//, "").replace(/^\/+/, "");
      matchers.push({
        hasSlash: cleaned.includes("/"),
        re: globToRegExp(cleaned),
      });
    }
  }

  return (relPosixPath: string) => {
    const base = path.posix.basename(relPosixPath);
    return matchers.some((m) => (m.hasSlash ? m.re.test(relPosixPath) : m.re.test(base)));
  };
}

interface GitignoreRule {
  baseDir: string;
  negated: boolean;
  dirOnly: boolean;
  anchored: boolean;
  regex: RegExp;
}

function parseGitignoreLine(rawLine: string, baseDir: string): GitignoreRule | null {
  let line = rawLine.replace(/\r$/, "");
  // Trim unescaped trailing spaces
  line = line.replace(/(?<!\\)\s+$/, "");
  if (!line || line.startsWith("#")) return null;

  let negated = false;
  if (line.startsWith("!")) {
    negated = true;
    line = line.slice(1);
  } else if (line.startsWith("\\#") || line.startsWith("\\!")) {
    line = line.slice(1);
  }
  if (!line) return null;

  let dirOnly = false;
  if (line.endsWith("/")) {
    dirOnly = true;
    line = line.slice(0, -1);
  }
  if (!line) return null;

  const anchored = line.includes("/");
  if (line.startsWith("/")) {
    line = line.slice(1);
  }

  const patternBody = globToRegExp(line).source.slice(1, -1);
  const regex = anchored
    ? new RegExp(`^${patternBody}(?:/.*)?$`)
    : new RegExp(`(?:^|/)${patternBody}(?:/.*)?$`);

  return { baseDir, negated, dirOnly, anchored, regex };
}

export class GitignoreMatcher {
  constructor(private readonly rules: GitignoreRule[] = []) {}

  static fromContent(content: string, baseDir = ""): GitignoreMatcher {
    const rules: GitignoreRule[] = [];
    for (const line of content.split("\n")) {
      const rule = parseGitignoreLine(line, baseDir);
      if (rule) rules.push(rule);
    }
    return new GitignoreMatcher(rules);
  }

  async extendFromDir(absDir: string, rootDir: string): Promise<GitignoreMatcher> {
    const ignoreFile = path.join(absDir, ".gitignore");
    try {
      const content = await fs.readFile(ignoreFile, "utf8");
      const relBase = path.relative(rootDir, absDir).replace(/\\/g, "/");
      const added: GitignoreRule[] = [];
      for (const line of content.split("\n")) {
        const rule = parseGitignoreLine(line, relBase);
        if (rule) added.push(rule);
      }
      if (added.length === 0) return this;
      return new GitignoreMatcher([...this.rules, ...added]);
    } catch {
      return this;
    }
  }

  isIgnored(relPosixPath: string, isDirectory: boolean): boolean {
    let ignored = false;
    for (const rule of this.rules) {
      if (rule.dirOnly && !isDirectory) continue;

      let candidate = relPosixPath;
      if (rule.baseDir) {
        const prefix = `${rule.baseDir}/`;
        if (!relPosixPath.startsWith(prefix)) continue;
        candidate = relPosixPath.slice(prefix.length);
      }

      if (rule.regex.test(candidate)) {
        ignored = !rule.negated;
      }
    }
    return ignored;
  }
}

const COMMON_SAFE_ENV_KEYS = [
  "SSH_AUTH_SOCK",
  "XDG_CONFIG_HOME",
  "XDG_CACHE_HOME",
  "TMPDIR",
  "TEMP",
  "TMP",
  "LANG",
  "LC_ALL",
] as const;

const WINDOWS_SAFE_ENV_KEYS = [
  "USERPROFILE",
  "HOMEDRIVE",
  "HOMEPATH",
  "APPDATA",
  "LOCALAPPDATA",
  "SYSTEMROOT",
  "WINDIR",
  "COMSPEC",
  "PATHEXT",
  "PROGRAMFILES",
  "PROGRAMFILES(X86)",
  "COMMONPROGRAMFILES",
] as const;

export function buildSafeEnv(
  mode: PermissionMode,
  stripAnsi: boolean,
  platform: NodeJS.Platform = process.platform,
  sourceEnv: NodeJS.ProcessEnv = process.env
): NodeJS.ProcessEnv {
  if (mode === "full") return sourceEnv;

  const safe: NodeJS.ProcessEnv = {
    PATH: sourceEnv.PATH,
    HOME: sourceEnv.HOME,
    NODE_ENV: sourceEnv.NODE_ENV ?? "development",
    CI: "true",
    ...(stripAnsi ? { NO_COLOR: "1" } : {}),
  };

  for (const key of COMMON_SAFE_ENV_KEYS) {
    if (sourceEnv[key]) safe[key] = sourceEnv[key];
  }

  if (platform === "win32") {
    for (const key of WINDOWS_SAFE_ENV_KEYS) {
      if (sourceEnv[key]) safe[key] = sourceEnv[key];
    }
  }

  return safe;
}
