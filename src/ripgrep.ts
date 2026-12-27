import { execFile } from "node:child_process";
import path from "node:path";
import { promisify } from "node:util";
import { isSensitiveEnvFile, isSensitiveMcpStateFile } from "./jail.ts";
import { expandIncludePatterns, isBinaryExtension, isNoisySearchFile } from "./optimize.ts";
import { IGNORED_DIRS, IGNORED_SEARCH_FILES, MAX_FILE_BYTES, type ExecError } from "./types.ts";

const execFileAsync = promisify(execFile);

export interface FileHits {
  rel: string;
  totalHits: number;
  lines: string[];
  flatMatches: string[];
}

export interface RipgrepSearchOptions {
  root: string;
  startDir: string;
  pattern: string;
  isRegex: boolean;
  respectGitignore: boolean;
  filesOnly: boolean;
  contextLines: number;
  maxResults: number;
  blockSensitiveEnv: boolean;
  include?: string;
  includeFilter: ((relPosix: string) => boolean) | null;
}

export interface RipgrepSearchResult {
  grouped: FileHits[];
  totalCollected: number;
}

let rgAvailableCache: boolean | null = null;

export async function isRipgrepAvailable(): Promise<boolean> {
  if (rgAvailableCache !== null) return rgAvailableCache;
  try {
    await execFileAsync("rg", ["--version"], { timeout: 3_000 });
    rgAvailableCache = true;
  } catch {
    rgAvailableCache = false;
  }
  return rgAvailableCache;
}

export function buildRipgrepIncludeGlobs(
  include: string | undefined,
  root: string,
  startDir: string
): string[] {
  const expanded = expandIncludePatterns(include);
  if (expanded.length === 0) return [];

  const relStart = path.relative(root, startDir).replace(/\\/g, "/");
  if (relStart.startsWith("..") || path.isAbsolute(relStart)) return [];

  const globs: string[] = [];
  for (const pat of expanded) {
    if (!pat.includes("/")) {
      globs.push(pat);
    } else if (relStart === "" || pat.startsWith("**/")) {
      globs.push(pat);
    } else if (pat.startsWith(`${relStart}/`)) {
      const stripped = pat.slice(relStart.length + 1);
      if (stripped) globs.push(stripped);
    } else {
      // Cannot safely express all path-based include globs relative to startDir;
      // fall back to JS post-filtering so we never produce false negatives.
      return [];
    }
  }
  return globs;
}

export function buildRgArgs(opts: RipgrepSearchOptions): string[] {
  const args: string[] = [
    "--ignore-case",
    "--color=never",
    "--no-messages",
    `--max-filesize=${MAX_FILE_BYTES}`,
  ];

  if (!opts.isRegex) args.push("--fixed-strings");
  if (!opts.respectGitignore) {
    args.push("--no-ignore");
  } else {
    args.push("--no-require-git");
  }

  // Positive include globs MUST come before negative exclusions using the same flag (--iglob),
  // because ripgrep applies --iglob flags after --glob flags regardless of CLI order.
  for (const glob of buildRipgrepIncludeGlobs(opts.include, opts.root, opts.startDir)) {
    args.push(`--iglob=${glob}`);
  }

  for (const dir of IGNORED_DIRS) {
    args.push(`--iglob=!${dir}/**`);
  }
  for (const file of IGNORED_SEARCH_FILES) {
    args.push(`--iglob=!${file}`);
  }
  args.push("--iglob=!*.min.js", "--iglob=!*.min.css", "--iglob=!*.js.map", "--iglob=!*.css.map");
  if (opts.blockSensitiveEnv) {
    args.push("--iglob=!.env", "--iglob=!.env.*", "--iglob=!.mcp-tokens.json", "--iglob=!.mcp-config.json");
  }

  if (opts.filesOnly) {
    args.push("--count-matches", "--with-filename", "--no-heading");
  } else {
    args.push("--json");
    if (opts.contextLines > 0) {
      args.push("-C", String(opts.contextLines));
    }
  }

  args.push("--", opts.pattern, ".");
  return args;
}

/**
 * Run ripgrep and format results identically to the JS walker.
 * Returns null if rg is unavailable or errors out so callers can fall back cleanly.
 */
export async function searchWithRipgrep(opts: RipgrepSearchOptions): Promise<RipgrepSearchResult | null> {
  if (!(await isRipgrepAvailable())) return null;

  const args = buildRgArgs(opts);
  let stdout = "";
  try {
    const res = await execFileAsync("rg", args, {
      cwd: opts.startDir,
      timeout: 15_000,
      maxBuffer: 2 * 1024 * 1024,
    });
    stdout = res.stdout;
  } catch (err) {
    const e = err as ExecError;
    // Exit code 1 means "no matches found" in ripgrep
    if (e.code === 1) {
      return { grouped: [], totalCollected: 0 };
    }
    return null;
  }

  if (!stdout.trim()) {
    return { grouped: [], totalCollected: 0 };
  }

  if (opts.filesOnly) {
    const grouped: FileHits[] = [];
    for (const rawLine of stdout.split(/\r?\n/)) {
      if (!rawLine) continue;
      if (grouped.length >= opts.maxResults) break;
      const sepIdx = rawLine.lastIndexOf(":");
      if (sepIdx <= 0) continue;
      const matchedRel = rawLine.slice(0, sepIdx);
      const count = Number(rawLine.slice(sepIdx + 1));
      if (!Number.isFinite(count) || count <= 0) continue;

      const absPath = path.resolve(opts.startDir, matchedRel);
      const base = path.basename(absPath);
      if (opts.blockSensitiveEnv && (isSensitiveEnvFile(base) || isSensitiveMcpStateFile(base))) continue;
      if (isBinaryExtension(base) || isNoisySearchFile(base)) continue;

      const relPosix = path.relative(opts.root, absPath).replace(/\\/g, "/");
      if (opts.includeFilter && !opts.includeFilter(relPosix)) continue;
      grouped.push({ rel: relPosix, totalHits: count, lines: [], flatMatches: [] });
    }
    return { grouped, totalCollected: grouped.length };
  }

  interface PendingEntry {
    lineNum: number;
    sep: ":" | "-";
    snippet: string;
  }
  const byFile = new Map<string, { totalHits: number; entries: PendingEntry[] }>();
  let totalCollected = 0;

  for (const rawLine of stdout.split(/\r?\n/)) {
    if (!rawLine) continue;
    let msg: any;
    try {
      msg = JSON.parse(rawLine);
    } catch {
      continue;
    }
    if (msg.type !== "match" && msg.type !== "context") continue;
    const rawPath: string | undefined = msg.data?.path?.text;
    const lineNum: number | undefined = msg.data?.line_number;
    const lineText: string | undefined = msg.data?.lines?.text;
    if (!rawPath || typeof lineNum !== "number" || typeof lineText !== "string") continue;

    const absPath = path.resolve(opts.startDir, rawPath);
    const base = path.basename(absPath);
    if (opts.blockSensitiveEnv && (isSensitiveEnvFile(base) || isSensitiveMcpStateFile(base))) continue;
    if (isBinaryExtension(base) || isNoisySearchFile(base)) continue;

    const relPosix = path.relative(opts.root, absPath).replace(/\\/g, "/");
    if (opts.includeFilter && !opts.includeFilter(relPosix)) continue;

    const isMatch = msg.type === "match";
    if (isMatch && totalCollected >= opts.maxResults) continue;

    let bucket = byFile.get(relPosix);
    if (!bucket) {
      if (isMatch && totalCollected >= opts.maxResults) continue;
      bucket = { totalHits: 0, entries: [] };
      byFile.set(relPosix, bucket);
    }

    const snippet = lineText.replace(/\r?\n$/, "").trim().slice(0, 160);
    bucket.entries.push({ lineNum, sep: isMatch ? ":" : "-", snippet });
    if (isMatch) {
      bucket.totalHits++;
      totalCollected++;
    }
  }

  const grouped: FileHits[] = [];
  for (const [rel, bucket] of byFile.entries()) {
    if (bucket.totalHits === 0) continue;
    bucket.entries.sort((a, b) => a.lineNum - b.lineNum);
    const renderedLines: string[] = [];
    const flatMatches: string[] = [];
    let prevLine: number | null = null;
    for (const entry of bucket.entries) {
      if (opts.contextLines > 0 && prevLine !== null && entry.lineNum > prevLine + 1) {
        renderedLines.push("  --");
      }
      renderedLines.push(`  ${entry.lineNum}${entry.sep} ${entry.snippet}`);
      flatMatches.push(`${rel}:${entry.lineNum}${entry.sep} ${entry.snippet}`);
      prevLine = entry.lineNum;
    }
    grouped.push({ rel, totalHits: bucket.totalHits, lines: renderedLines, flatMatches });
  }

  return { grouped, totalCollected };
}
