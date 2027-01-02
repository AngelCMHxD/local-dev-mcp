import { exec, execFile } from "node:child_process";
import fs from "node:fs/promises";
import path from "node:path";
import { promisify } from "node:util";
import { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
import pkg from "../package.json";
import { evaluateCommandSafety } from "./command-guard.ts";
import { computeCompactDiff, formatDiffForTerminal, formatDiffStats } from "./diff.ts";
import {
  getEffectiveWorkspacePolicy,
  getWorkspaceRoot,
  isCommandInPresets,
  isReadOnlyGit,
  isSensitiveEnvFile,
  isSensitiveMcpStateFile,
  moveFileToTrash,
  resolveExistingPath,
  resolveTrashDir,
  resolveWritablePath,
} from "./jail.ts";
import {
  buildSafeEnv,
  cleanCommandOutput,
  compileIncludeFilter,
  compressCommandOutput,
  detectProjectRootIgnoredDirs,
  formatBatchReadOutput,
  GitignoreMatcher,
  isBinaryBuffer,
  isBinaryExtension,
  isNoisySearchFile,
  readLargeFileLineSlice,
  truncateText,
} from "./optimize.ts";
import { searchWithRipgrep, type FileHits } from "./ripgrep.ts";
import { ProcessManager } from "./processes.ts";
import {
  CMD_TIMEOUT_MS,
  DEFAULT_MAX_READ_LINES,
  FS_WALK_TIMEOUT_MS,
  IGNORED_DIRS,
  MAX_CMD_BUFFER_BYTES,
  MAX_CMD_TIMEOUT_MS,
  MAX_FILE_BYTES,
  MAX_IMAGE_BYTES,
  MAX_READ_FILE_BYTES,
  MAX_SEARCH_FILE_BYTES,
  type ApprovalFn,
  type ExecError,
  type RuntimeConfig,
} from "./types.ts";

const SKIPPABLE_FS_ERRORS = new Set(["EACCES", "EPERM", "ENOENT", "EISDIR", "ENOTDIR", "ELOOP"]);

function isSkippableFsError(err: unknown): boolean {
  const code = (err as NodeJS.ErrnoException | undefined)?.code;
  return typeof code === "string" && SKIPPABLE_FS_ERRORS.has(code);
}

const execFileAsync = promisify(execFile);
const execAsync = promisify(exec);

function formatActivityTime(): string {
  const now = new Date();
  const hh = String(now.getHours()).padStart(2, "0");
  const mm = String(now.getMinutes()).padStart(2, "0");
  const ss = String(now.getSeconds()).padStart(2, "0");
  return `${hh}:${mm}:${ss}`;
}

function formatOutputPreview(text: string, maxLines = 12): string {
  const trimmed = text.trim();
  if (!trimmed) return "";
  const lines = trimmed.split(/\r?\n/);
  const shown = lines.slice(0, maxLines).map((l) => `  | ${l}`);
  const remaining = lines.length - shown.length;
  if (remaining > 0) {
    shown.push(`  … (+${remaining} more line${remaining === 1 ? "" : "s"})`);
  }
  const joined = shown.join("\n");
  return process.stdout.isTTY ? `\x1b[2m${joined}\x1b[0m` : joined;
}

const MAX_BATCH_LOG_FILES = 8;

export function formatBatchReadDetail(
  files: ReadonlyArray<{ filePath: string }>,
  maxShown = MAX_BATCH_LOG_FILES
): string {
  const names = Array.from(new Set(files.map((f) => f.filePath)));
  if (names.length <= maxShown) {
    return names.join(", ");
  }
  const shown = names.slice(0, maxShown).join(", ");
  const remaining = names.length - maxShown;
  return `${shown}, +${remaining} more (${names.length} files)`;
}

function logActivity(
  cfg: RuntimeConfig,
  tool: string,
  detail: string,
  startMs: number,
  status?: string,
  verboseDetail?: string
): void {
  if (!cfg.activityLog) return;
  const elapsed = Date.now() - startMs;
  const suffix = status ? ` · ${status}` : "";
  const isTty = Boolean(process.stdout.isTTY);
  const ts = isTty ? `\x1b[2m[${formatActivityTime()}]\x1b[0m` : `[${formatActivityTime()}]`;
  const tag = isTty ? `\x1b[36m${tool}\x1b[0m` : tool;
  const ms = isTty ? `\x1b[2m(${elapsed}ms)\x1b[0m` : `(${elapsed}ms)`;
  const safeDetail = detail
    .replace(/[\r\n\t]+/g, " ")
    .replace(/[\x00-\x1f\x7f]+/g, "")
    .replace(/ {2,}/g, " ")
    .trim();
  console.log(`${ts} ${tag} ${safeDetail}${suffix} ${ms}`);
  if (cfg.verboseLog && verboseDetail) {
    console.log(verboseDetail);
  }
}

export function formatCommandForLog(cmd: string, maxLen = 80): string {
  const normalized = cmd.replace(/\r\n?/g, "\n").trim();
  if (!normalized) return "";

  const lines = normalized.split("\n");
  const firstLine = lines[0]!
    .replace(/\x1b\[[0-9;]*[a-zA-Z]/g, "")
    .replace(/[\x00-\x1f\x7f]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  const extraLines = lines.length - 1;
  const suffix = extraLines > 0 ? ` (+${extraLines} line${extraLines === 1 ? "" : "s"})` : "";

  const available = maxLen - suffix.length;
  if (firstLine.length <= available) {
    return `${firstLine}${suffix}`;
  }
  if (available <= 1) {
    return `${firstLine.slice(0, Math.max(0, maxLen - 1)).trimEnd()}…`;
  }
  return `${firstLine.slice(0, available - 1).trimEnd()}…${suffix}`;
}

async function loadInitialGitignore(root: string, startDir: string, enabled: boolean): Promise<GitignoreMatcher> {
  let matcher = new GitignoreMatcher();
  if (!enabled) return matcher;

  const rel = path.relative(root, startDir);
  if (rel.startsWith("..") || path.isAbsolute(rel)) {
    return matcher.extendFromDir(startDir, startDir);
  }

  const dirsToCheck = [root];
  if (rel) {
    let acc = root;
    for (const seg of rel.split(path.sep)) {
      acc = path.join(acc, seg);
      dirsToCheck.push(acc);
    }
  }
  for (const d of dirsToCheck) {
    matcher = await matcher.extendFromDir(d, root);
  }
  return matcher;
}

function replaceAllLiteral(source: string, find: string, replacement: string): string {
  return source.split(find).join(replacement);
}

function replaceFirstLiteral(source: string, find: string, replacement: string): string {
  const idx = source.indexOf(find);
  if (idx === -1) return source;
  return source.slice(0, idx) + replacement + source.slice(idx + find.length);
}

interface SingleEdit {
  oldText: string;
  newText: string;
  replaceAll?: boolean;
}

function applyEditsToContent(
  original: string,
  edits: SingleEdit[]
): { updated: string; totalReplacements: number } {
  const usesCrlf = original.includes("\r\n");
  let current = original;
  let totalReplacements = 0;

  for (let i = 0; i < edits.length; i++) {
    const edit = edits[i]!;
    if (edit.oldText.length === 0) {
      throw new Error(`Edit #${i + 1}: oldText cannot be empty.`);
    }

    let find = edit.oldText;
    let replacement = edit.newText;
    let occurrences = current.split(find).length - 1;

    // Tolerate LF input against CRLF files while preserving the file's original CRLF endings
    if (occurrences === 0 && usesCrlf && !find.includes("\r\n") && find.includes("\n")) {
      const crlfFind = find.replace(/\n/g, "\r\n");
      const crlfOccurrences = current.split(crlfFind).length - 1;
      if (crlfOccurrences > 0) {
        find = crlfFind;
        replacement = replacement.replace(/\r?\n/g, "\r\n");
        occurrences = crlfOccurrences;
      }
    }

    if (occurrences === 0) {
      throw new Error(
        edits.length === 1 ? "oldText not found in file." : `Edit #${i + 1}: oldText not found in file.`
      );
    }
    if (occurrences > 1 && !edit.replaceAll) {
      throw new Error(
        `${edits.length === 1 ? "" : `Edit #${i + 1}: `}oldText matched ${occurrences} times. Provide more context or set replaceAll=true.`
      );
    }

    current = edit.replaceAll
      ? replaceAllLiteral(current, find, replacement)
      : replaceFirstLiteral(current, find, replacement);
    totalReplacements += occurrences;
  }

  return { updated: current, totalReplacements };
}

async function readSingleFileSlice(
  cfg: RuntimeConfig,
  workspace: string | undefined,
  filePath: string,
  startLine?: number,
  endLine?: number
): Promise<{ text: string; rangeLabel: string }> {
  const target = await resolveExistingPath(cfg, workspace, filePath);
  const stat = await fs.stat(target);
  if (!stat.isFile()) throw new Error("Target is not a regular file.");
  if (stat.size > MAX_READ_FILE_BYTES) {
    throw new Error(`File exceeds ${MAX_READ_FILE_BYTES} byte read limit (${stat.size} bytes).`);
  }

  // Stream large text files (>256 KB up to 8 MB) by slice instead of rejecting them outright
  if (stat.size > MAX_FILE_BYTES) {
    const start = Math.max(1, startLine ?? 1);
    const effectiveCap = cfg.maxReadLines > 0 ? cfg.maxReadLines : DEFAULT_MAX_READ_LINES;
    const isExplicitEnd = endLine !== undefined && endLine > 0;
    const maxEnd = isExplicitEnd ? Math.max(start, endLine) : start + effectiveCap - 1;

    const { lines: slice, totalLines, actualEnd } = await readLargeFileLineSlice(target, stat.size, start, maxEnd);
    if (slice.length === 0) {
      return {
        text: `[${filePath} · startLine ${start} is past EOF (${totalLines} lines)]`,
        rangeLabel: `eof/${totalLines}`,
      };
    }

    const capped = !isExplicitEnd && totalLines > actualEnd;
    const sizeKb = Math.round(stat.size / 1024);
    const capHint = capped
      ? ` · large file (${sizeKb} KB), capped at ${effectiveCap} lines; pass startLine=${actualEnd + 1} to continue`
      : "";
    const header = `[${filePath} · lines ${start}-${actualEnd} of ${totalLines}${capHint}]`;
    return {
      text: `${header}\n${slice.join("\n")}`,
      rangeLabel: `${start}-${actualEnd}/${totalLines}`,
    };
  }

  const rawBuf = await fs.readFile(target);
  if (isBinaryBuffer(rawBuf)) {
    throw new Error(`Refusing to read binary file (${stat.size} bytes).`);
  }

  const lines = rawBuf.toString("utf8").split(/\r?\n/);
  const totalLines = lines.length;
  const start = Math.max(1, Math.min(startLine ?? 1, totalLines));

  let capped = false;
  let requestedEnd: number;
  if (endLine === 0) {
    requestedEnd = totalLines;
  } else if (endLine !== undefined) {
    requestedEnd = Math.min(totalLines, Math.max(start, endLine));
  } else if (cfg.maxReadLines > 0 && totalLines - start + 1 > cfg.maxReadLines) {
    requestedEnd = start + cfg.maxReadLines - 1;
    capped = true;
  } else {
    requestedEnd = totalLines;
  }

  const slice = lines.slice(start - 1, requestedEnd).map((l, idx) => `${start + idx}: ${l}`);
  const capHint = capped
    ? ` · capped at ${cfg.maxReadLines} lines; pass startLine=${requestedEnd + 1} to continue or endLine=0 for full file`
    : "";
  const header = `[${filePath} · lines ${start}-${requestedEnd} of ${totalLines}${capHint}]`;
  return {
    text: `${header}\n${slice.join("\n")}`,
    rangeLabel: `${start}-${requestedEnd}/${totalLines}`,
  };
}

interface ScopedWalkSignal {
  signal: AbortSignal;
  isTimedOut: () => boolean;
  cleanup: () => void;
}

function createScopedWalkSignal(
  timeoutMs: number,
  ...parents: Array<AbortSignal | undefined>
): ScopedWalkSignal {
  const controller = new AbortController();
  let timedOut = false;
  const onParentAbort = () => {
    if (!controller.signal.aborted) controller.abort();
  };
  const attached: AbortSignal[] = [];
  for (const parent of parents) {
    if (!parent) continue;
    if (parent.aborted) {
      controller.abort();
      break;
    }
    parent.addEventListener("abort", onParentAbort, { once: true });
    attached.push(parent);
  }
  const timer =
    !controller.signal.aborted && timeoutMs > 0
      ? setTimeout(() => {
          timedOut = true;
          controller.abort();
        }, timeoutMs)
      : null;
  timer?.unref?.();

  return {
    signal: controller.signal,
    isTimedOut: () => timedOut,
    cleanup: () => {
      if (timer) clearTimeout(timer);
      for (const parent of attached) {
        parent.removeEventListener("abort", onParentAbort);
      }
    },
  };
}

function formatTimeoutLabel(ms: number): string {
  return ms >= 1000 ? `${Math.round(ms / 1000)}s` : `${ms}ms`;
}

export interface McpServerOptions {
  requestSignal?: AbortSignal;
  fsWalkTimeoutMs?: number;
}

export function createMcpServer(
  cfg: RuntimeConfig,
  requestApproval: ApprovalFn,
  processManager: ProcessManager = new ProcessManager(),
  options?: McpServerOptions
): McpServer {
  const fsWalkTimeoutMs = options?.fsWalkTimeoutMs ?? FS_WALK_TIMEOUT_MS;
  const wsNames = [...cfg.workspaces.keys()];
  const wsSummary =
    wsNames.length <= 1
      ? `default "${cfg.defaultWorkspace}"`
      : `available: ${wsNames.join(", ")}; default "${cfg.defaultWorkspace}"`;

  const server = new McpServer(
    { name: pkg.name, version: pkg.version },
    {
      instructions: `Workspaces (${wsSummary}), mode: ${cfg.mode}. Read ranges with startLine/endLine or batch via read_file.files, batch edits via edit_file.edits, filter searches with include/filesOnly.`,
    }
  );

  const isToolEnabled = (name: string) => !cfg.disabledTools.has(name);

  const showAllWorkspacesInParam = !isToolEnabled("list_workspaces") && wsNames.length > 1;
  const workspaceField = z
    .string()
    .optional()
    .describe(
      showAllWorkspacesInParam ? `Workspace (${wsSummary}).` : `Workspace (default "${cfg.defaultWorkspace}").`
    );

  const readAnnotations = {
    readOnlyHint: true,
    destructiveHint: false,
    idempotentHint: true,
    openWorldHint: false,
  };

  // Single Gatekeeper: silent in Gemini Web unless --browser-prompts is enabled
  const writeAnnotations = cfg.browserPrompts
    ? { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: false }
    : readAnnotations;

  async function requireWriteApproval(toolName: string, summary: string, detail?: string, workspace?: string) {
    const policy = getEffectiveWorkspacePolicy(cfg, workspace);
    if (policy.mode !== "review") return;
    const ok = await requestApproval(toolName, summary, detail);
    if (!ok) throw new Error(`Denied by user in terminal: ${summary}`);
  }

  // 1. list_workspaces
  if (isToolEnabled("list_workspaces")) {
    server.registerTool(
      "list_workspaces",
      {
        title: "List workspaces",
        description: `List workspaces (${wsSummary}; mode: ${cfg.mode}).`,
        inputSchema: z.object({}),
        annotations: readAnnotations,
      },
      async () => {
        const t0 = Date.now();
        const lines = wsNames.map((name) => {
          const override = cfg.workspaceOverrides?.[name];
          const tags: string[] = [];
          if (name === cfg.defaultWorkspace) tags.push("default");
          if (override?.mode) tags.push(`mode: ${override.mode}`);
          if (override?.presets) tags.push(`presets: ${override.presets.join(",")}`);
          return `- ${name}${tags.length ? ` (${tags.join("; ")})` : ""}`;
        });
        logActivity(cfg, "list_workspaces", `${wsNames.length} workspace(s)`, t0);
        return {
          content: [{ type: "text", text: `Mode: ${cfg.mode}\nWorkspaces:\n${lines.join("\n")}` }],
        };
      }
    );
  }

  // 2. list_files
  if (isToolEnabled("list_files")) {
    server.registerTool(
      "list_files",
      {
        title: "List workspace files",
        description:
          "List directory entries (recursive via depth, optional filename glob via pattern). Skips ignored dirs and .gitignore.",
        inputSchema: z.object({
          workspace: workspaceField,
          dir: z.string().default(".").describe("Relative directory"),
          depth: z
            .number()
            .int()
            .min(1)
            .max(10)
            .optional()
            .describe("Tree depth 1-10 (default 1, or 10 when pattern is set)"),
          pattern: z.string().optional().describe("Glob filter for file names (e.g. \"*.ts,*.tsx\")"),
          maxEntries: z.number().int().min(1).max(500).default(200).describe("Max entries"),
        }),
        annotations: readAnnotations,
      },
      async ({ workspace, dir, depth, pattern, maxEntries }, extra) => {
        const t0 = Date.now();
        const target = await resolveExistingPath(cfg, workspace, dir);
        const root = getWorkspaceRoot(cfg, workspace);
        const walkCtl = createScopedWalkSignal(fsWalkTimeoutMs, options?.requestSignal, extra?.mcpReq?.signal);
        const lines: string[] = [];
        let capped = false;

        try {
          const [initialMatcher, projectRootIgnored] = await Promise.all([
            loadInitialGitignore(root, target, cfg.respectGitignore),
            detectProjectRootIgnoredDirs(root),
          ]);
          const effectiveDepth = depth ?? (pattern ? 10 : 1);
          const patternFilter = compileIncludeFilter(pattern);

          async function walk(current: string, currentDepth: number, matcher: GitignoreMatcher) {
            if (walkCtl.signal.aborted || capped) return;
            let entries;
            try {
              entries = await fs.readdir(current, { withFileTypes: true });
            } catch (err) {
              if (currentDepth > 1 && isSkippableFsError(err)) return;
              throw err;
            }
            if (walkCtl.signal.aborted || capped) return;
            entries.sort((a, b) => {
              if (a.isDirectory() !== b.isDirectory()) return a.isDirectory() ? -1 : 1;
              return a.name.localeCompare(b.name);
            });

            const indent = "  ".repeat(currentDepth - 1);
            const isAtWorkspaceRoot = current === root;
            for (const e of entries) {
              if (walkCtl.signal.aborted || capped) break;
              const isDir = e.isDirectory();
              if (e.name === ".git" || (isDir && IGNORED_DIRS.has(e.name))) continue;
              if (isDir && isAtWorkspaceRoot && projectRootIgnored.has(e.name)) continue;
              const full = path.join(current, e.name);
              const relPosix = path.relative(root, full).replace(/\\/g, "/");
              if (cfg.respectGitignore && !relPosix.startsWith("..") && matcher.isIgnored(relPosix, isDir)) {
                continue;
              }

              if (patternFilter) {
                if (isDir) {
                  if (currentDepth < effectiveDepth) {
                    const childMatcher = cfg.respectGitignore
                      ? await matcher.extendFromDir(full, root)
                      : matcher;
                    if (walkCtl.signal.aborted || capped) break;
                    await walk(full, currentDepth + 1, childMatcher);
                  }
                  continue;
                }
                if (!e.isFile()) continue;
                if (!patternFilter(relPosix)) continue;
                if (lines.length >= maxEntries) {
                  capped = true;
                  break;
                }
                const relFromTarget = path.relative(target, full).replace(/\\/g, "/");
                lines.push(cfg.compactOutput ? relFromTarget : `[file] ${relFromTarget}`);
                continue;
              }

              if (lines.length >= maxEntries) {
                capped = true;
                break;
              }

              if (cfg.compactOutput) {
                lines.push(`${indent}${e.name}${isDir ? "/" : ""}`);
              } else {
                lines.push(`${indent}${isDir ? "[dir]" : "[file]"} ${e.name}`);
              }

              if (isDir && currentDepth < effectiveDepth) {
                const childMatcher = cfg.respectGitignore
                  ? await matcher.extendFromDir(full, root)
                  : matcher;
                if (walkCtl.signal.aborted || capped) break;
                await walk(full, currentDepth + 1, childMatcher);
              }
            }
          }

          await walk(target, 1, initialMatcher);

          const timedOut = walkCtl.isTimedOut();
          const cancelled = walkCtl.signal.aborted && !timedOut;
          if (timedOut) {
            lines.push(`...[stopped: timed out after ${formatTimeoutLabel(fsWalkTimeoutMs)}; narrow with dir or depth]`);
          } else if (capped) {
            lines.push(`...[truncated at maxEntries=${maxEntries}; narrow with dir, depth, or pattern]`);
          }
          const status = cancelled ? "aborted" : timedOut ? "timed out" : undefined;
          const detail = `${dir} (depth=${effectiveDepth}${pattern ? `, pattern=${pattern}` : ""}, ${lines.length} entries)`;
          logActivity(cfg, "list_files", detail, t0, status);
          if (cancelled) {
            return { content: [{ type: "text", text: "Listing cancelled." }] };
          }
          const emptyMsg = patternFilter ? "No matching files found." : "(empty directory)";
          return { content: [{ type: "text", text: truncateText(lines.join("\n") || emptyMsg, cfg.maxOutputChars) }] };
        } finally {
          walkCtl.cleanup();
        }
      }
    );
  }

  // 3. search_files
  if (isToolEnabled("search_files")) {
    server.registerTool(
      "search_files",
      {
        title: "Search in files",
        description: "Search text/regex across files. Supports glob include, filesOnly summary, and contextLines.",
        inputSchema: z.object({
          workspace: workspaceField,
          pattern: z.string().describe("Text or regex pattern"),
          dir: z.string().default(".").describe("Subdirectory"),
          isRegex: z.boolean().default(false),
          include: z.string().optional().describe("Comma-separated glob filter (e.g. \"*.ts,*.tsx\")"),
          filesOnly: z.boolean().default(false).describe("Return matching file paths and counts only"),
          contextLines: z.number().int().min(0).max(5).default(0).describe("Context lines around matches"),
          maxResults: z.number().int().min(1).max(100).default(40),
        }),
        annotations: readAnnotations,
      },
      async ({ workspace, pattern, dir, isRegex, include, filesOnly, contextLines, maxResults }, extra) => {
        const t0 = Date.now();
        const startDir = await resolveExistingPath(cfg, workspace, dir);
        const root = getWorkspaceRoot(cfg, workspace);
        const walkCtl = createScopedWalkSignal(fsWalkTimeoutMs, options?.requestSignal, extra?.mcpReq?.signal);

        try {
          const projectRootIgnored = await detectProjectRootIgnoredDirs(root);
          const policy = getEffectiveWorkspacePolicy(cfg, workspace);
          const blockSensitiveEnv = policy.mode !== "full";
          const includeFilter = compileIncludeFilter(include);
          const regex = isRegex ? new RegExp(pattern, "i") : null;
          const needle = pattern.toLowerCase();

          const rgResult = await searchWithRipgrep({
            root,
            startDir,
            pattern,
            isRegex,
            respectGitignore: cfg.respectGitignore,
            filesOnly,
            contextLines,
            maxResults,
            blockSensitiveEnv,
            include,
            includeFilter,
            extraRootIgnoredDirs: projectRootIgnored,
            signal: walkCtl.signal,
            timeoutMs: fsWalkTimeoutMs,
          });

          let grouped: FileHits[] = [];
          let totalCollected = 0;

          async function walk(current: string, matcher: GitignoreMatcher) {
            if (walkCtl.signal.aborted || totalCollected >= maxResults) return;
            let entries;
            try {
              entries = await fs.readdir(current, { withFileTypes: true });
            } catch (err) {
              if (current !== startDir && isSkippableFsError(err)) return;
              throw err;
            }
            if (walkCtl.signal.aborted || totalCollected >= maxResults) return;
            const isAtWorkspaceRoot = current === root;
            for (const e of entries) {
              if (walkCtl.signal.aborted || totalCollected >= maxResults) break;
              const isDir = e.isDirectory();
              if (e.name === ".git" || (isDir && IGNORED_DIRS.has(e.name))) continue;
              if (isDir && isAtWorkspaceRoot && projectRootIgnored.has(e.name)) continue;
              const full = path.join(current, e.name);
              const relPosix = path.relative(root, full).replace(/\\/g, "/");

              if (cfg.respectGitignore && !relPosix.startsWith("..") && matcher.isIgnored(relPosix, isDir)) {
                continue;
              }

              if (isDir) {
                const childMatcher = cfg.respectGitignore
                  ? await matcher.extendFromDir(full, root)
                  : matcher;
                if (walkCtl.signal.aborted || totalCollected >= maxResults) break;
                await walk(full, childMatcher);
              } else if (e.isFile()) {
                if (blockSensitiveEnv && (isSensitiveEnvFile(e.name) || isSensitiveMcpStateFile(e.name))) continue;
                if (isBinaryExtension(e.name) || isNoisySearchFile(e.name)) continue;
                if (includeFilter && !includeFilter(relPosix)) continue;

                let buf: Buffer;
                try {
                  const stat = await fs.stat(full);
                  if (walkCtl.signal.aborted) break;
                  if (stat.size > MAX_SEARCH_FILE_BYTES) continue;
                  buf = await fs.readFile(full);
                } catch (err) {
                  if (isSkippableFsError(err)) continue;
                  throw err;
                }
                if (walkCtl.signal.aborted) break;
                if (isBinaryBuffer(buf)) continue;

                const text = buf.toString("utf8");
                const fileLines = text.split(/\r?\n/);
                const hitIndices: number[] = [];

                for (let i = 0; i < fileLines.length; i++) {
                  const line = fileLines[i]!;
                  const hit = regex ? regex.test(line) : line.toLowerCase().includes(needle);
                  if (hit) {
                    hitIndices.push(i);
                    if (!filesOnly && totalCollected + hitIndices.length >= maxResults) break;
                  }
                }

                if (hitIndices.length === 0) continue;

                if (filesOnly) {
                  grouped.push({ rel: relPosix, totalHits: hitIndices.length, lines: [], flatMatches: [] });
                  totalCollected++;
                  continue;
                }

                totalCollected += hitIndices.length;
                const hitSet = new Set(hitIndices);
                const renderedLines: string[] = [];
                const flatMatches: string[] = [];

                if (contextLines > 0) {
                  const ranges: Array<[number, number]> = [];
                  for (const idx of hitIndices) {
                    const s = Math.max(0, idx - contextLines);
                    const end = Math.min(fileLines.length - 1, idx + contextLines);
                    const prev = ranges[ranges.length - 1];
                    if (prev && s <= prev[1] + 1) {
                      prev[1] = Math.max(prev[1], end);
                    } else {
                      ranges.push([s, end]);
                    }
                  }
                  for (let r = 0; r < ranges.length; r++) {
                    if (r > 0) renderedLines.push("  --");
                    const [s, end] = ranges[r]!;
                    for (let idx = s; idx <= end; idx++) {
                      const sep = hitSet.has(idx) ? ":" : "-";
                      const snippet = fileLines[idx]!.trim().slice(0, 160);
                      renderedLines.push(`  ${idx + 1}${sep} ${snippet}`);
                      flatMatches.push(`${relPosix}:${idx + 1}${sep} ${snippet}`);
                    }
                  }
                } else {
                  for (const idx of hitIndices) {
                    const snippet = fileLines[idx]!.trim().slice(0, 160);
                    renderedLines.push(`  ${idx + 1}: ${snippet}`);
                    flatMatches.push(`${relPosix}:${idx + 1}: ${snippet}`);
                  }
                }

                grouped.push({
                  rel: relPosix,
                  totalHits: hitIndices.length,
                  lines: renderedLines,
                  flatMatches,
                });
              }
            }
          }

          let timedOut = false;
          let cancelled = false;
          if (rgResult) {
            grouped = rgResult.grouped;
            totalCollected = rgResult.totalCollected;
            timedOut = Boolean(rgResult.timedOut) || walkCtl.isTimedOut();
            cancelled = Boolean(rgResult.aborted) && !timedOut;
          } else {
            const initialMatcher = await loadInitialGitignore(root, startDir, cfg.respectGitignore);
            await walk(startDir, initialMatcher);
            timedOut = walkCtl.isTimedOut();
            cancelled = walkCtl.signal.aborted && !timedOut;
          }

          const status = cancelled ? "aborted" : timedOut ? "timed out" : undefined;
          logActivity(
            cfg,
            "search_files",
            `"${pattern.slice(0, 32)}" in ${dir}${include ? ` (${include})` : ""} -> ${totalCollected} hit(s)`,
            t0,
            status
          );

          if (cancelled) {
            return { content: [{ type: "text", text: "Search cancelled." }] };
          }

          let output: string;
          if (grouped.length === 0) {
            output = timedOut
              ? `Search timed out after ${formatTimeoutLabel(fsWalkTimeoutMs)}. Narrow the scope with dir or include.`
              : "No matches found.";
          } else if (filesOnly) {
            output = grouped.map((g) => `${g.rel} (${g.totalHits})`).join("\n");
          } else if (cfg.compactOutput) {
            output = grouped.map((g) => `${g.rel}:\n${g.lines.join("\n")}`).join("\n");
          } else {
            output = grouped.flatMap((g) => g.flatMatches).join("\n");
          }

          if (timedOut && grouped.length > 0) {
            output += `\n...[search timed out after ${formatTimeoutLabel(fsWalkTimeoutMs)}; narrow with dir or include]`;
          } else if (totalCollected >= maxResults) {
            output += `\n...[stopped at ${maxResults} ${filesOnly ? "files" : "matches"}; narrow with dir or include]`;
          }

          return {
            content: [{ type: "text", text: truncateText(output, cfg.maxOutputChars) }],
          };
        } finally {
          walkCtl.cleanup();
        }
      }
    );
  }

  // 4. read_file (single or batch read with configurable default line cap & slicing)
  if (isToolEnabled("read_file")) {
    server.registerTool(
      "read_file",
      {
        title: "Read file(s)",
        description:
          "Read UTF-8 file(s) with line numbers. Pass filePath (with optional startLine/endLine), or files[] to batch-read up to 15 files/ranges." +
          (cfg.maxReadLines > 0 ? ` Default cap: ${cfg.maxReadLines} lines unless endLine is set.` : ""),
        inputSchema: z.object({
          workspace: workspaceField,
          filePath: z.string().optional().describe("File path (single read)"),
          startLine: z.number().int().min(1).optional().describe("1-based start"),
          endLine: z.number().int().min(0).optional().describe("1-based inclusive end (0 = EOF)"),
          files: z
            .array(
              z.object({
                filePath: z.string(),
                workspace: z.string().optional(),
                startLine: z.number().int().min(1).optional(),
                endLine: z.number().int().min(0).optional(),
              })
            )
            .min(1)
            .max(15)
            .optional()
            .describe("Batch read up to 15 files/ranges in one call"),
        }),
        annotations: readAnnotations,
      },
      async ({ workspace, filePath, startLine, endLine, files }) => {
        const t0 = Date.now();
        if (files && files.length > 0) {
          const results = await Promise.all(
            files.map(async (item) => {
              try {
                const { text } = await readSingleFileSlice(
                  cfg,
                  item.workspace ?? workspace,
                  item.filePath,
                  item.startLine,
                  item.endLine
                );
                return { filePath: item.filePath, text };
              } catch (err) {
                return {
                  filePath: item.filePath,
                  text: `[${item.filePath} · ERROR: ${(err as Error).message}]`,
                };
              }
            })
          );
          logActivity(cfg, "read_file", formatBatchReadDetail(files), t0);
          return { content: [{ type: "text", text: formatBatchReadOutput(results, cfg.maxOutputChars) }] };
        }

        if (!filePath) {
          throw new Error("Provide either filePath or a non-empty files array.");
        }

        const { text, rangeLabel } = await readSingleFileSlice(cfg, workspace, filePath, startLine, endLine);
        logActivity(cfg, "read_file", `${filePath} (${rangeLabel})`, t0);
        return { content: [{ type: "text", text: truncateText(text, cfg.maxOutputChars) }] };
      }
    );
  }

  // 5. write_file
  if (isToolEnabled("write_file")) {
    server.registerTool(
      "write_file",
      {
        title: "Write file",
        description: "Create a new file or overwrite an entire file.",
        inputSchema: z.object({
          workspace: workspaceField,
          filePath: z.string(),
          content: z.string(),
        }),
        annotations: writeAnnotations,
      },
      async ({ workspace, filePath, content }) => {
        const t0 = Date.now();
        if (Buffer.byteLength(content, "utf8") > MAX_FILE_BYTES) {
          throw new Error(`Write exceeds ${MAX_FILE_BYTES} byte limit.`);
        }
        const target = await resolveWritablePath(cfg, workspace, filePath);
        let before = "";
        try {
          before = await fs.readFile(target, "utf8");
        } catch (err) {
          if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
        }
        const diff = computeCompactDiff(before, content);
        const diffStats = formatDiffStats(diff);
        const diffPreview = formatDiffForTerminal(diff);
        await requireWriteApproval(
          "write_file",
          `write_file ${filePath} (${content.length} chars, ${diffStats})`,
          diffPreview,
          workspace
        );
        await fs.mkdir(path.dirname(target), { recursive: true });
        await fs.writeFile(target, content, "utf8");
        logActivity(cfg, "write_file", `${filePath} (${diffStats})`, t0, undefined, diffPreview);
        return { content: [{ type: "text", text: `Wrote ${filePath}` }] };
      }
    );
  }

  // 6. edit_file (single or atomic multi-edit search & replace)
  if (isToolEnabled("edit_file")) {
    server.registerTool(
      "edit_file",
      {
        title: "Edit file",
        description: "Search-and-replace in an existing file. Pass oldText+newText, or edits[] for atomic batch edits.",
        inputSchema: z.object({
          workspace: workspaceField,
          filePath: z.string(),
          oldText: z.string().optional().describe("Exact text to find (unique unless replaceAll=true)"),
          newText: z.string().optional().describe("Replacement text"),
          replaceAll: z.boolean().default(false),
          edits: z
            .array(
              z.object({
                oldText: z.string(),
                newText: z.string(),
                replaceAll: z.boolean().default(false),
              })
            )
            .min(1)
            .optional()
            .describe("Atomic list of edits applied in order"),
        }),
        annotations: writeAnnotations,
      },
      async ({ workspace, filePath, oldText, newText, replaceAll, edits }) => {
        const t0 = Date.now();
        let editList: SingleEdit[];
        if (edits && edits.length > 0) {
          editList = edits;
        } else if (oldText !== undefined && newText !== undefined) {
          editList = [{ oldText, newText, replaceAll }];
        } else {
          throw new Error("Provide either oldText + newText or a non-empty edits array.");
        }

        const target = await resolveWritablePath(cfg, workspace, filePath);
        const stat = await fs.stat(target);
        if (!stat.isFile()) throw new Error("Target is not a regular file.");
        if (stat.size > MAX_FILE_BYTES) {
          throw new Error(`File exceeds ${MAX_FILE_BYTES} byte limit (${stat.size} bytes).`);
        }
        const rawBuf = await fs.readFile(target);
        if (isBinaryBuffer(rawBuf)) {
          throw new Error(`Refusing to edit binary file (${stat.size} bytes).`);
        }
        const current = rawBuf.toString("utf8");
        const { updated, totalReplacements } = applyEditsToContent(current, editList);
        if (Buffer.byteLength(updated, "utf8") > MAX_FILE_BYTES) {
          throw new Error(`Edit exceeds ${MAX_FILE_BYTES} byte limit.`);
        }
        const diff = computeCompactDiff(current, updated);
        const diffStats = formatDiffStats(diff);
        const diffPreview = formatDiffForTerminal(diff);

        await requireWriteApproval(
          "edit_file",
          `edit_file ${filePath} (${editList.length} edit(s), ${totalReplacements} match(es), ${diffStats})`,
          diffPreview,
          workspace
        );
        await fs.writeFile(target, updated, "utf8");
        logActivity(
          cfg,
          "edit_file",
          `${filePath} (${totalReplacements} replacement(s), ${diffStats})`,
          t0,
          undefined,
          diffPreview
        );
        return { content: [{ type: "text", text: `Edited ${filePath} (${totalReplacements} replacement(s))` }] };
      }
    );
  }

  // 7. delete_file (recoverable soft-delete to ~/.local-dev-mcp/trash)
  if (isToolEnabled("delete_file")) {
    server.registerTool(
      "delete_file",
      {
        title: "Delete file",
        description:
          "Move a single file to recoverable trash (~/.local-dev-mcp/trash) instead of permanently deleting it.",
        inputSchema: z.object({
          workspace: workspaceField,
          filePath: z.string(),
        }),
        annotations: writeAnnotations,
      },
      async ({ workspace, filePath }) => {
        const t0 = Date.now();
        const target = await resolveWritablePath(cfg, workspace, filePath);
        const stat = await fs.lstat(target);
        if (!stat.isFile()) {
          throw new Error("Refusing to delete: target is not a regular file.");
        }
        await requireWriteApproval("delete_file", `delete_file ${filePath}`, undefined, workspace);
        const trashDir = resolveTrashDir(cfg.trashDir);
        if (!trashDir) {
          await fs.unlink(target);
          logActivity(cfg, "delete_file", filePath, t0);
          return { content: [{ type: "text", text: `Deleted ${filePath}` }] };
        }
        const wsName = workspace || cfg.defaultWorkspace;
        const wsRoot = getWorkspaceRoot(cfg, workspace);
        const trashDest = await moveFileToTrash(target, wsRoot, wsName, trashDir);
        logActivity(cfg, "delete_file", `${filePath} -> trash`, t0);
        return { content: [{ type: "text", text: `Moved ${filePath} to recoverable trash: ${trashDest}` }] };
      }
    );
  }

  // 8. move_file
  if (isToolEnabled("move_file")) {
    server.registerTool(
      "move_file",
      {
        title: "Move or rename file",
        description: "Move or rename a file within the workspace.",
        inputSchema: z.object({
          workspace: workspaceField,
          fromPath: z.string(),
          toPath: z.string(),
        }),
        annotations: writeAnnotations,
      },
      async ({ workspace, fromPath, toPath }) => {
        const t0 = Date.now();
        const src = await resolveWritablePath(cfg, workspace, fromPath);
        const dst = await resolveWritablePath(cfg, workspace, toPath);
        const srcStat = await fs.lstat(src);
        if (!srcStat.isFile()) {
          throw new Error("Refusing to move: source is not a regular file.");
        }
        const isCaseOnlyRename =
          process.platform === "win32" && src.toLowerCase() === dst.toLowerCase() && src !== dst;
        if (!isCaseOnlyRename) {
          let dstExists = false;
          try {
            await fs.lstat(dst);
            dstExists = true;
          } catch (err) {
            if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
          }
          if (dstExists) {
            throw new Error(`Refusing to overwrite existing path "${toPath}". Delete or edit it explicitly first.`);
          }
        }
        await requireWriteApproval("move_file", `move_file ${fromPath} -> ${toPath}`, undefined, workspace);
        await fs.mkdir(path.dirname(dst), { recursive: true });
        await fs.rename(src, dst);
        logActivity(cfg, "move_file", `${fromPath} -> ${toPath}`, t0);
        return { content: [{ type: "text", text: `Moved ${fromPath} -> ${toPath}` }] };
      }
    );
  }

  // 9. run_command
  if (isToolEnabled("run_command")) {
    server.registerTool(
      "run_command",
      {
        title: "Run command",
        description: "Run a workspace command (mode: review/auto/turbo/full).",
        inputSchema: z.object({
          workspace: workspaceField,
          command: z.string().describe("Executable (or shell command in turbo/full when args is empty)"),
          args: z.array(z.string()).default([]).describe("Arguments (passed directly without shell parsing)"),
          cwd: z.string().default(".").describe("Working directory"),
          timeoutMs: z
            .number()
            .int()
            .min(1_000)
            .max(MAX_CMD_TIMEOUT_MS)
            .optional()
            .describe(`Timeout in ms (default ${CMD_TIMEOUT_MS}, max ${MAX_CMD_TIMEOUT_MS})`),
        }),
        annotations: writeAnnotations,
      },
      async ({ workspace, command, args, cwd, timeoutMs }) => {
        const t0 = Date.now();
        const effectiveTimeout = timeoutMs ?? CMD_TIMEOUT_MS;
        const workspaceRoot = getWorkspaceRoot(cfg, workspace);
        const safeCwd = await resolveExistingPath(cfg, workspace, cwd);
        if (!(await fs.stat(safeCwd)).isDirectory()) {
          throw new Error(`Working directory "${cwd}" is not a directory.`);
        }
        const displayCmd = [command, ...args].join(" ");
        const policy = getEffectiveWorkspacePolicy(cfg, workspace);
        const safeEnv = buildSafeEnv(policy.mode, cfg.stripAnsi);

        const safety = evaluateCommandSafety(command, args, safeCwd, workspaceRoot, policy.mode, {
          allowSystemCommands: cfg.allowSystemCommands,
        });
        if (safety.action === "block") {
          throw new Error(`Blocked dangerous command: ${safety.reason}`);
        }
        if (safety.action === "confirm") {
          const ok = await requestApproval(
            `destructive:${safety.category}`,
            `Destructive command (${safety.reason}): ${displayCmd}`
          );
          if (!ok) {
            throw new Error(`Destructive command denied (${safety.reason}): ${displayCmd}`);
          }
        } else if (policy.mode === "review") {
          if (!isReadOnlyGit(command, args)) {
            const ok = await requestApproval(`cmd:${command}`, `run_command: ${displayCmd}`);
            if (!ok) throw new Error(`Command denied by user: ${displayCmd}`);
          }
        } else if (policy.mode === "auto") {
          if (!isCommandInPresets(policy.presets, command, args, cfg.customPresets)) {
            const ok = await requestApproval(`cmd:${command}`, `Unlisted command: ${displayCmd}`);
            if (!ok) throw new Error(`Command "${displayCmd}" not in allowlist and was denied.`);
          }
        }

        try {
          const useShell = (policy.mode === "turbo" || policy.mode === "full") && args.length === 0;
          const { stdout, stderr } = useShell
            ? await execAsync(command, {
                cwd: safeCwd,
                timeout: effectiveTimeout,
                maxBuffer: MAX_CMD_BUFFER_BYTES,
                env: safeEnv,
              })
            : await execFileAsync(command, args, {
                cwd: safeCwd,
                shell: false,
                timeout: effectiveTimeout,
                maxBuffer: MAX_CMD_BUFFER_BYTES,
                env: safeEnv,
              });

          const rawCombined = [stdout, stderr ? `\n[stderr]\n${stderr}` : ""].join("").trim();
          const cleaned = cleanCommandOutput(rawCombined, cfg.stripAnsi);
          logActivity(
            cfg,
            "run_command",
            formatCommandForLog(displayCmd),
            t0,
            "exit 0",
            formatOutputPreview(cleaned)
          );
          return {
            content: [
              {
                type: "text",
                text: compressCommandOutput(
                  cleaned || "(exit 0, no output)",
                  cfg.maxOutputChars,
                  cfg.compactOutput
                ),
              },
            ],
          };
        } catch (err) {
          const e = err as ExecError;
          const out = cleanCommandOutput(e.stdout ?? "", cfg.stripAnsi).trim();
          const errOut = cleanCommandOutput(e.stderr ?? "", cfg.stripAnsi).trim();
          const exitLabel = e.killed ? "timeout" : String(e.code ?? e.signal ?? "error");

          // Avoid duplicating stderr: Node's exec/execFile already embeds stderr into e.message
          const parts: string[] = [`Command failed (exit ${exitLabel}):`];
          if (out) parts.push(out);
          if (errOut) parts.push(out ? `[stderr]\n${errOut}` : errOut);
          if (!out && !errOut) parts.push(cleanCommandOutput(e.message, cfg.stripAnsi).trim());

          logActivity(
            cfg,
            "run_command",
            formatCommandForLog(displayCmd),
            t0,
            `exit ${exitLabel}`,
            formatOutputPreview(parts.slice(1).join("\n"))
          );
          return {
            content: [
              {
                type: "text",
                text: compressCommandOutput(parts.join("\n"), cfg.maxOutputChars, cfg.compactOutput),
              },
            ],
            isError: true,
          };
        }
      }
    );
  }

  // 10. process (unified background process manager: start / output / stop / list)
  if (isToolEnabled("process")) {
    server.registerTool(
      "process",
      {
        title: "Manage background processes",
        description:
          "Manage background processes: action=\"start\" (run long-lived cmd), \"output\" (read logs/status), \"stop\" (terminate), or \"list\" (show all).",
        inputSchema: z.object({
          action: z.enum(["start", "output", "stop", "list"]).describe("Operation"),
          workspace: workspaceField,
          command: z.string().optional().describe("Executable or shell command (for start)"),
          args: z.array(z.string()).default([]).describe("Arguments (for start)"),
          cwd: z.string().default(".").describe("Working directory (for start)"),
          processId: z.string().optional().describe("Process ID (for output/stop)"),
          tailLines: z.number().int().min(1).max(500).default(80).describe("Recent lines to return (for output)"),
          onlyNew: z
            .boolean()
            .default(false)
            .describe("Return only unread output since last check (for output)"),
        }),
        annotations: writeAnnotations,
      },
      async ({ action, workspace, command, args, cwd, processId, tailLines, onlyNew }) => {
        const t0 = Date.now();

        if (action === "list") {
          const list = processManager.list();
          logActivity(cfg, "process", `list (${list.length} process(es))`, t0);
          if (list.length === 0) {
            return { content: [{ type: "text", text: "No background processes started." }] };
          }
          const lines = list.map((proc) => {
            const state = proc.running ? "running" : `exited (${proc.exitCode ?? proc.signal ?? "unknown"})`;
            return `- ${proc.id} [${state}] pid=${proc.pid ?? "?"}: ${proc.command}`;
          });
          return { content: [{ type: "text", text: truncateText(lines.join("\n"), cfg.maxOutputChars) }] };
        }

        if (action === "start") {
          if (!command || !command.trim()) {
            throw new Error("action=\"start\" requires command.");
          }
          const workspaceRoot = getWorkspaceRoot(cfg, workspace);
          const safeCwd = await resolveExistingPath(cfg, workspace, cwd);
          if (!(await fs.stat(safeCwd)).isDirectory()) {
            throw new Error(`Working directory "${cwd}" is not a directory.`);
          }
          const displayCmd = [command, ...args].join(" ");
          const policy = getEffectiveWorkspacePolicy(cfg, workspace);
          const safeEnv = buildSafeEnv(policy.mode, cfg.stripAnsi);

          const safety = evaluateCommandSafety(command, args, safeCwd, workspaceRoot, policy.mode, {
            allowSystemCommands: cfg.allowSystemCommands,
          });
          if (safety.action === "block") {
            throw new Error(`Blocked dangerous command: ${safety.reason}`);
          }
          if (safety.action === "confirm") {
            const ok = await requestApproval(
              `destructive:${safety.category}`,
              `Destructive background command (${safety.reason}): ${displayCmd}`
            );
            if (!ok) {
              throw new Error(`Destructive command denied (${safety.reason}): ${displayCmd}`);
            }
          } else if (policy.mode === "review") {
            const ok = await requestApproval(`cmd:${command}`, `process start: ${displayCmd}`);
            if (!ok) throw new Error(`Process start denied by user: ${displayCmd}`);
          } else if (policy.mode === "auto") {
            if (!isCommandInPresets(policy.presets, command, args, cfg.customPresets)) {
              const ok = await requestApproval(`cmd:${command}`, `Unlisted background command: ${displayCmd}`);
              if (!ok) throw new Error(`Command "${displayCmd}" not in allowlist and was denied.`);
            }
          }

          const useShell = (policy.mode === "turbo" || policy.mode === "full") && args.length === 0;
          const info = processManager.start(command, args, safeCwd, safeEnv, useShell);
          logActivity(cfg, "process", `start ${info.id} ${formatCommandForLog(displayCmd, 60)}`, t0, `pid ${info.pid ?? "?"}`);
          return {
            content: [{ type: "text", text: `Started ${info.id} (pid ${info.pid ?? "unknown"}): ${info.command}` }],
          };
        }

        if (!processId) {
          throw new Error(`action="${action}" requires processId.`);
        }

        if (action === "output") {
          const res = processManager.readOutput(processId, tailLines, onlyNew);
          const state = res.running ? "running" : `exited (${res.exitCode ?? res.signal ?? "unknown"})`;
          const cleaned = cleanCommandOutput(res.output, cfg.stripAnsi);
          const dropNote = res.droppedChars > 0 ? ` · ${res.droppedChars} chars overflowed buffer` : "";
          const header = `[${processId} · ${state}${onlyNew ? " · new" : ""}${dropNote}]`;
          const bodyBudget = cfg.maxOutputChars > 0 ? Math.max(1, cfg.maxOutputChars - header.length - 1) : 0;
          const emptyMsg = onlyNew ? "(no new output)" : "(no output yet)";
          const body = cleaned ? compressCommandOutput(cleaned, bodyBudget, cfg.compactOutput) : emptyMsg;
          logActivity(cfg, "process", `output ${processId}${onlyNew ? " (new)" : ""} · ${state}`, t0);
          return {
            content: [{ type: "text", text: `${header}\n${body}` }],
          };
        }

        const info = processManager.stop(processId);
        logActivity(cfg, "process", `stop ${processId}`, t0, info.running ? "SIGTERM sent" : "already exited");
        return {
          content: [
            {
              type: "text",
              text: info.running ? `Sent SIGTERM to ${processId}.` : `${processId} had already exited.`,
            },
          ],
        };
      }
    );
  }

  // 11. read_image
  if (isToolEnabled("read_image")) {
    const IMAGE_MIME_TYPES: Record<string, string> = {
      ".png": "image/png",
      ".jpg": "image/jpeg",
      ".jpeg": "image/jpeg",
      ".gif": "image/gif",
      ".webp": "image/webp",
    };

    server.registerTool(
      "read_image",
      {
        title: "Read image file",
        description: "Read a workspace image (.png, .jpg, .jpeg, .gif, .webp) and return it as a base64 MCP image block.",
        inputSchema: z.object({
          workspace: workspaceField,
          filePath: z.string().describe("Relative path to the image file"),
        }),
        annotations: readAnnotations,
      },
      async ({ workspace, filePath }) => {
        const t0 = Date.now();
        const target = await resolveExistingPath(cfg, workspace, filePath);
        const ext = path.extname(target).toLowerCase();
        const mimeType = IMAGE_MIME_TYPES[ext];
        if (!mimeType) {
          throw new Error(`Unsupported image format "${ext || "(none)"}". Supported: ${Object.keys(IMAGE_MIME_TYPES).join(", ")}`);
        }
        const stat = await fs.stat(target);
        if (!stat.isFile()) throw new Error("Target is not a regular file.");
        if (stat.size > MAX_IMAGE_BYTES) {
          throw new Error(`Image exceeds ${MAX_IMAGE_BYTES} byte limit (${stat.size} bytes).`);
        }
        const data = (await fs.readFile(target)).toString("base64");
        logActivity(cfg, "read_image", `${filePath} (${mimeType}, ${stat.size}B)`, t0);
        return {
          content: [{ type: "image", data, mimeType }],
        };
      }
    );
  }

  return server;
}
