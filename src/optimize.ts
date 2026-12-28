import fs from "node:fs/promises";
import path from "node:path";
import { StringDecoder } from "node:string_decoder";
import {
  BINARY_EXTENSIONS,
  IGNORED_SEARCH_FILES,
  UNITY_ROOT_IGNORED_DIRS,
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

const DIAGNOSTIC_LINE_RE =
  /(?:^|[\s:(\[])(?:error|err!|fatal|panic|fail(?:ed)?|exception|traceback|assertionerror|typeerror|referenceerror|syntaxerror|uncaught)\b|\bTS\d{4,5}:|\bE[A-Z]{3,}\b:|^\s*(?:\(fail\)|FAIL\b|✗|×|✖)\s/i;
const ZERO_ERROR_SUMMARY_RE = /\b0\s+(?:errors?|fail(?:ed|ures?)?)\b/i;
const TEMPLATE_WARNING_LINE_RE =
  /^\s*(?:\[(?:warn(?:ing)?|notice|deprecated|hint)\]|(?:npm|yarn|pnpm|bun|pip|cargo|git)\s+warn(?:ing)?\b|(?:[A-Za-z]*Warning|warn(?:ing)?|notice|hint|caution|deprecated)\s*[:\-])/i;
const UPPERCASE_WARN_PREFIX_RE = /^\s*WARN(?:ING)?\s+/;
const PREFIX_BOUNDARY_RE = /[\s'"`(\[{=]/;
const SUFFIX_BOUNDARY_RE = /[\s'"`)\]},;]/;
const QUOTE_CHARS = new Set(["'", '"', "`"]);

export function collapseRepeatedLines(text: string): string {
  if (!text.includes("\n")) return text;
  const lines = text.split("\n");
  const out: string[] = [];

  let i = 0;
  while (i < lines.length) {
    const line = lines[i]!;
    let j = i + 1;
    if (line.trim().length > 0) {
      while (j < lines.length && lines[j] === line) j++;
    }
    const runLen = j - i;
    if (runLen >= 3) {
      const note = `... [repeated ${runLen - 1} more times]`;
      const savedChars = (runLen - 1) * (line.length + 1) - (note.length + 1);
      if (savedChars > 0) {
        out.push(line, note);
        i = j;
        continue;
      }
    }
    for (let k = i; k < j; k++) out.push(lines[k]!);
    i = j;
  }

  return out.join("\n");
}

function isTemplateCollapsibleWarning(line: string): boolean {
  const trimmed = line.trim();
  if (trimmed.length < 28) return false;
  if (DIAGNOSTIC_LINE_RE.test(trimmed) && !ZERO_ERROR_SUMMARY_RE.test(trimmed)) return false;
  return TEMPLATE_WARNING_LINE_RE.test(line) || UPPERCASE_WARN_PREFIX_RE.test(line);
}

function deriveLineTemplate(a: string, b: string): { prefix: string; suffix: string } | null {
  if (a === b) return null;

  const maxPrefix = Math.min(a.length, b.length);
  let p = 0;
  while (p < maxPrefix && a[p] === b[p]) p++;

  // Snap prefix back to a token/delimiter boundary so shared path segments (e.g. "src/")
  // stay inside the variable slot instead of splitting a run across directories.
  let snappedP = p;
  while (snappedP > 0 && !PREFIX_BOUNDARY_RE.test(a[snappedP - 1]!)) {
    snappedP--;
  }
  const prefix = a.slice(0, snappedP);
  if (prefix.length < 10) return null;

  const maxSuffix = Math.min(a.length - snappedP, b.length - snappedP);
  let s = 0;
  while (s < maxSuffix && a[a.length - 1 - s] === b[b.length - 1 - s]) s++;

  // Snap suffix forward to a token/delimiter boundary so shared extensions (e.g. ".ts")
  // stay inside the variable slot.
  let snappedS = s;
  while (snappedS > 0 && !SUFFIX_BOUNDARY_RE.test(a[a.length - snappedS]!)) {
    snappedS--;
  }
  const suffix = snappedS > 0 ? a.slice(a.length - snappedS) : "";

  const fixedLen = prefix.length + suffix.length;
  if (fixedLen < 24) return null;
  if (suffix.length === 0 && prefix.length < 24) return null;

  return { prefix, suffix };
}

function extractTemplateVar(line: string, prefix: string, suffix: string): string | null {
  if (!line.startsWith(prefix)) return null;
  if (suffix.length > 0 && !line.endsWith(suffix)) return null;
  if (line.length <= prefix.length + suffix.length) return null;

  const variable = line.slice(prefix.length, line.length - suffix.length);
  if (!variable || variable.length > 120) return null;
  if (variable.length > prefix.length + suffix.length) return null;

  const whitespaceRuns = variable.match(/\s+/g);
  if (whitespaceRuns && whitespaceRuns.length > 2) return null;
  return variable;
}

/**
 * Conservatively collapses consecutive runs of repetitive warning/notice lines
 * that share a long fixed prefix+suffix template and differ only by a compact
 * token or file path (e.g. Git CRLF warnings or repeated deprecation notices).
 * Never collapses diagnostic/error lines or general stdout data.
 */
export function collapseTemplatedLines(text: string, minRun = 4, maxSamples = 3): string {
  if (!text.includes("\n")) return text;
  const lines = text.split("\n");
  const out: string[] = [];

  let i = 0;
  while (i < lines.length) {
    const first = lines[i]!;
    if (!isTemplateCollapsibleWarning(first)) {
      out.push(first);
      i++;
      continue;
    }

    // Find the first differing eligible line in this consecutive block to derive a template
    let diffIdx = i + 1;
    while (diffIdx < lines.length && lines[diffIdx] === first) {
      diffIdx++;
    }
    const second = diffIdx < lines.length ? lines[diffIdx]! : "";
    const tpl =
      diffIdx < lines.length && isTemplateCollapsibleWarning(second)
        ? deriveLineTemplate(first, second)
        : null;

    if (!tpl) {
      out.push(first);
      i++;
      continue;
    }

    const values: string[] = [];
    let j = i;
    while (j < lines.length) {
      const candidate = lines[j]!;
      if (!isTemplateCollapsibleWarning(candidate)) break;
      const v = extractTemplateVar(candidate, tpl.prefix, tpl.suffix);
      if (v === null) break;
      values.push(v);
      j++;
    }

    const runLen = j - i;
    if (runLen >= minRun) {
      let displayPrefix = tpl.prefix;
      let displaySuffix = tpl.suffix;
      let quote = "";
      if (
        displayPrefix.length > 0 &&
        displaySuffix.length > 0 &&
        QUOTE_CHARS.has(displayPrefix[displayPrefix.length - 1]!) &&
        displaySuffix[0] === displayPrefix[displayPrefix.length - 1]
      ) {
        quote = displayPrefix[displayPrefix.length - 1]!;
        displayPrefix = displayPrefix.slice(0, -1);
        displaySuffix = displaySuffix.slice(1);
      }

      const samples: string[] = [];
      const seen = new Set<string>();
      for (const v of values) {
        if (seen.has(v)) continue;
        seen.add(v);
        samples.push(quote ? `${quote}${v}${quote}` : v);
        if (samples.length >= maxSamples) break;
      }

      const remaining = runLen - samples.length;
      const summary =
        remaining > 0
          ? `[${runLen} items: ${samples.join(", ")}, +${remaining} more]`
          : `[${runLen} items: ${samples.join(", ")}]`;
      const collapsedLine = `${displayPrefix}${summary}${displaySuffix}`;

      let originalChars = runLen - 1; // newline chars between lines
      for (let k = i; k < j; k++) originalChars += lines[k]!.length;

      if (collapsedLine.length < originalChars) {
        out.push(collapsedLine);
        i = j;
        continue;
      }
    }

    out.push(first);
    i++;
  }

  return out.join("\n");
}

function findLineAlignedRange(
  text: string,
  headBudget: number,
  tailBudget: number
): { headEnd: number; tailStart: number } {
  let headEnd = headBudget;
  const headSearchFloor = Math.floor(headBudget * 0.7);
  const headNl = text.lastIndexOf("\n", headBudget);
  if (headNl >= headSearchFloor) headEnd = headNl;

  let tailStart = text.length - tailBudget;
  const tailSearchCeil = tailStart + Math.floor(tailBudget * 0.3);
  const tailNl = text.indexOf("\n", tailStart);
  if (tailNl !== -1 && tailNl <= tailSearchCeil) tailStart = tailNl + 1;

  return { headEnd, tailStart };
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
  const { headEnd, tailStart } = findLineAlignedRange(text, headBudget, tailBudget);
  if (headEnd >= tailStart) return text;

  const omitted = text.slice(headEnd, tailStart);
  const omittedLines = omitted.split("\n").length;
  return `${text.slice(0, headEnd)}\n\n...[omitted ${omitted.length} chars (~${omittedLines} lines)]...\n\n${text.slice(tailStart)}`;
}

export interface BatchReadEntry {
  filePath: string;
  text: string;
}

function rewriteBatchEntryHeader(kept: string, lastLineNum: number): string {
  const firstNl = kept.indexOf("\n");
  if (firstNl === -1) return kept;
  const header = kept.slice(0, firstNl);
  const updated = header.replace(
    /^(\[.+? · lines \d+-)\d+( of \d+)(?: · [^\]]+)?\]$/,
    `$1${lastLineNum}$2]`
  );
  if (updated === header) return kept;
  return updated + kept.slice(firstNl);
}

function truncateBatchEntry(text: string, budget: number): string {
  if (text.length <= budget) return text;
  if (budget <= 0) return "";

  const firstNl = text.indexOf("\n");
  const headerLine = firstNl === -1 ? text : text.slice(0, firstNl);

  // Reserve room for continuation suffix; refine once we know the cut point
  const reserve = 84;
  if (budget <= Math.max(headerLine.length + 12, reserve + 16)) {
    const cut = Math.max(1, budget - 3);
    return `${text.slice(0, cut)}...`;
  }

  let cut = budget - reserve;
  const nl = text.lastIndexOf("\n", cut);
  if (nl >= firstNl && nl >= Math.floor(cut * 0.5)) {
    cut = nl;
  }

  const kept = text.slice(0, cut);
  const omittedChars = text.length - kept.length;
  const lastLineStart = kept.lastIndexOf("\n") + 1;
  const lastLine = kept.slice(lastLineStart);
  const lineMatch = /^(\d+): /.exec(lastLine);
  const lastLineNum = lineMatch ? Number(lineMatch[1]) : null;
  const continueHint = lastLineNum !== null ? `; pass startLine=${lastLineNum + 1} to continue` : "";
  const note = `\n...[batch cap: omitted ${omittedChars} chars${continueHint}]`;
  const renderedKept = lastLineNum !== null ? rewriteBatchEntryHeader(kept, lastLineNum) : kept;

  if (renderedKept.length + note.length <= budget) {
    return `${renderedKept}${note}`;
  }

  const maxKept = Math.max(1, budget - note.length);
  const safeNl = kept.lastIndexOf("\n", maxKept);
  const safeKept = safeNl >= firstNl ? kept.slice(0, safeNl) : kept.slice(0, maxKept);
  const finalOmitted = text.length - safeKept.length;
  const safeLastLine = safeKept.slice(safeKept.lastIndexOf("\n") + 1);
  const safeMatch = /^(\d+): /.exec(safeLastLine);
  const safeLineNum = safeMatch ? Number(safeMatch[1]) : null;
  const safeHint = safeLineNum !== null ? `; pass startLine=${safeLineNum + 1} to continue` : "";
  const renderedSafe = safeLineNum !== null ? rewriteBatchEntryHeader(safeKept, safeLineNum) : safeKept;
  return `${renderedSafe}\n...[batch cap: omitted ${finalOmitted} chars${safeHint}]`;
}

/**
 * Formats batch read_file results with water-filling fair-share budgeting so one large file
 * never starves smaller files later in the batch.
 */
export function formatBatchReadOutput(
  entries: ReadonlyArray<BatchReadEntry>,
  maxChars: number
): string {
  if (entries.length === 0) return "";
  const joined = entries.map((e) => e.text).join("\n\n");
  if (maxChars <= 0 || joined.length <= maxChars) return joined;
  if (entries.length === 1) return truncateText(entries[0]!.text, maxChars);

  const sepChars = (entries.length - 1) * 2;
  const contentBudget = maxChars - sepChars;

  // Extremely tiny cap where per-file headers cannot comfortably fit: fall back with explicit summary
  if (contentBudget < entries.length * 60) {
    const truncatedFiles: string[] = [];
    const omittedFiles: string[] = [];
    let offset = 0;
    for (let i = 0; i < entries.length; i++) {
      const entry = entries[i]!;
      const start = offset + (i === 0 ? 0 : 2);
      const end = start + entry.text.length;
      if (end > maxChars) {
        if (start < maxChars) truncatedFiles.push(entry.filePath);
        else omittedFiles.push(entry.filePath);
      }
      offset = end;
    }
    const uniqueTruncated = [...new Set(truncatedFiles)];
    const uniqueOmitted = [...new Set(omittedFiles.filter((f) => !uniqueTruncated.includes(f)))];
    const notes: string[] = [];
    if (uniqueTruncated.length > 0) notes.push(`truncated: ${uniqueTruncated.join(", ")}`);
    if (uniqueOmitted.length > 0) notes.push(`omitted: ${uniqueOmitted.join(", ")}`);
    const suffix = notes.length > 0 ? `; ${notes.join("; ")} — re-read with startLine/endLine` : "";
    return `${joined.slice(0, maxChars)}\n\n...[truncated ${joined.length - maxChars} chars${suffix}]`;
  }

  // Water-filling: short entries keep 100%, leftover budget redistributes to oversized entries
  const budgets = new Array<number>(entries.length).fill(0);
  const remaining = new Set<number>(entries.map((_, i) => i));
  let pool = contentBudget;

  while (remaining.size > 0) {
    const share = Math.floor(pool / remaining.size);
    let freed = false;
    for (const idx of remaining) {
      const len = entries[idx]!.text.length;
      if (len <= share) {
        budgets[idx] = len;
        pool -= len;
        remaining.delete(idx);
        freed = true;
      }
    }
    if (!freed) {
      const count = remaining.size;
      const baseShare = Math.floor(pool / count);
      let extra = pool - baseShare * count;
      for (const idx of remaining) {
        budgets[idx] = baseShare + (extra > 0 ? 1 : 0);
        if (extra > 0) extra--;
      }
      remaining.clear();
    }
  }

  return entries.map((e, i) => truncateBatchEntry(e.text, budgets[i]!)).join("\n\n");
}

export function compressCommandOutput(
  text: string,
  maxChars: number,
  compactOutput: boolean
): string {
  if (!compactOutput) return truncateText(text, maxChars, "middle");

  const collapsed = collapseTemplatedLines(collapseRepeatedLines(text));
  if (maxChars <= 0 || collapsed.length <= maxChars) return collapsed;

  const headBudget = Math.max(1, Math.floor(maxChars * 0.2));
  const tailBudget = Math.max(1, Math.floor(maxChars * 0.6));
  const diagBudget = Math.max(0, maxChars - headBudget - tailBudget);
  if (diagBudget < 80) return truncateText(collapsed, maxChars, "middle");

  const { headEnd, tailStart } = findLineAlignedRange(collapsed, headBudget, tailBudget);
  if (headEnd >= tailStart) return collapsed;

  const omitted = collapsed.slice(headEnd, tailStart);
  const headText = collapsed.slice(0, headEnd);
  let startLineNum = 1;
  for (let i = 0; i < headText.length; i++) {
    if (headText[i] === "\n") startLineNum++;
  }

  const omittedLinesArr = omitted.split("\n");
  const seen = new Map<string, { lineNum: number; text: string; count: number }>();
  const orderedKeys: string[] = [];

  for (let idx = 0; idx < omittedLinesArr.length; idx++) {
    const rawLine = omittedLinesArr[idx]!;
    const trimmed = rawLine.trim();
    if (!trimmed) continue;
    if (!DIAGNOSTIC_LINE_RE.test(trimmed) || ZERO_ERROR_SUMMARY_RE.test(trimmed)) continue;

    const existing = seen.get(trimmed);
    if (existing) {
      existing.count++;
    } else {
      const clipped = trimmed.length > 240 ? `${trimmed.slice(0, 237)}...` : trimmed;
      seen.set(trimmed, { lineNum: startLineNum + idx, text: clipped, count: 1 });
      orderedKeys.push(trimmed);
    }
  }

  if (orderedKeys.length === 0) {
    return truncateText(collapsed, maxChars, "middle");
  }

  const selected: string[] = [];
  let usedChars = 0;
  for (const key of orderedKeys) {
    if (selected.length >= 40) break;
    const item = seen.get(key)!;
    const suffix = item.count > 1 ? ` (×${item.count})` : "";
    const formatted = `L${item.lineNum}: ${item.text}${suffix}`;
    if (usedChars + formatted.length + 1 > diagBudget && selected.length > 0) break;
    selected.push(formatted);
    usedChars += formatted.length + 1;
  }

  const hiddenDiagCount = orderedKeys.length - selected.length;
  const moreNote = hiddenDiagCount > 0 ? `\n... (+${hiddenDiagCount} more diagnostic line(s))` : "";

  return `${headText}\n\n...[omitted ${omitted.length} chars (~${omittedLinesArr.length} lines); extracted ${selected.length} diagnostic line(s):]\n${selected.join("\n")}${moreNote}\n...[continuing tail]...\n\n${collapsed.slice(tailStart)}`;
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

/**
 * Detects engine-specific top-level cache folders that should only be auto-ignored
 * when the workspace root matches that engine's project layout (e.g. Unity projects
 * with both `Assets/` and `ProjectSettings/` at root), avoiding false positives on
 * generic repositories that happen to have a `library/` or `logs/` source folder.
 */
export async function detectProjectRootIgnoredDirs(rootDir: string): Promise<Set<string>> {
  try {
    const [assetsStat, settingsStat] = await Promise.all([
      fs.stat(path.join(rootDir, "Assets")),
      fs.stat(path.join(rootDir, "ProjectSettings")),
    ]);
    if (assetsStat.isDirectory() && settingsStat.isDirectory()) {
      return UNITY_ROOT_IGNORED_DIRS;
    }
  } catch {
    // Not a Unity project root
  }
  return new Set();
}

export interface LargeFileSliceResult {
  lines: string[];
  totalLines: number;
  actualEnd: number;
}

/**
 * Streams a UTF-8 file in 64 KB chunks to extract lines [startLine..maxEndLine]
 * without allocating a full-file line array, rejecting binary files on the first chunk.
 */
export async function readLargeFileLineSlice(
  targetPath: string,
  fileSize: number,
  startLine: number,
  maxEndLine: number
): Promise<LargeFileSliceResult> {
  const handle = await fs.open(targetPath, "r");
  try {
    const buf = Buffer.allocUnsafe(64 * 1024);
    const decoder = new StringDecoder("utf8");
    const collected: string[] = [];
    let firstChunk = true;
    let carry = "";
    let currentLine = 1;
    let actualEnd = 0;
    let doneCollecting = false;
    let remainingNewlines = 0;

    while (true) {
      const { bytesRead } = await handle.read(buf, 0, buf.length, null);
      if (bytesRead === 0) break;

      if (firstChunk) {
        firstChunk = false;
        if (isBinaryBuffer(buf.subarray(0, bytesRead))) {
          throw new Error(`Refusing to read binary file (${fileSize} bytes).`);
        }
      }

      if (doneCollecting) {
        for (let i = 0; i < bytesRead; i++) {
          if (buf[i] === 0x0a) remainingNewlines++;
        }
        continue;
      }

      carry += decoder.write(buf.subarray(0, bytesRead));
      let nlIdx = carry.indexOf("\n");
      while (nlIdx !== -1) {
        const lineText = nlIdx > 0 && carry[nlIdx - 1] === "\r" ? carry.slice(0, nlIdx - 1) : carry.slice(0, nlIdx);
        if (currentLine >= startLine && currentLine <= maxEndLine) {
          collected.push(`${currentLine}: ${lineText}`);
          actualEnd = currentLine;
        }
        currentLine++;
        carry = carry.slice(nlIdx + 1);
        if (currentLine > maxEndLine) {
          doneCollecting = true;
          for (let i = 0; i < carry.length; i++) {
            if (carry.charCodeAt(i) === 10) remainingNewlines++;
          }
          carry = "";
          break;
        }
        nlIdx = carry.indexOf("\n");
      }
    }

    if (!doneCollecting) {
      carry += decoder.end();
      const lineText = carry.endsWith("\r") ? carry.slice(0, -1) : carry;
      if (currentLine >= startLine && currentLine <= maxEndLine) {
        collected.push(`${currentLine}: ${lineText}`);
        actualEnd = currentLine;
      }
      return { lines: collected, totalLines: currentLine, actualEnd };
    }

    return { lines: collected, totalLines: currentLine + remainingNewlines, actualEnd };
  } finally {
    await handle.close();
  }
}

const MAX_BRACE_EXPANSIONS = 64;

function expandSimpleBraces(pattern: string, maxItems = MAX_BRACE_EXPANSIONS): string[] {
  const results: string[] = [];
  const queue: string[] = [pattern];

  while (queue.length > 0 && results.length < maxItems) {
    const current = queue.shift()!;
    const match = /\{([^{}]+)\}/.exec(current);
    if (!match) {
      results.push(current);
      continue;
    }
    const prefix = current.slice(0, match.index);
    const suffix = current.slice(match.index + match[0].length);
    const parts = match[1]!.split(",");
    for (const part of parts) {
      if (results.length + queue.length >= maxItems) break;
      queue.push(`${prefix}${part}${suffix}`);
    }
  }
  return results;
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

export function expandIncludePatterns(include?: string): string[] {
  if (!include || !include.trim()) return [];
  const rawTokens = splitTopLevelCommas(include)
    .map((s) => s.trim().replace(/\\/g, "/"))
    .filter(Boolean);
  const expanded: string[] = [];
  for (const token of rawTokens) {
    for (const item of expandSimpleBraces(token)) {
      const cleaned = item.replace(/^\.\//, "").replace(/^\/+/, "");
      if (cleaned) expanded.push(cleaned);
    }
  }
  return expanded;
}

export function compileIncludeFilter(include?: string): ((relPosixPath: string) => boolean) | null {
  const expanded = expandIncludePatterns(include);
  if (expanded.length === 0) return null;

  const matchers = expanded.map((cleaned) => ({
    hasSlash: cleaned.includes("/"),
    re: globToRegExp(cleaned),
  }));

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

const LINUX_SAFE_ENV_KEYS = [
  "DISPLAY",
  "WAYLAND_DISPLAY",
  "XDG_RUNTIME_DIR",
  "XDG_DATA_HOME",
  "XDG_STATE_HOME",
  "DBUS_SESSION_BUS_ADDRESS",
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

  if (platform === "linux") {
    for (const key of LINUX_SAFE_ENV_KEYS) {
      if (sourceEnv[key]) safe[key] = sourceEnv[key];
    }
  } else if (platform === "win32") {
    for (const key of WINDOWS_SAFE_ENV_KEYS) {
      if (sourceEnv[key]) safe[key] = sourceEnv[key];
    }
  }

  return safe;
}
