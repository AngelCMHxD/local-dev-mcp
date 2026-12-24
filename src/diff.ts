export interface DiffResult {
  added: number;
  removed: number;
  lines: string[];
}

const MAX_LCS_CELLS = 250_000;

function splitLines(text: string): string[] {
  if (text.length === 0) return [];
  return text.split(/\r?\n/);
}

/**
 * Compute a compact unified-style diff without external dependencies.
 * Uses common prefix/suffix trimming and falls back to a flat remove/add hunk
 * for very large changed regions so terminal logging stays fast.
 */
export function computeCompactDiff(before: string, after: string, contextLines = 2): DiffResult {
  if (before === after) {
    return { added: 0, removed: 0, lines: [] };
  }

  const a = splitLines(before);
  const b = splitLines(after);

  let prefix = 0;
  const minLen = Math.min(a.length, b.length);
  while (prefix < minLen && a[prefix] === b[prefix]) {
    prefix++;
  }

  let aEnd = a.length;
  let bEnd = b.length;
  while (aEnd > prefix && bEnd > prefix && a[aEnd - 1] === b[bEnd - 1]) {
    aEnd--;
    bEnd--;
  }

  const midA = a.slice(prefix, aEnd);
  const midB = b.slice(prefix, bEnd);

  type Op = { kind: "eq" | "del" | "add"; text: string };
  const midOps: Op[] = [];
  let added = 0;
  let removed = 0;

  if (midA.length * midB.length > MAX_LCS_CELLS) {
    for (const line of midA) {
      midOps.push({ kind: "del", text: line });
      removed++;
    }
    for (const line of midB) {
      midOps.push({ kind: "add", text: line });
      added++;
    }
  } else {
    const m = midA.length;
    const n = midB.length;
    const dp = new Int32Array((m + 1) * (n + 1));
    const stride = n + 1;

    for (let i = m - 1; i >= 0; i--) {
      const rowOffset = i * stride;
      const nextRowOffset = (i + 1) * stride;
      for (let j = n - 1; j >= 0; j--) {
        if (midA[i] === midB[j]) {
          dp[rowOffset + j] = dp[nextRowOffset + j + 1]! + 1;
        } else {
          const down = dp[nextRowOffset + j]!;
          const right = dp[rowOffset + j + 1]!;
          dp[rowOffset + j] = down >= right ? down : right;
        }
      }
    }

    let i = 0;
    let j = 0;
    while (i < m && j < n) {
      if (midA[i] === midB[j]) {
        midOps.push({ kind: "eq", text: midA[i]! });
        i++;
        j++;
      } else if (dp[(i + 1) * stride + j]! >= dp[i * stride + j + 1]!) {
        midOps.push({ kind: "del", text: midA[i]! });
        removed++;
        i++;
      } else {
        midOps.push({ kind: "add", text: midB[j]! });
        added++;
        j++;
      }
    }
    while (i < m) {
      midOps.push({ kind: "del", text: midA[i]! });
      removed++;
      i++;
    }
    while (j < n) {
      midOps.push({ kind: "add", text: midB[j]! });
      added++;
      j++;
    }
  }

  const ops: Op[] = [];
  for (let i = 0; i < prefix; i++) ops.push({ kind: "eq", text: a[i]! });
  ops.push(...midOps);
  for (let i = aEnd; i < a.length; i++) ops.push({ kind: "eq", text: a[i]! });

  const keep = new Uint8Array(ops.length);
  for (let i = 0; i < ops.length; i++) {
    if (ops[i]!.kind !== "eq") {
      const start = Math.max(0, i - contextLines);
      const end = Math.min(ops.length - 1, i + contextLines);
      for (let k = start; k <= end; k++) keep[k] = 1;
    }
  }

  const lines: string[] = [];
  let pendingGap = false;
  for (let i = 0; i < ops.length; i++) {
    if (!keep[i]) {
      if (lines.length > 0) pendingGap = true;
      continue;
    }
    if (pendingGap) {
      lines.push("...");
      pendingGap = false;
    }
    const op = ops[i]!;
    if (op.kind === "eq") lines.push(`  ${op.text}`);
    else if (op.kind === "del") lines.push(`- ${op.text}`);
    else lines.push(`+ ${op.text}`);
  }

  return { added, removed, lines };
}

export function formatDiffForTerminal(
  diff: DiffResult,
  maxLines = 28,
  useColor = Boolean(process.stdout.isTTY)
): string {
  if (diff.lines.length === 0) return "";
  const shown = diff.lines.slice(0, maxLines);
  const formatted = shown.map((line) => {
    if (!useColor) return `  ${line}`;
    if (line.startsWith("+ ")) return `  \x1b[32m${line}\x1b[0m`;
    if (line.startsWith("- ")) return `  \x1b[31m${line}\x1b[0m`;
    if (line === "...") return `  \x1b[2m${line}\x1b[0m`;
    return `  \x1b[2m${line}\x1b[0m`;
  });
  const remaining = diff.lines.length - shown.length;
  if (remaining > 0) {
    const more = `  … (+${remaining} more line${remaining === 1 ? "" : "s"})`;
    formatted.push(useColor ? `\x1b[2m${more}\x1b[0m` : more);
  }
  return formatted.join("\n");
}

export function formatDiffStats(diff: Pick<DiffResult, "added" | "removed">): string {
  return `+${diff.added} -${diff.removed}`;
}
