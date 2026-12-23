import { exec, execFile } from "node:child_process";
import fs from "node:fs/promises";
import path from "node:path";
import { promisify } from "node:util";
import { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
import {
  getWorkspaceRoot,
  isCommandInPresets,
  isReadOnlyGit,
  resolveExistingPath,
  resolveWritablePath,
  truncate,
} from "./jail.ts";
import {
  CMD_TIMEOUT_MS,
  IGNORED_DIRS,
  MAX_FILE_BYTES,
  type ApprovalFn,
  type ExecError,
  type RuntimeConfig,
} from "./types.ts";

const execFileAsync = promisify(execFile);
const execAsync = promisify(exec);

export function createMcpServer(cfg: RuntimeConfig, requestApproval: ApprovalFn): McpServer {
  const server = new McpServer({ name: "local-dev-mcp", version: "2.2.0" });

  const workspaceField = z
    .string()
    .optional()
    .describe(`Workspace name (defaults to "${cfg.defaultWorkspace}"). Call list_workspaces to see all.`);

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

  async function requireWriteApproval(toolName: string, summary: string) {
    if (cfg.mode !== "review") return;
    const ok = await requestApproval(toolName, summary);
    if (!ok) throw new Error(`Denied by user in terminal: ${summary}`);
  }

  // 1. list_workspaces
  server.registerTool(
    "list_workspaces",
    {
      title: "List available workspaces",
      description: "List all named workspace folders exposed by this server.",
      inputSchema: z.object({}),
      annotations: readAnnotations,
    },
    async () => {
      const lines = [...cfg.workspaces.keys()].map(
        (name) => `- ${name}${name === cfg.defaultWorkspace ? " (default)" : ""}`
      );
      return {
        content: [{ type: "text", text: `Mode: ${cfg.mode}\nWorkspaces:\n${lines.join("\n")}` }],
      };
    }
  );

  // 2. list_files
  server.registerTool(
    "list_files",
    {
      title: "List workspace files",
      description: "List files and directories inside a subfolder.",
      inputSchema: z.object({
        workspace: workspaceField,
        dir: z.string().default(".").describe("Relative directory path"),
      }),
      annotations: readAnnotations,
    },
    async ({ workspace, dir }) => {
      const target = await resolveExistingPath(cfg, workspace, dir);
      const entries = await fs.readdir(target, { withFileTypes: true });
      const lines = entries
        .filter((e) => !IGNORED_DIRS.has(e.name))
        .slice(0, 200)
        .map((e) => `${e.isDirectory() ? "[dir]" : "[file]"} ${e.name}`);
      return { content: [{ type: "text", text: lines.join("\n") || "(empty directory)" }] };
    }
  );

  // 3. search_files
  server.registerTool(
    "search_files",
    {
      title: "Search text/regex in files",
      description: "Search for a text or regex pattern across files and return file:line matches.",
      inputSchema: z.object({
        workspace: workspaceField,
        pattern: z.string().describe("Text or regex pattern to search for"),
        dir: z.string().default(".").describe("Subdirectory to search in"),
        isRegex: z.boolean().default(false),
        maxResults: z.number().int().min(1).max(100).default(40),
      }),
      annotations: readAnnotations,
    },
    async ({ workspace, pattern, dir, isRegex, maxResults }) => {
      const startDir = await resolveExistingPath(cfg, workspace, dir);
      const root = getWorkspaceRoot(cfg, workspace);
      const regex = isRegex ? new RegExp(pattern, "i") : null;
      const needle = pattern.toLowerCase();
      const matches: string[] = [];

      async function walk(current: string) {
        if (matches.length >= maxResults) return;
        const entries = await fs.readdir(current, { withFileTypes: true });
        for (const e of entries) {
          if (matches.length >= maxResults) break;
          if (IGNORED_DIRS.has(e.name)) continue;
          const full = path.join(current, e.name);
          if (e.isDirectory()) {
            await walk(full);
          } else if (e.isFile()) {
            const stat = await fs.stat(full);
            if (stat.size > MAX_FILE_BYTES) continue;
            const text = await fs.readFile(full, "utf8");
            if (text.includes("\0")) continue;
            const lines = text.split(/\r?\n/);
            for (let i = 0; i < lines.length; i++) {
              const line = lines[i]!;
              const hit = regex ? regex.test(line) : line.toLowerCase().includes(needle);
              if (hit) {
                const rel = path.relative(root, full);
                matches.push(`${rel}:${i + 1}: ${line.trim().slice(0, 160)}`);
                if (matches.length >= maxResults) break;
              }
            }
          }
        }
      }

      await walk(startDir);
      return {
        content: [{ type: "text", text: matches.join("\n") || "No matches found." }],
      };
    }
  );

  // 4. read_file (with line-range slicing)
  server.registerTool(
    "read_file",
    {
      title: "Read file (supports line range)",
      description:
        "Read a UTF-8 file with line numbers. Pass startLine and endLine to read only a specific slice and save tokens.",
      inputSchema: z.object({
        workspace: workspaceField,
        filePath: z.string().describe("File path"),
        startLine: z.number().int().min(1).optional().describe("1-based start line"),
        endLine: z.number().int().min(1).optional().describe("1-based inclusive end line"),
      }),
      annotations: readAnnotations,
    },
    async ({ workspace, filePath, startLine, endLine }) => {
      const target = await resolveExistingPath(cfg, workspace, filePath);
      const stat = await fs.stat(target);
      if (!stat.isFile()) throw new Error("Target is not a regular file.");
      if (stat.size > MAX_FILE_BYTES) {
        throw new Error(`File exceeds ${MAX_FILE_BYTES} byte limit (${stat.size} bytes).`);
      }
      const lines = (await fs.readFile(target, "utf8")).split(/\r?\n/);
      const start = Math.max(1, startLine ?? 1);
      const end = Math.min(lines.length, endLine ?? lines.length);
      const slice = lines.slice(start - 1, end).map((l, idx) => `${start + idx}: ${l}`);
      const header = `[${filePath} · lines ${start}-${end} of ${lines.length}]`;
      return { content: [{ type: "text", text: truncate(`${header}\n${slice.join("\n")}`) }] };
    }
  );

  // 5. write_file
  server.registerTool(
    "write_file",
    {
      title: "Create or overwrite file",
      description: "Create a new file or overwrite an entire file.",
      inputSchema: z.object({
        workspace: workspaceField,
        filePath: z.string(),
        content: z.string(),
      }),
      annotations: writeAnnotations,
    },
    async ({ workspace, filePath, content }) => {
      if (Buffer.byteLength(content, "utf8") > MAX_FILE_BYTES) {
        throw new Error(`Write exceeds ${MAX_FILE_BYTES} byte limit.`);
      }
      const target = await resolveWritablePath(cfg, workspace, filePath);
      await requireWriteApproval("write_file", `write_file ${filePath} (${content.length} chars)`);
      await fs.mkdir(path.dirname(target), { recursive: true });
      await fs.writeFile(target, content, "utf8");
      return { content: [{ type: "text", text: `Wrote ${filePath}` }] };
    }
  );

  // 6. edit_file (targeted search & replace)
  server.registerTool(
    "edit_file",
    {
      title: "Edit file via search-and-replace",
      description: "Replace an exact snippet (oldText) with newText in an existing file.",
      inputSchema: z.object({
        workspace: workspaceField,
        filePath: z.string(),
        oldText: z.string().describe("Exact text to find (must match uniquely unless replaceAll=true)"),
        newText: z.string().describe("Replacement text"),
        replaceAll: z.boolean().default(false),
      }),
      annotations: writeAnnotations,
    },
    async ({ workspace, filePath, oldText, newText, replaceAll }) => {
      const target = await resolveWritablePath(cfg, workspace, filePath);
      const current = await fs.readFile(target, "utf8");
      const occurrences = current.split(oldText).length - 1;
      if (occurrences === 0) throw new Error("oldText not found in file.");
      if (occurrences > 1 && !replaceAll) {
        throw new Error(`oldText matched ${occurrences} times. Provide more context or set replaceAll=true.`);
      }
      await requireWriteApproval("edit_file", `edit_file ${filePath} (${occurrences} match(es))`);
      const updated = replaceAll
        ? current.split(oldText).join(newText)
        : current.replace(oldText, newText);
      await fs.writeFile(target, updated, "utf8");
      return { content: [{ type: "text", text: `Edited ${filePath} (${occurrences} replacement(s))` }] };
    }
  );

  // 7. delete_file
  server.registerTool(
    "delete_file",
    {
      title: "Delete file",
      description: "Delete a single file.",
      inputSchema: z.object({
        workspace: workspaceField,
        filePath: z.string(),
      }),
      annotations: writeAnnotations,
    },
    async ({ workspace, filePath }) => {
      const target = await resolveWritablePath(cfg, workspace, filePath);
      await requireWriteApproval("delete_file", `delete_file ${filePath}`);
      await fs.unlink(target);
      return { content: [{ type: "text", text: `Deleted ${filePath}` }] };
    }
  );

  // 8. move_file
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
      const src = await resolveWritablePath(cfg, workspace, fromPath);
      const dst = await resolveWritablePath(cfg, workspace, toPath);
      await requireWriteApproval("move_file", `move_file ${fromPath} -> ${toPath}`);
      await fs.mkdir(path.dirname(dst), { recursive: true });
      await fs.rename(src, dst);
      return { content: [{ type: "text", text: `Moved ${fromPath} -> ${toPath}` }] };
    }
  );

  // 9. run_command
  server.registerTool(
    "run_command",
    {
      title: "Run terminal command",
      description:
        "Run a command in the workspace. Governed by server permission mode (Review / Auto / Turbo / Full).",
      inputSchema: z.object({
        workspace: workspaceField,
        command: z.string().describe("Executable name (or full shell command in turbo/full mode)"),
        args: z.array(z.string()).default([]).describe("Command arguments"),
        cwd: z.string().default(".").describe("Working directory"),
      }),
      annotations: writeAnnotations,
    },
    async ({ workspace, command, args, cwd }) => {
      const safeCwd = await resolveExistingPath(cfg, workspace, cwd);
      const displayCmd = [command, ...args].join(" ");
      const safeEnv: NodeJS.ProcessEnv =
        cfg.mode === "full"
          ? process.env
          : {
              PATH: process.env.PATH,
              HOME: process.env.HOME,
              NODE_ENV: process.env.NODE_ENV ?? "development",
              CI: "true",
              ...(process.env.SSH_AUTH_SOCK ? { SSH_AUTH_SOCK: process.env.SSH_AUTH_SOCK } : {}),
            };

      if (cfg.mode === "review") {
        if (!isReadOnlyGit(command, args)) {
          const ok = await requestApproval(`cmd:${command}`, `run_command: ${displayCmd}`);
          if (!ok) throw new Error(`Command denied by user: ${displayCmd}`);
        }
      } else if (cfg.mode === "auto") {
        if (!isCommandInPresets(cfg.presets, command, args)) {
          const ok = await requestApproval(`cmd:${command}`, `Unlisted command: ${displayCmd}`);
          if (!ok) throw new Error(`Command "${displayCmd}" not in allowlist and was denied.`);
        }
      }

      try {
        const useShell = cfg.mode === "turbo" || cfg.mode === "full";
        const { stdout, stderr } = useShell
          ? await execAsync(displayCmd, {
              cwd: safeCwd,
              timeout: CMD_TIMEOUT_MS,
              maxBuffer: 512 * 1024,
              env: safeEnv,
            })
          : await execFileAsync(command, args, {
              cwd: safeCwd,
              shell: false,
              timeout: CMD_TIMEOUT_MS,
              maxBuffer: 512 * 1024,
              env: safeEnv,
            });

        const combined = [stdout, stderr ? `\n[stderr]\n${stderr}` : ""].join("").trim();
        return { content: [{ type: "text", text: truncate(combined || "(exit 0, no output)") }] };
      } catch (err) {
        const e = err as ExecError;
        const combined = [e.stdout ?? "", e.stderr ?? "", e.message].join("\n").trim();
        return { content: [{ type: "text", text: truncate(`Command failed:\n${combined}`) }], isError: true };
      }
    }
  );

  return server;
}
