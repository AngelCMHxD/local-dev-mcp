import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import express from "express";
import { NodeStreamableHTTPServerTransport } from "@modelcontextprotocol/node";
import { InMemoryTransport } from "@modelcontextprotocol/server";
import {
  AuthStore,
  createBearerAuthMiddleware,
  extractClientIp,
  extractTokenClientId,
  isValidRedirectUri,
  registerOAuthRoutes,
  safeEqual,
  sha256Base64Url,
} from "../src/auth.ts";
import { renderAuthErrorPage, renderAuthorizePage } from "../src/auth-page.ts";
import { copyToClipboard, getClipboardCommands, SmartClipboard } from "../src/clipboard.ts";
import { evaluateCommandSafety } from "../src/command-guard.ts";
import {
  extractWorkspaceOverrides,
  loadYamlConfig,
  normalizeYamlWorkspaces,
  parseCliArgs,
  parsePermissionMode,
  parsePort,
  parseWorkspaces,
  resolveOptimizationConfig,
  savedToYamlConfig,
  saveYamlConfig,
  yamlToSavedConfig,
} from "../src/config.ts";
import {
  getEffectiveWorkspacePolicy,
  isCommandInPresets,
  isReadOnlyGit,
  matchesCustomPresetRule,
  pruneTrashDir,
  resolveExistingPath,
  resolveTrashDir,
  resolveWritablePath,
} from "../src/jail.ts";
import {
  buildSafeEnv,
  cleanCommandOutput,
  collapseRepeatedLines,
  collapseTemplatedLines,
  compileIncludeFilter,
  compressCommandOutput,
  detectProjectRootIgnoredDirs,
  expandIncludePatterns,
  formatBatchReadOutput,
  GitignoreMatcher,
  isBinaryExtension,
  readLargeFileLineSlice,
  truncateText,
} from "../src/optimize.ts";
import { createMcpServer, formatBatchReadDetail, type McpServerOptions } from "../src/tools.ts";
import { computeCompactDiff, formatDiffForTerminal, formatDiffStats } from "../src/diff.ts";
import { buildRgArgs, buildRipgrepIncludeGlobs, isRipgrepAvailable, searchWithRipgrep } from "../src/ripgrep.ts";
import { extractCloudflaredUrl, parseTunnelProvider } from "../src/tunnel.ts";
import { ProcessManager } from "../src/processes.ts";
import { formatCommandForLog } from "../src/tools.ts";
import {
  createTerminalPromptLock,
  cyclePermissionMode,
  isSessionAlwaysAllowable,
} from "../src/tui.ts";
import { loadBuiltInPresets } from "../src/presets.ts";
import type { ApprovalFn, CommandPreset, PermissionMode, RuntimeConfig } from "../src/types.ts";

async function createTestClient(
  cfg: RuntimeConfig,
  processManager?: ProcessManager,
  approvalFn: ApprovalFn = async () => true,
  serverOptions?: McpServerOptions
) {
  const server = createMcpServer(cfg, approvalFn, processManager, serverOptions);
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  let nextId = 1;
  const pending = new Map<number, { resolve: (val: any) => void; reject: (err: Error) => void }>();

  clientTransport.onmessage = (msg: any) => {
    if (msg && typeof msg.id === "number" && pending.has(msg.id)) {
      const entry = pending.get(msg.id)!;
      pending.delete(msg.id);
      if (msg.error) entry.reject(new Error(msg.error.message ?? JSON.stringify(msg.error)));
      else entry.resolve(msg.result);
    }
  };

  await server.connect(serverTransport);
  await clientTransport.start();

  const request = (method: string, params?: Record<string, unknown>) =>
    new Promise<any>((resolve, reject) => {
      const id = nextId++;
      pending.set(id, { resolve, reject });
      clientTransport.send({ jsonrpc: "2.0", id, method, params }).catch(reject);
    });

  await request("initialize", {
    protocolVersion: "2025-03-26",
    capabilities: {},
    clientInfo: { name: "test-client", version: "1.0.0" },
  });
  await clientTransport.send({ jsonrpc: "2.0", method: "notifications/initialized" });

  return {
    listTools: () => request("tools/list", {}),
    callTool: (name: string, args: Record<string, unknown> = {}) =>
      request("tools/call", { name, arguments: args }),
    close: async () => {
      await clientTransport.close();
      await server.close();
    },
  };
}

describe("folder jail", () => {
  let tmpRoot: string;
  let workspaceDir: string;
  let outsideDir: string;
  let symlinksSupported = true;

  beforeAll(async () => {
    tmpRoot = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), "mcp-jail-test-")));
    workspaceDir = path.join(tmpRoot, "ws");
    outsideDir = path.join(tmpRoot, "outside");
    await fs.mkdir(workspaceDir, { recursive: true });
    await fs.mkdir(outsideDir, { recursive: true });
    await fs.writeFile(path.join(workspaceDir, "hello.txt"), "hi");
    await fs.writeFile(path.join(workspaceDir, ".env"), "SECRET=123");
    await fs.writeFile(path.join(workspaceDir, ".env.local"), "LOCAL_SECRET=456");
    await fs.writeFile(path.join(workspaceDir, ".env.example"), "SECRET=");
    await fs.writeFile(path.join(outsideDir, "secret.txt"), "nope");
    try {
      await fs.symlink(path.join(outsideDir, "secret.txt"), path.join(workspaceDir, "escape-link.txt"));
      await fs.symlink(outsideDir, path.join(workspaceDir, "escape-dir"));
      await fs.symlink(path.join(workspaceDir, ".env"), path.join(workspaceDir, "env-link.txt"));
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "EPERM") {
        symlinksSupported = false;
      } else {
        throw err;
      }
    }
  });

  afterAll(async () => {
    await fs.rm(tmpRoot, { recursive: true, force: true });
  });

  const makeCfg = (mode: PermissionMode = "auto") => ({
    workspaces: new Map([["main", workspaceDir]]),
    defaultWorkspace: "main",
    mode,
  });

  test("allows valid paths inside workspace", async () => {
    const resolved = await resolveExistingPath(makeCfg(), "main", "hello.txt");
    expect(resolved).toBe(path.join(workspaceDir, "hello.txt"));

    const writable = await resolveWritablePath(makeCfg(), "main", "nested/new.ts");
    expect(writable).toBe(path.join(workspaceDir, "nested/new.ts"));
  });

  test("blocks ../ traversal", async () => {
    await expect(resolveExistingPath(makeCfg(), "main", "../outside/secret.txt")).rejects.toThrow(
      "escapes workspace root"
    );
    await expect(resolveWritablePath(makeCfg(), "main", "../outside/pwn.txt")).rejects.toThrow(
      "escapes workspace root"
    );
  });

  test("blocks symlinks escaping workspace", async () => {
    if (!symlinksSupported) return;
    await expect(resolveExistingPath(makeCfg(), "main", "escape-link.txt")).rejects.toThrow(
      "symlink escapes workspace root"
    );
    await expect(resolveWritablePath(makeCfg(), "main", "escape-link.txt")).rejects.toThrow(
      "refusing to write through symlink"
    );
    await expect(resolveWritablePath(makeCfg(), "main", "escape-dir/new.txt")).rejects.toThrow(
      "parent symlink escapes workspace root"
    );
  });

  test("blocks writing inside .git and .env files", async () => {
    await expect(resolveWritablePath(makeCfg(), "main", ".git/hooks/pre-commit")).rejects.toThrow(
      ".git is blocked"
    );
    await expect(resolveWritablePath(makeCfg(), "main", ".env")).rejects.toThrow(".env files is blocked");
    await expect(resolveWritablePath(makeCfg(), "main", ".env.local")).rejects.toThrow(
      ".env files is blocked"
    );
  });

  test("blocks reading sensitive .env files and symlinks to them, allows .env.example", async () => {
    await expect(resolveExistingPath(makeCfg(), "main", ".env")).rejects.toThrow(
      "reading .env files is blocked"
    );
    await expect(resolveExistingPath(makeCfg(), "main", ".env.local")).rejects.toThrow(
      "reading .env files is blocked"
    );
    if (symlinksSupported) {
      await expect(resolveExistingPath(makeCfg(), "main", "env-link.txt")).rejects.toThrow(
        "reading .env files is blocked"
      );
    }
    const example = await resolveExistingPath(makeCfg(), "main", ".env.example");
    expect(example).toBe(path.join(workspaceDir, ".env.example"));

    const fullEnv = await resolveExistingPath(makeCfg("full"), "main", ".env");
    expect(fullEnv).toBe(path.join(workspaceDir, ".env"));
  });

  test("blocks reading and writing internal MCP state files (.mcp-tokens.json, .mcp-config.json)", async () => {
    await fs.writeFile(path.join(workspaceDir, ".mcp-tokens.json"), '{"sessions":[]}');
    await fs.writeFile(path.join(workspaceDir, ".mcp-config.json"), '{"mode":"auto"}');

    await expect(resolveExistingPath(makeCfg(), "main", ".mcp-tokens.json")).rejects.toThrow(
      "internal MCP state files is blocked"
    );
    await expect(resolveExistingPath(makeCfg(), "main", ".mcp-config.json")).rejects.toThrow(
      "internal MCP state files is blocked"
    );
    await expect(resolveWritablePath(makeCfg(), "main", ".mcp-tokens.json")).rejects.toThrow(
      "internal MCP state files is blocked"
    );
    await expect(resolveWritablePath(makeCfg(), "main", ".mcp-config.json")).rejects.toThrow(
      "internal MCP state files is blocked"
    );

    const fullTokens = await resolveExistingPath(makeCfg("full"), "main", ".mcp-tokens.json");
    expect(fullTokens).toBe(path.join(workspaceDir, ".mcp-tokens.json"));
  });

  test("full mode bypasses jail", async () => {
    const outsideTarget = path.join(outsideDir, "secret.txt");
    const resolved = await resolveExistingPath(makeCfg("full"), "main", outsideTarget);
    expect(resolved).toBe(outsideTarget);

    const writable = await resolveWritablePath(makeCfg("full"), "main", ".env");
    expect(writable).toBe(path.join(workspaceDir, ".env"));
  });

  test("enforces per-workspace mode overrides, case-insensitive .git, trailing dots, ADS, and root write protection", async () => {
    const overriddenCfg = {
      workspaces: new Map([["main", workspaceDir]]),
      defaultWorkspace: "main",
      mode: "full" as PermissionMode,
      workspaceOverrides: { main: { mode: "review" as PermissionMode } },
    };
    await expect(resolveExistingPath(overriddenCfg, "main", "../outside/secret.txt")).rejects.toThrow(
      "escapes workspace root"
    );
    await expect(resolveExistingPath(overriddenCfg, "main", ".env")).rejects.toThrow(
      "reading .env files is blocked"
    );
    await expect(resolveWritablePath(overriddenCfg, "main", ".git/config")).rejects.toThrow(".git is blocked");

    // Case-insensitive & trailing dot/space protection
    await expect(resolveWritablePath(makeCfg(), "main", ".GIT/hooks/pre-commit")).rejects.toThrow(
      ".git is blocked"
    );
    await expect(resolveWritablePath(makeCfg(), "main", ".git./config")).rejects.toThrow(".git is blocked");
    await expect(resolveWritablePath(makeCfg(), "main", ".env.")).rejects.toThrow(".env files is blocked");
    await expect(resolveWritablePath(makeCfg(), "main", ".mcp-tokens.json.")).rejects.toThrow(
      "internal MCP state files is blocked"
    );

    // NTFS alternate data stream protection
    await expect(resolveExistingPath(makeCfg(), "main", ".env::$DATA")).rejects.toThrow(
      "alternate data streams"
    );
    await expect(resolveWritablePath(makeCfg(), "main", ".mcp-tokens.json::$DATA")).rejects.toThrow(
      "alternate data streams"
    );

    // Refuses modifying workspace root itself
    await expect(resolveWritablePath(makeCfg(), "main", ".")).rejects.toThrow("workspace root directly");
  });
});

describe("command presets", () => {
  const presets = new Set<CommandPreset>(["git-read", "pkg-run", "linters"]);

  test("allows read-only git and blocks git -c injection", () => {
    expect(isReadOnlyGit("git", ["status"])).toBe(true);
    expect(isReadOnlyGit("git", ["diff", "HEAD"])).toBe(true);
    expect(isReadOnlyGit("git", ["status", "-c", "core.pager=sh"])).toBe(false);
    expect(isReadOnlyGit("git", ["push"])).toBe(false);
  });

  test("blocks dangerous git flags and mutating branch invocations", () => {
    expect(isReadOnlyGit("git", ["diff", "--output=pwn.txt"])).toBe(false);
    expect(isReadOnlyGit("git", ["show", "--output=pwn.txt"])).toBe(false);
    expect(isReadOnlyGit("git", ["log", "--output=pwn.txt"])).toBe(false);
    expect(isReadOnlyGit("git", ["diff", "--ext-diff"])).toBe(false);
    expect(isReadOnlyGit("git", ["branch", "-D", "main"])).toBe(false);
    expect(isReadOnlyGit("git", ["branch", "new-branch"])).toBe(false);

    expect(isReadOnlyGit("git", ["branch"])).toBe(true);
    expect(isReadOnlyGit("git", ["branch", "-a"])).toBe(true);
    expect(isReadOnlyGit("git", ["branch", "--show-current"])).toBe(true);

    expect(isCommandInPresets(presets, "git", ["diff", "--output=pwn.txt"])).toBe(false);
    expect(isCommandInPresets(presets, "git", ["diff", "--ext-diff"])).toBe(false);
    expect(isReadOnlyGit("git", ["-C", "../other", "status"])).toBe(false);
    expect(isReadOnlyGit("git", ["--git-dir=../other", "status"])).toBe(false);
    expect(isReadOnlyGit("git", ["--work-tree=../other", "status"])).toBe(false);
    expect(isReadOnlyGit("git", ["status", "-ccore.pager=sh"])).toBe(false);

    // Shell syntax-check preset blocks flags that re-enable execution (e.g. bash -n +n -c)
    const shellPresets = new Set<CommandPreset>(["shell"]);
    expect(isCommandInPresets(shellPresets, "bash", ["-n", "scripts/check.sh"])).toBe(true);
    expect(isCommandInPresets(shellPresets, "bash", ["-n", "+n", "-c", "rm -rf /"])).toBe(false);
    expect(isCommandInPresets(shellPresets, "sh", ["-n", "-c", "echo pwn"])).toBe(false);
  });

  test("respects preset allowlists", () => {
    expect(isCommandInPresets(presets, "bun", ["test"])).toBe(true);
    expect(isCommandInPresets(presets, "bun", ["run", "typecheck"])).toBe(true);
    expect(isCommandInPresets(presets, "bun", ["run", "dev"])).toBe(false);
    expect(isCommandInPresets(presets, "bun", ["add", "lodash"])).toBe(false);
    expect(isCommandInPresets(presets, "bunx", ["tsc", "--noEmit"])).toBe(true);
    expect(isCommandInPresets(presets, "rm", ["-rf", "/"])).toBe(false);
  });

  test("blocks .. traversal in command arguments", () => {
    expect(isCommandInPresets(presets, "git", ["diff", "../other"])).toBe(false);
  });

  test("supports customPresets with prefix matching while keeping safety guards", () => {
    const customPresets = {
      python: ["pytest", "ruff check"],
      gitExtra: ["git fetch"],
    };
    const enabled = new Set<CommandPreset>(["python", "gitExtra"]);

    expect(matchesCustomPresetRule("ruff check", "ruff", ["check", "src/"])).toBe(true);
    expect(matchesCustomPresetRule("ruff check", "ruff", ["format"])).toBe(false);

    expect(isCommandInPresets(enabled, "pytest", ["-q"], customPresets)).toBe(true);
    expect(isCommandInPresets(enabled, "ruff", ["check", "."], customPresets)).toBe(true);
    expect(isCommandInPresets(enabled, "ruff", ["clean"], customPresets)).toBe(false);
    expect(isCommandInPresets(enabled, "pytest", ["../outside"], customPresets)).toBe(false);
    expect(isCommandInPresets(enabled, "git", ["fetch", "-c", "core.pager=sh"], customPresets)).toBe(false);
    expect(isCommandInPresets(new Set<CommandPreset>(), "pytest", [], customPresets)).toBe(false);
  });

  test("loads built-in presets from presets/*.yaml", () => {
    const builtIns = loadBuiltInPresets();
    const names = builtIns.map((p) => p.name);
    expect(names.slice(0, 5)).toEqual(["git-read", "git-write", "pkg-run", "pkg-install", "linters"]);
    expect(builtIns.length).toBeGreaterThanOrEqual(36);
    for (const preset of builtIns) {
      expect(preset.name.length).toBeGreaterThan(0);
      expect(preset.label.length).toBeGreaterThan(0);
      expect(preset.commands.length).toBeGreaterThan(0);
    }
    const pkgRun = builtIns.find((p) => p.name === "pkg-run");
    expect(pkgRun?.commands).toContain("bun test");
    expect(pkgRun?.commands).toContain("npm run typecheck");
    const py = builtIns.find((p) => p.name === "python");
    expect(py?.commands).toContain("pytest");
    const rs = builtIns.find((p) => p.name === "rust");
    expect(rs?.commands).toContain("cargo test");
    const godot = builtIns.find((p) => p.name === "godot");
    expect(godot?.commands).toContain("godot --headless");
    expect(godot?.commands).toContain("gdlint");
    const blender = builtIns.find((p) => p.name === "blender");
    expect(blender?.commands).toContain("blender --background");
    expect(isCommandInPresets(new Set<CommandPreset>(["godot"]), "godot", ["--headless", "--check-only"])).toBe(true);
    expect(isCommandInPresets(new Set<CommandPreset>(["blender"]), "blender", ["-b", "scene.blend", "-P", "render.py"])).toBe(true);
    expect(isCommandInPresets(new Set<CommandPreset>(["blender"]), "blender", ["--python-expr", "import os"])).toBe(false);
  });
});

describe("auth & config helpers", () => {
  test("PKCE S256 & timing-safe comparison", () => {
    const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const challenge = sha256Base64Url(verifier);
    expect(challenge).toBe("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
    expect(safeEqual(challenge, challenge)).toBe(true);
    expect(safeEqual("abc", "abcd")).toBe(false);
  });

  test("validates https and RFC 8252 loopback http redirect URIs", () => {
    expect(isValidRedirectUri("https://example.com/oauth/callback")).toBe(true);
    expect(isValidRedirectUri("http://localhost:3000/cb")).toBe(true);
    expect(isValidRedirectUri("http://127.0.0.1:8765/callback")).toBe(true);
    expect(isValidRedirectUri("http://[::1]:8765/callback")).toBe(true);

    expect(isValidRedirectUri("http://example.com/cb")).toBe(false);
    expect(isValidRedirectUri("http://192.168.1.10:3000/cb")).toBe(false);
    expect(isValidRedirectUri("http://localhost.evil.com/cb")).toBe(false);
    expect(isValidRedirectUri("http://127.0.0.1:8765/cb#frag")).toBe(false);
    expect(isValidRedirectUri("http://127.0.0.1:8765/cb#")).toBe(false);
    expect(isValidRedirectUri("https://example.com/cb#frag")).toBe(false);
    expect(isValidRedirectUri("http://user:pass@localhost:3000/cb")).toBe(false);
    expect(isValidRedirectUri("https://user:pass@example.com/cb")).toBe(false);
    expect(isValidRedirectUri("javascript:alert(1)")).toBe(false);
  });

  test("parses CLI flags, --no-* toggles, and optimization config", () => {
    const flags = parseCliArgs([
      "--yes",
      "--mode=turbo",
      "--port=4000",
      "--unsafe",
      "--max-read-lines=100",
      "--no-gitignore",
      "--no-activity-log",
      "--disable-tools=delete_file,move_file",
    ]);
    expect(flags.yes).toBe(true);
    expect(flags.mode).toBe("turbo");
    expect(flags.port).toBe("4000");
    expect(flags.unsafe).toBe(true);
    expect(flags.gitignore).toBe(false);
    expect(flags["activity-log"]).toBe(false);

    const opt = resolveOptimizationConfig(flags, { MCP_MAX_OUTPUT_CHARS: "8000" }, {});
    expect(opt.maxReadLines).toBe(100);
    expect(opt.maxOutputChars).toBe(8000);
    expect(opt.respectGitignore).toBe(false);
    expect(opt.activityLog).toBe(false);
    expect(opt.stripAnsi).toBe(true);
    expect(opt.compactOutput).toBe(true);
    expect([...opt.disabledTools]).toEqual(["delete_file", "move_file"]);

    const ws = parseWorkspaces(`mcp=${process.cwd()}`);
    expect(ws.has("mcp")).toBe(true);
  });

  test("AuthStore validates registered client redirects, pairing lockout, and token lookup", async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "mcp-auth-test-"));
    try {
      const store = new AuthStore(path.join(tmpDir, "tokens.json"));
      store.clients.set("client_1", { redirect_uris: ["https://example.com/cb"] });

      expect(store.isRegisteredClientRedirect("client_1", "https://example.com/cb")).toBe(true);
      expect(store.isRegisteredClientRedirect("unknown", "https://example.com/cb")).toBe(false);
      expect(store.isRegisteredClientRedirect("client_1", "https://evil.com/cb")).toBe(false);

      const code = store.mintPairingCode();
      expect(store.consumePairingCode(code)).toEqual({ ok: true });
      expect(store.consumePairingCode(code)).toEqual({ ok: false });

      store.mintPairingCode();
      for (let i = 0; i < AuthStore.MAX_PAIRING_FAILURES - 1; i++) {
        expect(store.consumePairingCode("wrong")).toEqual({ ok: false });
      }
      expect(store.consumePairingCode("wrong")).toEqual({ ok: false, locked: true });
      expect(store.bootPairingCode).toBeNull();

      const issued = store.issueSessionTokens("client_1");
      expect(store.findSessionByAccessToken(issued.access_token)?.client_id).toBe("client_1");
      expect(store.findSessionByAccessToken("wrong")).toBeUndefined();
      expect(store.findSessionByRefreshToken(issued.refresh_token)?.client_id).toBe("client_1");
      expect(store.findSessionByRefreshToken("wrong")).toBeUndefined();

      store.authCodes.set("expired", {
        client_id: "client_1",
        redirect_uri: "https://example.com/cb",
        code_challenge: "abc",
        expMs: Date.now() - 1000,
      });
      store.authCodes.set("fresh", {
        client_id: "client_1",
        redirect_uri: "https://example.com/cb",
        code_challenge: "def",
        expMs: Date.now() + 60_000,
      });
      expect(store.pruneExpiredAuthCodes()).toBe(1);
      expect(store.authCodes.has("expired")).toBe(false);
      expect(store.authCodes.has("fresh")).toBe(true);
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });
});

describe("token & efficiency helpers", () => {
  test("cleanCommandOutput strips ANSI escapes and collapses carriage-return progress", () => {
    const raw = "\x1b[32mPASS\x1b[0m\r\nDownloading 10%\rDownloading 50%\rDownloading 100%\n\n\n\nDone";
    expect(cleanCommandOutput(raw, true)).toBe("PASS\nDownloading 100%\n\nDone");
    expect(cleanCommandOutput(raw, false)).toBe(raw);
  });

  test("truncateText middle mode keeps both head and tail", () => {
    const lines = Array.from({ length: 100 }, (_, i) => `line-${String(i + 1).padStart(3, "0")}`);
    const out = truncateText(lines.join("\n"), 200, "middle");
    expect(out).toContain("line-001");
    expect(out).toContain("line-100");
    expect(out).toContain("...[omitted ");
  });

  test("collapseRepeatedLines collapses noisy runs only when it saves chars", () => {
    const spam = [
      "start",
      ...Array.from({ length: 10 }, () => "retrying connection to upstream server..."),
      "}",
      "}",
      "}",
      "done",
    ].join("\n");
    const out = collapseRepeatedLines(spam);
    expect(out).toContain("retrying connection to upstream server...\n... [repeated 9 more times]");
    // Short runs where the note would be longer than the lines themselves stay verbatim
    expect(out).toContain("}\n}\n}");
    expect(out.endsWith("done")).toBe(true);
  });

  test("collapseTemplatedLines collapses repetitive warning runs across directories and preserves quotes", () => {
    const crlfWarnings = [
      "[stderr]",
      "warning: in the working copy of 'src/auth.ts', LF will be replaced by CRLF the next time Git touches it",
      "warning: in the working copy of 'src/index.ts', LF will be replaced by CRLF the next time Git touches it",
      "warning: in the working copy of 'tests/mcp.test.ts', LF will be replaced by CRLF the next time Git touches it",
      "warning: in the working copy of 'README.md', LF will be replaced by CRLF the next time Git touches it",
      "warning: in the working copy of 'package.json', LF will be replaced by CRLF the next time Git touches it",
      "Everything up-to-date",
    ].join("\n");

    const out = collapseTemplatedLines(crlfWarnings);
    expect(out).toBe(
      [
        "[stderr]",
        "warning: in the working copy of [5 items: 'src/auth.ts', 'src/index.ts', 'tests/mcp.test.ts', +2 more], LF will be replaced by CRLF the next time Git touches it",
        "Everything up-to-date",
      ].join("\n")
    );

    // Works with empty suffix when fixed prefix is long enough
    const trailingVar = [
      "WARNING: deprecated configuration option ignored: legacy_alpha",
      "WARNING: deprecated configuration option ignored: legacy_beta",
      "WARNING: deprecated configuration option ignored: legacy_gamma",
      "WARNING: deprecated configuration option ignored: other_delta",
    ].join("\n");
    expect(collapseTemplatedLines(trailingVar)).toBe(
      "WARNING: deprecated configuration option ignored: [4 items: legacy_alpha, legacy_beta, legacy_gamma, +1 more]"
    );

    // Integrates with compressCommandOutput only when compactOutput=true
    expect(compressCommandOutput(crlfWarnings, 24_000, true)).toContain("[5 items: 'src/auth.ts'");
    expect(compressCommandOutput(crlfWarnings, 24_000, false)).toBe(crlfWarnings);
  });

  test("collapseTemplatedLines leaves short runs, unrelated warnings, errors, and normal data untouched", () => {
    // 3 lines (< minRun of 4) stays verbatim
    const shortRun = [
      "warning: in the working copy of 'src/a.ts', LF will be replaced by CRLF the next time Git touches it",
      "warning: in the working copy of 'src/b.ts', LF will be replaced by CRLF the next time Git touches it",
      "warning: in the working copy of 'src/c.ts', LF will be replaced by CRLF the next time Git touches it",
    ].join("\n");
    expect(collapseTemplatedLines(shortRun)).toBe(shortRun);

    // Unrelated warnings sharing only "warning: " must NOT collapse
    const unrelated = [
      "warning: disk space is running low on volume C",
      "warning: peer dependency version mismatch detected",
      "warning: TLS certificate expires in 10 days",
      "warning: fallback cache directory is not writable",
    ].join("\n");
    expect(collapseTemplatedLines(unrelated)).toBe(unrelated);

    // Errors/failures and normal stdout data must NOT collapse
    const errorsAndData = [
      "src/a.ts(1,1): error TS2322: Type 'string' is not assignable to type 'number'.",
      "src/b.ts(2,1): error TS2322: Type 'string' is not assignable to type 'number'.",
      "src/c.ts(3,1): error TS2322: Type 'string' is not assignable to type 'number'.",
      "src/d.ts(4,1): error TS2322: Type 'string' is not assignable to type 'number'.",
      "warning: failed to resolve required dependency 'pkg-a' during build",
      "warning: failed to resolve required dependency 'pkg-b' during build",
      "warning: failed to resolve required dependency 'pkg-c' during build",
      "warning: failed to resolve required dependency 'pkg-d' during build",
      "User alice has active role editor in workspace",
      "User bob has active role editor in workspace",
      "User charlie has active role editor in workspace",
      "User dave has active role editor in workspace",
    ].join("\n");
    expect(collapseTemplatedLines(errorsAndData)).toBe(errorsAndData);
  });

  test("compressCommandOutput rescues diagnostic lines from omitted middle and respects compactOutput=false", () => {
    const lines: string[] = [];
    for (let i = 1; i <= 120; i++) {
      if (i === 55) lines.push("src/app.ts(12,5): error TS2322: Type 'string' is not assignable to type 'number'.");
      else if (i === 60 || i === 61) lines.push("TypeError: cannot read properties of undefined (reading 'id')");
      else if (i === 65) lines.push("completed build step with 0 errors");
      else lines.push(`info log entry number ${String(i).padStart(3, "0")} processing module payload`);
    }
    const raw = lines.join("\n");

    const compressed = compressCommandOutput(raw, 1200, true);
    expect(compressed).toContain("info log entry number 001");
    expect(compressed).toContain("info log entry number 120");
    expect(compressed).toContain("extracted 2 diagnostic line(s):");
    expect(compressed).toContain("L55: src/app.ts(12,5): error TS2322:");
    expect(compressed).toContain("L60: TypeError: cannot read properties of undefined (reading 'id') (×2)");
    expect(compressed).not.toContain("0 errors");

    const plain = compressCommandOutput(raw, 1200, false);
    expect(plain).toContain("...[omitted ");
    expect(plain).not.toContain("extracted ");
  });

  test("GitignoreMatcher handles globs, directories, and negation", () => {
    const matcher = GitignoreMatcher.fromContent("*.log\ncache/\n!important.log\n/root-only.txt\n");
    expect(matcher.isIgnored("debug.log", false)).toBe(true);
    expect(matcher.isIgnored("sub/debug.log", false)).toBe(true);
    expect(matcher.isIgnored("important.log", false)).toBe(false);
    expect(matcher.isIgnored("cache", true)).toBe(true);
    expect(matcher.isIgnored("cache", false)).toBe(false);
    expect(matcher.isIgnored("root-only.txt", false)).toBe(true);
    expect(matcher.isIgnored("nested/root-only.txt", false)).toBe(false);
  });

  test("compileIncludeFilter supports comma lists, brace globs, and caps exponential brace expansion", () => {
    const match = compileIncludeFilter("*.{ts,tsx},src/special/*.json")!;
    expect(match("src/app.ts")).toBe(true);
    expect(match("components/Btn.tsx")).toBe(true);
    expect(match("src/special/data.json")).toBe(true);
    expect(match("README.md")).toBe(false);

    // Adversarial brace pattern must terminate quickly and stay bounded
    const explosive = "{a,b}".repeat(25);
    const expanded = expandIncludePatterns(explosive);
    expect(expanded.length).toBeLessThanOrEqual(64);
  });

  test("buildSafeEnv forwards Windows runtime dirs and sets NO_COLOR when stripAnsi is on", () => {
    const env = buildSafeEnv("turbo", true, "win32", {
      PATH: "C:\\Windows",
      APPDATA: "C:\\Users\\Test\\AppData\\Roaming",
      LOCALAPPDATA: "C:\\Users\\Test\\AppData\\Local",
      SECRET_API_KEY: "should-not-leak",
    });
    expect(env.APPDATA).toBe("C:\\Users\\Test\\AppData\\Roaming");
    expect(env.LOCALAPPDATA).toBe("C:\\Users\\Test\\AppData\\Local");
    expect(env.NO_COLOR).toBe("1");
    expect(env.SECRET_API_KEY).toBeUndefined();
  });
});

describe("MCP tools optimizations", () => {
  let tmpDir: string;

  beforeAll(async () => {
    tmpDir = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), "mcp-tools-test-")));
    await fs.mkdir(path.join(tmpDir, "src", "nested"), { recursive: true });
    await fs.mkdir(path.join(tmpDir, "ignored_dir"), { recursive: true });
    await fs.writeFile(path.join(tmpDir, ".gitignore"), "ignored_dir/\n*.log\n");
    await fs.writeFile(path.join(tmpDir, "ignored_dir", "hidden.ts"), "export const secretMatch = 1;\n");
    await fs.writeFile(path.join(tmpDir, "debug.log"), "secretMatch in log\n");
    await fs.writeFile(path.join(tmpDir, "bun.lock"), "secretMatch in lockfile\n");
    await fs.writeFile(path.join(tmpDir, "binary.dat"), Buffer.from([0x00, 0x01, 0x02, 0x41]));
    await fs.writeFile(
      path.join(tmpDir, "src", "alpha.ts"),
      ["line 1", "const tokenHit = 'first';", "line 3", "line 4", "const tokenHit2 = 'second';"].join("\n")
    );
    await fs.writeFile(
      path.join(tmpDir, "src", "nested", "beta.md"),
      "tokenHit inside markdown\n"
    );
    await fs.writeFile(
      path.join(tmpDir, "src", "long.txt"),
      Array.from({ length: 30 }, (_, i) => `row ${i + 1}`).join("\n")
    );
    await fs.writeFile(
      path.join(tmpDir, "src", "crlf.txt"),
      "first line\r\nsecond line\r\nthird line\r\n"
    );
  });

  afterAll(async () => {
    await fs.rm(tmpDir, { recursive: true, force: true });
  });

  const makeRuntimeCfg = (overrides: Partial<RuntimeConfig> = {}): RuntimeConfig => ({
    port: 3456,
    publicUrl: "https://example.com",
    workspaces: new Map([["app", tmpDir]]),
    defaultWorkspace: "app",
    mode: "turbo",
    presets: new Set<CommandPreset>(["git-read"]),
    browserPrompts: false,
    headless: true,
    maxOutputChars: 24_000,
    maxReadLines: 10,
    respectGitignore: true,
    stripAnsi: true,
    compactOutput: true,
    activityLog: false,
    verboseLog: false,
    clipboard: false,
    allowSystemCommands: false,
    disabledTools: new Set(),
    ...overrides,
  });

  test("disabledTools controls registered tool list while keeping all tools by default", async () => {
    const defaultClient = await createTestClient(makeRuntimeCfg());
    const defaultNames = (await defaultClient.listTools()).tools.map((t: any) => t.name);
    expect(defaultNames.length).toBe(11);
    expect(defaultNames).toContain("read_file");
    expect(defaultNames).toContain("delete_file");
    expect(defaultNames).toContain("process");
    expect(defaultNames).not.toContain("start_process");
    expect(defaultNames).not.toContain("list_processes");
    expect(defaultNames).not.toContain("read_process_output");
    expect(defaultNames).not.toContain("stop_process");
    expect(defaultNames).toContain("read_image");
    await defaultClient.close();

    const customClient = await createTestClient(
      makeRuntimeCfg({ disabledTools: new Set(["delete_file", "move_file"]) })
    );
    const customNames = (await customClient.listTools()).tools.map((t: any) => t.name);
    expect(customNames.length).toBe(9);
    expect(customNames).not.toContain("delete_file");
    expect(customNames).not.toContain("move_file");
    await customClient.close();
  });

  test("list_files supports compact recursive tree, filename pattern filter, and respects .gitignore", async () => {
    const client = await createTestClient(makeRuntimeCfg());
    const res = await client.callTool("list_files", { depth: 3 });
    const text = res.content[0].text as string;
    expect(text).toContain("src/");
    expect(text).toContain("  alpha.ts");
    expect(text).toContain("    beta.md");
    expect(text).not.toContain("ignored_dir");
    expect(text).not.toContain("debug.log");

    // Pattern search walks recursively by default (depth 10) and returns relative file paths only
    const matched = await client.callTool("list_files", { pattern: "*.{ts,md}" });
    const matchedText = matched.content[0].text as string;
    expect(matchedText).toContain("src/alpha.ts");
    expect(matchedText).toContain("src/nested/beta.md");
    expect(matchedText).not.toContain("src/long.txt");
    expect(matchedText).not.toContain("ignored_dir");

    // Deeply nested file (depth 7) is found by pattern without passing explicit depth
    const deepDir = path.join(tmpDir, "a", "b", "c", "d", "e", "f");
    await fs.mkdir(deepDir, { recursive: true });
    await fs.writeFile(path.join(deepDir, "deep-target.ts"), "export const deep = true;\n");
    // Also verify unreadable subdirectories are skipped cleanly (when not running as root)
    const lockedDir = path.join(tmpDir, "a", "locked-sub");
    await fs.mkdir(lockedDir, { recursive: true });
    const canTestChmod = process.platform !== "win32" && typeof process.getuid === "function" && process.getuid() !== 0;
    if (canTestChmod) await fs.chmod(lockedDir, 0o000);
    try {
      const deepMatch = await client.callTool("list_files", { pattern: "deep-target.ts" });
      expect(deepMatch.content[0].text).toBe("a/b/c/d/e/f/deep-target.ts");
    } finally {
      if (canTestChmod) await fs.chmod(lockedDir, 0o755);
      await fs.rm(path.join(tmpDir, "a"), { recursive: true, force: true });
    }

    // Pattern search skips symlinks (so workspace-escaping symlinks aren't emitted as matches)
    const linkPath = path.join(tmpDir, "linked-match.ts");
    let linkCreated = false;
    try {
      await fs.symlink(path.join(tmpDir, "src", "alpha.ts"), linkPath);
      linkCreated = true;
    } catch {
      // Symlinks may require elevated privileges on Windows
    }
    if (linkCreated) {
      try {
        const resLink = await client.callTool("list_files", { pattern: "linked-match.ts" });
        expect(resLink.content[0].text).toBe("No matching files found.");
      } finally {
        await fs.unlink(linkPath).catch(() => {});
      }
    }

    const none = await client.callTool("list_files", { pattern: "*.rs" });
    expect(none.content[0].text).toBe("No matching files found.");
    await client.close();
  });

  test("search_files groups hits, filters by include/filesOnly/contextLines, skips gitignore & lockfiles", async () => {
    const client = await createTestClient(makeRuntimeCfg());

    const res = await client.callTool("search_files", { pattern: "tokenHit", include: "*.ts" });
    const text = res.content[0].text as string;
    expect(text).toContain("src/alpha.ts:");
    expect(text).toContain("  2: const tokenHit");
    expect(text).not.toContain("beta.md");

    const summary = await client.callTool("search_files", { pattern: "tokenHit", filesOnly: true });
    expect(summary.content[0].text).toContain("src/alpha.ts (2)");
    expect(summary.content[0].text).toContain("src/nested/beta.md (1)");

    const withCtx = await client.callTool("search_files", {
      pattern: "tokenHit",
      include: "*.ts",
      contextLines: 1,
    });
    expect(withCtx.content[0].text).toContain("1- line 1");
    expect(withCtx.content[0].text).toContain("2: const tokenHit");

    const skipped = await client.callTool("search_files", { pattern: "secretMatch" });
    expect(skipped.content[0].text).toBe("No matches found.");
    await client.close();
  });

  test("read_file enforces maxReadLines with continuation hint and honors explicit endLine", async () => {
    const client = await createTestClient(makeRuntimeCfg({ maxReadLines: 10 }));

    const capped = await client.callTool("read_file", { filePath: "src/long.txt" });
    const cappedText = capped.content[0].text as string;
    expect(cappedText).toContain("lines 1-10 of 30 · capped at 10 lines; pass startLine=11 to continue");
    expect(cappedText).toContain("10: row 10");
    expect(cappedText).not.toContain("11: row 11");

    const explicit = await client.callTool("read_file", {
      filePath: "src/long.txt",
      startLine: 11,
      endLine: 25,
    });
    expect(explicit.content[0].text).toContain("lines 11-25 of 30]");
    expect(explicit.content[0].text).toContain("25: row 25");

    const toEof = await client.callTool("read_file", {
      filePath: "src/long.txt",
      endLine: 0,
    });
    expect(toEof.content[0].text).toContain("lines 1-30 of 30]");
    expect(toEof.content[0].text).toContain("30: row 30");

    const sliceToEof = await client.callTool("read_file", {
      filePath: "src/long.txt",
      startLine: 25,
      endLine: 0,
    });
    expect(sliceToEof.content[0].text).toContain("lines 25-30 of 30]");
    expect(sliceToEof.content[0].text).not.toContain("24: row 24");

    const bin = await client.callTool("read_file", { filePath: "binary.dat" });
    expect(bin.isError).toBe(true);
    expect(bin.content[0].text).toContain("binary file");
    await client.close();
  });

  test("read_file batches reads via files[], isolates per-file errors, and fairly budgets large batches", async () => {
    const client = await createTestClient(makeRuntimeCfg({ maxReadLines: 5 }));
    const res = await client.callTool("read_file", {
      files: [
        { filePath: "src/alpha.ts", startLine: 1, endLine: 2 },
        { filePath: "src/missing.ts" },
      ],
    });
    const text = res.content[0].text as string;
    expect(text).toContain("[src/alpha.ts · lines 1-2 of 5]");
    expect(text).toContain("[src/missing.ts · ERROR:");

    const missingArgs = await client.callTool("read_file", {});
    expect(missingArgs.isError).toBe(true);
    expect(missingArgs.content[0].text).toContain("Provide either filePath or a non-empty files array.");
    await client.close();

    // Fair-share water-filling: a large first file must not starve a small second file
    const budgetedClient = await createTestClient(makeRuntimeCfg({ maxOutputChars: 360, maxReadLines: 50 }));
    const fairRes = await budgetedClient.callTool("read_file", {
      files: [
        { filePath: "src/long.txt", endLine: 0 },
        { filePath: "src/nested/beta.md" },
      ],
    });
    const fairText = fairRes.content[0].text as string;
    expect(fairText).toContain("[src/long.txt");
    expect(fairText).toContain("batch cap: omitted");
    expect(fairText).toContain("pass startLine=");
    expect(fairText).toContain("[src/nested/beta.md · lines 1-2 of 2]");
    expect(fairText).toContain("tokenHit inside markdown");
    await budgetedClient.close();

    // Direct unit check on formatBatchReadOutput water-filling + synced header + tiny-cap fallback
    const entries = [
      {
        filePath: "big.ts",
        text:
          "[big.ts · lines 1-20 of 20 · capped at 20 lines; pass startLine=21 to continue]\n" +
          Array.from({ length: 20 }, (_, i) => `${i + 1}: ${"x".repeat(30)}`).join("\n"),
      },
      { filePath: "small.ts", text: "[small.ts · lines 1-1 of 1]\n1: tiny" },
    ];
    const fairOut = formatBatchReadOutput(entries, 300);
    expect(fairOut).toContain("[small.ts · lines 1-1 of 1]\n1: tiny");
    expect(fairOut).toContain("batch cap: omitted");
    expect(fairOut.length).toBeLessThanOrEqual(300);
    // Header end line matches the actual truncated line and startLine continuation hint
    const nextMatch = /pass startLine=(\d+) to continue/.exec(fairOut);
    expect(nextMatch).toBeTruthy();
    const expectedEnd = Number(nextMatch![1]) - 1;
    expect(fairOut).toContain(`[big.ts · lines 1-${expectedEnd} of 20]`);
    expect(fairOut).not.toContain("lines 1-20 of 20");

    const tinyOut = formatBatchReadOutput(entries, 80);
    expect(tinyOut).toContain("omitted: small.ts");
  });

  test("formatBatchReadDetail lists filenames comma-separated and truncates large batches", () => {
    expect(
      formatBatchReadDetail([{ filePath: "src/a.ts" }, { filePath: "src/b.ts" }, { filePath: "src/c.ts" }])
    ).toBe("src/a.ts, src/b.ts, src/c.ts");

    // Deduplicates multiple slices of the same file
    expect(
      formatBatchReadDetail([
        { filePath: "src/tools.ts" },
        { filePath: "src/tools.ts" },
        { filePath: "src/jail.ts" },
      ])
    ).toBe("src/tools.ts, src/jail.ts");

    // Exactly at default cap (8) shows all without overflow suffix
    const eight = Array.from({ length: 8 }, (_, i) => ({ filePath: `f${i + 1}.ts` }));
    expect(formatBatchReadDetail(eight)).toBe("f1.ts, f2.ts, f3.ts, f4.ts, f5.ts, f6.ts, f7.ts, f8.ts");

    // Exceeding default cap shows first 8 + remaining count and total
    const ten = Array.from({ length: 10 }, (_, i) => ({ filePath: `f${i + 1}.ts` }));
    expect(formatBatchReadDetail(ten)).toBe(
      "f1.ts, f2.ts, f3.ts, f4.ts, f5.ts, f6.ts, f7.ts, f8.ts, +2 more (10 files)"
    );
  });

  test("read_file batch activity log includes filenames", async () => {
    const logged: string[] = [];
    const origLog = console.log;
    console.log = (...args: unknown[]) => {
      logged.push(args.map(String).join(" "));
    };
    try {
      const client = await createTestClient(makeRuntimeCfg({ activityLog: true }));
      await client.callTool("read_file", {
        files: [{ filePath: "src/alpha.ts" }, { filePath: "src/long.txt" }],
      });
      await client.close();
    } finally {
      console.log = origLog;
    }
    expect(logged.some((line) => line.includes("read_file") && line.includes("src/alpha.ts, src/long.txt"))).toBe(true);
  });

  test("edit_file supports atomic multi-edits, CRLF preservation, and literal $& replacement", async () => {
    const client = await createTestClient(makeRuntimeCfg());

    // Atomic rollback if second edit fails
    const failed = await client.callTool("edit_file", {
      filePath: "src/crlf.txt",
      edits: [
        { oldText: "first line", newText: "SHOULD NOT PERSIST" },
        { oldText: "nonexistent text", newText: "x" },
      ],
    });
    expect(failed.isError).toBe(true);
    expect(await fs.readFile(path.join(tmpDir, "src", "crlf.txt"), "utf8")).toBe(
      "first line\r\nsecond line\r\nthird line\r\n"
    );

    // Multi-edit with LF oldText against CRLF file + literal $&
    const ok = await client.callTool("edit_file", {
      filePath: "src/crlf.txt",
      edits: [
        { oldText: "first line\nsecond line", newText: "one ($&)\ntwo" },
        { oldText: "third line", newText: "three" },
      ],
    });
    expect(ok.isError).toBeFalsy();
    expect(await fs.readFile(path.join(tmpDir, "src", "crlf.txt"), "utf8")).toBe(
      "one ($&)\r\ntwo\r\nthree\r\n"
    );
    await client.close();
  });

  test("avoids repeating full workspace list across every tool parameter", async () => {
    const multiCfg = makeRuntimeCfg({
      workspaces: new Map([
        ["app", tmpDir],
        ["nested", path.join(tmpDir, "src")],
      ]),
      defaultWorkspace: "app",
    });
    const client = await createTestClient(multiCfg);
    const { tools } = await client.listTools();
    const listWs = tools.find((t: any) => t.name === "list_workspaces");
    const readFile = tools.find((t: any) => t.name === "read_file");

    expect(listWs.description).toContain("available: app, nested");
    expect(listWs.description).toContain("mode: turbo");
    expect(readFile.inputSchema.properties.workspace.description).toBe('Workspace (default "app").');

    // Calling a non-default workspace and list_workspaces still works identically
    const wsOut = await client.callTool("list_workspaces", {});
    expect(wsOut.content[0].text).toContain("- app (default)");
    expect(wsOut.content[0].text).toContain("- nested");

    const fileOut = await client.callTool("read_file", { workspace: "nested", filePath: "alpha.ts", endLine: 1 });
    expect(fileOut.content[0].text).toContain("1: line 1");
    await client.close();
  });

  test("run_command avoids duplicate stderr on failure and strips ANSI", async () => {
    const client = await createTestClient(makeRuntimeCfg());
    const res = await client.callTool("run_command", {
      command: "bun -e \"console.error('\\x1b[31mBOOM_UNIQUE_ERR\\x1b[0m'); process.exit(2)\"",
    });
    expect(res.isError).toBe(true);
    const text = res.content[0].text as string;
    expect(text).toContain("Command failed (exit 2):");
    expect(text).not.toContain("\x1b[31m");
    const occurrences = text.split("BOOM_UNIQUE_ERR").length - 1;
    expect(occurrences).toBe(1);
    await client.close();
  });

  test("run_command passes args[] directly without shell interpolation in turbo mode", async () => {
    const client = await createTestClient(makeRuntimeCfg({ mode: "turbo" }));
    const res = await client.callTool("run_command", {
      command: "bun",
      args: ["-e", "const fn = x => x; console.log(fn('hello world > should_not_create'))"],
    });
    expect(res.isError).toBeUndefined();
    expect(res.content[0].text).toContain("hello world > should_not_create");
    const createdFile = await fs
      .stat(path.join(tmpDir, "should_not_create"))
      .then(() => true, () => false);
    expect(createdFile).toBe(false);

    // edit_file rejects binary files before decoding/editing
    const binPath = path.join(tmpDir, "temp-bin.dat");
    await fs.writeFile(binPath, Buffer.from([0x41, 0x42, 0x00, 0x43, 0x44]));
    try {
      const binEdit = await client.callTool("edit_file", {
        filePath: "temp-bin.dat",
        oldText: "AB",
        newText: "XY",
      });
      expect(binEdit.isError).toBe(true);
      expect(binEdit.content[0].text).toContain("binary file");
    } finally {
      await fs.unlink(binPath).catch(() => {});
    }

    // run_command and process(action="start") reject non-directory cwd with a clear error
    const badRunCwd = await client.callTool("run_command", {
      command: "echo",
      args: ["hi"],
      cwd: "src/alpha.ts",
    });
    expect(badRunCwd.isError).toBe(true);
    expect(badRunCwd.content[0].text).toContain("is not a directory");

    const badProcCwd = await client.callTool("process", {
      action: "start",
      command: "echo",
      args: ["hi"],
      cwd: "src/alpha.ts",
    });
    expect(badProcCwd.isError).toBe(true);
    expect(badProcCwd.content[0].text).toContain("is not a directory");

    await client.close();
  });

  test("delete_file moves files to recoverable trash and move_file refuses directories and overwriting", async () => {
    const trashRoot = await fs.mkdtemp(path.join(os.tmpdir(), "mcp-trash-test-"));
    const client = await createTestClient(makeRuntimeCfg({ mode: "turbo", trashDir: trashRoot }));
    try {
      await fs.writeFile(path.join(tmpDir, "move-src.txt"), "source content");
      await fs.writeFile(path.join(tmpDir, "move-existing.txt"), "do not clobber");

      const delDir = await client.callTool("delete_file", { filePath: "src" });
      expect(delDir.isError).toBe(true);
      expect(delDir.content[0].text).toContain("not a regular file");

      const moveDir = await client.callTool("move_file", { fromPath: "src", toPath: "src-moved" });
      expect(moveDir.isError).toBe(true);
      expect(moveDir.content[0].text).toContain("not a regular file");

      const clobber = await client.callTool("move_file", {
        fromPath: "move-src.txt",
        toPath: "move-existing.txt",
      });
      expect(clobber.isError).toBe(true);
      expect(clobber.content[0].text).toContain("Refusing to overwrite existing path");
      expect(await fs.readFile(path.join(tmpDir, "move-existing.txt"), "utf8")).toBe("do not clobber");

      const okMove = await client.callTool("move_file", {
        fromPath: "move-src.txt",
        toPath: "move-dest.txt",
      });
      expect(okMove.isError).toBeUndefined();
      expect(await fs.readFile(path.join(tmpDir, "move-dest.txt"), "utf8")).toBe("source content");

      const delDest = await client.callTool("delete_file", { filePath: "move-dest.txt" });
      expect(delDest.isError).toBeUndefined();
      const delMsg = delDest.content[0].text as string;
      expect(delMsg).toContain("Moved move-dest.txt to recoverable trash:");
      const trashedPath = delMsg.split("recoverable trash: ")[1]!.trim();
      expect(trashedPath.startsWith(trashRoot)).toBe(true);
      expect(await fs.readFile(trashedPath, "utf8")).toBe("source content");
      const stillInWorkspace = await fs
        .stat(path.join(tmpDir, "move-dest.txt"))
        .then(() => true, () => false);
      expect(stillInWorkspace).toBe(false);

      const delExisting = await client.callTool("delete_file", { filePath: "move-existing.txt" });
      expect(delExisting.isError).toBeUndefined();
    } finally {
      await client.close();
      await fs.rm(trashRoot, { recursive: true, force: true });
    }
  });

  test("trash supports MCP_TRASH_DIR=off direct unlink and prunes aged or excess entries", async () => {
    expect(resolveTrashDir("off")).toBeNull();
    expect(resolveTrashDir("0")).toBeNull();
    expect(resolveTrashDir("false")).toBeNull();

    // Direct unlink when trashDir is disabled
    const directClient = await createTestClient(makeRuntimeCfg({ mode: "turbo", trashDir: "off" }));
    try {
      await fs.writeFile(path.join(tmpDir, "direct-del.txt"), "bye");
      const res = await directClient.callTool("delete_file", { filePath: "direct-del.txt" });
      expect(res.isError).toBeUndefined();
      expect(res.content[0].text).toBe("Deleted direct-del.txt");
      const exists = await fs.stat(path.join(tmpDir, "direct-del.txt")).then(() => true, () => false);
      expect(exists).toBe(false);
    } finally {
      await directClient.close();
    }

    // Prune aged & excess trash entries
    const wsTrash = await fs.mkdtemp(path.join(os.tmpdir(), "mcp-prune-test-"));
    try {
      const now = Date.now();
      const oldDir = path.join(wsTrash, "old-entry");
      const keep1 = path.join(wsTrash, "keep-1");
      const keep2 = path.join(wsTrash, "keep-2");
      const keep3 = path.join(wsTrash, "keep-3");
      for (const d of [oldDir, keep1, keep2, keep3]) {
        await fs.mkdir(d, { recursive: true });
      }
      const oldTime = new Date(now - 20 * 24 * 60 * 60 * 1000);
      await fs.utimes(oldDir, oldTime, oldTime);
      await fs.utimes(keep1, new Date(now - 3000), new Date(now - 3000));
      await fs.utimes(keep2, new Date(now - 2000), new Date(now - 2000));
      await fs.utimes(keep3, new Date(now - 1000), new Date(now - 1000));

      const removed = await pruneTrashDir(wsTrash, { maxAgeMs: 14 * 24 * 60 * 60 * 1000, maxEntries: 2, nowMs: now });
      expect(removed).toBe(2); // oldDir (aged) + keep1 (excess oldest)
      const remaining = (await fs.readdir(wsTrash)).sort();
      expect(remaining).toEqual(["keep-2", "keep-3"]);
    } finally {
      await fs.rm(wsTrash, { recursive: true, force: true });
    }
  });

  test("two-tier command guard blocks catastrophic/jail-escaping commands, escalates risky dev commands, and avoids false positives", async () => {
    const blockedCases: Array<[string, string[]]> = [
      ["rm -rf /", []],
      ["rm -rf ~", []],
      ["rm -rf ~/", []],
      ["rm -rf ~/*", []],
      ["rmdir /s /q C:\\", []],
      ["Remove-Item -Recurse -Force D:\\", []],
      ["del /f /s /q C:\\*", []],
      ["echo ok && rm -rf ~", []],
      ["rm", ["-rf", ".."]],
      ["rm", ["-rf", "."]],
      ["rm", ["-rf", ".git"]],
      ["rm", ["-rf", ".GIT"]],
      ["rm", [".env"]],
      ["rm", [".mcp-tokens.json"]],
      ["rm", [".mcp-config.json"]],
      ["format C:", []],
      ["diskpart", []],
      ["dd if=/dev/zero of=/dev/sda", []],
      ["cmd", ["/c", "rmdir /s /q C:\\Windows"]],
      ["rm -rf *", []],
      ["del /f /q *.*", []],
      ["rm -rf .*", []],
      ["cd .. && rm -rf app", []],
      ["(cd .. && rm -rf app)", []],
      ["echo pwn > ../outside.txt", []],
      ["echo pwn > .git/config", []],
      ["echo SECRET=1 > .env", []],
      ["echo x > .mcp-tokens.json", []],
      ["echo $(rm -rf ..)", []],
      ["echo `rm -rf /`", []],
      ["FOO=1 rm -rf /", []],
      ["env rm -rf ..", []],
      ["sudo rm -rf /", []],
      ["timeout 10 rm -rf ..", []],
      ['bash -lc "rm -rf /"', []],
      ['cmd /c"rmdir /s /q C:\\"', []],
      ["powershell", ["-EncodedCommand", "ZQBjAGgAbwA="]],
      ["r^m^d^i^r /s /q C:\\", []],
      ["Remove-Item", ["-Path:C:\\Windows", "-Recurse", "-Force"]],
      ["git", ["-C", "..", "status"]],
      ["find", [".", "-delete"]],
      ["find", ["..", "-name", "*.tmp", "-delete"]],
      ["mv", ["src/alpha.ts", "../outside.ts"]],
      ["mv", [".git", "backup"]],
      ["mv", [".env", "leak.txt"]],
      // Compound command: block MUST win over confirm
      ["git reset --hard && rm -rf /", []],
    ];

    for (const [cmd, args] of blockedCases) {
      const verdict = evaluateCommandSafety(cmd, args, tmpDir, tmpDir, "turbo");
      expect(verdict.action).toBe("block");
    }

    // Tier 2: risky dev commands escalate to "confirm" in jailed modes (and allow in full)
    const confirmCases: Array<[string, string[]]> = [
      ["git", ["clean", "-fdx"]],
      ["git", ["clean", "-f"]],
      ["git", ["reset", "--hard"]],
      ["git", ["push", "--force"]],
      ["git", ["push", "-f", "origin", "main"]],
      ["robocopy", ["empty", "target", "/MIR"]],
      ["rsync", ["-a", "--delete", "a/", "b/"]],
      ["find", [".", "-exec", "rm", "-rf", "{}", "+"]],
      ["echo foo | xargs rm -rf", []],
    ];
    for (const [cmd, args] of confirmCases) {
      expect(evaluateCommandSafety(cmd, args, tmpDir, tmpDir, "turbo").action).toBe("confirm");
      expect(evaluateCommandSafety(cmd, args, tmpDir, tmpDir, "full").action).toBe("allow");
    }

    // False-positive regression checks (all fixed vs PR #3)
    const allowedInTurbo: Array<[string, string[]]> = [
      ["rm", ["-rf", "dist/cache"]],
      ["bun", ["run", "format"]],
      ["git", ["clean", "-n"]],
      ["git", ["push", "--force-with-lease"]],
      ["echo ok > dist/out.log", []],
      ["echo ok > /dev/null", []],
      ["echo ok 2>&1", []],
      // mv into workspace root (.) as destination
      ["mv", ["src/alpha.ts", "."]],
      // filtered find . -delete
      ["find", [".", "-name", "*.tmp", "-delete"]],
      // scoped subshell cd .. does NOT leak to sibling command
      ["(cd .. && ls) && rm -rf dist/cache", []],
      // escaped double quote inside double quotes does NOT break redirection parsing
      ['echo "hello \\" > ../outside.txt"', []],
    ];
    for (const [cmd, args] of allowedInTurbo) {
      expect(evaluateCommandSafety(cmd, args, tmpDir, tmpDir, "turbo").action).toBe("allow");
    }

    // Subpaths under ~ / $HOME are allowed in full mode (only exact ~ / $HOME is catastrophic)
    expect(evaluateCommandSafety("rm ~/my-project/tmp.log", [], tmpDir, tmpDir, "full").action).toBe("allow");
    expect(evaluateCommandSafety("echo hi > ~/test.log", [], tmpDir, tmpDir, "full").action).toBe("allow");
    expect(evaluateCommandSafety("rm -rf ~", [], tmpDir, tmpDir, "full").action).toBe("block");
    expect(evaluateCommandSafety("rm ~/my-project/tmp.log", [], tmpDir, tmpDir, "turbo").action).toBe("block");

    // End-to-end MCP check: Tier 1 hard-blocked, Tier 2 prompts and respects denial/approval
    const prompts: string[] = [];
    const denyClient = await createTestClient(makeRuntimeCfg({ mode: "turbo" }), undefined, async (key, summary) => {
      prompts.push(`${key}|${summary}`);
      return false;
    });
    try {
      const blocked = await denyClient.callTool("run_command", { command: "rm -rf /" });
      expect(blocked.isError).toBe(true);
      expect(blocked.content[0].text).toMatch(/Blocked dangerous command/i);
      expect(prompts.length).toBe(0);

      const deniedConfirm = await denyClient.callTool("run_command", {
        command: "git",
        args: ["reset", "--hard"],
      });
      expect(deniedConfirm.isError).toBe(true);
      expect(deniedConfirm.content[0].text).toMatch(/Destructive command denied/i);
      expect(prompts.length).toBe(1);
      expect(prompts[0]).toContain("destructive:git-reset-hard|");
    } finally {
      await denyClient.close();
    }
  });
});

describe("diff preview & verbose log config", () => {
  test("computeCompactDiff tracks additions, removals, and context lines", () => {
    const before = ["line1", "line2", "old", "line4", "line5", "line6", "line7", "line8"].join("\n");
    const after = ["line1", "line2", "new1", "new2", "line4", "line5", "line6", "line7", "line8"].join("\n");
    const diff = computeCompactDiff(before, after, 1);
    expect(diff.added).toBe(2);
    expect(diff.removed).toBe(1);
    expect(formatDiffStats(diff)).toBe("+2 -1");
    expect(diff.lines).toEqual(["  line2", "- old", "+ new1", "+ new2", "  line4"]);
  });

  test("formatDiffForTerminal caps output and supports plain mode", () => {
    const before = Array.from({ length: 10 }, (_, i) => `a${i}`).join("\n");
    const after = Array.from({ length: 10 }, (_, i) => `b${i}`).join("\n");
    const diff = computeCompactDiff(before, after);
    const out = formatDiffForTerminal(diff, 4, false);
    expect(out).toContain("- a0");
    expect(out).toContain("+16 more lines");
    expect(out).not.toContain("\x1b[");
  });

  test("resolveOptimizationConfig parses verbose flag and MCP_VERBOSE env", () => {
    const defaultOpt = resolveOptimizationConfig({}, {}, {});
    expect(defaultOpt.verboseLog).toBe(false);

    const flagOpt = resolveOptimizationConfig(parseCliArgs(["--verbose"]), {}, {});
    expect(flagOpt.verboseLog).toBe(true);

    const envOpt = resolveOptimizationConfig({}, { MCP_VERBOSE: "1" }, {});
    expect(envOpt.verboseLog).toBe(true);

    const offOpt = resolveOptimizationConfig(parseCliArgs(["--no-verbose"]), { MCP_VERBOSE: "1" }, {});
    expect(offOpt.verboseLog).toBe(false);
  });
});

describe("command activity log formatting", () => {
  test("formatCommandForLog keeps multiline and long commands single-line with ellipsis and line count", () => {
    expect(formatCommandForLog("curl -s http://192.168.1.1/")).toBe("curl -s http://192.168.1.1/");

    // Heredoc / multiline commands collapse to first line + (+N lines)
    expect(
      formatCommandForLog("python3 - << 'EOF'\nimport urllib.request\nprint('ok')\nEOF")
    ).toBe("python3 - << 'EOF' (+3 lines)");

    // Singular (+1 line) and CRLF normalization
    expect(formatCommandForLog("echo one\r\necho two\r\n")).toBe("echo one (+1 line)");

    // Long single-line commands truncate cleanly with ellipsis and no trailing space
    const longSingle = `bash -lc echo "=== ROUTER ARP ==="; ip neigh show 192.168.1.1; echo "=== ROUTER EXTRA ==="`;
    const formattedSingle = formatCommandForLog(longSingle, 80);
    expect(formattedSingle.length).toBeLessThanOrEqual(80);
    expect(formattedSingle.endsWith("…")).toBe(true);
    expect(formattedSingle).not.toMatch(/ …$/);
    expect(formattedSingle).not.toContain("\n");

    // Long first line + extra lines preserves the (+N lines) suffix within maxLen
    const longMulti = `python3 -c import urllib.request, urllib.parse, http.cookiejar, base64, re, json\n\ncj = 1\nprint(cj)`;
    const formattedMulti = formatCommandForLog(longMulti, 80);
    expect(formattedMulti.length).toBeLessThanOrEqual(80);
    expect(formattedMulti).toContain("… (+3 lines)");
    expect(formattedMulti).not.toContain("\n");

    // Strips tabs, control chars, and ANSI escapes
    expect(formatCommandForLog("\x1b[31mecho\t\thello\x07\x1b[0m")).toBe("echo hello");
  });

  test("run_command activity log stays single-line for multiline commands", async () => {
    const tmpDir = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), "mcp-cmdlog-test-")));
    const logged: string[] = [];
    const origLog = console.log;
    console.log = (...args: unknown[]) => {
      logged.push(args.map(String).join(" "));
    };
    try {
      const cfg: RuntimeConfig = {
        port: 3456,
        publicUrl: "https://test.example.com",
        workspaces: new Map([["app", tmpDir]]),
        defaultWorkspace: "app",
        mode: "turbo",
        presets: new Set(),
        customPresets: {},
        browserPrompts: false,
        headless: true,
        compactOutput: true,
        maxReadLines: 400,
        maxOutputChars: 16000,
        respectGitignore: true,
        stripAnsi: true,
        activityLog: true,
        verboseLog: false,
        clipboard: false,
        allowSystemCommands: false,
        disabledTools: new Set(),
      };
      const client = await createTestClient(cfg);
      await client.callTool("run_command", {
        command: "echo line1\necho line2\necho line3",
      });
      await client.close();
    } finally {
      console.log = origLog;
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
    const entry = logged.find((line) => line.includes("run_command"));
    expect(entry).toBeDefined();
    expect(entry!).not.toContain("\n");
    expect(entry!).not.toContain("\r");
    expect(entry!).toContain("echo line1 (+2 lines)");
    expect(entry!).toContain("exit 0");
  });
});

describe("ripgrep search backend", () => {
  test("matches, respects filesOnly/contextLines/include, and blocks .env when rg is installed", async () => {
    if (!(await isRipgrepAvailable())) return;
    const tmpDir = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), "mcp-rg-test-")));
    try {
      await fs.writeFile(path.join(tmpDir, "a.ts"), "line1\nNEEDLE_TOKEN\nline3\n");
      await fs.writeFile(path.join(tmpDir, "b.js"), "NEEDLE_TOKEN\n");
      await fs.writeFile(path.join(tmpDir, ".env"), "SECRET=NEEDLE_TOKEN\n");
      await fs.writeFile(path.join(tmpDir, ".env.example"), "EXAMPLE=NEEDLE_TOKEN\n");

      const res = await searchWithRipgrep({
        root: tmpDir,
        startDir: tmpDir,
        pattern: "NEEDLE_TOKEN",
        isRegex: false,
        respectGitignore: true,
        filesOnly: false,
        contextLines: 1,
        maxResults: 20,
        blockSensitiveEnv: true,
        include: "*.ts,.env*",
        includeFilter: compileIncludeFilter("*.ts,.env*"),
      });

      expect(res).not.toBeNull();
      const files = res!.grouped.map((g) => g.rel).sort();
      expect(files).toEqual(["a.ts"]);

      // Verify --iglob arguments are forwarded before negative security/noise exclusions
      const rgArgs = buildRgArgs({
        root: tmpDir,
        startDir: tmpDir,
        pattern: "NEEDLE_TOKEN",
        isRegex: false,
        respectGitignore: true,
        filesOnly: false,
        contextLines: 0,
        maxResults: 20,
        blockSensitiveEnv: true,
        include: "*.{ts,tsx}",
        includeFilter: compileIncludeFilter("*.{ts,tsx}"),
      });
      const tsGlobIdx = rgArgs.indexOf("--iglob=*.ts");
      const tsxGlobIdx = rgArgs.indexOf("--iglob=*.tsx");
      const envExclIdx = rgArgs.indexOf("--iglob=!.env");
      expect(tsGlobIdx).toBeGreaterThan(-1);
      expect(tsxGlobIdx).toBeGreaterThan(-1);
      expect(envExclIdx).toBeGreaterThan(tsxGlobIdx);
      expect(rgArgs).toContain("--iglob=!*.min.js");
      expect(rgArgs).toContain("--max-count=20");

      const filesOnlyArgs = buildRgArgs({
        root: tmpDir,
        startDir: tmpDir,
        pattern: "NEEDLE_TOKEN",
        isRegex: false,
        respectGitignore: true,
        filesOnly: true,
        contextLines: 0,
        maxResults: 20,
        blockSensitiveEnv: true,
        includeFilter: null,
      });
      expect(filesOnlyArgs.some((a) => a.startsWith("--max-count="))).toBe(false);

      // Verify capping at maxResults with contextLines does not leak orphan context lines from later matches
      await fs.writeFile(
        path.join(tmpDir, "many.ts"),
        [
          "ctx 1",
          "export const m1 = 1;",
          "ctx 3",
          "filler 4",
          "ctx 5",
          "export const m2 = 2;",
          "ctx 7",
          "filler 8",
          "ctx 9",
          "export const m3 = 3;",
          "ctx 11",
          "filler 12",
          "ctx 13",
          "export const m4 = 4;",
          "ctx 15",
        ].join("\n")
      );
      const cappedCtxRes = await searchWithRipgrep({
        root: tmpDir,
        startDir: tmpDir,
        pattern: "export",
        isRegex: false,
        respectGitignore: true,
        filesOnly: false,
        contextLines: 1,
        maxResults: 2,
        blockSensitiveEnv: true,
        include: "many.ts",
        includeFilter: compileIncludeFilter("many.ts"),
      });
      expect(cappedCtxRes).not.toBeNull();
      expect(cappedCtxRes!.totalCollected).toBe(2);
      expect(cappedCtxRes!.grouped).toHaveLength(1);
      const renderedMany = cappedCtxRes!.grouped[0]!.lines.join("\n");
      expect(renderedMany).toContain("1- ctx 1");
      expect(renderedMany).toContain("2: export const m1 = 1;");
      expect(renderedMany).toContain("3- ctx 3");
      expect(renderedMany).toContain("5- ctx 5");
      expect(renderedMany).toContain("6: export const m2 = 2;");
      expect(renderedMany).toContain("7- ctx 7");
      expect(renderedMany).not.toContain("ctx 9");
      expect(renderedMany).not.toContain("m3");
      expect(renderedMany).not.toContain("ctx 11");
      expect(renderedMany).not.toContain("ctx 13");
      expect(renderedMany).not.toContain("m4");

      // Multi-file cap: rg returns up to maxResults per file, so the parser must also strip context
      // belonging to matches dropped across files once global maxResults is reached.
      await fs.writeFile(
        path.join(tmpDir, "multi-a.ts"),
        ["a1", "MULTI_HIT_1", "a3", "a4", "a5", "MULTI_HIT_2", "a7"].join("\n")
      );
      await fs.writeFile(
        path.join(tmpDir, "multi-b.ts"),
        ["b1", "MULTI_HIT_3", "b3", "b4", "b5", "MULTI_HIT_4", "b7"].join("\n")
      );
      const multiCapped = await searchWithRipgrep({
        root: tmpDir,
        startDir: tmpDir,
        pattern: "MULTI_HIT",
        isRegex: false,
        respectGitignore: true,
        filesOnly: false,
        contextLines: 1,
        maxResults: 3,
        blockSensitiveEnv: true,
        include: "multi-*.ts",
        includeFilter: compileIncludeFilter("multi-*.ts"),
      });
      expect(multiCapped).not.toBeNull();
      expect(multiCapped!.totalCollected).toBe(3);
      for (const fileHit of multiCapped!.grouped) {
        const matchCount = fileHit.lines.filter((l) => /^\s+\d+: /.test(l)).length;
        expect(matchCount).toBe(fileHit.totalHits);
        // Each match with contextLines=1 contributes at most 3 lines (+ optional "--" separator)
        expect(fileHit.lines.length).toBeLessThanOrEqual(matchCount * 4);
      }

      // Subdirectory prefix stripping and safe fallback for cross-dir path globs
      expect(buildRipgrepIncludeGlobs("src/*.ts", "/repo", "/repo/src")).toEqual(["*.ts"]);
      expect(buildRipgrepIncludeGlobs("other/*.ts", "/repo", "/repo/src")).toEqual([]);

      const filesOnlyRes = await searchWithRipgrep({
        root: tmpDir,
        startDir: tmpDir,
        pattern: "NEEDLE_TOKEN",
        isRegex: false,
        respectGitignore: true,
        filesOnly: true,
        contextLines: 0,
        maxResults: 20,
        blockSensitiveEnv: true,
        includeFilter: null,
      });
      expect(filesOnlyRes!.grouped.map((g) => g.rel).sort()).toEqual(["a.ts", "b.js"]);

      const noneRes = await searchWithRipgrep({
        root: tmpDir,
        startDir: tmpDir,
        pattern: "NO_SUCH_TOKEN_XYZ",
        isRegex: false,
        respectGitignore: true,
        filesOnly: false,
        contextLines: 0,
        maxResults: 20,
        blockSensitiveEnv: true,
        includeFilter: null,
      });
      expect(noneRes).toEqual({ grouped: [], totalCollected: 0 });
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });
});

describe("tunnel helpers", () => {
  test("parseTunnelProvider accepts tailscale/cloudflared and rejects unknown values", () => {
    expect(parseTunnelProvider(undefined)).toBeUndefined();
    expect(parseTunnelProvider("")).toBeUndefined();
    expect(parseTunnelProvider("tailscale")).toBe("tailscale");
    expect(parseTunnelProvider("CLOUDFLARED")).toBe("cloudflared");
    expect(() => parseTunnelProvider("ngrok")).toThrow("Invalid tunnel provider");
  });

  test("extractCloudflaredUrl extracts trycloudflare URL from log output", () => {
    const sample = "INF +---------------------------------------+\nINF |  https://cool-breeze-1234.trycloudflare.com  |\n";
    expect(extractCloudflaredUrl(sample)).toBe("https://cool-breeze-1234.trycloudflare.com");
    expect(extractCloudflaredUrl("no url here")).toBeNull();
  });
});

describe("ProcessManager & unified process tool", () => {
  test("starts, reads incremental onlyNew output, and stops a background process", async () => {
    const pm = new ProcessManager();
    const info = pm.start(
      "bun",
      [
        "-e",
        "console.log('PROC_FIRST'); setTimeout(() => console.log('PROC_SECOND'), 160); setInterval(() => {}, 5000);",
      ],
      process.cwd(),
      process.env,
      false
    );
    expect(info.id.startsWith("proc_")).toBe(true);
    expect(info.running).toBe(true);
    expect(pm.list().some((p) => p.id === info.id)).toBe(true);

    await new Promise((r) => setTimeout(r, 90));
    const first = pm.readOutput(info.id, 80, true);
    expect(first.output).toContain("PROC_FIRST");
    expect(first.output).not.toContain("PROC_SECOND");
    expect(first.droppedChars).toBe(0);

    // Polling again immediately with onlyNew returns nothing
    const empty = pm.readOutput(info.id, 80, true);
    expect(empty.output).toBe("");

    await new Promise((r) => setTimeout(r, 140));
    const second = pm.readOutput(info.id, 80, true);
    expect(second.output).toContain("PROC_SECOND");
    expect(second.output).not.toContain("PROC_FIRST");

    pm.stop(info.id);
    await new Promise((r) => setTimeout(r, 100));
    pm.stopAll();
  });

  test("terminates shell-spawned child process groups cleanly on POSIX", async () => {
    if (process.platform === "win32") return;
    const pm = new ProcessManager();
    const info = pm.start(
      `bun -e "console.log('CHILD_PID=' + process.pid); setInterval(() => {}, 10000);"`,
      [],
      process.cwd(),
      process.env,
      true
    );
    try {
      let childPid: number | null = null;
      for (let i = 0; i < 20; i++) {
        await new Promise((r) => setTimeout(r, 50));
        const match = /CHILD_PID=(\d+)/.exec(pm.readOutput(info.id).output);
        if (match) {
          childPid = Number(match[1]);
          break;
        }
      }
      expect(childPid).not.toBeNull();

      pm.stop(info.id);
      let alive = true;
      for (let i = 0; i < 15; i++) {
        await new Promise((r) => setTimeout(r, 40));
        try {
          process.kill(childPid!, 0);
        } catch {
          alive = false;
          break;
        }
      }
      expect(alive).toBe(false);
    } finally {
      pm.stopAll();
    }
  });

  test("unified process tool handles start/output/list/stop, compression, onlyNew, and validation", async () => {
    const tmpDir = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), "mcp-proc-tool-")));
    const logScriptPath = path.join(tmpDir, "emit-logs.js");
    await fs.writeFile(
      logScriptPath,
      [
        "for (let i = 1; i <= 80; i++) {",
        "  if (i === 35) console.log('TypeError: background_server_boom');",
        "  else console.log('server log line ' + String(i).padStart(3, '0') + ' payload_padding_text');",
        "}",
      ].join("\n")
    );

    const makeProcCfg = (overrides: Partial<RuntimeConfig> = {}): RuntimeConfig => ({
      port: 3456,
      publicUrl: "https://example.com",
      workspaces: new Map([["app", tmpDir]]),
      defaultWorkspace: "app",
      mode: "turbo",
      presets: new Set(),
      browserPrompts: false,
      headless: true,
      maxOutputChars: 900,
      maxReadLines: 400,
      respectGitignore: true,
      stripAnsi: true,
      compactOutput: true,
      activityLog: false,
      verboseLog: false,
      clipboard: false,
      allowSystemCommands: false,
      disabledTools: new Set(),
      ...overrides,
    });

    const pm = new ProcessManager();
    const client = await createTestClient(makeProcCfg(), pm);
    try {
      // Validation errors
      const noCmd = await client.callTool("process", { action: "start" });
      expect(noCmd.isError).toBe(true);
      expect(noCmd.content[0].text).toContain('action="start" requires command');

      const noId = await client.callTool("process", { action: "output" });
      expect(noId.isError).toBe(true);
      expect(noId.content[0].text).toContain('action="output" requires processId');

      const emptyList = await client.callTool("process", { action: "list" });
      expect(emptyList.content[0].text).toBe("No background processes started.");

      // Start script that emits 80 lines including a middle diagnostic
      const started = await client.callTool("process", {
        action: "start",
        command: "bun",
        args: ["emit-logs.js"],
      });
      const match = /Started ([^\s(]+)/.exec(started.content[0].text as string);
      expect(match).toBeTruthy();
      const procId = match![1]!;

      await new Promise((r) => setTimeout(r, 350));

      const outRes = await client.callTool("process", {
        action: "output",
        processId: procId,
        tailLines: 200,
      });
      const outText = outRes.content[0].text as string;
      expect(outText).toContain(`[${procId} · `);
      expect(outText).toContain("server log line 001");
      expect(outText).toContain("server log line 080");
      expect(outText).toContain("TypeError: background_server_boom");
      expect(outText).toContain("extracted 1 diagnostic line(s):");

      // onlyNew after full read reports no new output
      const onlyNewRes = await client.callTool("process", {
        action: "output",
        processId: procId,
        onlyNew: true,
      });
      expect(onlyNewRes.content[0].text).toContain("· new]");
      expect(onlyNewRes.content[0].text).toContain("(no new output)");

      // Re-read with compactOutput=false to verify --no-compact reversibility
      const plainClient = await createTestClient(makeProcCfg({ compactOutput: false }), pm);
      try {
        const plainRes = await plainClient.callTool("process", {
          action: "output",
          processId: procId,
          tailLines: 200,
        });
        const plainText = plainRes.content[0].text as string;
        expect(plainText).toContain("server log line 001");
        expect(plainText).toContain("server log line 080");
        expect(plainText).not.toContain("extracted ");
      } finally {
        await plainClient.close();
      }

      // Stop already-exited process reports cleanly
      const stopRes = await client.callTool("process", { action: "stop", processId: procId });
      expect(stopRes.content[0].text).toContain(procId);

      // List enforces maxOutputChars
      const tinyClient = await createTestClient(makeProcCfg({ maxOutputChars: 30 }), pm);
      try {
        const cappedList = await tinyClient.callTool("process", { action: "list" });
        expect(cappedList.content[0].text).toContain("...[truncated ");
      } finally {
        await tinyClient.close();
      }
    } finally {
      pm.stopAll();
      await client.close();
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  test("prunes oldest exited processes and aligns [stderr] prefix to line boundaries", async () => {
    const pm = new ProcessManager(2);
    const p1 = pm.start("bun", ["-e", "console.log('p1')"], process.cwd(), process.env, false);
    await new Promise((r) => setTimeout(r, 40));
    const p2 = pm.start("bun", ["-e", "console.log('p2')"], process.cwd(), process.env, false);
    await new Promise((r) => setTimeout(r, 40));
    const p3 = pm.start("bun", ["-e", "console.log('p3')"], process.cwd(), process.env, false);
    const running = pm.start("bun", ["-e", "setInterval(() => {}, 5000)"], process.cwd(), process.env, false);

    try {
      await new Promise((r) => setTimeout(r, 200));
      const ids = pm.list().map((p) => p.id);
      // Max 2 exited processes retained + 1 running process = 3 total
      expect(ids).toContain(running.id);
      expect(ids.length).toBe(3);
      expect(ids).not.toContain(p1.id);
      expect(ids).toContain(p2.id);
      expect(ids).toContain(p3.id);

      const pmErr = new ProcessManager();
      const splitProc = pmErr.start(
        "bun",
        ["-e", "process.stderr.write('hel'); setTimeout(() => process.stderr.write('lo\\nsecond\\n'), 40);"],
        process.cwd(),
        process.env,
        false
      );
      await new Promise((r) => setTimeout(r, 200));
      const out = pmErr.readOutput(splitProc.id).output;
      expect(out).toContain("[stderr] hello");
      expect(out).toContain("[stderr] second");
      expect(out).not.toContain("hel[stderr] lo");
      pmErr.stopAll();
    } finally {
      pm.stopAll();
    }
  });
});

describe("read_image tool", () => {
  test("returns base64 image block for png and rejects unsupported extensions", async () => {
    const tmpDir = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), "mcp-img-test-")));
    try {
      const tinyPng = Buffer.from(
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==",
        "base64"
      );
      await fs.writeFile(path.join(tmpDir, "dot.png"), tinyPng);
      await fs.writeFile(path.join(tmpDir, "note.txt"), "not an image");

      const cfg: RuntimeConfig = {
        port: 3456,
        publicUrl: "https://example.com",
        workspaces: new Map([["main", tmpDir]]),
        defaultWorkspace: "main",
        mode: "auto",
        presets: new Set(),
        browserPrompts: false,
        headless: true,
        maxOutputChars: 24_000,
        maxReadLines: 400,
        respectGitignore: true,
        stripAnsi: true,
        compactOutput: true,
        activityLog: false,
        verboseLog: false,
        clipboard: false,
        allowSystemCommands: false,
        disabledTools: new Set(),
      };

      const client = await createTestClient(cfg);
      const okRes = await client.callTool("read_image", { filePath: "dot.png" });
      expect(okRes.isError).toBeUndefined();
      expect(okRes.content[0]).toEqual({
        type: "image",
        mimeType: "image/png",
        data: tinyPng.toString("base64"),
      });

      const badRes = await client.callTool("read_image", { filePath: "note.txt" });
      expect(badRes.isError).toBe(true);
      expect(badRes.content[0].text).toContain("Unsupported image format");

      await client.close();
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });
});

describe("runtime hotkey helpers", () => {
  test("cyclePermissionMode cycles review -> auto -> turbo and drops full back to review", () => {
    expect(cyclePermissionMode("review")).toBe("auto");
    expect(cyclePermissionMode("auto")).toBe("turbo");
    expect(cyclePermissionMode("turbo")).toBe("review");
    expect(cyclePermissionMode("full")).toBe("review");
  });

  test("parsePort and parsePermissionMode validate boot inputs", () => {
    expect(parsePort(undefined)).toBe(3456);
    expect(parsePort("8080")).toBe(8080);
    expect(parsePort(65535)).toBe(65535);
    expect(() => parsePort("abc")).toThrow("Invalid port");
    expect(() => parsePort(0)).toThrow("Invalid port");
    expect(() => parsePort(70000)).toThrow("Invalid port");
    expect(() => parsePort(true)).toThrow("Invalid port");

    expect(parsePermissionMode(undefined)).toBe("auto");
    expect(parsePermissionMode("TURBO")).toBe("turbo");
    expect(parsePermissionMode("review")).toBe("review");
    expect(() => parsePermissionMode("superadmin")).toThrow("Invalid mode");
  });
});

describe("yaml config helpers", () => {
  test("normalizes workspace objects/arrays and round-trips config.yaml", async () => {
    expect(normalizeYamlWorkspaces({ mcp: ".", web: "../app" })).toBe("mcp=.,web=../app");
    expect(normalizeYamlWorkspaces(["/a", "/b"])).toBe("/a,/b");
    expect(
      normalizeYamlWorkspaces({
        mcp: ".",
        docs: { path: "../docs", mode: "review" },
      })
    ).toBe("mcp=.,docs=../docs");
    expect(
      extractWorkspaceOverrides({
        mcp: ".",
        docs: { path: "../docs", mode: "review", presets: ["git-read"] },
      })
    ).toEqual({
      docs: { mode: "review", presets: ["git-read"] },
    });

    const policy = getEffectiveWorkspacePolicy(
      {
        defaultWorkspace: "mcp",
        mode: "auto",
        presets: new Set<CommandPreset>(["git-read", "pkg-run"]),
        workspaceOverrides: {
          docs: { mode: "review", presets: ["git-read"] },
        },
      },
      "docs"
    );
    expect(policy.mode).toBe("review");
    expect([...policy.presets]).toEqual(["git-read"]);

    const defaultPolicy = getEffectiveWorkspacePolicy(
      {
        defaultWorkspace: "mcp",
        mode: "auto",
        presets: new Set<CommandPreset>(["git-read", "pkg-run"]),
        workspaceOverrides: { docs: { mode: "review" } },
      },
      "mcp"
    );
    expect(defaultPolicy.mode).toBe("auto");
    expect([...defaultPolicy.presets]).toEqual(["git-read", "pkg-run"]);

    const saved = yamlToSavedConfig({
      publicUrl: "https://example.com",
      tunnel: "tailscale",
      port: 4000,
      mode: "turbo",
      workspaces: { main: "." },
      presets: ["git-read", "pkg-run"],
      customPresets: { python: ["pytest", "ruff check"] },
      options: { verbose: true, maxReadLines: 250, disabledTools: ["delete_file"] },
    });
    expect(saved.verboseLog).toBe(true);
    expect(saved.maxReadLines).toBe(250);
    expect(saved.workspaces).toBe("main=.");
    expect(saved.customPresets).toEqual({ python: ["pytest", "ruff check"] });
    expect(saved.disabledTools).toEqual(["delete_file"]);

    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "mcp-yaml-test-"));
    try {
      const yamlPath = path.join(tmpDir, "config.yaml");
      expect(loadYamlConfig(yamlPath)).toBeNull();
      saveYamlConfig(savedToYamlConfig(saved), yamlPath);
      const loaded = loadYamlConfig(yamlPath);
      expect(loaded?.publicUrl).toBe("https://example.com");
      expect(loaded?.tunnel).toBe("tailscale");
      expect(loaded?.port).toBe(4000);
      expect(loaded?.mode).toBe("turbo");
      expect(loaded?.verboseLog).toBe(true);
      expect(loaded?.maxReadLines).toBe(250);
      expect(loaded?.customPresets).toEqual({ python: ["pytest", "ruff check"] });
      expect(loaded?.disabledTools).toEqual(["delete_file"]);
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });
});

describe("OAuth HTTP integration", () => {
  test("full /register -> /authorize -> /token -> Bearer -> refresh flow & rate limit", async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "mcp-oauth-http-"));
    const publicUrl = "https://mcp.example.test";
    const store = new AuthStore(path.join(tmpDir, "tokens.json"));
    const pairingCode = store.mintPairingCode();

    const app = express();
    app.use(express.json());
    app.use(express.urlencoded({ extended: false }));
    registerOAuthRoutes(app, publicUrl, store);
    app.get("/protected", createBearerAuthMiddleware(publicUrl, store), (_req, res) => {
      res.json({ ok: true });
    });

    const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
      const s = app.listen(0, "127.0.0.1", () => resolve(s));
    });
    const addr = server.address();
    const base = `http://127.0.0.1:${typeof addr === "object" && addr ? addr.port : 0}`;

    try {
      // 1. Unauthenticated access rejected with 401 + WWW-Authenticate
      const unauth = await fetch(`${base}/protected`);
      expect(unauth.status).toBe(401);
      expect(unauth.headers.get("www-authenticate")).toContain("oauth-protected-resource");

      // 2. Register client
      const redirectUri = "https://client.example.test/callback";
      const regRes = await fetch(`${base}/register`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ redirect_uris: [redirectUri] }),
      });
      expect(regRes.status).toBe(201);
      const { client_id } = (await regRes.json()) as { client_id: string };

      const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
      const challenge = sha256Base64Url(verifier);

      // 3. GET /authorize rejects unregistered redirect URI
      const badGet = await fetch(
        `${base}/authorize?client_id=${client_id}&redirect_uri=https://evil.test/cb&code_challenge=${challenge}&code_challenge_method=S256`
      );
      expect(badGet.status).toBe(400);

      // 4. GET /authorize renders form with CSRF token and security headers
      const okGet = await fetch(
        `${base}/authorize?client_id=${client_id}&redirect_uri=${encodeURIComponent(redirectUri)}&state=xyz&code_challenge=${challenge}&code_challenge_method=S256`
      );
      expect(okGet.status).toBe(200);
      expect(okGet.headers.get("x-frame-options")).toBe("DENY");
      expect(okGet.headers.get("content-security-policy")).toContain("frame-ancestors 'none'");
      expect(okGet.headers.get("cache-control")).toBe("no-store");
      expect(okGet.headers.get("referrer-policy")).toBe("no-referrer");
      const okGetHtml = await okGet.text();
      const extractCsrf = (html: string) => /name="csrf_token" value="([^"]+)"/.exec(html)?.[1] ?? "";
      const csrf1 = extractCsrf(okGetHtml);
      expect(csrf1.length).toBeGreaterThan(10);

      // 4b. POST /authorize without CSRF token is rejected and does NOT consume pairing failures
      const noCsrf = await fetch(`${base}/authorize`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          client_id,
          redirect_uri: redirectUri,
          state: "xyz",
          code_challenge: challenge,
          pairing_code: "wrong-code",
        }),
        redirect: "manual",
      });
      expect(noCsrf.status).toBe(403);
      expect(await noCsrf.text()).toContain("Invalid or expired form session");

      // 5. POST /authorize rejects wrong pairing code (with valid CSRF token)
      const wrongCode = await fetch(`${base}/authorize`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          client_id,
          redirect_uri: redirectUri,
          state: "xyz",
          code_challenge: challenge,
          csrf_token: csrf1,
          pairing_code: "wrong-code",
        }),
        redirect: "manual",
      });
      expect(wrongCode.status).toBe(403);

      // 6. Retrying with the same CSRF token after a mistyped code succeeds (Back button UX),
      //    and then the CSRF token is consumed so replays are rejected.
      const okAuth = await fetch(`${base}/authorize`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          client_id,
          redirect_uri: redirectUri,
          state: "xyz",
          code_challenge: challenge,
          csrf_token: csrf1,
          pairing_code: pairingCode,
        }),
        redirect: "manual",
      });
      expect(okAuth.status).toBe(302);
      const loc = new URL(okAuth.headers.get("location")!);
      expect(loc.searchParams.get("state")).toBe("xyz");
      expect(loc.searchParams.get("iss")).toBe(publicUrl);
      const authCode = loc.searchParams.get("code")!;

      // Replaying the consumed CSRF token must be rejected
      const replayCsrf = await fetch(`${base}/authorize`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          client_id,
          redirect_uri: redirectUri,
          state: "xyz",
          code_challenge: challenge,
          csrf_token: csrf1,
          pairing_code: pairingCode,
        }),
        redirect: "manual",
      });
      expect(replayCsrf.status).toBe(403);
      expect(await replayCsrf.text()).toContain("Invalid or expired form session");

      // 7. POST /token exchanges code + PKCE verifier
      const tokRes = await fetch(`${base}/token`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          client_id,
          code: authCode,
          redirect_uri: redirectUri,
          code_verifier: verifier,
        }),
      });
      expect(tokRes.status).toBe(200);
      const tok = (await tokRes.json()) as { access_token: string; refresh_token: string };

      // 8. Protected route accepts Bearer token
      const authed = await fetch(`${base}/protected`, {
        headers: { authorization: `Bearer ${tok.access_token}` },
      });
      expect(authed.status).toBe(200);

      // 9. Refresh token grant rotates tokens
      const refRes = await fetch(`${base}/token`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "refresh_token",
          client_id,
          refresh_token: tok.refresh_token,
        }),
      });
      expect(refRes.status).toBe(200);
      const refTok = (await refRes.json()) as { access_token: string; refresh_token: string };
      expect(refTok.access_token).not.toBe(tok.access_token);

      // 10. Rate limiter triggers 429 on excessive POST /authorize attempts
      let saw429 = false;
      for (let i = 0; i < 12; i++) {
        const r = await fetch(`${base}/authorize`, {
          method: "POST",
          headers: { "content-type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({ client_id, redirect_uri: redirectUri, code_challenge: challenge, pairing_code: "x" }),
          redirect: "manual",
        });
        if (r.status === 429) {
          expect(r.headers.get("retry-after")).toBeTruthy();
          saw429 = true;
          break;
        }
      }
      expect(saw429).toBe(true);
    } finally {
      server.close();
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  test("full loopback OAuth flow (/register -> /authorize -> /token -> POST /mcp)", async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "mcp-oauth-loopback-"));
    const workspaceDir = path.join(tmpDir, "workspace");
    await fs.mkdir(workspaceDir, { recursive: true });
    const publicUrl = "https://mcp.example.test";
    const store = new AuthStore(path.join(tmpDir, "tokens.json"));
    const pairingCode = store.mintPairingCode();
    const processManager = new ProcessManager();
    const authorizeEvents: Array<{
      pairingCode: string;
      clientId: string;
      clientName?: string;
      hostname: string;
    }> = [];

    const cfg: RuntimeConfig = {
      port: 3456,
      publicUrl,
      workspaces: new Map([["app", workspaceDir]]),
      defaultWorkspace: "app",
      mode: "turbo",
      presets: new Set<CommandPreset>(["git-read"]),
      browserPrompts: false,
      headless: true,
      maxOutputChars: 24_000,
      maxReadLines: 400,
      respectGitignore: true,
      stripAnsi: true,
      compactOutput: true,
      activityLog: false,
      verboseLog: false,
      clipboard: false,
      allowSystemCommands: false,
      disabledTools: new Set(),
    };

    const app = express();
    app.use(express.json());
    app.use(express.urlencoded({ extended: false }));
    registerOAuthRoutes(app, publicUrl, store, {
      onAuthorizePage(info) {
        authorizeEvents.push(info);
      },
    });
    app.post("/mcp", createBearerAuthMiddleware(publicUrl, store), async (req, res) => {
      const mcpServer = createMcpServer(cfg, async () => true, processManager);
      const transport = new NodeStreamableHTTPServerTransport({ sessionIdGenerator: undefined });
      res.on("close", () => {
        transport.close();
        mcpServer.close();
      });
      await mcpServer.connect(transport);
      await transport.handleRequest(req, res, req.body);
    });

    const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
      const s = app.listen(0, "127.0.0.1", () => resolve(s));
    });
    const addr = server.address();
    const base = `http://127.0.0.1:${typeof addr === "object" && addr ? addr.port : 0}`;
    const redirectUri = "http://127.0.0.1:12345/callback";

    try {
      // 1. Unauthenticated POST /mcp returns 401 with resource_metadata challenge
      const unauth = await fetch(`${base}/mcp`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          accept: "application/json, text/event-stream",
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
      });
      expect(unauth.status).toBe(401);
      expect(unauth.headers.get("www-authenticate")).toContain("oauth-protected-resource/mcp");

      // 2. Register desktop client with loopback redirect URI
      const regRes = await fetch(`${base}/register`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ redirect_uris: [redirectUri], client_name: "Antigravity" }),
      });
      expect(regRes.status).toBe(201);
      const regBody = (await regRes.json()) as {
        client_id: string;
        redirect_uris: string[];
        client_name?: string;
      };
      expect(regBody.redirect_uris).toEqual([redirectUri]);
      expect(regBody.client_name).toBe("Antigravity");
      const { client_id } = regBody;

      const verifier = "loopback-pkce-verifier-0123456789abcdef0123456789";
      const challenge = sha256Base64Url(verifier);

      // 3. GET /authorize renders client name and host:port
      const authGet = await fetch(
        `${base}/authorize?client_id=${client_id}&redirect_uri=${encodeURIComponent(redirectUri)}&state=loopback-state&code_challenge=${challenge}&code_challenge_method=S256`
      );
      expect(authGet.status).toBe(200);
      const html = await authGet.text();
      expect(html).toContain("Antigravity");
      expect(html).toContain("127.0.0.1:12345");
      expect(authorizeEvents).toEqual([
        {
          pairingCode,
          clientId: client_id,
          clientName: "Antigravity",
          hostname: "127.0.0.1:12345",
        },
      ]);
      const csrfToken = /name="csrf_token" value="([^"]+)"/.exec(html)?.[1] ?? "";
      expect(csrfToken.length).toBeGreaterThan(10);

      // 4. POST /authorize redirects back to loopback callback with code, iss, and state
      const authPost = await fetch(`${base}/authorize`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          client_id,
          redirect_uri: redirectUri,
          state: "loopback-state",
          code_challenge: challenge,
          csrf_token: csrfToken,
          pairing_code: pairingCode,
        }),
        redirect: "manual",
      });
      expect(authPost.status).toBe(302);
      const loc = new URL(authPost.headers.get("location")!);
      expect(`${loc.origin}${loc.pathname}`).toBe(redirectUri);
      expect(loc.searchParams.get("state")).toBe("loopback-state");
      expect(loc.searchParams.get("iss")).toBe(publicUrl);
      const authCode = loc.searchParams.get("code")!;
      expect(authCode.length).toBeGreaterThan(0);

      // 5. POST /token exchanges code + verifier for Bearer tokens
      const tokRes = await fetch(`${base}/token`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          client_id,
          code: authCode,
          redirect_uri: redirectUri,
          code_verifier: verifier,
        }),
      });
      expect(tokRes.status).toBe(200);
      const tok = (await tokRes.json()) as { access_token: string; refresh_token: string };
      expect(tok.access_token.length).toBeGreaterThan(0);
      expect(tok.refresh_token.length).toBeGreaterThan(0);

      // 6. Authenticated POST /mcp initialize succeeds
      const mcpRes = await fetch(`${base}/mcp`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${tok.access_token}`,
          "content-type": "application/json",
          accept: "application/json, text/event-stream",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "initialize",
          params: {
            protocolVersion: "2025-03-26",
            capabilities: {},
            clientInfo: { name: "Antigravity", version: "1.0.0" },
          },
        }),
      });
      expect(mcpRes.status).toBe(200);
      const mcpBody = await mcpRes.text();
      expect(mcpBody).toContain("local-dev-mcp");
    } finally {
      server.close();
      processManager.stopAll();
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  test("renderAuthorizePage and renderAuthErrorPage escape dynamic HTML values", () => {
    const html = renderAuthorizePage({
      clientId: 'client"<xss>',
      redirectUri: "https://example.com/cb?a=1&b=2",
      state: "<script>alert(1)</script>",
      codeChallenge: "abc",
      hostname: "example.com",
      clientName: "Gemini <Web>",
    });
    expect(html).toContain("Approve MCP Connection");
    expect(html).toContain("example.com");
    expect(html).toContain("Gemini &#60;Web&#62;");
    expect(html).not.toContain("Gemini <Web>");
    expect(html).not.toContain("<script>alert(1)</script>");
    expect(html).toContain("&#60;script&#62;alert(1)&#60;/script&#62;");

    const errHtml = renderAuthErrorPage("Locked <now>", "Bad & wrong", 403);
    expect(errHtml).toContain("HTTP 403");
    expect(errHtml).not.toContain("<now>");
    expect(errHtml).toContain("Bad &#38; wrong");
  });

  test("extractClientIp gates cf-connecting-ip on trustCloudflare and uses right-most x-forwarded-for", () => {
    const cfReq = {
      headers: { "cf-connecting-ip": "203.0.113.9", "x-forwarded-for": "1.2.3.4, 5.6.7.8" },
      ip: "127.0.0.1",
      socket: { remoteAddress: "127.0.0.1" } as any,
    };
    // Untrusted by default (prevents spoofing on Tailscale Funnel / non-Cloudflare proxies)
    expect(extractClientIp(cfReq)).toBe("5.6.7.8");
    // Trusted when explicitly behind Cloudflare
    expect(extractClientIp(cfReq, true)).toBe("203.0.113.9");

    // Spoofed left-most entry must be ignored in favor of proxy-appended right-most entry
    expect(
      extractClientIp({
        headers: { "x-forwarded-for": "spoofed.1.2.3, 198.51.100.42" },
        ip: "127.0.0.1",
        socket: { remoteAddress: "127.0.0.1" } as any,
      })
    ).toBe("198.51.100.42");

    expect(
      extractClientIp({
        headers: {},
        ip: "127.0.0.1",
        socket: { remoteAddress: "::1" } as any,
      })
    ).toBe("127.0.0.1");
  });

  test("pairing code expires after TTL and refresh tokens expire after refreshExpMs", async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "mcp-auth-ttl-"));
    const store = new AuthStore(path.join(tmpDir, "tokens.json"));

    try {
      const code = store.mintPairingCode(5_000, 1_000);
      expect(store.hasActivePairingCode(5_999)).toBe(true);
      expect(store.hasActivePairingCode(6_000)).toBe(false);
      expect(store.bootPairingCode).toBeNull();

      const code2 = store.mintPairingCode(5_000, 1_000);
      const expiredRes = store.consumePairingCode(code2, 7_000);
      expect(expiredRes).toEqual({ ok: false, expired: true });
      expect(code).not.toBe(code2);

      // Client registration cap evicts idle clients without active sessions
      const activeClientId = store.registerClient({ redirect_uris: ["https://active.test/cb"] })!;
      const issued = store.issueSessionTokens(activeClientId, undefined, 10_000);
      for (let i = 0; i < AuthStore.MAX_REGISTERED_CLIENTS + 5; i++) {
        const id = store.registerClient({ redirect_uris: [`https://idle-${i}.test/cb`] });
        expect(id).toBeTruthy();
      }
      expect(store.clients.size).toBeLessThanOrEqual(AuthStore.MAX_REGISTERED_CLIENTS);
      expect(store.clients.has(activeClientId)).toBe(true);

      // Expired refresh token is rejected by /token and prunes the session
      const session = store.findSessionByRefreshToken(issued.refresh_token)!;
      session.refreshExpMs = Date.now() - 1_000;

      const app = express();
      app.use(express.json());
      app.use(express.urlencoded({ extended: false }));
      registerOAuthRoutes(app, "https://mcp.example.test", store);

      const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
        const s = app.listen(0, "127.0.0.1", () => resolve(s));
      });
      const addr = server.address();
      const base = `http://127.0.0.1:${typeof addr === "object" && addr ? addr.port : 0}`;
      try {
        const res = await fetch(`${base}/token`, {
          method: "POST",
          headers: { "content-type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({
            grant_type: "refresh_token",
            client_id: activeClientId,
            refresh_token: issued.refresh_token,
          }),
        });
        expect(res.status).toBe(400);
        expect(store.sessions.has(session.id)).toBe(false);

        // POST /token rejects authorization_code exchange when client_id is omitted
        const verifier = "verifier-requiring-client-id-12345";
        store.authCodes.set("code_missing_cid", {
          client_id: activeClientId,
          redirect_uri: "https://active.test/cb",
          code_challenge: sha256Base64Url(verifier),
          expMs: Date.now() + 60_000,
        });
        const missingCidRes = await fetch(`${base}/token`, {
          method: "POST",
          headers: { "content-type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({
            grant_type: "authorization_code",
            code: "code_missing_cid",
            redirect_uri: "https://active.test/cb",
            code_verifier: verifier,
          }),
        });
        expect(missingCidRes.status).toBe(400);

        // POST /token accepts client_id via Authorization: Basic fallback and rejects mismatches
        expect(extractTokenClientId({ body: { client_id: "body_id" }, headers: { authorization: `Basic ${Buffer.from("hdr_id:sec").toString("base64")}` } })).toBe("body_id");
        expect(extractTokenClientId({ body: {}, headers: { authorization: `Basic ${Buffer.from("hdr_id:sec").toString("base64")}` } })).toBe("hdr_id");
        expect(extractTokenClientId({ body: {}, headers: { authorization: "Bearer some-token" } })).toBeUndefined();

        store.authCodes.set("code_basic_cid", {
          client_id: activeClientId,
          redirect_uri: "https://active.test/cb",
          code_challenge: sha256Base64Url(verifier),
          expMs: Date.now() + 60_000,
        });
        const basicAuthRes = await fetch(`${base}/token`, {
          method: "POST",
          headers: {
            "content-type": "application/x-www-form-urlencoded",
            authorization: `Basic ${Buffer.from(`${activeClientId}:`).toString("base64")}`,
          },
          body: new URLSearchParams({
            grant_type: "authorization_code",
            code: "code_basic_cid",
            redirect_uri: "https://active.test/cb",
            code_verifier: verifier,
          }),
        });
        expect(basicAuthRes.status).toBe(200);

        store.authCodes.set("code_basic_wrong", {
          client_id: activeClientId,
          redirect_uri: "https://active.test/cb",
          code_challenge: sha256Base64Url(verifier),
          expMs: Date.now() + 60_000,
        });
        const basicWrongRes = await fetch(`${base}/token`, {
          method: "POST",
          headers: {
            "content-type": "application/x-www-form-urlencoded",
            authorization: `Basic ${Buffer.from("wrong_client:secret").toString("base64")}`,
          },
          body: new URLSearchParams({
            grant_type: "authorization_code",
            code: "code_basic_wrong",
            redirect_uri: "https://active.test/cb",
            code_verifier: verifier,
          }),
        });
        expect(basicWrongRes.status).toBe(400);

        // Rotated access token remains accepted briefly in memory for in-flight requests,
        // expires after grace window, and is invalidated immediately if session is revoked
        const t0 = 1_000_000;
        const tok1 = store.issueSessionTokens(activeClientId, undefined, t0);
        const sessId = store.findSessionByAccessToken(tok1.access_token, t0)!.id;
        const tok2 = store.issueSessionTokens(activeClientId, sessId, t0 + 10_000);
        expect(store.findSessionByAccessToken(tok2.access_token, t0 + 10_000)?.id).toBe(sessId);
        expect(store.findSessionByAccessToken(tok1.access_token, t0 + 25_000)?.id).toBe(sessId);
        expect(store.findSessionByAccessToken(tok1.access_token, t0 + 10_000 + AuthStore.ACCESS_TOKEN_ROTATION_GRACE_MS)).toBeUndefined();

        const tok3 = store.issueSessionTokens(activeClientId, sessId, t0 + 20_000);
        expect(store.findSessionByAccessToken(tok2.access_token, t0 + 25_000)?.id).toBe(sessId);
        store.sessions.delete(sessId);
        expect(store.findSessionByAccessToken(tok3.access_token, t0 + 25_000)).toBeUndefined();
        expect(store.findSessionByAccessToken(tok2.access_token, t0 + 25_000)).toBeUndefined();

        // Metadata advertises client_secret_basic alongside none and client_secret_post
        const metaRes = await fetch(`${base}/.well-known/oauth-authorization-server`);
        const meta = (await metaRes.json()) as { token_endpoint_auth_methods_supported: string[] };
        expect(meta.token_endpoint_auth_methods_supported).toContain("client_secret_basic");

        // AuthStore.load() prunes expired sessions on startup and saves atomically
        const bootStorePath = path.join(tmpDir, "boot-tokens.json");
        const bootWriter = new AuthStore(bootStorePath);
        const bootClient = bootWriter.registerClient({ redirect_uris: ["https://boot.test/cb"] })!;
        const liveTok = bootWriter.issueSessionTokens(bootClient, undefined, Date.now());
        const expiredTok = bootWriter.issueSessionTokens(bootClient, undefined, Date.now() - AuthStore.REFRESH_TOKEN_TTL_MS - 10_000);
        expect(bootWriter.sessions.size).toBe(2);
        const bootReader = new AuthStore(bootStorePath);
        bootReader.load();
        expect(bootReader.sessions.size).toBe(1);
        expect(bootReader.findSessionByAccessToken(liveTok.access_token)).toBeDefined();
        expect(bootReader.findSessionByRefreshToken(expiredTok.refresh_token)).toBeUndefined();

        // POST /register enforces rate limiting
        let sawRegister429 = false;
        for (let i = 0; i < 12; i++) {
          const r = await fetch(`${base}/register`, {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ redirect_uris: ["https://client.example.test/cb"] }),
          });
          if (r.status === 429) {
            sawRegister429 = true;
            break;
          }
        }
        expect(sawRegister429).toBe(true);

        // POST /token enforces rate limiting
        let sawToken429 = false;
        for (let i = 0; i < 65; i++) {
          const r = await fetch(`${base}/token`, {
            method: "POST",
            headers: { "content-type": "application/x-www-form-urlencoded" },
            body: new URLSearchParams({ grant_type: "refresh_token", refresh_token: "nonexistent" }),
          });
          if (r.status === 429) {
            sawToken429 = true;
            break;
          }
        }
        expect(sawToken429).toBe(true);
      } finally {
        server.close();
      }
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });
});

describe("smart clipboard", () => {
  test("selects appropriate commands per platform and environment", () => {
    expect(getClipboardCommands("win32", {})).toEqual([{ cmd: "clip", args: [] }]);
    expect(getClipboardCommands("darwin", {})).toEqual([{ cmd: "pbcopy", args: [] }]);
    expect(getClipboardCommands("linux", {})).toEqual([]);
    expect(getClipboardCommands("linux", { WAYLAND_DISPLAY: "wayland-0" })).toEqual([
      { cmd: "wl-copy", args: [] },
    ]);
    expect(getClipboardCommands("linux", { DISPLAY: ":0" })).toEqual([
      { cmd: "xclip", args: ["-selection", "clipboard"] },
      { cmd: "xsel", args: ["--clipboard", "--input"] },
    ]);
    expect(getClipboardCommands("linux", { WSL_DISTRO_NAME: "Ubuntu" })).toEqual([
      { cmd: "clip.exe", args: [] },
    ]);
  });

  test("copyToClipboard tries fallbacks and fails safely when unavailable", async () => {
    const tried: string[] = [];
    const ok = await copyToClipboard("https://example.test/mcp", {
      platform: "linux",
      env: { DISPLAY: ":0" },
      async runner(cmd) {
        tried.push(cmd);
        return cmd === "xsel";
      },
    });
    expect(ok).toBe(true);
    expect(tried).toEqual(["xclip", "xsel"]);

    expect(await copyToClipboard("", { platform: "win32", runner: () => true })).toBe(false);
    expect(await copyToClipboard("abc", { platform: "linux", env: {}, runner: () => true })).toBe(false);
  });

  test("SmartClipboard copies each pairing code at most once on /authorize (including concurrent calls)", async () => {
    const writes: string[] = [];
    const sc = new SmartClipboard(true, async (t) => {
      await new Promise((r) => setTimeout(r, 10));
      writes.push(t);
      return true;
    });

    expect(await sc.copy("https://mcp.test/mcp")).toBe(true);
    const [first, concurrent] = await Promise.all([
      sc.copyPairingCodeOnce("code-1"),
      sc.copyPairingCodeOnce("code-1"),
    ]);
    expect(first).toBe(true);
    expect(concurrent).toBe(false);
    expect(await sc.copyPairingCodeOnce("code-1")).toBe(false);
    expect(await sc.copyPairingCodeOnce("code-2")).toBe(true);
    expect(writes).toEqual(["https://mcp.test/mcp", "code-1", "code-2"]);

    const disabled = new SmartClipboard(false, () => true);
    expect(await disabled.copy("x")).toBe(false);
    expect(await disabled.copyPairingCodeOnce("code-3")).toBe(false);
  });

  test("parses --no-clipboard, MCP_CLIPBOARD, and YAML options.clipboard", () => {
    expect(resolveOptimizationConfig({}, {}, {}).clipboard).toBe(true);
    expect(resolveOptimizationConfig(parseCliArgs(["--no-clipboard"]), {}, {}).clipboard).toBe(false);
    expect(resolveOptimizationConfig({}, { MCP_CLIPBOARD: "0" }, {}).clipboard).toBe(false);
    expect(resolveOptimizationConfig(parseCliArgs(["--clipboard"]), { MCP_CLIPBOARD: "0" }, {}).clipboard).toBe(true);

    const saved = yamlToSavedConfig({ options: { clipboard: false } });
    expect(saved.clipboard).toBe(false);
    expect(savedToYamlConfig(saved).options?.clipboard).toBe(false);
  });

  test("onAuthorizePage hook fires only on valid registered GET /authorize with active code", async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "mcp-clip-hook-"));
    const publicUrl = "https://mcp.example.test";
    const store = new AuthStore(path.join(tmpDir, "tokens.json"));
    const pairingCode = store.mintPairingCode();
    const events: Array<{ pairingCode: string; hostname: string; clientName?: string }> = [];

    const app = express();
    app.use(express.json());
    registerOAuthRoutes(app, publicUrl, store, {
      onAuthorizePage(info) {
        events.push({ pairingCode: info.pairingCode, hostname: info.hostname, clientName: info.clientName });
      },
    });

    const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
      const s = app.listen(0, "127.0.0.1", () => resolve(s));
    });
    const addr = server.address();
    const base = `http://127.0.0.1:${typeof addr === "object" && addr ? addr.port : 0}`;

    try {
      const redirectUri = "https://gemini.google.com/oauth/callback";
      const regRes = await fetch(`${base}/register`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ redirect_uris: [redirectUri], client_name: "Gemini Web" }),
      });
      const { client_id } = (await regRes.json()) as { client_id: string };
      const challenge = sha256Base64Url("verifier-12345");

      // Unregistered redirect must NOT trigger hook
      const badRes = await fetch(
        `${base}/authorize?client_id=${client_id}&redirect_uri=https://evil.test/cb&code_challenge=${challenge}&code_challenge_method=S256`
      );
      expect(badRes.status).toBe(400);
      expect(events.length).toBe(0);

      // Valid request triggers hook with pairing code & client info
      const okRes = await fetch(
        `${base}/authorize?client_id=${client_id}&redirect_uri=${encodeURIComponent(redirectUri)}&code_challenge=${challenge}&code_challenge_method=S256`
      );
      expect(okRes.status).toBe(200);
      expect(events).toEqual([
        { pairingCode, hostname: "gemini.google.com", clientName: "Gemini Web" },
      ]);
    } finally {
      server.close();
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });
});

describe("hardening follow-ups (TUI validation, prompt lock, /token rate limit, ProcessManager pruning, Linux safeEnv)", () => {
  test("parsePermissionMode and parsePort validate inputs and reject typos/out-of-range values", () => {
    expect(parsePermissionMode(undefined)).toBe("auto");
    expect(parsePermissionMode("")).toBe("auto");
    expect(parsePermissionMode("TURBO")).toBe("turbo");
    expect(parsePermissionMode(" review ")).toBe("review");
    expect(() => parsePermissionMode("turb")).toThrow('Invalid mode "turb"');

    expect(parsePort(undefined)).toBe(3456);
    expect(parsePort("")).toBe(3456);
    expect(parsePort("8080")).toBe(8080);
    expect(parsePort(65535)).toBe(65535);
    expect(() => parsePort("0")).toThrow("Invalid port");
    expect(() => parsePort("70000")).toThrow("Invalid port");
    expect(() => parsePort("abc")).toThrow("Invalid port");
    expect(() => parsePort(3456.5)).toThrow("Invalid port");
    expect(() => parsePort(true)).toThrow("Invalid port");
  });

  test("createTerminalPromptLock serializes overlapping prompts and balances pause/resume", async () => {
    const events: string[] = [];
    const withPrompt = createTerminalPromptLock({
      pause: () => events.push("pause"),
      resume: () => events.push("resume"),
    });

    const first = withPrompt(async () => {
      events.push("start-1");
      await new Promise((r) => setTimeout(r, 30));
      events.push("end-1");
      return "one";
    });
    const second = withPrompt(async () => {
      events.push("start-2");
      return "two";
    });

    const [r1, r2] = await Promise.all([first, second]);
    expect(r1).toBe("one");
    expect(r2).toBe("two");
    expect(events).toEqual(["pause", "start-1", "end-1", "resume", "pause", "start-2", "resume"]);

    // Errors still resume cleanly and do not poison subsequent queued prompts
    await expect(
      withPrompt(async () => {
        throw new Error("boom");
      })
    ).rejects.toThrow("boom");
    expect(await withPrompt(async () => "recovered")).toBe("recovered");
  });

  test("POST /token enforces per-IP rate limiting", async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "mcp-token-rl-"));
    const publicUrl = "https://mcp.example.test";
    const store = new AuthStore(path.join(tmpDir, "tokens.json"));

    const app = express();
    app.use(express.json());
    app.use(express.urlencoded({ extended: false }));
    registerOAuthRoutes(app, publicUrl, store);

    const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
      const s = app.listen(0, "127.0.0.1", () => resolve(s));
    });
    const addr = server.address();
    const base = `http://127.0.0.1:${typeof addr === "object" && addr ? addr.port : 0}`;

    try {
      let saw429 = false;
      let retryAfter: string | null = null;
      let body429: any = null;
      for (let i = 0; i < 35; i++) {
        const res = await fetch(`${base}/token`, {
          method: "POST",
          headers: { "content-type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({ grant_type: "refresh_token", refresh_token: "invalid" }),
        });
        if (res.status === 429) {
          saw429 = true;
          retryAfter = res.headers.get("retry-after");
          body429 = await res.json();
          break;
        }
      }
      expect(saw429).toBe(true);
      expect(Number(retryAfter)).toBeGreaterThanOrEqual(1);
      expect(body429?.error).toBe("too_many_requests");
    } finally {
      server.close();
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  test("ProcessManager prunes oldest exited processes while preserving running ones", async () => {
    const pm = new ProcessManager(2);
    const sleeper = pm.start(
      "bun",
      ["-e", "setInterval(() => {}, 10000);"],
      process.cwd(),
      process.env,
      false
    );
    try {
      const exitedIds: string[] = [];
      for (let i = 0; i < 4; i++) {
        const p = pm.start("bun", ["-e", `process.exit(0)`], process.cwd(), process.env, false);
        exitedIds.push(p.id);
        await new Promise((r) => setTimeout(r, 40));
      }

      // Wait briefly for the last short-lived process to record exit
      for (let i = 0; i < 20; i++) {
        const stillRunning = pm.list().filter((p) => p.running);
        if (stillRunning.length === 1 && pm.list().length <= 3) break;
        await new Promise((r) => setTimeout(r, 30));
      }

      const ids = pm.list().map((p) => p.id);
      expect(ids).toContain(sleeper.id);
      expect(ids.length).toBe(3); // 1 running + max 2 exited
      expect(ids).not.toContain(exitedIds[0]);
      expect(ids).not.toContain(exitedIds[1]);
    } finally {
      pm.stopAll();
    }
  });

  test("buildSafeEnv forwards Linux desktop/XDG vars without leaking secrets", () => {
    const env = buildSafeEnv("turbo", true, "linux", {
      PATH: "/usr/bin",
      HOME: "/home/dev",
      DISPLAY: ":0",
      WAYLAND_DISPLAY: "wayland-1",
      XDG_RUNTIME_DIR: "/run/user/1000",
      XDG_DATA_HOME: "/home/dev/.local/share",
      XDG_STATE_HOME: "/home/dev/.local/state",
      DBUS_SESSION_BUS_ADDRESS: "unix:path=/run/user/1000/bus",
      OPENAI_API_KEY: "secret-should-not-leak",
    });
    expect(env.DISPLAY).toBe(":0");
    expect(env.WAYLAND_DISPLAY).toBe("wayland-1");
    expect(env.XDG_RUNTIME_DIR).toBe("/run/user/1000");
    expect(env.XDG_DATA_HOME).toBe("/home/dev/.local/share");
    expect(env.XDG_STATE_HOME).toBe("/home/dev/.local/state");
    expect(env.DBUS_SESSION_BUS_ADDRESS).toBe("unix:path=/run/user/1000/bus");
    expect(env.OPENAI_API_KEY).toBeUndefined();
  });
});

describe("game-dev/3D support & large text file streaming slices", () => {
  test("read_file streams slices for large text files (>256 KB) and rejects large binaries early", async () => {
    const tmpDir = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), "mcp-large-read-")));
    try {
      // Build a ~320 KB Godot-like text scene file (~4,000 lines)
      const sceneLines = Array.from(
        { length: 4000 },
        (_, i) => `[node name="Prop_${String(i + 1).padStart(4, "0")}" type="Node3D" parent="."] # padding_payload_text_here`
      );
      const largeScenePath = path.join(tmpDir, "level.tscn");
      await fs.writeFile(largeScenePath, sceneLines.join("\n"));
      const stat = await fs.stat(largeScenePath);
      expect(stat.size).toBeGreaterThan(256 * 1024);

      // Large binary file (>256 KB) with NUL bytes
      const binBuf = Buffer.alloc(300 * 1024, 0x41);
      binBuf[16] = 0x00;
      await fs.writeFile(path.join(tmpDir, "scene.blend"), binBuf);

      const cfg: RuntimeConfig = {
        port: 3456,
        publicUrl: "https://example.com",
        workspaces: new Map([["game", tmpDir]]),
        defaultWorkspace: "game",
        mode: "turbo",
        presets: new Set(),
        browserPrompts: false,
        headless: true,
        maxOutputChars: 24_000,
        maxReadLines: 25,
        respectGitignore: true,
        stripAnsi: true,
        compactOutput: true,
        activityLog: false,
        verboseLog: false,
        clipboard: false,
        allowSystemCommands: false,
        disabledTools: new Set(),
      };
      const client = await createTestClient(cfg);
      try {
        // Default read caps cleanly at maxReadLines and provides continuation hint
        const firstSlice = await client.callTool("read_file", { filePath: "level.tscn" });
        expect(firstSlice.isError).toBeUndefined();
        const firstText = firstSlice.content[0].text as string;
        expect(firstText).toContain("lines 1-25 of 4000");
        expect(firstText).toContain("large file (");
        expect(firstText).toContain("pass startLine=26 to continue");
        expect(firstText).toContain("1: [node name=\"Prop_0001\"");
        expect(firstText).toContain("25: [node name=\"Prop_0025\"");
        expect(firstText).not.toContain("26: [node name=\"Prop_0026\"");

        // Explicit deep slice near the end of the file
        const deepSlice = await client.callTool("read_file", {
          filePath: "level.tscn",
          startLine: 3995,
          endLine: 4000,
        });
        expect(deepSlice.isError).toBeUndefined();
        const deepText = deepSlice.content[0].text as string;
        expect(deepText).toContain("lines 3995-4000 of 4000]");
        expect(deepText).toContain("3995: [node name=\"Prop_3995\"");
        expect(deepText).toContain("4000: [node name=\"Prop_4000\"");

        // Past-EOF startLine returns clean info instead of throwing
        const pastEof = await client.callTool("read_file", {
          filePath: "level.tscn",
          startLine: 9999,
          endLine: 10010,
        });
        expect(pastEof.isError).toBeUndefined();
        expect(pastEof.content[0].text).toContain("startLine 9999 is past EOF (4000 lines)");

        // Large binary file is rejected cleanly on the first chunk
        const binRes = await client.callTool("read_file", { filePath: "scene.blend" });
        expect(binRes.isError).toBe(true);
        expect(binRes.content[0].text).toContain("Refusing to read binary file");

        // search_files can also match inside text files >256 KB up to 1 MB
        const searchRes = await client.callTool("search_files", {
          pattern: "Prop_3999",
          include: "*.tscn",
        });
        expect(searchRes.content[0].text).toContain("level.tscn:");
        expect(searchRes.content[0].text).toContain("3999:");

        // Direct unit check on readLargeFileLineSlice trailing-newline parity
        const crlfPath = path.join(tmpDir, "crlf-big.txt");
        await fs.writeFile(crlfPath, "alpha\r\nbeta\r\ngamma\r\n");
        const direct = await readLargeFileLineSlice(crlfPath, 20, 2, 2);
        expect(direct).toEqual({ lines: ["2: beta"], totalLines: 4, actualEnd: 2 });
      } finally {
        await client.close();
      }
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  test("ignores .godot/.git-worktree and scopes Unity root ignores only to Unity projects", async () => {
    const tmpRoot = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), "mcp-engine-dirs-")));
    const unityDir = path.join(tmpRoot, "unity-proj");
    const genericDir = path.join(tmpRoot, "generic-proj");
    try {
      // Unity project layout: Assets/ + ProjectSettings/ + Library/ + .godot/ + .git file (worktree)
      await fs.mkdir(path.join(unityDir, "Assets", "Scripts"), { recursive: true });
      await fs.mkdir(path.join(unityDir, "ProjectSettings"), { recursive: true });
      await fs.mkdir(path.join(unityDir, "Library", "PackageCache"), { recursive: true });
      await fs.mkdir(path.join(unityDir, ".godot", "imported"), { recursive: true });
      await fs.writeFile(path.join(unityDir, ".git"), "gitdir: ../main/.git/worktrees/unity\n");
      await fs.writeFile(path.join(unityDir, "Assets", "Scripts", "Player.cs"), "public class ENGINE_TOKEN {}\n");
      await fs.writeFile(path.join(unityDir, "Library", "PackageCache", "Cached.cs"), "public class ENGINE_TOKEN {}\n");
      await fs.writeFile(path.join(unityDir, ".godot", "imported", "mesh.txt"), "ENGINE_TOKEN\n");

      // Generic project with a legitimate top-level Library/ source directory (no Assets/ProjectSettings)
      await fs.mkdir(path.join(genericDir, "Library"), { recursive: true });
      await fs.writeFile(path.join(genericDir, "Library", "Core.ts"), "export const ENGINE_TOKEN = 1;\n");

      expect((await detectProjectRootIgnoredDirs(unityDir)).has("Library")).toBe(true);
      expect((await detectProjectRootIgnoredDirs(genericDir)).size).toBe(0);

      const cfg: RuntimeConfig = {
        port: 3456,
        publicUrl: "https://example.com",
        workspaces: new Map([
          ["unity", unityDir],
          ["generic", genericDir],
        ]),
        defaultWorkspace: "unity",
        mode: "turbo",
        presets: new Set(),
        browserPrompts: false,
        headless: true,
        maxOutputChars: 24_000,
        maxReadLines: 400,
        respectGitignore: true,
        stripAnsi: true,
        compactOutput: true,
        activityLog: false,
        verboseLog: false,
        clipboard: false,
        allowSystemCommands: false,
        disabledTools: new Set(),
      };

      const client = await createTestClient(cfg);
      try {
        const unityTree = (await client.callTool("list_files", { workspace: "unity", depth: 3 })).content[0].text as string;
        expect(unityTree).toContain("Assets/");
        expect(unityTree).toContain("Player.cs");
        expect(unityTree).not.toContain("Library/");
        expect(unityTree).not.toContain(".godot/");
        expect(unityTree).not.toContain(".git");

        const unitySearch = (await client.callTool("search_files", { workspace: "unity", pattern: "ENGINE_TOKEN" })).content[0].text as string;
        expect(unitySearch).toContain("Assets/Scripts/Player.cs");
        expect(unitySearch).not.toContain("Library/");
        expect(unitySearch).not.toContain(".godot/");

        const genericTree = (await client.callTool("list_files", { workspace: "generic", depth: 2 })).content[0].text as string;
        expect(genericTree).toContain("Library/");
        expect(genericTree).toContain("Core.ts");

        const genericSearch = (await client.callTool("search_files", { workspace: "generic", pattern: "ENGINE_TOKEN" })).content[0].text as string;
        expect(genericSearch).toContain("Library/Core.ts");
      } finally {
        await client.close();
      }
    } finally {
      await fs.rm(tmpRoot, { recursive: true, force: true });
    }
  });

  test("classifies 3D/game binary extensions while keeping text scene/script formats searchable", () => {
    for (const bin of ["model.blend", "scene.blend1", "hero.fbx", "prop.glb", "sky.exr", "tex.dds", "pack.pck", "pkg.unitypackage"]) {
      expect(isBinaryExtension(bin)).toBe(true);
    }
    for (const txt of ["level.tscn", "mat.tres", "player.gd", "main.unity", "enemy.prefab", "mesh.obj", "scene.gltf", "stage.usda"]) {
      expect(isBinaryExtension(txt)).toBe(false);
    }
  });
});

describe("bounded filesystem walks & cancellation", () => {
  test("list_files stops early at maxEntries in both tree and pattern modes", async () => {
    const tmpRoot = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), "mcp-walk-cap-")));
    try {
      await fs.mkdir(path.join(tmpRoot, "a"), { recursive: true });
      await fs.mkdir(path.join(tmpRoot, "b"), { recursive: true });
      await fs.writeFile(path.join(tmpRoot, "a", "f1.ts"), "export const a = 1;\n");
      await fs.writeFile(path.join(tmpRoot, "a", "f2.ts"), "export const b = 2;\n");
      await fs.writeFile(path.join(tmpRoot, "b", "f3.ts"), "export const c = 3;\n");
      await fs.writeFile(path.join(tmpRoot, "b", "f4.ts"), "export const d = 4;\n");

      const cfg: RuntimeConfig = {
        port: 3456,
        publicUrl: "https://example.com",
        workspaces: new Map([["app", tmpRoot]]),
        defaultWorkspace: "app",
        mode: "turbo",
        presets: new Set(),
        browserPrompts: false,
        headless: true,
        maxOutputChars: 24_000,
        maxReadLines: 400,
        respectGitignore: true,
        stripAnsi: true,
        compactOutput: true,
        activityLog: false,
        verboseLog: false,
        clipboard: false,
        allowSystemCommands: false,
        disabledTools: new Set(),
      };

      const client = await createTestClient(cfg);
      try {
        const treeRes = (await client.callTool("list_files", { depth: 3, maxEntries: 2 })).content[0].text as string;
        expect(treeRes).toContain("truncated at maxEntries=2");

        const patRes = (await client.callTool("list_files", { pattern: "*.ts", maxEntries: 2 })).content[0].text as string;
        expect(patRes).toContain("truncated at maxEntries=2");
        const matchedLines = patRes.split("\n").filter((l) => l.endsWith(".ts"));
        expect(matchedLines.length).toBe(2);
      } finally {
        await client.close();
      }
    } finally {
      await fs.rm(tmpRoot, { recursive: true, force: true });
    }
  });

  test("list_files, search_files, and searchWithRipgrep respect requestSignal cancellation", async () => {
    const tmpRoot = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), "mcp-walk-abort-")));
    try {
      await fs.writeFile(path.join(tmpRoot, "hello.ts"), "const needle = 'hello';\n");

      const aborted = new AbortController();
      aborted.abort();

      const rgAborted = await searchWithRipgrep({
        root: tmpRoot,
        startDir: tmpRoot,
        pattern: "needle",
        isRegex: false,
        respectGitignore: true,
        filesOnly: false,
        contextLines: 0,
        maxResults: 10,
        blockSensitiveEnv: true,
        includeFilter: null,
        signal: aborted.signal,
      });
      expect(rgAborted).not.toBeNull();
      expect(rgAborted!.aborted).toBe(true);
      expect(rgAborted!.grouped).toEqual([]);

      const cfg: RuntimeConfig = {
        port: 3456,
        publicUrl: "https://example.com",
        workspaces: new Map([["app", tmpRoot]]),
        defaultWorkspace: "app",
        mode: "turbo",
        presets: new Set(),
        browserPrompts: false,
        headless: true,
        maxOutputChars: 24_000,
        maxReadLines: 400,
        respectGitignore: true,
        stripAnsi: true,
        compactOutput: true,
        activityLog: false,
        verboseLog: false,
        clipboard: false,
        allowSystemCommands: false,
        disabledTools: new Set(),
      };

      const client = await createTestClient(cfg, undefined, async () => true, {
        requestSignal: aborted.signal,
      });
      try {
        const listRes = (await client.callTool("list_files", { depth: 2 })).content[0].text as string;
        expect(listRes).toBe("Listing cancelled.");

        const searchRes = (await client.callTool("search_files", { pattern: "needle" })).content[0].text as string;
        expect(searchRes).toBe("Search cancelled.");
      } finally {
        await client.close();
      }
    } finally {
      await fs.rm(tmpRoot, { recursive: true, force: true });
    }
  });
});

describe("allowSystemCommands opt-in toggle", () => {
  test("keeps disk/partition/power commands blocked by default, escalates in jailed modes, and allows in full when opted in", async () => {
    const tmpDir = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), "mcp-syscmds-")));
    try {
      const systemCases: Array<[string, string[]]> = [
        ["parted /dev/nvme0n1 print", []],
        ["sudo parted -s /dev/nvme0n1 mkpart primary ext4 1MiB 100%", []],
        ["fdisk -l", []],
        ["sfdisk -d /dev/sda", []],
        ["wipefs -a /dev/sdb1", []],
        ["mkfs.ext4 /dev/sdb1", []],
        ["dd if=/dev/zero of=/dev/sdb bs=1M count=1", []],
        ["reboot", []],
      ];

      for (const [cmd, args] of systemCases) {
        expect(evaluateCommandSafety(cmd, args, tmpDir, tmpDir, "turbo").action).toBe("block");
        expect(evaluateCommandSafety(cmd, args, tmpDir, tmpDir, "full").action).toBe("block");

        const turboOptIn = evaluateCommandSafety(cmd, args, tmpDir, tmpDir, "turbo", {
          allowSystemCommands: true,
        });
        expect(turboOptIn.action).toBe("confirm");
        if (turboOptIn.action === "confirm") {
          expect(turboOptIn.category).toBe("system-disk");
        }

        const autoOptIn = evaluateCommandSafety(cmd, args, tmpDir, tmpDir, "auto", {
          allowSystemCommands: true,
        });
        expect(autoOptIn.action).toBe("confirm");

        const fullOptIn = evaluateCommandSafety(cmd, args, tmpDir, tmpDir, "full", {
          allowSystemCommands: true,
        });
        expect(fullOptIn.action).toBe("allow");
      }

      // Catastrophic root wipes remain hard-blocked even when allowSystemCommands is enabled
      expect(
        evaluateCommandSafety("parted -l && rm -rf /", [], tmpDir, tmpDir, "turbo", {
          allowSystemCommands: true,
        }).action
      ).toBe("block");
      expect(
        evaluateCommandSafety("rm -rf ~", [], tmpDir, tmpDir, "full", {
          allowSystemCommands: true,
        }).action
      ).toBe("block");
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  test("resolves --allow-system-commands, MCP_ALLOW_SYSTEM_COMMANDS, and YAML options.allowSystemCommands", () => {
    expect(resolveOptimizationConfig({}, {}, {}).allowSystemCommands).toBe(false);
    expect(
      resolveOptimizationConfig(parseCliArgs(["--allow-system-commands"]), {}, {}).allowSystemCommands
    ).toBe(true);
    expect(
      resolveOptimizationConfig({}, { MCP_ALLOW_SYSTEM_COMMANDS: "1" }, {}).allowSystemCommands
    ).toBe(true);
    expect(
      resolveOptimizationConfig(
        parseCliArgs(["--no-allow-system-commands"]),
        { MCP_ALLOW_SYSTEM_COMMANDS: "1" },
        {}
      ).allowSystemCommands
    ).toBe(false);

    const fromYaml = yamlToSavedConfig({
      mode: "turbo",
      options: { allowSystemCommands: true },
    });
    expect(fromYaml.allowSystemCommands).toBe(true);
    expect(resolveOptimizationConfig({}, {}, fromYaml).allowSystemCommands).toBe(true);

    const roundTripped = savedToYamlConfig(fromYaml);
    expect(roundTripped.options?.allowSystemCommands).toBe(true);
  });

  test("disallows session-wide always-allow caching for destructive:system-disk approvals", () => {
    expect(isSessionAlwaysAllowable("destructive:system-disk")).toBe(false);
    expect(isSessionAlwaysAllowable("cmd:npm")).toBe(true);
    expect(isSessionAlwaysAllowable("write:src/index.ts")).toBe(true);
  });
});
