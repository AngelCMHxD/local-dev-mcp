import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { isValidRedirectUri, safeEqual, sha256Base64Url } from "../src/auth.ts";
import { parseCliArgs, parseWorkspaces } from "../src/config.ts";
import {
  isCommandInPresets,
  isReadOnlyGit,
  resolveExistingPath,
  resolveWritablePath,
} from "../src/jail.ts";
import type { CommandPreset, PermissionMode } from "../src/types.ts";

describe("folder jail", () => {
  let tmpRoot: string;
  let workspaceDir: string;
  let outsideDir: string;

  beforeAll(async () => {
    tmpRoot = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), "mcp-jail-test-")));
    workspaceDir = path.join(tmpRoot, "ws");
    outsideDir = path.join(tmpRoot, "outside");
    await fs.mkdir(workspaceDir, { recursive: true });
    await fs.mkdir(outsideDir, { recursive: true });
    await fs.writeFile(path.join(workspaceDir, "hello.txt"), "hi");
    await fs.writeFile(path.join(outsideDir, "secret.txt"), "nope");
    await fs.symlink(path.join(outsideDir, "secret.txt"), path.join(workspaceDir, "escape-link.txt"));
    await fs.symlink(outsideDir, path.join(workspaceDir, "escape-dir"));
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

  test("full mode bypasses jail", async () => {
    const outsideTarget = path.join(outsideDir, "secret.txt");
    const resolved = await resolveExistingPath(makeCfg("full"), "main", outsideTarget);
    expect(resolved).toBe(outsideTarget);

    const writable = await resolveWritablePath(makeCfg("full"), "main", ".env");
    expect(writable).toBe(path.join(workspaceDir, ".env"));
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
});

describe("auth & config helpers", () => {
  test("PKCE S256 & timing-safe comparison", () => {
    const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const challenge = sha256Base64Url(verifier);
    expect(challenge).toBe("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
    expect(safeEqual(challenge, challenge)).toBe(true);
    expect(safeEqual("abc", "abcd")).toBe(false);
  });

  test("validates https redirect URIs only", () => {
    expect(isValidRedirectUri("https://example.com/oauth/callback")).toBe(true);
    expect(isValidRedirectUri("http://localhost:3000/cb")).toBe(false);
    expect(isValidRedirectUri("javascript:alert(1)")).toBe(false);
  });

  test("parses CLI flags and named workspaces", () => {
    const flags = parseCliArgs(["--yes", "--mode=turbo", "--port=4000", "--unsafe"]);
    expect(flags.yes).toBe(true);
    expect(flags.mode).toBe("turbo");
    expect(flags.port).toBe("4000");
    expect(flags.unsafe).toBe(true);

    const ws = parseWorkspaces(`mcp=${process.cwd()}`);
    expect(ws.has("mcp")).toBe(true);
  });
});
