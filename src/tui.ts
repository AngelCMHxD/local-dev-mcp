import * as p from "@clack/prompts";
import type { AuthStore } from "./auth.ts";
import {
  formatWorkspacesEnv,
  loadSavedConfig,
  parseCliArgs,
  parseWorkspaces,
  resolveOptimizationConfig,
  saveConfig,
} from "./config.ts";
import {
  APPROVAL_TIMEOUT_MS,
  type ApprovalFn,
  type CommandPreset,
  type PermissionMode,
  type RuntimeConfig,
} from "./types.ts";

function abortIfCancelled<T>(val: T): Exclude<T, symbol> {
  if (p.isCancel(val)) {
    p.cancel("Setup cancelled.");
    process.exit(0);
  }
  return val as Exclude<T, symbol>;
}

export async function runBootSetup(store: AuthStore): Promise<RuntimeConfig> {
  const flags = parseCliArgs(process.argv.slice(2));
  const saved = loadSavedConfig();
  const opt = resolveOptimizationConfig(flags, process.env, saved);
  const headless = Boolean(flags.yes || process.env.MCP_HEADLESS === "1");
  const browserPrompts = Boolean(flags.browserPrompts || process.env.MCP_BROWSER_PROMPTS === "1");
  const port = Number(flags.port ?? process.env.PORT ?? saved.port ?? 3456);

  store.load();
  if (flags.revokeAll) {
    store.sessions.clear();
    store.save();
  }

  // --- Headless / Programmatic Boot ---
  if (headless) {
    const publicUrl = String(flags.url ?? process.env.PUBLIC_URL ?? saved.publicUrl ?? "").replace(/\/+$/, "");
    if (!publicUrl) {
      console.error("Headless mode requires PUBLIC_URL, --url=https://..., or saved .mcp-config.json");
      process.exit(1);
    }
    const rawWorkspaces = String(
      flags.workspaces ??
        process.env.WORKSPACE_ROOTS ??
        process.env.WORKSPACE_ROOT ??
        saved.workspaces ??
        process.cwd()
    );
    const workspaces = parseWorkspaces(rawWorkspaces);
    const mode = String(flags.mode ?? process.env.MCP_MODE ?? saved.mode ?? "auto") as PermissionMode;
    if (!["review", "auto", "turbo", "full"].includes(mode)) {
      console.error(`Invalid mode "${mode}". Use review, auto, turbo, or full.`);
      process.exit(1);
    }
    if (mode === "full" && !flags.unsafe && process.env.MCP_UNSAFE !== "1") {
      console.error("Refusing to boot in 'full' mode without --unsafe or MCP_UNSAFE=1.");
      process.exit(1);
    }
    const defaultPresets = saved.presets?.join(",") ?? "git-read,pkg-run,linters";
    const rawPresets = String(process.env.MCP_PRESETS ?? defaultPresets);
    const presets = new Set(
      rawPresets.split(",").map((s) => s.trim()).filter(Boolean) as CommandPreset[]
    );
    if (store.sessions.size === 0 || process.env.MCP_FORCE_PAIR === "1") {
      store.mintPairingCode();
    }
    return {
      port,
      publicUrl,
      workspaces,
      defaultWorkspace: workspaces.keys().next().value as string,
      mode,
      presets,
      browserPrompts,
      headless: true,
      ...opt,
    };
  }

  // --- Interactive TUI Boot ---
  p.intro("Local Dev MCP Server");

  // 1. Saved Token Management
  if (store.sessions.size > 0) {
    const toRevoke = abortIfCancelled(
      await p.multiselect({
        message: `Found ${store.sessions.size} saved OAuth session(s). Select any to REVOKE (space to toggle, enter to continue):`,
        required: false,
        options: [...store.sessions.values()].map((s) => ({
          value: s.id,
          label: `${s.id} (created ${s.createdAt.slice(0, 16).replace("T", " ")})`,
          hint: `last used ${s.lastUsedAt.slice(0, 16).replace("T", " ")}`,
        })),
      })
    );
    for (const id of toRevoke) store.sessions.delete(id);
    if (toRevoke.length > 0) {
      store.save();
      p.log.warn(`Revoked ${toRevoke.length} session(s).`);
    }
  }

  // 2. Public Tunnel URL
  const publicUrl = abortIfCancelled(
    await p.text({
      message: "Public HTTPS tunnel URL (e.g. from cloudflared or tailscale funnel):",
      initialValue: String(flags.url ?? process.env.PUBLIC_URL ?? saved.publicUrl ?? ""),
      placeholder: "https://mcp.yourdomain.com",
      validate(v) {
        try {
          const u = new URL(v ?? "");
          if (u.protocol !== "https:") return "Must be an https:// URL";
        } catch {
          return "Enter a valid https:// URL";
        }
      },
    })
  ).replace(/\/+$/, "");

  // 3. Workspaces
  const rawWorkspaces = abortIfCancelled(
    await p.text({
      message: "Workspace folders (comma-separated, optional name=/path):",
      initialValue: String(
        flags.workspaces ??
          process.env.WORKSPACE_ROOTS ??
          process.env.WORKSPACE_ROOT ??
          saved.workspaces ??
          process.cwd()
      ),
      validate(v) {
        try {
          parseWorkspaces(v ?? "");
        } catch (err) {
          return (err as Error).message;
        }
      },
    })
  );
  const workspaces = parseWorkspaces(rawWorkspaces);

  // 4. Permission Mode
  let mode = abortIfCancelled(
    await p.select<PermissionMode>({
      message: "Select permission mode:",
      initialValue: (flags.mode as PermissionMode) ?? saved.mode ?? "auto",
      options: [
        {
          value: "review",
          label: "Request Review",
          hint: "Prompt in terminal before writes & non-read commands",
        },
        {
          value: "auto",
          label: "Auto",
          hint: "Auto-allow jailed file ops & selected command presets",
        },
        {
          value: "turbo",
          label: "Turbo",
          hint: "Auto-allow jailed file ops & unrestricted shell in workspace",
        },
        {
          value: "full",
          label: "⚠ Full Access (Dangerous)",
          hint: "No workspace jail, unrestricted shell & filesystem anywhere",
        },
      ],
    })
  );

  if (mode === "full") {
    const confirmed = abortIfCancelled(
      await p.confirm({
        message: "⚠ FULL ACCESS disables the folder jail and allows arbitrary commands anywhere on disk. Continue?",
        initialValue: false,
      })
    );
    if (!confirmed) {
      mode = "turbo";
      p.log.info("Falling back to Turbo mode (workspace-jailed).");
    }
  }

  // 5. Command Presets (only needed for review / auto)
  let presets = new Set<CommandPreset>(saved.presets ?? ["git-read", "pkg-run", "linters"]);
  if (mode === "review" || mode === "auto") {
    const chosen = abortIfCancelled(
      await p.multiselect<CommandPreset>({
        message: "Select allowlisted command presets:",
        initialValues: [...presets],
        required: false,
        options: [
          { value: "git-read", label: "Git (read-only)", hint: "status, diff, log, branch, show" },
          { value: "git-write", label: "Git (write)", hint: "add, commit, checkout, switch, restore" },
          { value: "pkg-run", label: "Bun / NPM scripts", hint: "test, lint, build, typecheck" },
          { value: "pkg-install", label: "Bun / NPM install", hint: "install, add, remove" },
          { value: "linters", label: "Linters & runners", hint: "tsc, vitest, jest, eslint, prettier" },
        ],
      })
    );
    presets = new Set(chosen);
  }

  // Save defaults for next boot (preserving optimization preferences)
  saveConfig({
    ...saved,
    publicUrl,
    workspaces: formatWorkspacesEnv(workspaces),
    mode: mode === "full" ? "turbo" : mode, // never persist 'full' as default
    presets: [...presets],
    port,
    maxOutputChars: opt.maxOutputChars,
    maxReadLines: opt.maxReadLines,
    respectGitignore: opt.respectGitignore,
    stripAnsi: opt.stripAnsi,
    compactOutput: opt.compactOutput,
    batchTools: opt.batchTools,
    activityLog: opt.activityLog,
    ...(opt.disabledTools.size > 0 ? { disabledTools: [...opt.disabledTools] } : {}),
  });

  // 6. Pairing Code
  const shouldMintPairing =
    store.sessions.size === 0
      ? true
      : abortIfCancelled(
          await p.confirm({
            message: "Mint a one-time OAuth pairing code for a new connection?",
            initialValue: false,
          })
        );

  if (shouldMintPairing) {
    store.mintPairingCode();
  }

  return {
    port,
    publicUrl,
    workspaces,
    defaultWorkspace: workspaces.keys().next().value as string,
    mode,
    presets,
    browserPrompts,
    headless: false,
    ...opt,
  };
}

export function createTerminalApprovalGate(cfg: RuntimeConfig): ApprovalFn {
  const sessionAlwaysAllowed = new Set<string>();
  let approvalQueue: Promise<void> = Promise.resolve();

  return async (actionKey: string, summary: string): Promise<boolean> => {
    if (sessionAlwaysAllowed.has(actionKey)) return true;
    if (cfg.headless) return false;

    let granted = false;
    const run = async () => {
      if (sessionAlwaysAllowed.has(actionKey)) {
        granted = true;
        return;
      }
      const signal = AbortSignal.timeout(APPROVAL_TIMEOUT_MS);
      try {
        const choice = await p.selectKey({
          message: `[Approval needed · 45s timeout] ${summary}`,
          signal,
          options: [
            { value: "y", label: "Allow once" },
            { value: "a", label: `Always allow "${actionKey}" this session` },
            { value: "n", label: "Deny" },
          ],
        });
        if (p.isCancel(choice) || choice === "n") {
          granted = false;
        } else if (choice === "a") {
          sessionAlwaysAllowed.add(actionKey);
          granted = true;
        } else {
          granted = true;
        }
      } catch {
        p.log.warn(`Approval timed out (45s) — denied: ${summary}`);
        granted = false;
      }
    };

    approvalQueue = approvalQueue.then(run, run);
    await approvalQueue;
    return granted;
  };
}
