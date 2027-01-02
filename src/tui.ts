import fsSync from "node:fs";
import path from "node:path";
import * as p from "@clack/prompts";
import type { AuthStore } from "./auth.ts";
import { copyToClipboard } from "./clipboard.ts";
import {
  formatWorkspacesEnv,
  loadSavedConfig,
  loadYamlConfig,
  parseCliArgs,
  parsePermissionMode,
  parsePort,
  parseWorkspaces,
  resolveConfigPath,
  resolveOptimizationConfig,
  saveConfig,
  saveYamlConfig,
  savedToYamlConfig,
} from "./config.ts";
import { loadBuiltInPresets } from "./presets.ts";
import { parseTunnelProvider, startTunnel, type TunnelHandle } from "./tunnel.ts";
import {
  ALL_TOOL_NAMES,
  APPROVAL_TIMEOUT_MS,
  type ApprovalFn,
  type CommandPreset,
  type PermissionMode,
  type RuntimeConfig,
  type TunnelProvider,
} from "./types.ts";

export { parsePermissionMode, parsePort } from "./config.ts";

function abortIfCancelled<T>(val: T): Exclude<T, symbol> {
  if (p.isCancel(val)) {
    p.cancel("Setup cancelled.");
    process.exit(0);
  }
  return val as Exclude<T, symbol>;
}

export async function runBootSetup(store: AuthStore): Promise<RuntimeConfig> {
  const flags = parseCliArgs(process.argv.slice(2));
  const configPath = resolveConfigPath(flags, process.env);
  const configFileName = path.basename(configPath);
  const yamlConfig = loadYamlConfig(configPath);
  const legacySaved = yamlConfig ? {} : loadSavedConfig();
  const hasLegacyConfig = !yamlConfig && Object.keys(legacySaved).length > 0;
  const saved = yamlConfig ?? legacySaved;
  const opt = resolveOptimizationConfig(flags, process.env, saved);
  const headless = Boolean(flags.yes || process.env.MCP_HEADLESS === "1");
  const useConfigFlag = Boolean(flags["use-config"]);
  let browserPrompts = Boolean(flags.browserPrompts || process.env.MCP_BROWSER_PROMPTS === "1");
  let port: number;
  try {
    port = parsePort(flags.port ?? process.env.PORT ?? saved.port, 3456);
  } catch (err) {
    console.error((err as Error).message);
    process.exit(1);
  }
  const tunnelProvider = parseTunnelProvider(flags.tunnel ?? process.env.MCP_TUNNEL ?? saved.tunnel);

  store.load();
  if (flags.revokeAll) {
    store.sessions.clear();
    store.save();
  }

  // --- Headless / Programmatic Boot ---
  if (headless) {
    let tunnel: TunnelHandle | undefined;
    let publicUrl = String(flags.url ?? process.env.PUBLIC_URL ?? "").replace(/\/+$/, "");
    if (!publicUrl && tunnelProvider) {
      tunnel = await startTunnel(tunnelProvider, port);
      publicUrl = tunnel.url;
    }
    if (!publicUrl) {
      publicUrl = String(saved.publicUrl ?? "").replace(/\/+$/, "");
    }
    if (!publicUrl) {
      console.error("Headless mode requires PUBLIC_URL, --url=https://..., --tunnel=tailscale|cloudflared, or saved .mcp-config.json");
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
    let mode: PermissionMode;
    try {
      mode = parsePermissionMode(flags.mode ?? process.env.MCP_MODE ?? saved.mode, "auto");
    } catch (err) {
      console.error((err as Error).message);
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
      ...(saved.workspaceOverrides ? { workspaceOverrides: saved.workspaceOverrides } : {}),
      defaultWorkspace: workspaces.keys().next().value as string,
      mode,
      presets,
      customPresets: saved.customPresets ?? {},
      browserPrompts,
      headless: true,
      ...(tunnel ? { tunnel: { provider: tunnel.provider, stop: tunnel.stop } } : {}),
      ...opt,
    };
  }

  // --- Interactive TUI Boot ---
  p.intro("Local Dev MCP Server");

  // Fast path: if config.yaml exists, offer a single-Enter start or edit wizard
  if (yamlConfig) {
    const modeLabel =
      (flags.mode ?? process.env.MCP_MODE ?? saved.mode ?? "auto") === "full"
        ? "⚠ FULL (UNRESTRICTED — no workspace jail)"
        : String(flags.mode ?? process.env.MCP_MODE ?? saved.mode ?? "auto").toUpperCase();
    const previewLines = [
      `Config:     ${configFileName}`,
      `URL/Tunnel: ${flags.url ?? process.env.PUBLIC_URL ?? saved.publicUrl ?? (tunnelProvider ? `auto (${tunnelProvider})` : "(unset)")}`,
      `Port:       ${port}`,
      `Mode:       ${modeLabel}`,
      `Workspaces: ${flags.workspaces ?? process.env.WORKSPACE_ROOTS ?? process.env.WORKSPACE_ROOT ?? saved.workspaces ?? process.cwd()}`,
    ];
    if (saved.presets?.length) previewLines.push(`Presets:    ${saved.presets.join(", ")}`);

    let bootChoice: "start" | "edit" = "start";
    if (!useConfigFlag) {
      p.note(previewLines.join("\n"), `Found ${configFileName}`);
      bootChoice = abortIfCancelled(
        await p.select<"start" | "edit">({
          message: `Start with ${configFileName}?`,
          initialValue: "start",
          options: [
            { value: "start", label: `Start with ${configFileName}`, hint: "Skip setup prompts" },
            { value: "edit", label: "Edit / run setup prompts", hint: "Pre-filled with current config" },
          ],
        })
      );
    }

    if (bootChoice === "start") {
      let activeMode: PermissionMode | null = null;
      try {
        activeMode = parsePermissionMode(flags.mode ?? process.env.MCP_MODE ?? saved.mode, "auto");
      } catch (err) {
        if (useConfigFlag) {
          console.error((err as Error).message);
          process.exit(1);
        }
        p.log.warn(`${(err as Error).message} — launching setup prompts.`);
      }
      if (activeMode) {
        let tunnel: TunnelHandle | undefined;
        let publicUrl = String(flags.url ?? process.env.PUBLIC_URL ?? "").replace(/\/+$/, "");
        if (!publicUrl && tunnelProvider) {
          const spinner = p.spinner();
          spinner.start(`Starting ${tunnelProvider} tunnel on port ${port}...`);
          try {
            tunnel = await startTunnel(tunnelProvider, port);
            publicUrl = tunnel.url;
            spinner.stop(`Tunnel ready: ${publicUrl}`);
          } catch (err) {
            spinner.stop(`Failed to start ${tunnelProvider} tunnel.`);
            throw err;
          }
        }
        if (!publicUrl) {
          publicUrl = String(saved.publicUrl ?? "").replace(/\/+$/, "");
        }
        if (publicUrl) {
          const rawWs = String(
            flags.workspaces ??
              process.env.WORKSPACE_ROOTS ??
              process.env.WORKSPACE_ROOT ??
              saved.workspaces ??
              process.cwd()
          );
          const ws = parseWorkspaces(rawWs);
          const defaultPresets = saved.presets?.join(",") ?? "git-read,pkg-run,linters";
          const activePresets = new Set(
            String(process.env.MCP_PRESETS ?? defaultPresets)
              .split(",")
              .map((s) => s.trim())
              .filter(Boolean) as CommandPreset[]
          );
          if (store.sessions.size === 0 || process.env.MCP_FORCE_PAIR === "1") {
            store.mintPairingCode();
          }
          return {
            port,
            publicUrl,
            workspaces: ws,
            ...(saved.workspaceOverrides ? { workspaceOverrides: saved.workspaceOverrides } : {}),
            defaultWorkspace: ws.keys().next().value as string,
            mode: activeMode,
            presets: activePresets,
            customPresets: saved.customPresets ?? {},
            browserPrompts,
            headless: false,
            ...(tunnel ? { tunnel: { provider: tunnel.provider, stop: tunnel.stop } } : {}),
            ...opt,
          };
        }
        p.log.warn(`${configFileName} is missing publicUrl/tunnel — launching setup prompts.`);
      }
    }
  }

  // 1. Saved Token Management
  if (hasLegacyConfig) {
    p.log.info(
      `Loaded defaults from legacy .mcp-config.json — you can save them to ${configFileName} at the end.`
    );
  }
  if (store.sessions.size > 0) {
    const toRevoke = abortIfCancelled(
      await p.multiselect({
        message: `Revoke any saved OAuth session(s)? (${store.sessions.size} found · Space to toggle, Enter to keep all)`,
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

  // 2. Expose Server (tunnel provider or manual URL) & Port
  const exposeChoice = abortIfCancelled(
    await p.select<"tailscale" | "cloudflared" | "manual">({
      message: "How do you want to expose this server?",
      initialValue: flags.url ? "manual" : (tunnelProvider ?? "manual"),
      options: [
        { value: "tailscale", label: "Auto-start Tailscale Funnel", hint: "Detects your *.ts.net URL" },
        { value: "cloudflared", label: "Auto-start Cloudflare Tunnel", hint: "Temporary trycloudflare.com URL" },
        { value: "manual", label: "Manual HTTPS URL", hint: "Enter your own https:// URL" },
      ],
    })
  );

  const selectedTunnel: TunnelProvider | undefined =
    exposeChoice === "manual" ? undefined : exposeChoice;
  let publicUrl = "";
  if (exposeChoice === "manual") {
    publicUrl = abortIfCancelled(
      await p.text({
        message: "Public HTTPS tunnel URL:",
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
  }

  const rawPort = abortIfCancelled(
    await p.text({
      message: "Local port:",
      initialValue: String(port),
      validate(v) {
        const n = Number(v);
        if (!Number.isInteger(n) || n < 1 || n > 65535) return "Enter a port between 1 and 65535";
      },
    })
  );
  port = Number(rawPort);

  // 3. Workspaces (interactive list manager)
  const initialWsRaw = String(
    flags.workspaces ??
      process.env.WORKSPACE_ROOTS ??
      process.env.WORKSPACE_ROOT ??
      saved.workspaces ??
      process.cwd()
  );
  const workspaces = new Map<string, string>();
  try {
    for (const [k, v] of parseWorkspaces(initialWsRaw).entries()) {
      workspaces.set(k, v);
    }
  } catch {
    // Ignore stale saved paths and let the user add valid ones below
  }

  if (workspaces.size > 0) {
    const keptNames = abortIfCancelled(
      await p.multiselect<string>({
        message: `Workspaces (${workspaces.size} configured · Space to remove, Enter to keep all):`,
        initialValues: [...workspaces.keys()],
        required: false,
        options: [...workspaces.entries()].map(([name, dir]) => ({
          value: name,
          label: name,
          hint: dir,
        })),
      })
    );
    const keepSet = new Set(keptNames);
    for (const name of [...workspaces.keys()]) {
      if (!keepSet.has(name)) workspaces.delete(name);
    }
  }

  while (true) {
    const mustAdd = workspaces.size === 0;
    const addAnother = mustAdd
      ? true
      : abortIfCancelled(
          await p.confirm({
            message: "Add a workspace folder?",
            initialValue: false,
          })
        );
    if (!addAnother) break;

    const rawDir = abortIfCancelled(
      await p.text({
        message: "Workspace folder path:",
        placeholder: process.cwd(),
        validate(v) {
          const trimmed = (v ?? "").trim();
          if (!trimmed) return "Enter a directory path";
          try {
            const real = fsSync.realpathSync(path.resolve(trimmed));
            if (!fsSync.statSync(real).isDirectory()) return "Path is not a directory";
          } catch {
            return "Directory does not exist";
          }
        },
      })
    );
    const realDir = fsSync.realpathSync(path.resolve(rawDir.trim()));
    const defaultName = path.basename(realDir) || "default";
    const wsName = abortIfCancelled(
      await p.text({
        message: "Workspace alias:",
        initialValue: defaultName,
        validate(v) {
          const n = (v ?? "").trim();
          if (!n) return "Alias cannot be empty";
          if (n.includes(",") || n.includes("=")) return "Alias cannot contain ',' or '='";
          if (workspaces.has(n)) return `Workspace "${n}" already exists`;
        },
      })
    ).trim();
    workspaces.set(wsName, realDir);
  }

  // 4. Permission Mode
  let initialMode: PermissionMode = "auto";
  try {
    initialMode = parsePermissionMode(flags.mode ?? process.env.MCP_MODE ?? saved.mode, "auto");
  } catch {
    initialMode = "auto";
  }
  let mode = abortIfCancelled(
    await p.select<PermissionMode>({
      message: "Select permission mode:",
      initialValue: initialMode,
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
        message: "⚠ Enable FULL ACCESS for this session? (disables workspace jail & runs arbitrary commands)",
        initialValue: false,
      })
    );
    if (!confirmed) {
      mode = "turbo";
      p.log.info("Falling back to Turbo mode (workspace-jailed).");
    }
  }

  // 5. Command Presets (only needed for auto)
  let presets = new Set<CommandPreset>(saved.presets ?? ["git-read", "pkg-run", "linters"]);
  if (mode === "auto") {
    const chosen = abortIfCancelled(
      await p.autocompleteMultiselect<CommandPreset>({
        message: "Select allowlisted command presets:",
        placeholder: "Type to search presets (e.g. python, rust, docker)...",
        maxItems: 10,
        initialValues: [...presets],
        required: false,
        options: [
          ...loadBuiltInPresets().map((preset) => ({
            value: preset.name as CommandPreset,
            label: preset.label,
            hint: preset.description || preset.commands.join(", "),
          })),
          ...Object.entries(saved.customPresets ?? {}).map(([name, rules]) => ({
            value: name as CommandPreset,
            label: `${name} (custom)`,
            hint: rules.join(", "),
          })),
        ],
      })
    );
    presets = new Set(chosen);
  }

  // 6. Optional Advanced Options
  const configureAdvanced = abortIfCancelled(
    await p.confirm({
      message: "Configure advanced options? (verbose log, limits, disabled tools, browser prompts)",
      initialValue: false,
    })
  );
  if (configureAdvanced) {
    type ToggleKey =
      | "verboseLog"
      | "respectGitignore"
      | "compactOutput"
      | "stripAnsi"
      | "activityLog"
      | "clipboard"
      | "allowSystemCommands"
      | "browserPrompts";
    const initialToggles: ToggleKey[] = [];
    if (opt.verboseLog) initialToggles.push("verboseLog");
    if (opt.respectGitignore) initialToggles.push("respectGitignore");
    if (opt.compactOutput) initialToggles.push("compactOutput");
    if (opt.stripAnsi) initialToggles.push("stripAnsi");
    if (opt.activityLog) initialToggles.push("activityLog");
    if (opt.clipboard) initialToggles.push("clipboard");
    if (opt.allowSystemCommands) initialToggles.push("allowSystemCommands");
    if (browserPrompts) initialToggles.push("browserPrompts");

    const enabledToggles = abortIfCancelled(
      await p.multiselect<ToggleKey>({
        message: "Toggle options (Space to toggle, Enter to continue):",
        initialValues: initialToggles,
        required: false,
        options: [
          { value: "activityLog", label: "Activity log", hint: "One-line per-tool log in terminal" },
          { value: "verboseLog", label: "Verbose log", hint: "Show diffs and command previews by default" },
          { value: "clipboard", label: "Smart clipboard", hint: "Auto-copy MCP URL on boot & pairing code on /authorize" },
          { value: "respectGitignore", label: "Respect .gitignore", hint: "Skip ignored files in list/search" },
          { value: "compactOutput", label: "Compact output", hint: "Tree/grouped search & log compression" },
          { value: "stripAnsi", label: "Strip ANSI", hint: "Clean colors/progress bars & set NO_COLOR=1" },
          {
            value: "allowSystemCommands",
            label: "Allow system/disk commands (⚠)",
            hint: "Unlock parted, fdisk, mkfs, dd to /dev, reboot (prompts in jailed modes; auto in FULL)",
          },
          { value: "browserPrompts", label: "Browser prompts", hint: "Trigger client-side destructive tool popups" },
        ],
      })
    );
    const toggleSet = new Set(enabledToggles);
    opt.activityLog = toggleSet.has("activityLog");
    opt.verboseLog = toggleSet.has("verboseLog");
    opt.clipboard = toggleSet.has("clipboard");
    opt.respectGitignore = toggleSet.has("respectGitignore");
    opt.compactOutput = toggleSet.has("compactOutput");
    opt.stripAnsi = toggleSet.has("stripAnsi");
    opt.allowSystemCommands = toggleSet.has("allowSystemCommands");
    browserPrompts = toggleSet.has("browserPrompts");

    const rawMaxLines = abortIfCancelled(
      await p.text({
        message: "Default read_file line cap (0 = unlimited):",
        initialValue: String(opt.maxReadLines),
        validate(v) {
          const n = Number(v);
          if (!Number.isInteger(n) || n < 0) return "Enter a non-negative integer";
        },
      })
    );
    opt.maxReadLines = Number(rawMaxLines);

    const rawMaxChars = abortIfCancelled(
      await p.text({
        message: "Max response characters before truncation (min 500):",
        initialValue: String(opt.maxOutputChars),
        validate(v) {
          const n = Number(v);
          if (!Number.isInteger(n) || n < 500) return "Enter an integer >= 500";
        },
      })
    );
    opt.maxOutputChars = Number(rawMaxChars);

    const disabledChoices = abortIfCancelled(
      await p.autocompleteMultiselect<string>({
        message: `Disable any tools? (Leave empty to keep all ${ALL_TOOL_NAMES.length} enabled)`,
        placeholder: "Type to filter tools...",
        maxItems: 10,
        initialValues: [...opt.disabledTools],
        required: false,
        options: ALL_TOOL_NAMES.map((name) => ({ value: name, label: name })),
      })
    );
    opt.disabledTools = new Set(disabledChoices);
  }

  // Build merged config snapshot (explicitly preserve or clear tunnel)
  const { tunnel: _oldTunnel, publicUrl: _oldUrl, ...savedWithoutTunnel } = saved;
  const mergedSaved = {
    ...savedWithoutTunnel,
    ...(selectedTunnel ? { tunnel: selectedTunnel } : { publicUrl }),
    workspaces: formatWorkspacesEnv(workspaces),
    mode,
    presets: [...presets],
    port,
    maxOutputChars: opt.maxOutputChars,
    maxReadLines: opt.maxReadLines,
    respectGitignore: opt.respectGitignore,
    stripAnsi: opt.stripAnsi,
    compactOutput: opt.compactOutput,
    activityLog: opt.activityLog,
    verboseLog: opt.verboseLog,
    clipboard: opt.clipboard,
    allowSystemCommands: opt.allowSystemCommands,
    ...(opt.disabledTools.size > 0 ? { disabledTools: [...opt.disabledTools] } : { disabledTools: [] }),
  };

  // 7. Save to config.yaml (with explicit confirmation before persisting `full` or `allowSystemCommands`)
  const shouldSaveYaml = abortIfCancelled(
    await p.confirm({
      message: yamlConfig
        ? `Overwrite ${configFileName} with these changes? (comments may be reformatted)`
        : `Save these settings to ${configFileName} for next time? (No still starts the server)`,
      initialValue: !yamlConfig,
    })
  );

  let persistedMode: PermissionMode = mode === "full" ? "turbo" : mode;
  let persistedAllowSystemCommands = false;
  if (shouldSaveYaml) {
    if (mode === "full") {
      const saveFull = abortIfCancelled(
        await p.confirm({
          message: `⚠ Also save FULL (unrestricted) mode to ${configFileName} for future boots?`,
          initialValue: false,
        })
      );
      persistedMode = saveFull ? "full" : "turbo";
    } else {
      persistedMode = mode;
    }
    if (opt.allowSystemCommands) {
      const saveSystemCmds = abortIfCancelled(
        await p.confirm({
          message: `⚠ Also save allowSystemCommands (disk/partition/power tools) to ${configFileName} for future boots?`,
          initialValue: false,
        })
      );
      persistedAllowSystemCommands = Boolean(saveSystemCmds);
    }
    saveYamlConfig(
      savedToYamlConfig(
        { ...mergedSaved, mode: persistedMode, allowSystemCommands: persistedAllowSystemCommands },
        workspaces
      ),
      configPath
    );
    p.log.success(`Saved settings to ${configFileName}.`);
  }

  // Keep .mcp-config.json fallback updated (never silently persisting 'full' or 'allowSystemCommands' there)
  saveConfig({
    ...mergedSaved,
    mode: mode === "full" ? "turbo" : mode,
    allowSystemCommands: false,
  });

  // 8. Start auto-tunnel only after setup is confirmed
  let tunnel: TunnelHandle | undefined;
  if (selectedTunnel) {
    const spinner = p.spinner();
    spinner.start(`Starting ${selectedTunnel} tunnel on port ${port}...`);
    try {
      tunnel = await startTunnel(selectedTunnel, port);
      publicUrl = tunnel.url;
      spinner.stop(`Tunnel ready: ${publicUrl}`);
    } catch (err) {
      spinner.stop(`Failed to start ${selectedTunnel} tunnel.`);
      throw err;
    }
  }

  // 9. Pairing Code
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
    ...(saved.workspaceOverrides ? { workspaceOverrides: saved.workspaceOverrides } : {}),
    defaultWorkspace: workspaces.keys().next().value as string,
    mode,
    presets,
    customPresets: saved.customPresets ?? {},
    browserPrompts,
    headless: false,
    ...(tunnel ? { tunnel: { provider: tunnel.provider, stop: tunnel.stop } } : {}),
    ...opt,
  };
}

export interface HotkeyController {
  pause: () => void;
  resume: () => void;
  withPrompt: <T>(fn: () => Promise<T>) => Promise<T>;
  dispose: () => void;
}

export function createTerminalPromptLock(hooks?: { pause?: () => void; resume?: () => void }) {
  let queue: Promise<void> = Promise.resolve();

  return async function withPrompt<T>(fn: () => Promise<T>): Promise<T> {
    let result!: T;
    let error: unknown;
    let hasError = false;

    const run = async () => {
      hooks?.pause?.();
      try {
        result = await fn();
      } catch (err) {
        error = err;
        hasError = true;
      } finally {
        hooks?.resume?.();
      }
    };

    queue = queue.then(run, run);
    await queue;
    if (hasError) throw error;
    return result;
  };
}

const MODE_CYCLE: PermissionMode[] = ["review", "auto", "turbo"];

export function cyclePermissionMode(current: PermissionMode): PermissionMode {
  const idx = MODE_CYCLE.indexOf(current);
  if (idx === -1) return "review";
  return MODE_CYCLE[(idx + 1) % MODE_CYCLE.length]!;
}

export function attachRuntimeHotkeys(cfg: RuntimeConfig, store?: AuthStore): HotkeyController {
  const noopWithPrompt = createTerminalPromptLock();
  if (cfg.headless || !process.stdin.isTTY) {
    return { pause: () => {}, resume: () => {}, withPrompt: noopWithPrompt, dispose: () => {} };
  }

  let pauseDepth = 0;
  let disposed = false;
  let prompting = false;
  let prevSafeMode: PermissionMode = cfg.mode === "full" ? "turbo" : cfg.mode;

  const logHotkey = (text: string) => {
    console.log(process.stdout.isTTY ? `\x1b[2m${text}\x1b[0m` : text);
  };

  const formatOverrideNote = (): string => {
    if (!cfg.workspaceOverrides) return "";
    const modeOverrides = Object.entries(cfg.workspaceOverrides)
      .filter(([, ov]) => ov.mode !== undefined)
      .map(([name, ov]) => `${name}=${ov.mode}`);
    return modeOverrides.length > 0 ? ` · workspace overrides still apply: ${modeOverrides.join(", ")}` : "";
  };

  const applyRaw = (enable: boolean) => {
    if (!process.stdin.isTTY) return;
    try {
      process.stdin.setRawMode(enable);
    } catch {
      // ignore if terminal does not support raw mode
    }
  };

  const start = () => {
    process.stdin.on("data", onData);
    process.stdin.resume();
    applyRaw(true);
  };

  const pause = () => {
    if (disposed) return;
    pauseDepth += 1;
    if (pauseDepth === 1) {
      process.stdin.off("data", onData);
      applyRaw(false);
    }
  };

  const resume = () => {
    if (disposed || pauseDepth === 0) return;
    pauseDepth -= 1;
    if (pauseDepth === 0) {
      start();
    }
  };

  const withPrompt = createTerminalPromptLock({ pause, resume });

  const runHotkeyPrompt = (fn: () => Promise<void>) => {
    if (prompting) return;
    prompting = true;
    void withPrompt(fn).finally(() => {
      prompting = false;
    });
  };

  const onData = (chunk: Buffer) => {
    if (prompting || pauseDepth > 0) return;
    const key = chunk.toString("utf8");
    if (key === "\u0003") {
      dispose();
      process.emit("SIGINT");
      return;
    }
    if (key === "v" || key === "V") {
      cfg.verboseLog = !cfg.verboseLog;
      logHotkey(`[verbose log: ${cfg.verboseLog ? "ON" : "OFF"}]`);
      return;
    }
    if (key === "m" || key === "M") {
      cfg.mode = cyclePermissionMode(cfg.mode);
      prevSafeMode = cfg.mode;
      logHotkey(`[mode: ${cfg.mode.toUpperCase()}${formatOverrideNote()}]`);
      return;
    }
    if (key === "f" || key === "F") {
      if (cfg.mode === "full") {
        cfg.mode = prevSafeMode;
        logHotkey(`[mode: ${cfg.mode.toUpperCase()} (full access disabled)${formatOverrideNote()}]`);
        return;
      }
      runHotkeyPrompt(async () => {
        const confirmed = await p.confirm({
          message: "⚠ FULL ACCESS disables the folder jail and allows arbitrary commands anywhere on disk. Enable?",
          initialValue: false,
        });
        if (!p.isCancel(confirmed) && confirmed) {
          prevSafeMode = cfg.mode;
          cfg.mode = "full";
          const note = formatOverrideNote();
          p.log.warn(`Mode switched to FULL (unrestricted access). Press 'f' or 'm' to exit.${note}`);
        } else {
          logHotkey(`[stayed in ${cfg.mode.toUpperCase()} mode]`);
        }
      });
      return;
    }
    if (key === "s" || key === "S") {
      if (cfg.allowSystemCommands) {
        cfg.allowSystemCommands = false;
        logHotkey("[system commands: OFF]");
        return;
      }
      runHotkeyPrompt(async () => {
        const confirmed = await p.confirm({
          message:
            "⚠ SYSTEM COMMANDS unlocks disk/partition/power tools (parted, fdisk, mkfs, dd to /dev, reboot, etc.) with approval prompts in jailed modes (auto in FULL). Enable?",
          initialValue: false,
        });
        if (!p.isCancel(confirmed) && confirmed) {
          cfg.allowSystemCommands = true;
          p.log.warn("System/disk commands ENABLED. Press 's' to disable.");
        } else {
          logHotkey("[system commands: stayed OFF]");
        }
      });
      return;
    }
    if (key === "c" || key === "C") {
      const endpointUrl = `${cfg.publicUrl}/mcp`;
      void copyToClipboard(endpointUrl).then((copied) => {
        logHotkey(copied ? `[clipboard: copied ${endpointUrl}]` : `[clipboard unavailable · ${endpointUrl}]`);
      });
      return;
    }
    if ((key === "p" || key === "P") && store) {
      const code = store.mintPairingCode();
      void (cfg.clipboard ? copyToClipboard(code) : Promise.resolve(false)).then((copied) => {
        console.log(`\nOne-time OAuth Pairing Code${copied ? " (copied to clipboard)" : ""}:\n  ${code}\n`);
      });
      return;
    }
    if ((key === "r" || key === "R") && store) {
      if (store.sessions.size === 0) {
        logHotkey("[no active OAuth sessions]");
        return;
      }
      runHotkeyPrompt(async () => {
        const toRevoke = await p.multiselect({
          message: `Select OAuth session(s) to REVOKE (space to toggle, enter to confirm):`,
          required: false,
          options: [...store.sessions.values()].map((s) => ({
            value: s.id,
            label: `${s.id} (created ${s.createdAt.slice(0, 16).replace("T", " ")})`,
            hint: `last used ${s.lastUsedAt.slice(0, 16).replace("T", " ")}`,
          })),
        });
        if (!p.isCancel(toRevoke) && toRevoke.length > 0) {
          for (const id of toRevoke) store.sessions.delete(id);
          store.save();
          p.log.warn(`Revoked ${toRevoke.length} session(s).`);
        } else {
          logHotkey("[no sessions revoked]");
        }
      });
      return;
    }
    if (key === "w" || key === "W") {
      runHotkeyPrompt(async () => {
        const list = [...cfg.workspaces.entries()]
          .map(([name, dir]) => `  ${name}${name === cfg.defaultWorkspace ? " (default)" : ""}: ${dir}`)
          .join("\n");
        p.note(list, `Workspaces (${cfg.workspaces.size})`);

        const addOne = await p.confirm({
          message: "Add a workspace folder?",
          initialValue: false,
        });
        if (p.isCancel(addOne) || !addOne) return;

        const rawDir = await p.text({
          message: "Workspace folder path:",
          placeholder: process.cwd(),
          validate(v) {
            const trimmed = (v ?? "").trim();
            if (!trimmed) return "Enter a directory path";
            try {
              const real = fsSync.realpathSync(path.resolve(trimmed));
              if (!fsSync.statSync(real).isDirectory()) return "Path is not a directory";
            } catch {
              return "Directory does not exist";
            }
          },
        });
        if (p.isCancel(rawDir)) return;

        const realDir = fsSync.realpathSync(path.resolve(rawDir.trim()));
        const wsName = await p.text({
          message: "Workspace alias:",
          initialValue: path.basename(realDir) || "default",
          validate(v) {
            const n = (v ?? "").trim();
            if (!n) return "Alias cannot be empty";
            if (n.includes(",") || n.includes("=")) return "Alias cannot contain ',' or '='";
            if (cfg.workspaces.has(n)) return `Workspace "${n}" already exists`;
          },
        });
        if (p.isCancel(wsName)) return;

        cfg.workspaces.set(wsName.trim(), realDir);
        p.log.success(`Added workspace "${wsName.trim()}" -> ${realDir}`);

        const configPath = resolveConfigPath(parseCliArgs(process.argv.slice(2)), process.env);
        const configFileName = path.basename(configPath);
        const shouldSave = await p.confirm({
          message: `Save updated workspaces to ${configFileName}? (comments may be reformatted)`,
          initialValue: false,
        });
        if (!p.isCancel(shouldSave) && shouldSave) {
          const existing = loadYamlConfig(configPath) ?? {};
          const baseMode = existing.mode ?? (cfg.mode === "full" ? "turbo" : cfg.mode);
          saveYamlConfig(
            savedToYamlConfig(
              {
                ...existing,
                publicUrl: existing.publicUrl ?? (cfg.tunnel ? undefined : cfg.publicUrl),
                ...(cfg.tunnel ? { tunnel: cfg.tunnel.provider } : {}),
                port: existing.port ?? cfg.port,
                mode: baseMode,
                presets: existing.presets ?? [...cfg.presets],
                ...(cfg.workspaceOverrides ? { workspaceOverrides: cfg.workspaceOverrides } : {}),
              },
              cfg.workspaces
            ),
            configPath
          );
          p.log.success(`Saved workspaces to ${configFileName}.`);
        }
      });
      return;
    }
    if (key === "?" || key === "h" || key === "H") {
      logHotkey("[hotkeys: v=verbose · m=cycle mode · f=toggle FULL (confirm) · s=toggle system cmds (confirm) · w=workspaces · c=copy URL · p=new pairing code · r=revoke sessions · Ctrl+C=stop]");
    }
  };

  const dispose = () => {
    if (disposed) return;
    disposed = true;
    process.stdin.off("data", onData);
    applyRaw(false);
    process.stdin.pause();
  };

  start();
  return { pause, resume, withPrompt, dispose };
}

export function isSessionAlwaysAllowable(actionKey: string): boolean {
  return actionKey !== "destructive:system-disk";
}

export function createTerminalApprovalGate(
  cfg: RuntimeConfig,
  hotkeys?: Pick<HotkeyController, "pause" | "resume"> & Partial<Pick<HotkeyController, "withPrompt">>
): ApprovalFn {
  const sessionAlwaysAllowed = new Set<string>();
  const fallbackLock = createTerminalPromptLock(hotkeys);
  const runExclusive = hotkeys?.withPrompt ?? fallbackLock;

  return async (actionKey: string, summary: string, detail?: string): Promise<boolean> => {
    const allowAlways = isSessionAlwaysAllowable(actionKey);
    if (allowAlways && sessionAlwaysAllowed.has(actionKey)) return true;
    if (cfg.headless) return false;

    return runExclusive(async () => {
      if (allowAlways && sessionAlwaysAllowed.has(actionKey)) {
        return true;
      }
      const signal = AbortSignal.timeout(APPROVAL_TIMEOUT_MS);
      let showDetail = Boolean(detail && cfg.verboseLog);
      try {
        while (true) {
          if (showDetail && detail) {
            console.log(detail);
          }
          const options = [
            { value: "y", label: "Allow once" },
            ...(allowAlways ? [{ value: "a", label: `Always allow "${actionKey}" this session` }] : []),
            ...(detail ? [{ value: "d", label: showDetail ? "Hide diff/details" : "Show diff/details" }] : []),
            { value: "n", label: "Deny" },
          ];
          const choice = await p.selectKey({
            message: `[Approval needed · 45s timeout] ${summary}`,
            signal,
            options,
          });
          if (p.isCancel(choice) || choice === "n") {
            return false;
          } else if (choice === "d" && detail) {
            showDetail = !showDetail;
            continue;
          } else if (choice === "a" && allowAlways) {
            sessionAlwaysAllowed.add(actionKey);
            return true;
          } else {
            return true;
          }
        }
      } catch {
        p.log.warn(`Approval timed out (45s) — denied: ${summary}`);
        return false;
      }
    });
  };
}
