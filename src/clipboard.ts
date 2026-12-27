import { spawn } from "node:child_process";

export interface ClipboardCommand {
  cmd: string;
  args: string[];
}

export type ClipboardRunner = (cmd: string, args: string[], text: string) => Promise<boolean> | boolean;

export function getClipboardCommands(
  platform: NodeJS.Platform = process.platform,
  env: NodeJS.ProcessEnv = process.env
): ClipboardCommand[] {
  if (platform === "win32") {
    return [{ cmd: "clip", args: [] }];
  }
  if (platform === "darwin") {
    return [{ cmd: "pbcopy", args: [] }];
  }
  if (platform === "linux") {
    const cmds: ClipboardCommand[] = [];
    const isWsl = Boolean(env.WSL_DISTRO_NAME || env.WSL_INTEROP);
    if (isWsl) {
      cmds.push({ cmd: "clip.exe", args: [] });
    }
    if (env.WAYLAND_DISPLAY) {
      cmds.push({ cmd: "wl-copy", args: [] });
    }
    if (env.DISPLAY) {
      cmds.push({ cmd: "xclip", args: ["-selection", "clipboard"] });
      cmds.push({ cmd: "xsel", args: ["--clipboard", "--input"] });
    }
    return cmds;
  }
  return [];
}

function defaultClipboardRunner(cmd: string, args: string[], text: string, timeoutMs = 2_000): Promise<boolean> {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (ok: boolean) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(ok);
    };

    let child: ReturnType<typeof spawn>;
    try {
      child = spawn(cmd, args, {
        stdio: ["pipe", "ignore", "ignore"],
        windowsHide: true,
      });
    } catch {
      resolve(false);
      return;
    }

    const timer = setTimeout(() => {
      try {
        child.kill();
      } catch {
        // ignore
      }
      finish(false);
    }, timeoutMs);
    timer.unref();

    child.once("error", () => finish(false));
    child.once("close", (code) => finish(code === 0));

    if (child.stdin) {
      child.stdin.on("error", () => {
        // Ignore EPIPE when the command does not exist or exits early
      });
      child.stdin.end(text);
    } else {
      finish(false);
    }

    child.unref();
  });
}

export async function copyToClipboard(
  text: string,
  opts?: {
    platform?: NodeJS.Platform;
    env?: NodeJS.ProcessEnv;
    runner?: ClipboardRunner;
  }
): Promise<boolean> {
  if (!text) return false;
  const commands = getClipboardCommands(opts?.platform, opts?.env);
  if (commands.length === 0) return false;
  const run = opts?.runner ?? defaultClipboardRunner;
  for (const { cmd, args } of commands) {
    try {
      if (await run(cmd, args, text)) return true;
    } catch {
      // Try next fallback
    }
  }
  return false;
}

/**
 * Coordinates automatic clipboard writes during OAuth pairing while ensuring
 * each minted pairing code is auto-copied on GET /authorize at most once
 * (preventing repeated remote hits from hijacking the user's clipboard).
 */
export class SmartClipboard {
  private lastAutoCopiedCode: string | null = null;
  private inFlightCode: string | null = null;

  constructor(
    private readonly enabled: boolean,
    private readonly writer: (text: string) => Promise<boolean> | boolean = (t) => copyToClipboard(t)
  ) {}

  async copy(text: string): Promise<boolean> {
    if (!this.enabled) return false;
    return Boolean(await this.writer(text));
  }

  async copyPairingCodeOnce(code: string): Promise<boolean> {
    if (!this.enabled || !code) return false;
    if (this.lastAutoCopiedCode === code || this.inFlightCode === code) return false;
    this.inFlightCode = code;
    try {
      const ok = Boolean(await this.writer(code));
      if (ok) {
        this.lastAutoCopiedCode = code;
      }
      return ok;
    } finally {
      if (this.inFlightCode === code) {
        this.inFlightCode = null;
      }
    }
  }
}
