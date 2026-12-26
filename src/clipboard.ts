import { spawnSync } from "node:child_process";

export interface ClipboardCommand {
  cmd: string;
  args: string[];
}

export type ClipboardRunner = (cmd: string, args: string[], text: string) => boolean;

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

function defaultClipboardRunner(cmd: string, args: string[], text: string): boolean {
  try {
    const res = spawnSync(cmd, args, {
      input: text,
      stdio: ["pipe", "ignore", "ignore"],
      timeout: 2_000,
      windowsHide: true,
    });
    return !res.error && res.status === 0;
  } catch {
    return false;
  }
}

export function copyToClipboard(
  text: string,
  opts?: {
    platform?: NodeJS.Platform;
    env?: NodeJS.ProcessEnv;
    runner?: ClipboardRunner;
  }
): boolean {
  if (!text) return false;
  const commands = getClipboardCommands(opts?.platform, opts?.env);
  if (commands.length === 0) return false;
  const run = opts?.runner ?? defaultClipboardRunner;
  for (const { cmd, args } of commands) {
    if (run(cmd, args, text)) return true;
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

  constructor(
    private readonly enabled: boolean,
    private readonly writer: (text: string) => boolean = (t) => copyToClipboard(t)
  ) {}

  copy(text: string): boolean {
    if (!this.enabled) return false;
    return this.writer(text);
  }

  copyPairingCodeOnce(code: string): boolean {
    if (!this.enabled || !code) return false;
    if (this.lastAutoCopiedCode === code) return false;
    const ok = this.writer(code);
    if (ok) {
      this.lastAutoCopiedCode = code;
    }
    return ok;
  }
}
