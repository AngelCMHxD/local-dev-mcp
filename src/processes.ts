import { spawn, type ChildProcess } from "node:child_process";
import crypto from "node:crypto";

const MAX_PROC_BUFFER_CHARS = 128 * 1024;

export interface ManagedProcessInfo {
  id: string;
  pid: number | undefined;
  command: string;
  cwd: string;
  startedAt: string;
  running: boolean;
  exitCode: number | null;
  signal: NodeJS.Signals | null;
}

export interface ManagedProcessOutput extends ManagedProcessInfo {
  output: string;
  droppedChars: number;
}

interface ManagedProcessEntry extends ManagedProcessInfo {
  child: ChildProcess;
  detachedGroup: boolean;
  buffer: string;
  /** Total characters appended to the stream since process start. */
  totalChars: number;
  /** Absolute stream offset after the previous readOutput() call. */
  readCursor: number;
}

function terminateProcess(entry: ManagedProcessEntry): void {
  if (!entry.running) return;
  if (entry.detachedGroup && entry.pid && process.platform !== "win32") {
    try {
      // Negative PID targets the entire POSIX process group so shell children don't leak
      process.kill(-entry.pid, "SIGTERM");
      return;
    } catch {
      // Fall back to direct child kill if the process group already exited
    }
  }
  try {
    entry.child.kill("SIGTERM");
  } catch {
    // Ignore if already exited
  }
}

export class ProcessManager {
  private readonly procs = new Map<string, ManagedProcessEntry>();

  start(
    command: string,
    args: string[],
    cwd: string,
    env: NodeJS.ProcessEnv,
    useShell: boolean
  ): ManagedProcessInfo {
    const id = `proc_${crypto.randomBytes(4).toString("hex")}`;
    const displayCmd = [command, ...args].join(" ");
    const detachedGroup = process.platform !== "win32";

    const child = useShell
      ? spawn(displayCmd, {
          cwd,
          env,
          shell: true,
          detached: detachedGroup,
          stdio: ["ignore", "pipe", "pipe"],
        })
      : spawn(command, args, {
          cwd,
          env,
          shell: false,
          detached: detachedGroup,
          stdio: ["ignore", "pipe", "pipe"],
        });

    const entry: ManagedProcessEntry = {
      id,
      pid: child.pid,
      command: displayCmd,
      cwd,
      startedAt: new Date().toISOString(),
      running: true,
      exitCode: null,
      signal: null,
      child,
      detachedGroup,
      buffer: "",
      totalChars: 0,
      readCursor: 0,
    };

    const append = (chunk: Buffer, prefix = "") => {
      const text = prefix ? `${prefix}${chunk.toString("utf8")}` : chunk.toString("utf8");
      entry.buffer += text;
      entry.totalChars += text.length;
      if (entry.buffer.length > MAX_PROC_BUFFER_CHARS) {
        entry.buffer = entry.buffer.slice(-MAX_PROC_BUFFER_CHARS);
      }
    };

    child.stdout?.on("data", (chunk: Buffer) => append(chunk));
    child.stderr?.on("data", (chunk: Buffer) => append(chunk, "[stderr] "));

    child.once("exit", (code, signal) => {
      entry.running = false;
      entry.exitCode = code;
      entry.signal = signal;
    });

    child.once("error", (err) => {
      entry.running = false;
      const msg = `\n[error] ${err.message}`;
      entry.buffer += msg;
      entry.totalChars += msg.length;
    });

    this.procs.set(id, entry);
    return this.toInfo(entry);
  }

  readOutput(id: string, tailLines = 80, onlyNew = false): ManagedProcessOutput {
    const entry = this.procs.get(id);
    if (!entry) {
      throw new Error(`Unknown process "${id}".`);
    }

    const bufferStartOffset = entry.totalChars - entry.buffer.length;
    let raw: string;
    let droppedChars = 0;

    if (onlyNew) {
      if (entry.readCursor < bufferStartOffset) {
        droppedChars = bufferStartOffset - entry.readCursor;
        raw = entry.buffer;
      } else {
        const localStart = entry.readCursor - bufferStartOffset;
        raw = entry.buffer.slice(localStart);
      }
    } else {
      raw = entry.buffer;
    }

    entry.readCursor = entry.totalChars;

    const lines = raw ? raw.split(/\r?\n/) : [];
    const sliced = tailLines > 0 && lines.length > tailLines ? lines.slice(-tailLines) : lines;
    return {
      ...this.toInfo(entry),
      output: sliced.join("\n"),
      droppedChars,
    };
  }

  list(): ManagedProcessInfo[] {
    return [...this.procs.values()].map((entry) => this.toInfo(entry));
  }

  stop(id: string): ManagedProcessInfo {
    const entry = this.procs.get(id);
    if (!entry) {
      throw new Error(`Unknown process "${id}".`);
    }
    terminateProcess(entry);
    return this.toInfo(entry);
  }

  stopAll(): void {
    for (const entry of this.procs.values()) {
      terminateProcess(entry);
    }
  }

  private toInfo(entry: ManagedProcessEntry): ManagedProcessInfo {
    return {
      id: entry.id,
      pid: entry.pid,
      command: entry.command,
      cwd: entry.cwd,
      startedAt: entry.startedAt,
      running: entry.running,
      exitCode: entry.exitCode,
      signal: entry.signal,
    };
  }
}
