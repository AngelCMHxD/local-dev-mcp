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
}

interface ManagedProcessEntry extends ManagedProcessInfo {
  child: ChildProcess;
  buffer: string;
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

    const child = useShell
      ? spawn(displayCmd, {
          cwd,
          env,
          shell: true,
          stdio: ["ignore", "pipe", "pipe"],
        })
      : spawn(command, args, {
          cwd,
          env,
          shell: false,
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
      buffer: "",
    };

    const append = (chunk: Buffer, prefix = "") => {
      const text = prefix ? `${prefix}${chunk.toString("utf8")}` : chunk.toString("utf8");
      entry.buffer += text;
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
      entry.buffer += `\n[error] ${err.message}`;
    });

    this.procs.set(id, entry);
    return this.toInfo(entry);
  }

  readOutput(id: string, tailLines = 80): ManagedProcessOutput {
    const entry = this.procs.get(id);
    if (!entry) {
      throw new Error(`Unknown process "${id}".`);
    }
    const raw = entry.buffer;
    const lines = raw ? raw.split(/\r?\n/) : [];
    const sliced = tailLines > 0 && lines.length > tailLines ? lines.slice(-tailLines) : lines;
    return {
      ...this.toInfo(entry),
      output: sliced.join("\n"),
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
    if (entry.running) {
      entry.child.kill("SIGTERM");
    }
    return this.toInfo(entry);
  }

  stopAll(): void {
    for (const entry of this.procs.values()) {
      if (entry.running) {
        entry.child.kill("SIGTERM");
      }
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
