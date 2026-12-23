import path from "node:path";

export type PermissionMode = "review" | "auto" | "turbo" | "full";
export type CommandPreset = "git-read" | "git-write" | "pkg-run" | "pkg-install" | "linters";

export interface RegisteredClient {
  redirect_uris: string[];
}

export interface AuthCodeEntry {
  client_id: string;
  redirect_uri: string;
  code_challenge: string;
  expMs: number;
}

export interface SessionToken {
  id: string;
  client_id: string;
  access_token: string;
  refresh_token: string;
  expMs: number;
  createdAt: string;
  lastUsedAt: string;
}

export interface PersistedAuthState {
  clients: Record<string, RegisteredClient>;
  sessions: SessionToken[];
}

export interface SavedConfig {
  publicUrl?: string;
  workspaces?: string;
  mode?: PermissionMode;
  presets?: CommandPreset[];
  port?: number;
}

export interface RuntimeConfig {
  port: number;
  publicUrl: string;
  workspaces: Map<string, string>;
  defaultWorkspace: string;
  mode: PermissionMode;
  presets: Set<CommandPreset>;
  browserPrompts: boolean;
  headless: boolean;
}

export interface ExecError extends Error {
  stdout?: string;
  stderr?: string;
}

export type ApprovalFn = (actionKey: string, summary: string) => Promise<boolean>;

export const TOKEN_STORE_PATH = path.resolve(process.cwd(), ".mcp-tokens.json");
export const CONFIG_STORE_PATH = path.resolve(process.cwd(), ".mcp-config.json");
export const MAX_FILE_BYTES = 256 * 1024;
export const MAX_OUTPUT_CHARS = 24_000;
export const CMD_TIMEOUT_MS = 30_000;
export const APPROVAL_TIMEOUT_MS = 45_000;
export const IGNORED_DIRS = new Set(["node_modules", ".git", "dist", "build", ".next", ".turbo"]);
