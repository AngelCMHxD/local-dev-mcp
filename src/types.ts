import path from "node:path";

export type PermissionMode = "review" | "auto" | "turbo" | "full";
export type BuiltInPreset = "git-read" | "git-write" | "pkg-run" | "pkg-install" | "linters";
export type CommandPreset = BuiltInPreset | (string & {});
export type CustomPresetsMap = Record<string, string[]>;
export type TunnelProvider = "tailscale" | "cloudflared";

export interface RegisteredClient {
  redirect_uris: string[];
  client_name?: string;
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
  refreshExpMs?: number;
  createdAt: string;
  lastUsedAt: string;
}

export interface PersistedAuthState {
  clients: Record<string, RegisteredClient>;
  sessions: SessionToken[];
}

export interface OptimizationConfig {
  maxOutputChars: number;
  maxReadLines: number;
  respectGitignore: boolean;
  stripAnsi: boolean;
  compactOutput: boolean;
  activityLog: boolean;
  verboseLog: boolean;
  clipboard: boolean;
  allowSystemCommands: boolean;
  disabledTools: Set<string>;
}

export interface YamlOptionsConfig {
  maxOutputChars?: number;
  maxReadLines?: number;
  respectGitignore?: boolean;
  stripAnsi?: boolean;
  compactOutput?: boolean;
  activityLog?: boolean;
  verbose?: boolean;
  clipboard?: boolean;
  allowSystemCommands?: boolean;
  disabledTools?: string[];
}

export interface WorkspaceOverride {
  mode?: PermissionMode;
  presets?: CommandPreset[];
}

export type YamlWorkspaceEntry =
  | string
  | {
      path: string;
      mode?: PermissionMode;
      presets?: CommandPreset[];
    };

export interface YamlConfig {
  publicUrl?: string;
  tunnel?: TunnelProvider;
  port?: number;
  mode?: PermissionMode;
  workspaces?: Record<string, YamlWorkspaceEntry> | string[];
  presets?: CommandPreset[];
  customPresets?: CustomPresetsMap;
  options?: YamlOptionsConfig;
}

export interface SavedConfig {
  publicUrl?: string;
  workspaces?: string;
  workspaceOverrides?: Record<string, WorkspaceOverride>;
  mode?: PermissionMode;
  presets?: CommandPreset[];
  customPresets?: CustomPresetsMap;
  port?: number;
  maxOutputChars?: number;
  maxReadLines?: number;
  respectGitignore?: boolean;
  stripAnsi?: boolean;
  compactOutput?: boolean;
  activityLog?: boolean;
  verboseLog?: boolean;
  clipboard?: boolean;
  allowSystemCommands?: boolean;
  tunnel?: TunnelProvider;
  disabledTools?: string[];
}

export interface RuntimeConfig extends OptimizationConfig {
  port: number;
  publicUrl: string;
  workspaces: Map<string, string>;
  workspaceOverrides?: Record<string, WorkspaceOverride>;
  defaultWorkspace: string;
  mode: PermissionMode;
  presets: Set<CommandPreset>;
  customPresets?: CustomPresetsMap;
  browserPrompts: boolean;
  headless: boolean;
  trashDir?: string;
  tunnel?: { provider: TunnelProvider; stop: () => void };
}

export interface ExecError extends Error {
  stdout?: string;
  stderr?: string;
  code?: number | string | null;
  signal?: NodeJS.Signals | null;
  killed?: boolean;
}

export type ApprovalFn = (actionKey: string, summary: string, detail?: string) => Promise<boolean>;

export const TOKEN_STORE_PATH = path.resolve(process.cwd(), ".mcp-tokens.json");
export const CONFIG_STORE_PATH = path.resolve(process.cwd(), ".mcp-config.json");
export const YAML_CONFIG_PATH = path.resolve(process.cwd(), "config.yaml");
export const ALL_TOOL_NAMES = [
  "list_workspaces",
  "list_files",
  "search_files",
  "read_file",
  "read_image",
  "write_file",
  "edit_file",
  "delete_file",
  "move_file",
  "run_command",
  "process",
] as const;
export const MAX_FILE_BYTES = 256 * 1024;
export const MAX_READ_FILE_BYTES = 8 * 1024 * 1024;
export const MAX_SEARCH_FILE_BYTES = 1024 * 1024;
export const MAX_IMAGE_BYTES = 5 * 1024 * 1024;
export const MAX_OUTPUT_CHARS = 24_000;
export const DEFAULT_MAX_READ_LINES = 400;
export const CMD_TIMEOUT_MS = 30_000;
export const MAX_CMD_TIMEOUT_MS = 300_000;
export const FS_WALK_TIMEOUT_MS = 15_000;
export const MAX_CMD_BUFFER_BYTES = 4 * 1024 * 1024;
export const APPROVAL_TIMEOUT_MS = 45_000;
export const IGNORED_DIRS = new Set([
  "node_modules",
  ".git",
  "dist",
  "build",
  ".next",
  ".turbo",
  ".godot",
  ".import",
  ".mono",
  "__pycache__",
  ".pytest_cache",
  ".mypy_cache",
  ".ruff_cache",
  ".venv",
]);
export const UNITY_ROOT_IGNORED_DIRS = new Set([
  "Library",
  "Temp",
  "Obj",
  "Logs",
  "MemoryCaptures",
  "UserSettings",
]);
export const IGNORED_SEARCH_FILES = new Set([
  "bun.lock",
  "bun.lockb",
  "package-lock.json",
  "yarn.lock",
  "pnpm-lock.yaml",
  "Cargo.lock",
  "poetry.lock",
  "composer.lock",
  "Gemfile.lock",
]);
export const BINARY_EXTENSIONS = new Set([
  ".png",
  ".jpg",
  ".jpeg",
  ".gif",
  ".webp",
  ".ico",
  ".bmp",
  ".psd",
  ".psb",
  ".tga",
  ".tif",
  ".tiff",
  ".exr",
  ".hdr",
  ".dds",
  ".ktx",
  ".ktx2",
  ".astc",
  ".basis",
  ".pdf",
  ".zip",
  ".tar",
  ".gz",
  ".7z",
  ".rar",
  ".woff",
  ".woff2",
  ".ttf",
  ".otf",
  ".eot",
  ".mp3",
  ".mp4",
  ".wav",
  ".avi",
  ".mov",
  ".ogg",
  ".flac",
  ".aac",
  ".m4a",
  ".opus",
  ".webm",
  ".mkv",
  ".blend",
  ".blend1",
  ".blend2",
  ".fbx",
  ".glb",
  ".3ds",
  ".max",
  ".mb",
  ".c4d",
  ".abc",
  ".usdc",
  ".usdz",
  ".ctex",
  ".stex",
  ".scn",
  ".res",
  ".pck",
  ".mesh",
  ".sample",
  ".unitypackage",
  ".assetbundle",
  ".exe",
  ".dll",
  ".so",
  ".dylib",
  ".wasm",
  ".pdb",
  ".nupkg",
  ".jar",
  ".apk",
  ".aab",
  ".ipa",
  ".sqlite",
  ".db",
  ".pyc",
  ".class",
  ".o",
  ".a",
]);
