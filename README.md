# Local Dev MCP

A local Model Context Protocol (MCP) server that gives any Streamable HTTP MCP client controlled access to your local workspaces and terminal. Initially made for use with [Gemini Web](https://gemini.google.com).

> Disclaimer: so like, this was vibecoded for personal use, and may have some security gaps...? don't treat workspace isolation as a sandbox under any circumstances! and overall, use at your own risk. it should probably be pretty safe/ok for personal use though.

## Features

- **Self-hosted OAuth 2.1:** Uses a single-use pairing code printed in your terminal on boot.
- **Persistent sessions:** Saves OAuth sessions with interactive revocation on boot.
- **Multi-workspace folder jail:** Expose one or more named directories with symlink/traversal blocking and write protection.
- **Four permission modes:** Choose between `review`, `auto`, `turbo`, and `full` (unrestricted) at startup.
- **Interactive TUI + headless mode:** Configure via prompts on boot, or pass CLI flags / `.env` variables with `--yes` to run programmatically.
- **Token-optimized toolset:** 9 tools including regex search, line-sliced file reads, and targeted search-and-replace edits.

## Quick Start

### 1. Install dependencies

Requires [Bun](https://bun.sh).

```bash
bun install
```

### 2. Expose port `3456` over HTTPS

Clients connects to your server over HTTPS. Use **Tailscale Funnel** or **Cloudflare Tunnel**:

```bash
# Tailscale Funnel
tailscale funnel 3456

# Or Cloudflare Tunnel (ephemeral URL)
cloudflared tunnel --url http://127.0.0.1:3456
```

Copy the generated `https://...` base URL (without `/mcp`).

### 3. Start the server

**Interactive mode:**

```bash
bun start
# or
bun main.ts
```

Follow the prompts to review/revoke saved sessions, set your tunnel URL and workspace folders, choose a permission mode, and mint a one-time pairing code. Defaults are saved to `.mcp-config.json` for the next boot (except `full` mode, which is never persisted).

**Headless / programmatic mode:**

```bash
bun start --yes \
  --url="https://your-tunnel.example.com" \
  --workspaces="mcp=.,web=../my-app" \
  --mode=auto
```

### 4. Connect with Gemini Web

1. Open `gemini.google.com/customize/connectors` → **+ Custom**.
2. Enter your endpoint URL: `https://your-tunnel.example.com/mcp`.
3. Complete the OAuth popup by pasting the OTP printed in your terminal.
4. *(Optional)* Upload `SKILL.md` under **Menu → Customize → Skills → Create → Upload** and invoke `@local-dev-mcp` alongside your connector for a (probably?) better coding workflow

## Permission Modes

All permission checks are enforced locally by the server (Gemini Web browser prompts are suppressed by default unless `--browser-prompts` is passed, so modes like turbo or full aren't bottle-necked by approvals on the web UI).

| Mode | Workspace Jail | File Writes | `run_command` |
| :--- | :--- | :--- | :--- |
| **`review`** | Strict (`WORKSPACE_ROOTS`) | Prompts in terminal (`y` / `a` / `n`, 45s timeout) | Read-only `git` runs automatically; everything else prompts |
| **`auto`** | Strict (`WORKSPACE_ROOTS`) | Runs automatically | Selected command presets run automatically; unlisted commands prompt (denied in headless) |
| **`turbo`** | Strict (`WORKSPACE_ROOTS`) | Runs automatically | Unrestricted shell inside workspace `cwd` |
| **`full`** *(⚠ Dangerous)* | **Disabled** | Runs automatically anywhere on disk | Unrestricted shell anywhere on disk |

> **Note:** Booting in `full` mode headlessly requires explicitly passing `--unsafe` (or `MCP_UNSAFE=1`).

## Available Tools

| Tool | Description |
| :--- | :--- |
| `list_workspaces` | List configured workspace names, default workspace, and active permission mode. |
| `list_files` | List files and directories inside a subfolder (skips `node_modules`, `.git`, `dist`, etc.). |
| `search_files` | Search for a text or regex pattern across files and return `file:line` matches. |
| `read_file` | Read a UTF-8 file with line numbers; supports `startLine` and `endLine` slicing. |
| `write_file` | Create a new file or overwrite an existing file. |
| `edit_file` | Targeted search-and-replace (`oldText` → `newText`) with uniqueness check. |
| `delete_file` | Delete a single file. |
| `move_file` | Move or rename a file within a workspace. |
| `run_command` | Execute a command governed by the active permission mode. |

## Configuration

### CLI Flags

| Flag | Description |
| :--- | :--- |
| `-y`, `--yes` | Skip interactive prompts (headless mode). |
| `--url=<https://...>` | Public HTTPS base URL of your tunnel. |
| `--workspaces=<spec>` | Comma-separated `name=/path` pairs or plain paths. |
| `--mode=<mode>` | `review`, `auto`, `turbo`, or `full`. |
| `--port=<number>` | Local loopback port (default: `3456`). |
| `--unsafe` | Required alongside `--mode=full` in headless mode. |
| `--revoke-all` | Clear all saved OAuth sessions on boot. |
| `--browser-prompts` | Advertise write/command tools with `destructiveHint: true` to trigger client-side popups. |

### Environment Variables

Bun automatically loads `.env` files in the project root:

- `PUBLIC_URL` — Public HTTPS tunnel URL.
- `WORKSPACE_ROOTS` (or `WORKSPACE_ROOT`) — Comma-separated workspace roots (e.g., `web=/path/to/web,api=/path/to/api`).
- `PORT` — Local port (default: `3456`).
- `MCP_MODE` — `review`, `auto`, `turbo`, or `full`.
- `MCP_PRESETS` — Comma-separated presets for `review`/`auto` (`git-read`, `git-write`, `pkg-run`, `pkg-install`, `linters`).
- `MCP_HEADLESS=1` — Enable headless boot.
- `MCP_UNSAFE=1` — Allow `full` mode in headless boot.
- `MCP_FORCE_PAIR=1` — Mint a new one-time pairing code in headless mode even if sessions exist.
- `MCP_BROWSER_PROMPTS=1` — Same as `--browser-prompts`.

## Project Structure

```text
├── main.ts            # Entrypoint wrapper
├── SKILL.md           # Companion skill for token-efficient workflows
├── src/
│   ├── index.ts       # Express server & Streamable HTTP /mcp endpoint
│   ├── auth.ts        # AuthStore (.mcp-tokens.json), OAuth 2.1 routes & Bearer middleware
│   ├── config.ts      # CLI flag parsing, workspace loader & .mcp-config.json persistence
│   ├── jail.ts        # Multi-workspace path/symlink jail & command preset validator
│   ├── tools.ts       # MCP tool registrations
│   ├── tui.ts         # Interactive boot setup & serialized terminal approval gate
│   └── types.ts       # Shared types & constants
└── tests/
    └── mcp.test.ts    # Unit tests (folder jail, command presets, PKCE, config)
```

## Development

```bash
# Typecheck
bun run typecheck

# Run unit tests
bun test
```
