# Local Dev MCP

A local Model Context Protocol (MCP) server that gives any Streamable HTTP MCP client controlled access to your local workspaces and terminal. Initially made for use with [Gemini Web](https://gemini.google.com).

> Disclaimer: so like, this was vibecoded for personal use, and may have some security gaps...? don't treat workspace isolation as a sandbox under any circumstances! and overall, use at your own risk. it should probably be pretty safe/ok for personal use though.

## Features

- **Self-hosted OAuth 2.1 + smart clipboard:** Uses a single-use pairing code printed in your terminal on boot, auto-copying the `/mcp` URL on startup and swapping in the pairing code when the OAuth popup opens.
- **Persistent sessions:** Saves OAuth sessions with interactive revocation on boot.
- **Multi-workspace folder jail:** Expose one or more named directories with symlink/traversal blocking and write protection.
- **Four permission modes:** Choose between `review`, `auto`, `turbo`, and `full` (unrestricted) at startup.
- **Interactive TUI + headless mode:** Configure via prompts on boot, or pass CLI flags / `.env` variables with `--yes` to run programmatically.
- **Token- & call-optimized toolset:** 11 lean tools featuring recursive `.gitignore`-aware trees, grouped regex/glob search, single or batched (`files[]`) line-capped reads, atomic multi-edits (`edits[]`), unified background process management, ANSI-stripped diagnostic-aware command output, and a live terminal activity log—all configurable.

## Quick Start

### 1. Install dependencies

Requires [Bun](https://bun.sh).

```bash
bun install
```

### 2. Expose port `3456` over HTTPS

Clients connect to your server over HTTPS. Use [**Tailscale Funnel**](https://tailscale.com/download) or [**Cloudflare Tunnel**](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/) (or let `bun start` launch either one automatically with `--tunnel=tailscale` / `--tunnel=cloudflared`):

```bash
# Tailscale Funnel
tailscale funnel 3456

# Or Cloudflare Tunnel (ephemeral URL)
cloudflared tunnel --url http://127.0.0.1:3456
```

<details>
<summary>Install Tailscale / cloudflared (Windows · macOS · Linux)</summary>

| OS | Tailscale | Cloudflare Tunnel (`cloudflared`) |
| :--- | :--- | :--- |
| **Windows** | `winget install Tailscale.Tailscale` | `winget install Cloudflare.cloudflared` |
| **macOS** | `brew install --cask tailscale` | `brew install cloudflared` |
| **Linux** | `curl -fsSL https://tailscale.com/install.sh \| sh` | See [official packages](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/) |

</details>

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

### Connect with Desktop / CLI MCP Clients

Any Streamable HTTP MCP client that supports OAuth 2.1 with RFC 8252 loopback redirect URIs (`http://localhost`, `http://127.0.0.1`, `http://[::1]`)—such as **Antigravity**, **Claude Code**, **Cursor**, **VS Code**, or **Gemini CLI**—can connect directly. This is especially useful for controlling another machine remotely (such as a laptop or VPS).

For **Antigravity**, add the server to `~/.gemini/config/mcp_config.json`:

```json
{
  "mcpServers": {
    "remote-dev": {
      "url": "https://your-tunnel.example.com/mcp"
    }
  }
}
```

When prompted to authenticate, complete the OAuth browser flow by pasting the one-time pairing code printed in the server terminal.

## Permission Modes

All permission checks are enforced locally by the server (Gemini Web browser prompts are suppressed by default unless `--browser-prompts` is passed, so modes like turbo or full aren't bottle-necked by approvals on the web UI).

| Mode | Workspace Jail | File Writes | `run_command` |
| :--- | :--- | :--- | :--- |
| **`review`** | Strict (`WORKSPACE_ROOTS`) | Prompts in terminal (`y` / `a` / `n`, 45s timeout) | Read-only `git` runs automatically; everything else prompts |
| **`auto`** | Strict (`WORKSPACE_ROOTS`) | Runs automatically | Selected command presets run automatically; unlisted commands prompt (denied in headless) |
| **`turbo`** | Strict (`WORKSPACE_ROOTS`) | Runs automatically | Unrestricted shell inside workspace `cwd` |
| **`full`** *(⚠ Dangerous)* | **Disabled** | Runs automatically anywhere on disk | Unrestricted shell anywhere on disk |

> **Note:** Booting in `full` mode headlessly requires explicitly passing `--unsafe` (or `MCP_UNSAFE=1`).

### Safety Guardrails

Even in `auto` and `turbo` modes, the server enforces layered anti-accidental-deletion protections:

- **Recoverable soft-delete (`delete_file`):** Moves deleted files to `~/.local-dev-mcp/trash/<workspace>/<timestamp>-<id>/<relative-path>` (customizable via `MCP_TRASH_DIR`, or set `MCP_TRASH_DIR=off` for direct unlink) and auto-prunes entries older than 14 days (capped at 200 per workspace).
- **Safe file moves (`move_file`):** Only operates on regular files and refuses to silently overwrite an existing destination (while still allowing Windows case-only renames).
- **Strict path jail:** Enforces per-workspace `mode` overrides, blocks symlink escapes (including internal symlinks into `.git`), blocks NTFS alternate data streams (`::$DATA`), normalizes case/trailing dots on Windows, and protects `.git`, `.env*`, `.mcp-tokens.json`, `.mcp-config.json`, and the workspace root itself.
- **Two-tier command safety guard (`run_command` & `process`):**
  - *Hard-blocked:* Disk/OS-level wipers (`format`, `diskpart`, `parted`, `fdisk`, `sfdisk`, `wipefs`, `mkfs*`, `dd of=/dev/...`, `shutdown`, `reboot`, etc.) and exact critical system roots (`/`, `C:\`, `~`, `/etc`, `C:\Windows`) in all modes. Disk/system tools can be opted in explicitly via `--allow-system-commands`, `MCP_ALLOW_SYSTEM_COMMANDS=1`, `options.allowSystemCommands: true`, or runtime hotkey `s` (prompts for approval in jailed modes; auto-allowed in `full`; critical root wipes remain hard-blocked). In jailed modes (`review`, `auto`, `turbo`), also blocks out-of-workspace deletes/moves/redirections, workspace-root wipes (`rm -rf *`, `del *.*`), `.git`/`.env*`/MCP-state modifications, chained `cd` escapes, wrapped/nested shells (`bash -lc`, `cmd /c`, `sudo`/`env`/`timeout`), and encoded PowerShell commands.
  - *Approval-escalated (jailed modes):* High-risk but occasionally legitimate dev commands (`git reset --hard`, `git clean -f`, `git push --force`, `rsync --delete`, `robocopy /MIR`, `find -exec rm`, `xargs rm`) prompt for terminal confirmation even in `auto`/`turbo` modes (and are denied automatically in headless mode).

## Available Tools

| Tool | Description |
| :--- | :--- |
| `list_workspaces` | List configured workspace names, default workspace, and active permission mode. |
| `list_files` | List directory entries (supports recursive `depth` 1–10, filename glob `pattern`, `maxEntries`, compact tree format, `.gitignore`, and automatic skipping of engine/build caches like `.godot`, `.venv`, and Unity root `Library/`/`Temp/`). |
| `search_files` | Search text/regex across files up to 1 MB with grouped output, `include` glob filters (forwarded to `ripgrep`), `filesOnly` counts, and `contextLines`; skips binaries (including 3D/game assets), lockfiles, engine caches, and `.gitignore`. |
| `read_file` | Read UTF-8 file(s) with line numbers, `startLine`/`endLine` slicing (`endLine: 0` reads to EOF), streaming slices for large text files (up to 8 MB), fairly budgeted batch reading (`files[]`, up to 15), binary rejection, and a configurable default line cap (`--max-read-lines`). |
| `write_file` | Create a new file or overwrite an existing file. |
| `edit_file` | Targeted search-and-replace (`oldText` → `newText`) or atomic multi-edit (`edits[]`), with CRLF tolerance and uniqueness checks. |
| `delete_file` | Move a single file to recoverable trash (`~/.local-dev-mcp/trash`) instead of permanently deleting it; refuses directories. |
| `move_file` | Move or rename a regular file within a workspace; refuses directories and refuses to silently overwrite an existing destination. |
| `run_command` | Execute a command governed by the active permission mode (supports optional `timeoutMs` up to 5 min), with ANSI/progress cleanup, deduplicated stderr on errors, repeated-line collapsing, and diagnostic-aware head+tail truncation. |
| `process` | Manage background processes (`action`: `start`, `output`, `stop`, `list`) governed by permission mode, with incremental `onlyNew` log polling, compressed output, and POSIX process-group cleanup. |
| `read_image` | Read a workspace image (`.png`, `.jpg`, `.jpeg`, `.gif`, `.webp`) as a base64 MCP image block. |

### Runtime Hotkeys (interactive TTY)

Press while the server is running:
- `v` — Toggle verbose logs and compact diff previews
- `m` — Cycle permission mode (`review` → `auto` → `turbo`)
- `f` — Toggle `full` mode (requires confirmation to enable; instant to disable)
- `s` — Toggle `allowSystemCommands` for disk/partition/power tools (requires confirmation to enable; instant to disable)
- `w` — List workspaces and optionally add a new folder at runtime
- `c` — Copy the public `/mcp` endpoint URL to your clipboard
- `p` — Mint a new one-time OAuth pairing code (and copy it to your clipboard)
- `r` — Interactively revoke saved OAuth sessions
- `?` / `h` — Show hotkey help

## Configuration

Copy [`config.example.yaml`](config.example.yaml) to `config.yaml` for a clean, comment-friendly configuration (gitignored). When `config.yaml` exists, `bun start` shows a summary and lets you press Enter to start or edit it via prompts. Individual workspaces can also override `mode` and `presets` using the object form (`{ path, mode?, presets? }`).

**Precedence:** `CLI flags > env vars > config.yaml > defaults` (with `.mcp-config.json` kept as a fallback if no `config.yaml` exists).

### CLI Flags

| Flag | Description |
| :--- | :--- |
| `-y`, `--yes` | Skip interactive prompts (headless mode). |
| `--use-config` | Skip the interactive `config.yaml` confirmation prompt and boot directly. |
| `--config=<path>` | Path to YAML config file (default: `./config.yaml`). |
| `--list-presets` | Print all built-in (and custom) command presets and exit. |
| `--url=<https://...>` | Public HTTPS base URL of your tunnel. |
| `--tunnel=<provider>` | Auto-start a tunnel and detect its HTTPS URL (`tailscale` or `cloudflared`). |
| `--workspaces=<spec>` | Comma-separated `name=/path` pairs or plain paths. |
| `--mode=<mode>` | `review`, `auto`, `turbo`, or `full`. |
| `--port=<number>` | Local loopback port (default: `3456`). |
| `--unsafe` | Required alongside `--mode=full` in headless mode. |
| `--revoke-all` | Clear all saved OAuth sessions on boot. |
| `--browser-prompts` | Advertise write/command tools with `destructiveHint: true` to trigger client-side popups. |
| `--max-read-lines=<n>` | Default line cap for `read_file` when `endLine` is omitted (`0` disables cap; default: `400`). |
| `--max-output-chars=<n>` | Max response characters before truncation (min `500`; default: `24000`). |
| `--no-gitignore` / `--gitignore` | Toggle `.gitignore` filtering in `list_files` and `search_files` (default: on). |
| `--no-compact` / `--compact` | Toggle compact tree, grouped search output, and deterministic log compression (repeated-line collapsing & mid-log diagnostic extraction) (default: on). |
| `--no-strip-ansi` / `--strip-ansi` | Toggle ANSI escape & `\r` progress bar cleanup + `NO_COLOR=1` in `run_command` (default: on). |
| `--no-activity-log` / `--activity-log` | Toggle real-time per-tool activity log in the server terminal (default: on). |
| `--no-clipboard` / `--clipboard` | Toggle smart clipboard auto-copy for the `/mcp` URL on boot and the pairing code on `/authorize` (default: on). |
| `--verbose` / `--no-verbose` | Show compact diffs and command output previews in the terminal log (default: off; press `v` at runtime to toggle, or `d` during `review` approval prompts). |
| `--allow-system-commands` / `--no-allow-system-commands` | Opt in to disk/partition/power commands (`parted`, `fdisk`, `mkfs*`, `dd of=/dev/...`, `reboot`, etc.); prompts for approval in jailed modes and auto-allows in `full` (default: off; press `s` at runtime to toggle). |
| `--disable-tools=<list>` | Comma-separated tool names to hide from MCP registration (e.g. `delete_file,move_file`). |

### Environment Variables

Bun automatically loads `.env` files in the project root:

- `PUBLIC_URL` — Public HTTPS tunnel URL.
- `MCP_TUNNEL` — Auto-start tunnel provider (`tailscale` or `cloudflared`).
- `WORKSPACE_ROOTS` (or `WORKSPACE_ROOT`) — Comma-separated workspace roots (e.g., `web=/path/to/web,api=/path/to/api`).
- `PORT` — Local port (default: `3456`).
- `MCP_MODE` — `review`, `auto`, `turbo`, or `full`.
- `MCP_PRESETS` — Comma-separated presets for `auto` mode (`git-read`, `git-write`, `pkg-run`, `pkg-install`, `linters`, plus any custom preset names defined under `customPresets:` in `config.yaml`).
- `MCP_HEADLESS=1` — Enable headless boot.
- `MCP_UNSAFE=1` — Allow `full` mode in headless boot.
- `MCP_FORCE_PAIR=1` — Mint a new one-time pairing code in headless mode even if sessions exist.
- `MCP_BROWSER_PROMPTS=1` — Same as `--browser-prompts`.
- `MCP_MAX_READ_LINES` — Same as `--max-read-lines` (`0` = unlimited, default: `400`).
- `MCP_MAX_OUTPUT_CHARS` — Same as `--max-output-chars` (default: `24000`).
- `MCP_RESPECT_GITIGNORE=0` — Disable `.gitignore` filtering.
- `MCP_COMPACT_OUTPUT=0` — Revert to legacy flat output for `list_files`/`search_files` and plain truncation for `run_command`.
- `MCP_STRIP_ANSI=0` — Keep raw ANSI escape sequences in `run_command`.
- `MCP_ACTIVITY_LOG=0` — Disable live terminal activity log.
- `MCP_CLIPBOARD=0` — Disable automatic clipboard copy for the `/mcp` URL and pairing code.
- `MCP_VERBOSE=1` — Start with verbose terminal logs and diff previews enabled.
- `MCP_ALLOW_SYSTEM_COMMANDS=1` — Opt in to disk/partition/power commands (`parted`, `fdisk`, `mkfs*`, `dd of=/dev/...`, `reboot`, etc.) with approval prompts in jailed modes (or auto in `full`).
- `MCP_DISABLE_TOOLS` — Comma-separated tool names to omit from registration.
- `MCP_TRASH_DIR` — Directory where `delete_file` stores recoverable soft-deleted files (default: `~/.local-dev-mcp/trash`; set `off` or `0` to disable trash and unlink directly).
- `MCP_CONFIG` — Path to YAML config file (default: `./config.yaml`).

## Project Structure

```text
├── main.ts            # Entrypoint wrapper
├── SKILL.md           # Companion skill for token-efficient workflows
├── config.example.yaml # Example YAML configuration template
├── presets/           # Built-in auto-mode command presets (*.yaml)
├── src/
│   ├── index.ts       # Express server & Streamable HTTP /mcp endpoint
│   ├── auth.ts        # AuthStore (.mcp-tokens.json), OAuth 2.1 routes & Bearer middleware
│   ├── auth-page.ts   # OAuth approval/error HTML templates & standalone preview server
│   ├── clipboard.ts   # Cross-platform clipboard writer & one-shot pairing code helper
│   ├── command-guard.ts # Two-tier command safety guard for run_command & process
│   ├── config.ts      # CLI flag parsing, YAML/JSON config loader & workspace parser
│   ├── diff.ts        # Zero-dependency compact diff formatter for verbose logs & approvals
│   ├── jail.ts        # Multi-workspace path/symlink jail & command preset validator
│   ├── optimize.ts    # Output cleanup, head+tail truncation, .gitignore/glob matchers & safeEnv
│   ├── presets.ts     # Loader for built-in presets/*.yaml definitions
│   ├── processes.ts   # Background process manager (start/read/stop with ring buffer)
│   ├── ripgrep.ts     # Optional ripgrep fast-path for search_files (falls back to JS walker)
│   ├── tools.ts       # MCP tool registrations & terminal activity logger
│   ├── tui.ts         # Interactive boot setup, live hotkeys & serialized approval gate
│   ├── tunnel.ts      # Integrated Tailscale Funnel & cloudflared tunnel launcher
│   └── types.ts       # Shared types & constants
└── tests/
    └── mcp.test.ts    # Unit & MCP integration tests (jail, presets, auth, optimizations)
```

## Development

```bash
# Typecheck
bun run typecheck

# Run unit tests
bun test

# Preview OAuth approval & error pages (no pairing code needed)
bun run preview:auth

# Tunnel reachability check (unauthenticated)
# GET http://127.0.0.1:3456/health -> { "ok": true }
```
