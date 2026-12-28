---
name: local-dev-mcp
description: Use when working on local repositories connected via the Local Dev MCP server (list_workspaces, list_files, search_files, read_file, read_image, write_file, edit_file, delete_file, move_file, run_command, process) to enforce token-efficient exploration, surgical edits, and automated verification.
---

# Local Dev MCP Coding Workflow

Follow this workflow whenever modifying or inspecting local codebases through the Local Dev MCP tools.

## 1. Orient First (Low-Token Discovery)
1. Check workspace names and mode from the tool descriptions or call `list_workspaces` when unsure which workspace to target—individual workspaces may have their own `mode` or `presets` overrides.
2. Use `list_files` with `depth` (e.g. `depth: 2` or `3`) to map project structure in a single call, or pass `pattern` (e.g. `"*.ts,*.tsx"`) to locate files by name without spawning shell commands.
3. Use `search_files` with `include` (e.g. `"*.ts,*.tsx"`), `filesOnly: true` for broad sweeps, or `contextLines: 2` to inspect hits without extra `read_file` calls.
4. Pass `startLine` and `endLine` to `read_file` whenever inspecting large files (`endLine: 0` reads through EOF for standard files; files >256 KB up to 8 MB such as `.tscn`/`.unity`/`.prefab`/logs stream by line slice)—if a read is capped, follow the returned `startLine` continuation hint instead of re-reading from line 1.
5. Batch independent read-only calls concurrently, or pass `files: [...]` to `read_file` to read up to 15 files/ranges in a single call.
6. Use `read_image` only when you need to visually inspect a screenshot, plot, or UI asset (`.png`, `.jpg`, `.jpeg`, `.gif`, `.webp`)—images consume more tokens than text, so avoid reading unrelated images.

## 2. Make Surgical Edits
- **Read before editing:** Always read the target lines of a file before modifying it so your context is exact.
- **Prefer `edit_file` over `write_file`:** Use `edit_file` with enough surrounding context for a unique `oldText` match. When making multiple edits to the same file, pass them in a single `edits: [...]` array so they apply atomically in one call. Only use `write_file` for brand-new files or intentional full rewrites.
- **Keep refactors clean and safe:** Use `move_file` for renames/relocations (it refuses to overwrite existing files or move directories) and `delete_file` only when explicitly removing obsolete files (`delete_file` moves files to recoverable trash under `~/.local-dev-mcp/trash` rather than permanently unlinking them)—never delete files or folders speculatively without clear intent or user confirmation.
- **Respect workspace boundaries:** Unless the server is explicitly in `full` mode, keep all paths relative to the workspace root and never attempt to read/write `.env*` files, `.mcp-tokens.json`, `.mcp-config.json`, or write to `.git/`.

## 3. Verify With `run_command` & Background Processes
- Before running build/test commands, check `package.json` (or the repo's build config) so you run the project's actual scripts (`bun test`, `bun run typecheck`, `npm test`, etc.).
- After making code changes, run typechecking and relevant tests via `run_command` to confirm nothing broke. Pass `timeoutMs` (up to `300000`) for slower builds or full test suites instead of retrying timed-out runs.
- Use `process` (`action: "start"`) only for long-running servers/watchers that won't exit on their own. When polling logs with `action: "output"`, pass a small `tailLines` value (e.g. `20`–`50`) and `onlyNew: true` on repeat checks so you don't re-read old output, and always call `action: "stop"` when you're done.
- If a command fails, inspect the error output, fix the root cause, and re-run verification before reporting completion.
- Never run destructive shell or git commands (`rm -rf`, `git clean -f`, `git reset --hard`, `git push --force`, `robocopy /MIR`, `rsync --delete`, or shell redirections overwriting sensitive/out-of-workspace files) without explicit user confirmation.
- If a tool call or command is denied by the user (in `review` mode), blocked by the allowlist (in `auto` mode), or blocked by safety guards, do **not** retry it blindly or work around the guard—state what was blocked and either ask the user to run it manually or propose a safer alternative.

## 4. Keep Responses Concise
- Do not paste entire file contents back into chat when the changes are already written to disk. Don't write diffs or files onto chat unless the user asks for them.
- Summarize:
  1. Which files were created, edited, moved, or deleted.
  2. Verification results (typecheck, linter, test pass/fail counts).
  3. Any remaining caveats or next steps.
