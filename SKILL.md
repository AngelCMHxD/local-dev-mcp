---
name: local-dev-mcp
description: Use when working on local repositories connected via the Local Dev MCP server (list_workspaces, list_files, search_files, read_file, write_file, edit_file, delete_file, move_file, run_command) to enforce token-efficient exploration, surgical edits, and automated verification.
---

# Local Dev MCP Coding Workflow

Follow this workflow whenever modifying or inspecting local codebases through the Local Dev MCP tools.

## 1. Orient First (Low-Token Discovery)
1. Call `list_workspaces` at the start of a session to see available workspace names, the default workspace, and the active permission mode (`review`, `auto`, `turbo`, or `full`).
2. Use `list_files` to inspect project structure and `search_files` to locate symbols, definitions, or references before reading files.
3. Pass `startLine` and `endLine` to `read_file` whenever inspecting large files—avoid reading entire files when you only need a specific function or section.
4. Batch independent read-only calls (`list_files`, `search_files`, `read_file`) concurrently instead of one-by-one.

## 2. Make Surgical Edits
- **Read before editing:** Always read the target lines of a file before modifying it so your context is exact.
- **Prefer `edit_file` over `write_file`:** Use `edit_file` with enough surrounding context for a unique `oldText` match. Only use `write_file` for brand-new files or intentional full rewrites.
- **Keep refactors clean:** Use `move_file` for renames/relocations and `delete_file` to remove obsolete files rather than leaving dead code behind.
- **Respect workspace boundaries:** Unless the server is explicitly in `full` mode, keep all paths relative to the workspace root and never attempt to write to `.git/` or `.env*` files.

## 3. Verify With `run_command`
- Before running build/test commands, check `package.json` (or the repo's build config) so you run the project's actual scripts (`bun test`, `bun run typecheck`, `npm test`, etc.).
- After making code changes, run typechecking and relevant tests via `run_command` to confirm nothing broke.
- If a command fails, inspect the error output, fix the root cause, and re-run verification before reporting completion.
- If a tool call or command is denied by the user (in `review` mode) or blocked by the allowlist (in `auto` mode), do **not** retry it blindly—state what was blocked and either ask the user to run it manually or propose a safer alternative.

## 4. Keep Responses Concise
- Do not paste entire file contents back into chat when the changes are already written to disk. Don't write diffs or files onto chat unless the user asks for them.
- Summarize:
  1. Which files were created, edited, moved, or deleted.
  2. Verification results (typecheck, linter, test pass/fail counts).
  3. Any remaining caveats or next steps.
