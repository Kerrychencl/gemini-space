# Repository Guide

- **Commands**: `pnpm typecheck` | `pnpm test` (`node:test` + `node:sqlite`) | `pnpm build` | `pnpm release:check` (full gate + `dist/` verification)
- **Architecture**:
  - `src/agy-tool-schemas.ts`, `src/agy-file-tools.ts`, `src/agy-command-runner.ts`, `src/agy-bridge.ts`: deterministic Node.js `agy` tools with per-`Mcp-Session-Id` isolation, 45s Smart Hold, `writesPaused` Kill Switch, and `power`/`standard`/`readonly` profiles + per-tool policies.
  - `src/fast-tools.ts` & `src/agy-fast/`: vendored `agy-fast` v0.4.0 (`batch_search`, `apply_edits`, `read_slices`, `quick_outline`, `run_checks`) wrapped with `PathGuard`, shell sandbox, ReDoS guard, and 32 KiB inline budget.
  - `src/security.ts` & `src/hitl-gate.ts`: glob `WriteFence` (`deniedPaths` > `allowedWriteGlobs`, case-insensitive on `win32`/`darwin`, Windows NTFS junction guard), context-aware line-preserving `redactSecrets` + runtime secret registry, and HITL approvals.
  - `src/code-mode.ts` & `src/code-mode-worker.ts`: isolated worker batch execution (`execute`, `poll_execution`, `cancel_execution`).
  - `src/diagnostics.ts` & `src/verification-cache.ts`: structured diagnostics and Git-fingerprint read-only verification cache.
  - `src/browser-preview.ts` & `src/browser-egress-proxy.ts`: headless Chromium `preview_web` with SSRF egress proxy.
  - `src/mcp-hub.ts`: opt-in `stdio` downstream MCP aggregator (`direct` / `catalog` routing).
  - `src/oauth-provider.ts` & `src/oauth-store.ts`: OAuth 2.1 with SQLite hashed tokens, 2-min pairing codes, and refresh-token family revocation + grace window.
  - `src/checkpoint-store.ts`, `src/snapshot-store.ts`, `src/activity-web.ts`: Git/SQLite checkpoints (with crash-interrupted `pending` detection), snapshots, and `/web/` governance UI.
  - `src/skills.ts` & `src/schema-clean.ts`: `SKILL.md` auto-discovery and Gemini Web JSON Schema sanitizer.
