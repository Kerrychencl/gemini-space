import { resolve } from "node:path";
import type { BridgeToolCallResult, ExposedMcpTool } from "./agy-bridge.js";
import { runApplyEdits, type ApplyEditsInput } from "./agy-fast/tools/apply-edits.js";
import { runBatchSearch, type BatchSearchInput } from "./agy-fast/tools/batch-search.js";
import {
  runQuickOutline,
  runReadSlices,
  type QuickOutlineInput,
  type ReadSlicesInput,
} from "./agy-fast/tools/read-slices.js";
import { runChecks, type RunChecksInput } from "./agy-fast/tools/run-checks.js";
import { MCP_CALL_BUDGET_SEC, runWithFastExecSandbox } from "./agy-fast/utils/exec-utils.js";
import { runWithFastFsSecurity } from "./agy-fast/utils/fs-utils.js";
import { splitSymbolShorthandSpec } from "./agy-fast/utils/symbol-shorthand.js";
import type { CheckpointStore } from "./checkpoint-store.js";
import type { ShellSandboxConfig } from "./config.js";
import type { HitlGate } from "./hitl-gate.js";
import { compactCommandOutput } from "./output-compactor.js";
import { cleanGeminiToolSchema } from "./schema-clean.js";
import { containsRedactedMarker, redactSecrets, resolveSafePath, type PathGuardPolicy } from "./security.js";
import type { SnapshotStore } from "./snapshot-store.js";
import {
  computeWorkspaceFingerprint,
  formatCachedVerificationBanner,
  isCacheableReadOnlyCheckCommand,
  sharedVerificationCache,
} from "./verification-cache.js";

export const FAST_TOOL_NAMES = [
  "batch_search",
  "apply_edits",
  "read_slices",
  "quick_outline",
  "run_checks",
] as const;

export type FastToolName = (typeof FAST_TOOL_NAMES)[number];

interface RawFastDefinition {
  name: FastToolName;
  description: string;
  inputSchema: Record<string, unknown>;
}

const CWD_PROP = {
  type: "string",
  description: "Optional workspace directory (defaults to the active session workspace).",
};

const WORKSPACE_PROP = {
  type: "string",
  minLength: 1,
  description: "Optional named workspace key from config for this call (isolated from other sessions).",
};

const TOOL_SUMMARY_PROP = {
  type: "string",
  description:
    "選填。簡短的繁體中文白話摘要（約 4–16 字），說明此操作目的以顯示在控制台最近動態，避免英文術語或過長句子（例如「批次搜尋設定檔」、「檢查型別與測試」）。",
};

const DEFINITIONS: RawFastDefinition[] = [
  {
    name: "batch_search",
    description:
      "Parallel search in one call: literal text, regex, symbol (def-first), related (imports/tests/co-change), fuzzy paths, glob (*/{a,b}, no |), read-only git. path rel/abs file/dir; glob filters text/regex; fileType lang/ext; enclosing expands match to owning function/class. Skips lockfiles, *.min.*, *.map by default. Defaults: outputMode=content, caseSensitive=true, contextLines=0 (max 20), maxResults=40, maxChars=24000 (32768B UTF-8 max).",
    inputSchema: {
      type: "object",
      properties: {
        cwd: CWD_PROP,
        Workspace: WORKSPACE_PROP,
        toolSummary: TOOL_SUMMARY_PROP,
        queries: {
          type: "array",
          minItems: 1,
          maxItems: 20,
          items: {
            type: "object",
            properties: {
              type: { type: "string", enum: ["text", "regex", "symbol", "related", "glob", "fuzzy", "git"] },
              pattern: { type: "string" },
              path: { type: "string" },
              glob: { type: "string" },
              multiline: { type: "boolean" },
              enclosing: { type: "boolean" },
              outputMode: { type: "string", enum: ["content", "files_with_matches", "count"] },
              fileType: { type: "string" },
              sortBy: { type: "string", enum: ["path", "mtime"] },
              caseSensitive: { type: "boolean" },
              contextLines: { type: "integer", minimum: 0, maximum: 20 },
              maxResults: { type: "integer", minimum: 1, maximum: 200 },
            },
            required: ["type", "pattern"],
          },
        },
        maxChars: { type: "integer", minimum: 500, maximum: 32768 },
      },
      required: ["queries"],
    },
  },
  {
    name: "apply_edits",
    description: `Atomic multi-file edits. Exact target in 1-based window (all if replaceAll). Nonempty hunks XOR full-file create. overwrite allows replacing via create. bestEffort writes valid files atomically per file, gives closest lines, skips verify on failure. dryRun=true validates only. verify runs a shell command in cwd after writes (max ${MCP_CALL_BUDGET_SEC}s). Automatically captures checkpoints and snapshots for /web/ Diff & Batch Undo.`,
    inputSchema: {
      type: "object",
      properties: {
        cwd: CWD_PROP,
        Workspace: WORKSPACE_PROP,
        toolSummary: TOOL_SUMMARY_PROP,
        edits: {
          type: "array",
          minItems: 1,
          maxItems: 50,
          items: {
            type: "object",
            properties: {
              path: { type: "string" },
              hunks: {
                type: "array",
                items: {
                  type: "object",
                  properties: {
                    target: { type: "string" },
                    replacement: { type: "string" },
                    startLine: { type: "integer", minimum: 1 },
                    endLine: { type: "integer", minimum: 1 },
                    replaceAll: { type: "boolean" },
                  },
                  required: ["target", "replacement"],
                },
              },
              create: { type: "string" },
              overwrite: { type: "boolean" },
            },
            required: ["path"],
          },
        },
        dryRun: { type: "boolean" },
        bestEffort: { type: "boolean" },
        verify: { type: "string" },
        verifyTimeoutSec: { type: "integer", minimum: 1, maximum: MCP_CALL_BUDGET_SEC },
        maxVerifyChars: { type: "integer", minimum: 300, maximum: 24000 },
      },
      required: ["edits"],
    },
  },
  {
    name: "read_slices",
    description:
      "Batch symbol outlines (max 40 files), direct symbol body reads ('path::sym1,Cls.m' or 'path#sym'), plus <=120-line slices. For >150 known lines, prefer parallel read_file(StartLine, EndLine). slices: 1-based inclusive [start,end]; lineRanges: 'path:start-end,s2-e2'. maxChars default 24000; 32768 UTF-8 bytes total.",
    inputSchema: {
      type: "object",
      properties: {
        cwd: CWD_PROP,
        Workspace: WORKSPACE_PROP,
        toolSummary: TOOL_SUMMARY_PROP,
        outlines: { type: "array", maxItems: 40, items: { type: "string" } },
        symbols: { type: "array", maxItems: 30, items: { type: "string" } },
        slices: {
          type: "array",
          maxItems: 30,
          items: {
            type: "object",
            properties: {
              path: { type: "string" },
              ranges: {
                type: "array",
                minItems: 1,
                items: { type: "array", minItems: 2, maxItems: 2, items: { type: "integer", minimum: 1 } },
              },
            },
            required: ["path", "ranges"],
          },
        },
        lineRanges: { type: "array", maxItems: 30, items: { type: "string" } },
        maxChars: { type: "integer", minimum: 1000, maximum: 32768 },
      },
    },
  },
  {
    name: "quick_outline",
    description:
      "Symbol/section line-range outlines or signatures-only skeleton (mode='skeleton') for large files (TS/JS/HTML/Vue/Svelte/CSS/Py/GDScript/Go/Rust/C-like/SQL/YAML/JSON/MD; max 40) before ranged read_file(StartLine, EndLine). maxChars default 24000; 32768 UTF-8 bytes total.",
    inputSchema: {
      type: "object",
      properties: {
        cwd: CWD_PROP,
        Workspace: WORKSPACE_PROP,
        toolSummary: TOOL_SUMMARY_PROP,
        paths: { type: "array", minItems: 1, maxItems: 40, items: { type: "string" } },
        mode: { type: "string", enum: ["outline", "skeleton"] },
        maxChars: { type: "integer", minimum: 1000, maximum: 32768 },
      },
      required: ["paths"],
    },
  },
  {
    name: "run_checks",
    description: `Run >=2 independent non-interactive shell commands concurrently (typecheck, lint, tests) inside the sandbox. outputMode 'compact' (default) hides passing logs, keeps failures; 'full' keeps passing stdout. concurrency default 4; failFast aborts remaining checks on first failure. Shared ${MCP_CALL_BUDGET_SEC}s budget per call. command.cwd overrides cwd; name is a label. maxChars default 24000; 32768 UTF-8 bytes total.`,
    inputSchema: {
      type: "object",
      properties: {
        cwd: CWD_PROP,
        Workspace: WORKSPACE_PROP,
        toolSummary: TOOL_SUMMARY_PROP,
        commands: {
          type: "array",
          minItems: 1,
          maxItems: 12,
          items: {
            type: "object",
            properties: {
              name: { type: "string" },
              command: { type: "string" },
              cwd: { type: "string" },
              timeoutSec: { type: "integer", minimum: 1, maximum: MCP_CALL_BUDGET_SEC },
            },
            required: ["command"],
          },
        },
        concurrency: { type: "integer", minimum: 1, maximum: 8 },
        timeoutSec: { type: "integer", minimum: 1, maximum: MCP_CALL_BUDGET_SEC },
        outputMode: { type: "string", enum: ["compact", "full"] },
        failFast: { type: "boolean" },
        noCache: {
          type: "boolean",
          description: "When true, bypasses the read-only workspace fingerprint verification cache.",
        },
        maxChars: { type: "integer", minimum: 500, maximum: 32768 },
        Compact: {
          type: "boolean",
          description: "When true (default), applies framework-aware log compaction to verbose check output.",
        },
      },
      required: ["commands"],
    },
  },
];

let cachedFastDefinitions: ExposedMcpTool[] | undefined;

export function fastToolDefinitions(): ExposedMcpTool[] {
  cachedFastDefinitions ??= DEFINITIONS.map((d) => ({
    name: d.name,
    description: d.description,
    inputSchema: cleanGeminiToolSchema(d.inputSchema),
  }));
  return cachedFastDefinitions;
}

export function isFastTool(name: string): name is FastToolName {
  return (FAST_TOOL_NAMES as readonly string[]).includes(name);
}

export interface FastToolExecutionContext {
  mcpSessionId: string;
  workspace: string;
  holdMs: number;
  policy?: PathGuardPolicy;
  sandbox?: ShellSandboxConfig;
  hitl?: HitlGate;
  snapshotStore?: SnapshotStore;
  checkpointStore?: CheckpointStore;
  checkpointId?: number | null;
  onBeforeWrite?: (safePath: string) => void;
  withFileWriteLock: <T>(filePath: string, fn: () => Promise<T>) => Promise<T>;
}

function guardPath(
  rawPath: string,
  baseCwd: string,
  policy: PathGuardPolicy | undefined,
  readOnly: boolean,
): string {
  if (!policy) return resolve(baseCwd, rawPath);
  return resolveSafePath(rawPath, { ...policy, workspace: baseCwd }, { allowRelative: true, readOnly });
}

function parseLineRangeFile(spec: string): string {
  const m = /^(.+?):(\d+-\d+(?:,\d+-\d+)*)$/.exec(spec.trim());
  return m ? m[1]! : spec;
}

async function runWithSortedLocks<T>(
  paths: readonly string[],
  withLock: <U>(filePath: string, fn: () => Promise<U>) => Promise<U>,
  fn: () => Promise<T>,
): Promise<T> {
  const uniqueSorted = [...new Set(paths)].sort();
  const step = async (idx: number): Promise<T> => {
    if (idx >= uniqueSorted.length) return fn();
    return withLock(uniqueSorted[idx]!, () => step(idx + 1));
  };
  return step(0);
}

export async function executeFastTool(
  name: FastToolName,
  rawArgs: Record<string, unknown>,
  ctx: FastToolExecutionContext,
): Promise<BridgeToolCallResult> {
  const args: Record<string, unknown> = { ...rawArgs };
  delete args.Workspace;
  delete args.toolSummary;

  const isReadOnlyTool = name === "batch_search" || name === "read_slices" || name === "quick_outline" || name === "run_checks";
  const requestedCwd = typeof args.cwd === "string" && args.cwd.trim().length > 0 ? args.cwd.trim() : ctx.workspace;
  const safeCwd = guardPath(requestedCwd, ctx.workspace, ctx.policy, isReadOnlyTool);
  args.cwd = safeCwd;

  const fsSecCtx = { deniedPaths: ctx.policy?.deniedPaths, workspace: safeCwd };

  if (name === "batch_search") {
    const queries = Array.isArray(args.queries) ? args.queries : [];
    for (const q of queries) {
      if (q && typeof q === "object") {
        const qObj = q as { type?: unknown; pattern?: unknown; path?: unknown };
        if (typeof qObj.path === "string" && qObj.path.trim()) {
          guardPath(qObj.path, safeCwd, ctx.policy, true);
        }
        if (qObj.type === "related" && typeof qObj.pattern === "string" && qObj.pattern.trim()) {
          guardPath(qObj.pattern, safeCwd, ctx.policy, true);
        }
      }
    }
    const res = await runWithFastExecSandbox(ctx.sandbox, () =>
      runWithFastFsSecurity(fsSecCtx, () => runBatchSearch(args as unknown as BatchSearchInput)),
    );
    return {
      content: [{ type: "text", text: redactSecrets(res.text, "output") }],
      ...(res.isError ? { isError: true } : {}),
    };
  }

  if (name === "quick_outline") {
    const paths = Array.isArray(args.paths) ? args.paths : [];
    for (const p of paths) {
      if (typeof p === "string" && p.trim()) {
        guardPath(p, safeCwd, ctx.policy, true);
      }
    }
    const res = await runWithFastFsSecurity(fsSecCtx, () =>
      runQuickOutline(args as unknown as QuickOutlineInput),
    );
    return {
      content: [{ type: "text", text: redactSecrets(res.text, "output") }],
      ...(res.isError ? { isError: true } : {}),
    };
  }

  if (name === "read_slices") {
    const outlines = Array.isArray(args.outlines) ? args.outlines : [];
    for (const p of outlines) {
      if (typeof p === "string" && p.trim()) guardPath(p, safeCwd, ctx.policy, true);
    }
    const symbols = Array.isArray(args.symbols) ? args.symbols : [];
    for (const sym of symbols) {
      if (typeof sym === "string" && sym.trim()) {
        const parsed = splitSymbolShorthandSpec(sym);
        guardPath(parsed ? parsed.filePath : sym, safeCwd, ctx.policy, true);
      } else if (sym && typeof sym === "object" && typeof (sym as { path?: unknown }).path === "string") {
        guardPath((sym as { path: string }).path, safeCwd, ctx.policy, true);
      }
    }
    const slices = Array.isArray(args.slices) ? args.slices : [];
    for (const s of slices) {
      if (s && typeof s === "object" && typeof (s as { path?: unknown }).path === "string") {
        guardPath((s as { path: string }).path, safeCwd, ctx.policy, true);
      }
    }
    const lineRanges = Array.isArray(args.lineRanges) ? args.lineRanges : [];
    for (const lr of lineRanges) {
      if (typeof lr === "string" && lr.trim()) {
        guardPath(parseLineRangeFile(lr), safeCwd, ctx.policy, true);
      }
    }
    const res = await runWithFastFsSecurity(fsSecCtx, () =>
      runReadSlices(args as unknown as ReadSlicesInput),
    );
    return {
      content: [{ type: "text", text: redactSecrets(res.text, "output") }],
      ...(res.isError ? { isError: true } : {}),
    };
  }

  if (name === "run_checks") {
    const useCompact = args.Compact !== false;
    const noCache = args.noCache === true;
    delete args.Compact;
    delete args.noCache;
    const commands = Array.isArray(args.commands) ? args.commands : [];
    const cacheableSpecs: Array<{ command: string; cwd: string; name: string }> = [];
    let allCacheable = !noCache && commands.length > 0;
    for (const item of commands) {
      if (!item || typeof item !== "object") {
        if (typeof item === "string" && item.trim()) {
          if (ctx.hitl) {
            await ctx.hitl.checkOrAwaitApproval({
              tool: "run_command",
              targetOrCommand: item,
              cwd: safeCwd,
              contentForFingerprint: item,
              summary: `run_checks (cwd=${safeCwd}): ${item}`,
              holdMs: ctx.holdMs,
            });
          }
          if (allCacheable && isCacheableReadOnlyCheckCommand(item)) {
            cacheableSpecs.push({ command: item.trim(), cwd: safeCwd, name: "" });
          } else {
            allCacheable = false;
          }
        } else {
          allCacheable = false;
        }
        continue;
      }
      const cmdObj = item as { name?: unknown; command?: unknown; cwd?: unknown };
      const cmdCwd = typeof cmdObj.cwd === "string" && cmdObj.cwd.trim()
        ? guardPath(cmdObj.cwd, safeCwd, ctx.policy, true)
        : safeCwd;
      if (ctx.hitl && typeof cmdObj.command === "string" && cmdObj.command.trim()) {
        await ctx.hitl.checkOrAwaitApproval({
          tool: "run_command",
          targetOrCommand: cmdObj.command,
          cwd: cmdCwd,
          contentForFingerprint: cmdObj.command,
          summary: `run_checks (cwd=${cmdCwd}): ${cmdObj.command}`,
          holdMs: ctx.holdMs,
        });
      }
      if (allCacheable && typeof cmdObj.command === "string" && isCacheableReadOnlyCheckCommand(cmdObj.command)) {
        cacheableSpecs.push({
          command: cmdObj.command.trim(),
          cwd: cmdCwd,
          name: typeof cmdObj.name === "string" ? cmdObj.name : "",
        });
      } else {
        allCacheable = false;
      }
    }

    let checksCacheKey: string | null = null;
    if (allCacheable && cacheableSpecs.length > 0) {
      const fpByCwd = new Map<string, string | null>();
      const parts: string[] = [
        `checks`,
        `mode=${String(args.outputMode ?? "compact")}`,
        `compact=${String(useCompact)}`,
        `failFast=${String(Boolean(args.failFast))}`,
        `maxChars=${String(args.maxChars ?? 24_000)}`,
      ];
      let validFp = true;
      for (const spec of cacheableSpecs) {
        if (!fpByCwd.has(spec.cwd)) {
          fpByCwd.set(spec.cwd, computeWorkspaceFingerprint(spec.cwd));
        }
        const fp = fpByCwd.get(spec.cwd);
        if (!fp) {
          validFp = false;
          break;
        }
        parts.push(`${spec.name}\u0001${spec.cwd}\u0001${spec.command}\u0001${fp}`);
      }
      if (validFp) {
        checksCacheKey = parts.join("\0");
        const hit = sharedVerificationCache.get(checksCacheKey);
        if (hit) {
          const cached = hit.value as { text: string; isError?: boolean };
          const banner = formatCachedVerificationBanner(hit.ageMs, hit.originalDurationMs, "noCache=true");
          return {
            content: [{ type: "text", text: `${banner}\n${cached.text}` }],
            ...(cached.isError ? { isError: true } : {}),
          };
        }
      }
    }

    const startedAt = Date.now();
    const res = await runWithFastExecSandbox(ctx.sandbox, () =>
      runWithFastFsSecurity(fsSecCtx, () => runChecks(args as unknown as RunChecksInput)),
    );
    const elapsedMs = Date.now() - startedAt;
    let finalText = redactSecrets(res.text, "output");
    if (useCompact && finalText.length > 0) {
      const compacted = compactCommandOutput(finalText, "", {
        exitCode: res.isError ? 1 : 0,
        maxChars: typeof args.maxChars === "number" ? args.maxChars : 24_000,
      });
      if (compacted.compacted && compacted.savedPct > 0) {
        finalText = `[compacted: ${compacted.framework}, ${compacted.originalChars} -> ${compacted.compactedChars} chars, saved ${compacted.savedPct}%]\n${compacted.summary}`;
      }
    }
    if (checksCacheKey) {
      sharedVerificationCache.set(
        checksCacheKey,
        { text: finalText, isError: res.isError },
        elapsedMs,
      );
    }
    return {
      content: [{ type: "text", text: finalText }],
      ...(res.isError ? { isError: true } : {}),
    };
  }

  // apply_edits
  const edits = Array.isArray(args.edits) ? args.edits : [];
  const targetPaths: string[] = [];
  for (const e of edits) {
    if (e && typeof e === "object") {
      const editObj = e as { path?: unknown; hunks?: unknown };
      if (typeof editObj.path === "string" && editObj.path.trim()) {
        const guarded = guardPath(editObj.path, safeCwd, ctx.policy, false);
        targetPaths.push(guarded);
      }
      if (Array.isArray(editObj.hunks)) {
        for (const h of editObj.hunks) {
          if (h && typeof h === "object" && typeof (h as { target?: unknown }).target === "string") {
            if (containsRedactedMarker((h as { target: string }).target)) {
              return {
                content: [
                  {
                    type: "text",
                    text: "apply_edits blocked: hunk target contains a secret redaction placeholder ([REDACTED:...]). Direct replacement of redacted secrets is disallowed; adjust target to exclude the redacted line.",
                  },
                ],
                isError: true,
              };
            }
          }
        }
      }
    }
  }

  const verifyRaw = args.verify;
  let verifyCmd: string | undefined;
  let verifyCwd = safeCwd;
  if (typeof verifyRaw === "string" && verifyRaw.trim()) {
    verifyCmd = verifyRaw.trim();
  } else if (verifyRaw && typeof verifyRaw === "object") {
    const vObj = verifyRaw as { command?: unknown; cwd?: unknown };
    if (typeof vObj.command === "string" && vObj.command.trim()) verifyCmd = vObj.command.trim();
    if (typeof vObj.cwd === "string" && vObj.cwd.trim()) {
      verifyCwd = guardPath(vObj.cwd, safeCwd, ctx.policy, false);
    }
  }

  const isDryRun = args.dryRun === true;
  if (!isDryRun && ctx.hitl) {
    for (const target of targetPaths) {
      await ctx.hitl.checkOrAwaitApproval({
        tool: "edit_file",
        targetOrCommand: target,
        contentForFingerprint: JSON.stringify(edits),
        summary: `apply_edits ${target} (${edits.length} file entries)`,
        holdMs: ctx.holdMs,
      });
    }
    if (verifyCmd) {
      await ctx.hitl.checkOrAwaitApproval({
        tool: "run_command",
        targetOrCommand: verifyCmd,
        cwd: verifyCwd,
        contentForFingerprint: verifyCmd,
        summary: `apply_edits verify (cwd=${verifyCwd}): ${verifyCmd}`,
        holdMs: ctx.holdMs,
      });
    }
  }

  const execApply = () =>
    runWithFastExecSandbox(ctx.sandbox, () =>
      runWithFastFsSecurity(fsSecCtx, () => runApplyEdits(args as unknown as ApplyEditsInput)),
    );

  const res = isDryRun
    ? await execApply()
    : await runWithSortedLocks(targetPaths, ctx.withFileWriteLock, async () => {
        let batchCkptId = ctx.checkpointId ?? null;
        let ownedBatchCkptId: number | null = null;
        if (batchCkptId === null && ctx.checkpointStore && targetPaths.length > 0) {
          try {
            const meta = ctx.checkpointStore.captureCheckpoint({
              mcpSessionId: ctx.mcpSessionId,
              workspaceRoot: safeCwd,
              summary: `apply_edits (${targetPaths.length} file${targetPaths.length === 1 ? "" : "s"})`,
              status: "pending",
            });
            batchCkptId = meta.id;
            ownedBatchCkptId = meta.id;
          } catch {
            batchCkptId = null;
          }
        }
        for (const p of [...new Set(targetPaths)]) {
          ctx.onBeforeWrite?.(p);
          ctx.snapshotStore?.captureBeforeWrite({
            mcpSessionId: ctx.mcpSessionId,
            tool: "apply_edits",
            filePath: p,
            checkpointId: batchCkptId,
          });
        }
        try {
          const applyRes = await execApply();
          if (ownedBatchCkptId !== null && ctx.checkpointStore) {
            const abortedCleanly =
              Boolean(applyRes.isError) &&
              /(?:0 files modified|rolled back)/i.test(applyRes.text);
            ctx.checkpointStore.markCheckpointStatus(
              ownedBatchCkptId,
              abortedCleanly ? "aborted" : "committed",
            );
          }
          return applyRes;
        } catch (err) {
          if (ownedBatchCkptId !== null && ctx.checkpointStore) {
            ctx.checkpointStore.markCheckpointStatus(ownedBatchCkptId, "aborted");
          }
          throw err;
        }
      });

  return {
    content: [{ type: "text", text: redactSecrets(res.text, "output") }],
    ...(res.isError ? { isError: true } : {}),
  };
}
