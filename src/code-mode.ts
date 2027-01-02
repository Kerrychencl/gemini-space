import { randomUUID } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { Worker } from "node:worker_threads";
import type { AgyBridge, BridgeToolCallResult, ExposedMcpTool } from "./agy-bridge.js";
import type { McpHubManager } from "./mcp-hub.js";
import { executeCodeModeGlob, executeCodeModeGrep, executeCodeModeTree } from "./code-mode-search.js";
import { cleanGeminiToolSchema } from "./schema-clean.js";
import { redactSecrets, resolveSafePath } from "./security.js";

const MAX_RUNNING_EXECUTIONS = 6;
const DEFAULT_SCRIPT_TIMEOUT_MS = 300_000;
const DEFAULT_MEMORY_LIMIT_MB = 256;
const MAX_CALLS_PER_SCRIPT = 64;
const COMPLETED_TTL_MS = 10 * 60_000;
const IN_FLIGHT_DRAIN_TIMEOUT_MS = 5_000;
const MAX_SNAPSHOT_FILE_BYTES = 2 * 1024 * 1024; // 2 MB
const MAX_SNAPSHOT_TOTAL_BYTES = 20 * 1024 * 1024; // 20 MB

export type CodeExecutionStatus = "running" | "completed" | "failed" | "cancelled";

export interface CodeToolCallTrace {
  tool: string;
  durationMs: number;
  isError: boolean;
}

export interface CodeExecutionSnapshot {
  execution_id: string;
  status: CodeExecutionStatus;
  running: boolean;
  dryRun?: boolean;
  rolledBackFiles?: string[];
  result?: unknown;
  logs: string[];
  calls: CodeToolCallTrace[];
  error?: string;
}

export interface CodeModeOptions {
  allowFetch?: boolean;
  memoryLimitMb?: number;
  timeoutMs?: number;
  mcpHub?: McpHubManager;
}

interface RollbackSnapshot {
  existed: boolean;
  bytes: Buffer | null;
}

interface ActiveExecution {
  id: string;
  mcpSessionId: string;
  dryRun: boolean;
  status: CodeExecutionStatus;
  abort: (reason: string) => void;
  logs: string[];
  calls: CodeToolCallTrace[];
  rolledBackFiles: string[];
  result?: unknown;
  error?: string;
  done: Promise<void>;
  waiters: Set<() => void>;
  cleanupTimer?: NodeJS.Timeout;
}

export const CODE_MODE_TOOL_NAMES = [
  "execute",
  "poll_execution",
  "cancel_execution",
] as const;

const cachedCodeModeToolDefs = new Map<string, ExposedMcpTool[]>();

export function codeModeToolDefinitions(holdMs: number, options?: CodeModeOptions): ExposedMcpTool[] {
  const cacheKey = `${holdMs}:${Boolean(options?.allowFetch)}`;
  const cached = cachedCodeModeToolDefs.get(cacheKey);
  if (cached) return cached;

  const holdSec = Math.round(holdMs / 1000);
  const fetchNote = options?.allowFetch ? ", `fetch`" : "";
  const defs: ExposedMcpTool[] = [
    {
      name: "execute",
      description: [
        "Execute an async JavaScript snippet in an isolated worker thread to batch multiple agy and fast-tool calls in one round trip.",
        `Available globals: \`tools.read_file(args)\`, \`tools.write_file(args)\`, \`tools.edit_file(args)\`, \`tools.multi_edit(args)\`, \`tools.explore_workspace(args)\`, \`tools.run_diagnostics(args)\`, \`tools.run_command(args)\`, \`tools.manage_task(args)\`, \`tools.batch_search(args)\`, \`tools.apply_edits(args)\`, \`tools.read_slices(args)\`, \`tools.quick_outline(args)\`, \`tools.run_checks(args)\`, \`tools.glob(args)\`, \`tools.grep(args)\`, \`tools.tree(args)\`, \`console.log(...)\`, \`sleep(ms)\`${fetchNote}, \`Buffer\`, \`URL\`.`,
        `Use \`return <value>\` to return JSON-serializable data. Holds up to ${holdSec}s; if still running, returns \`execution_id\` for \`poll_execution\`.`,
      ].join(" "),
      inputSchema: cleanGeminiToolSchema({
        type: "object",
        properties: {
          code: {
            type: "string",
            description: "Async JavaScript body to run (top-level await and return are supported).",
          },
          toolSummary: {
            type: "string",
            description:
              "選填。簡短的繁體中文白話摘要（約 4–16 字），說明此批次腳本要做什麼，顯示在控制台最近動態（例如「批次讀取並比對設定檔」）。",
          },
          dryRun: {
            type: "boolean",
            description: "Optional. When true, automatically rolls back any write_file/edit_file/multi_edit changes and enforces dryRun on apply_edits during the script (does not roll back run_command side effects).",
          },
          yield_time_ms: {
            type: "integer",
            minimum: 500,
            maximum: holdMs,
            description: `Optional max milliseconds to wait before returning execution_id (up to ${holdMs}).`,
          },
        },
        required: ["code"],
      }),
    },
    {
      name: "poll_execution",
      description: `Wait up to ${holdSec}s for a running \`execute\` script to finish without restarting it.`,
      inputSchema: cleanGeminiToolSchema({
        type: "object",
        properties: {
          execution_id: {
            type: "string",
            description: "The execution_id returned by execute.",
          },
          yield_time_ms: {
            type: "integer",
            minimum: 500,
            maximum: holdMs,
            description: `Optional max milliseconds to wait (up to ${holdMs}).`,
          },
        },
        required: ["execution_id"],
      }),
    },
    {
      name: "cancel_execution",
      description: "Abort a running `execute` script.",
      inputSchema: cleanGeminiToolSchema({
        type: "object",
        properties: {
          execution_id: {
            type: "string",
            description: "The execution_id returned by execute.",
          },
        },
        required: ["execution_id"],
      }),
    },
  ];
  cachedCodeModeToolDefs.set(cacheKey, defs);
  return defs;
}

function resolveWorkerEntry(): { url: URL; isTs: boolean } {
  const selfPath = fileURLToPath(import.meta.url);
  const isTs = selfPath.endsWith(".ts");
  return {
    url: new URL(isTs ? "./code-mode-worker.ts" : "./code-mode-worker.js", import.meta.url),
    isTs,
  };
}

export class CodeModeManager {
  private readonly executions = new Map<string, ActiveExecution>();
  private closed = false;
  private readonly allowFetch: boolean;
  private readonly memoryLimitMb: number;
  private readonly timeoutMs: number;
  private readonly mcpHub?: McpHubManager;

  constructor(
    private readonly bridge: AgyBridge,
    private readonly defaultHoldMs: number,
    options: CodeModeOptions = {},
  ) {
    this.allowFetch = Boolean(options.allowFetch);
    this.memoryLimitMb = options.memoryLimitMb ?? DEFAULT_MEMORY_LIMIT_MB;
    this.timeoutMs = options.timeoutMs ?? DEFAULT_SCRIPT_TIMEOUT_MS;
    this.mcpHub = options.mcpHub;
  }

  isCodeModeTool(name: string): boolean {
    return (CODE_MODE_TOOL_NAMES as readonly string[]).includes(name);
  }

  async callTool(
    mcpSessionId: string | undefined,
    name: string,
    rawArgs: Record<string, unknown> | undefined,
  ): Promise<BridgeToolCallResult> {
    const args = rawArgs ?? {};
    const sessionKey = mcpSessionId?.trim() || "stateless";

    try {
      if (name === "execute") {
        const code = typeof args.code === "string" ? args.code : "";
        if (!code.trim()) {
          return errorResult("execute requires a non-empty `code` string.");
        }
        const dryRun = args.dryRun === true;
        const yieldMs = clampYieldMs(args.yield_time_ms, this.defaultHoldMs);
        const snap = await this.start(sessionKey, code, yieldMs, dryRun);
        return snapshotToResult(snap);
      }

      if (name === "poll_execution") {
        const id = typeof args.execution_id === "string" ? args.execution_id : "";
        const yieldMs = clampYieldMs(args.yield_time_ms, this.defaultHoldMs);
        const snap = await this.poll(id, yieldMs);
        return snapshotToResult(snap);
      }

      if (name === "cancel_execution") {
        const id = typeof args.execution_id === "string" ? args.execution_id : "";
        const snap = await this.cancel(id);
        return snapshotToResult(snap);
      }

      return errorResult(`Unknown Code Mode tool: ${name}`);
    } catch (error) {
      return errorResult(redactSecrets(error instanceof Error ? error.message : String(error)));
    }
  }

  async start(
    mcpSessionId: string,
    code: string,
    yieldMs: number,
    dryRun = false,
  ): Promise<CodeExecutionSnapshot> {
    if (this.closed) {
      throw new Error("Server is shutting down; Code Mode cannot start new scripts.");
    }
    const runningCount = [...this.executions.values()].filter((e) => e.status === "running").length;
    if (runningCount >= MAX_RUNNING_EXECUTIONS) {
      throw new Error(
        `Already running ${MAX_RUNNING_EXECUTIONS} Code Mode scripts. Poll or cancel an existing execution first.`,
      );
    }

    const id = randomUUID();
    const execution: ActiveExecution = {
      id,
      mcpSessionId,
      dryRun,
      status: "running",
      abort: () => {},
      logs: [],
      calls: [],
      rolledBackFiles: [],
      done: Promise.resolve(),
      waiters: new Set(),
    };
    this.executions.set(id, execution);
    execution.done = this.runScript(execution, code);

    await this.waitForCompletion(execution, yieldMs);
    return this.snapshot(execution);
  }

  async poll(id: string, yieldMs: number): Promise<CodeExecutionSnapshot> {
    const execution = this.executions.get(id);
    if (!execution) {
      throw new Error(`Unknown or expired execution_id: ${id}`);
    }
    if (execution.status === "running") {
      await this.waitForCompletion(execution, yieldMs);
    }
    return this.snapshot(execution);
  }

  async cancel(id: string): Promise<CodeExecutionSnapshot> {
    const execution = this.executions.get(id);
    if (!execution) {
      throw new Error(`Unknown or expired execution_id: ${id}`);
    }
    if (execution.status === "running") {
      execution.abort("Execution cancelled by caller.");
      await this.waitForCompletion(execution, IN_FLIGHT_DRAIN_TIMEOUT_MS + 2_000);
    }
    return this.snapshot(execution);
  }

  async close(): Promise<void> {
    this.closed = true;
    for (const execution of this.executions.values()) {
      if (execution.cleanupTimer) clearTimeout(execution.cleanupTimer);
      if (execution.status === "running") {
        execution.abort("Server shutting down.");
      }
      for (const w of [...execution.waiters]) w();
    }
    await Promise.allSettled([...this.executions.values()].map((e) => e.done));
    this.executions.clear();
  }

  private waitForCompletion(execution: ActiveExecution, timeoutMs: number): Promise<void> {
    if (execution.status !== "running") return Promise.resolve();
    return new Promise((resolveWait) => {
      let settled = false;
      const finish = () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        execution.waiters.delete(finish);
        resolveWait();
      };
      const timer = setTimeout(finish, timeoutMs);
      execution.waiters.add(finish);
    });
  }

  private snapshot(execution: ActiveExecution): CodeExecutionSnapshot {
    return {
      execution_id: execution.id,
      status: execution.status,
      running: execution.status === "running",
      ...(execution.dryRun ? { dryRun: true } : {}),
      ...(execution.rolledBackFiles.length > 0 ? { rolledBackFiles: [...execution.rolledBackFiles] } : {}),
      ...(execution.result !== undefined ? { result: execution.result } : {}),
      logs: [...execution.logs],
      calls: [...execution.calls],
      ...(execution.error !== undefined ? { error: execution.error } : {}),
    };
  }

  private async runScript(execution: ActiveExecution, code: string): Promise<void> {
    const snapshots = new Map<string, RollbackSnapshot>();
    let totalSnapshotBytes = 0;

    const captureRollbackSnapshot = (rawPath: string) => {
      const policy = this.bridge.getPathGuardPolicy(execution.mcpSessionId);
      const targetPath = policy ? resolveSafePath(rawPath, policy) : rawPath;
      if (snapshots.has(targetPath)) return;

      if (!existsSync(targetPath)) {
        snapshots.set(targetPath, { existed: false, bytes: null });
        return;
      }

      const st = statSync(targetPath);
      if (!st.isFile()) return;
      if (st.size > MAX_SNAPSHOT_FILE_BYTES) {
        throw new Error(
          `Code Mode rollback limit: "${targetPath}" (${st.size} bytes) exceeds 2 MB per-file snapshot limit.`,
        );
      }
      if (totalSnapshotBytes + st.size > MAX_SNAPSHOT_TOTAL_BYTES) {
        throw new Error("Code Mode rollback limit: total snapshot buffer exceeded 20 MB.");
      }

      const bytes = readFileSync(targetPath);
      totalSnapshotBytes += bytes.length;
      snapshots.set(targetPath, { existed: true, bytes });
    };

    const restoreRollbackSnapshots = async () => {
      if (snapshots.size === 0) return;
      const policy = this.bridge.getPathGuardPolicy(execution.mcpSessionId);
      const sessionWorkspace = this.bridge.getWorkspace(execution.mcpSessionId);
      const entries = [...snapshots.entries()].reverse();
      for (const [filePath, snap] of entries) {
        try {
          const safePath = policy ? resolveSafePath(filePath, policy) : filePath;
          await this.bridge.withPathWriteLock(
            safePath,
            async () => {
              if (!snap.existed) {
                if (existsSync(safePath)) unlinkSync(safePath);
              } else if (snap.bytes !== null) {
                mkdirSync(dirname(safePath), { recursive: true });
                writeFileSync(safePath, snap.bytes);
              }
            },
            sessionWorkspace,
          );
          execution.rolledBackFiles.push(safePath);
        } catch {
          // Best-effort rollback
        }
      }
      if (execution.rolledBackFiles.length > 0) {
        execution.logs.push(
          `[rollback] Restored ${execution.rolledBackFiles.length} file(s) modified by write_file/edit_file (note: run_command side effects are not rolled back).`,
        );
      }
    };

    const { url: workerUrl, isTs } = resolveWorkerEntry();
    const workerDir = dirname(fileURLToPath(workerUrl));
    // Isolate worker env from parent secrets. Under tsx (dev/test), Node's os.tmpdir() on Windows
    // evaluates `${SystemRoot}\temp` -> `undefined\temp` if TEMP/TMP are unset, so pass only tmpdir.
    const workerEnv: Record<string, string> = isTs
      ? { TEMP: tmpdir(), TMP: tmpdir(), TMPDIR: tmpdir() }
      : {};
    // Note: Node --permission is enabled for compiled dist/code-mode-worker.js to restrict direct fs access
    // (tsx's TS loader requires fs hooks during `pnpm test`, so strong isolation in production relies on
    // compiled dist/ + Docker/OS boundaries).
    const worker = new Worker(workerUrl, {
      ...(isTs ? {} : { execArgv: ["--permission", `--allow-fs-read=${workerDir}`] }),
      env: workerEnv,
      workerData: {
        code,
        allowFetch: this.allowFetch,
        executionId: execution.id,
      },
      resourceLimits: {
        maxOldGenerationSizeMb: this.memoryLimitMb,
      },
    });

    let aborted = false;
    let runFinished = false;
    let workerExited = false;
    let finalStatus: CodeExecutionStatus = "failed";
    let abortReason = "Execution cancelled.";
    let forceKillTimer: NodeJS.Timeout | undefined;
    let callCount = 0;
    let batchCheckpointId: number | null | undefined;
    const inFlightToolCalls = new Set<Promise<void>>();

    const safePostMessage = (message: unknown): void => {
      if (workerExited) return;
      try {
        worker.postMessage(message);
      } catch {
        // Ignore harmless post-exit/post-terminate errors
      }
    };

    const drainInFlightToolCalls = async (timeoutMs = IN_FLIGHT_DRAIN_TIMEOUT_MS): Promise<void> => {
      const deadline = Date.now() + timeoutMs;
      while (inFlightToolCalls.size > 0) {
        const remainingMs = deadline - Date.now();
        if (remainingMs <= 0) break;
        const pending = [...inFlightToolCalls];
        let timer: NodeJS.Timeout | undefined;
        try {
          const outcome = await Promise.race([
            Promise.allSettled(pending).then(() => "settled" as const),
            new Promise<"timeout">((resolveTimeout) => {
              timer = setTimeout(() => resolveTimeout("timeout"), remainingMs);
              timer.unref();
            }),
          ]);
          if (outcome === "timeout") break;
        } finally {
          if (timer) clearTimeout(timer);
        }
      }
    };

    const triggerAbort = (reason: string) => {
      if (aborted || runFinished) return;
      aborted = true;
      abortReason = reason;
      safePostMessage({ type: "abort", reason });
      forceKillTimer = setTimeout(() => {
        workerExited = true;
        void worker.terminate();
      }, 1_000);
      forceKillTimer.unref();
    };
    execution.abort = triggerAbort;

    const scriptTimeout = setTimeout(() => {
      triggerAbort(`Code Mode script exceeded ${Math.round(this.timeoutMs / 1000)}s limit.`);
    }, this.timeoutMs);

    const pushLog = (prefix: string, items: unknown[]) => {
      if (execution.logs.length >= 200) return;
      const formatted = items
        .map((item) => (typeof item === "string" ? item : safeStringify(item)))
        .join(" ");
      const redacted = redactSecrets(formatted);
      execution.logs.push(prefix ? `[${prefix}] ${redacted}` : redacted);
    };

    try {
      finalStatus = await new Promise<CodeExecutionStatus>((resolveRun) => {
        let finished = false;
        const finishRun = (status: CodeExecutionStatus) => {
          if (finished) return;
          finished = true;
          runFinished = true;
          resolveRun(status);
        };

        worker.on("message", (msg: unknown) => {
          if (!msg || typeof msg !== "object") return;
          const payload = msg as Record<string, unknown>;

          if (payload.type === "log" && Array.isArray(payload.items)) {
            pushLog(typeof payload.prefix === "string" ? payload.prefix : "", payload.items);
            return;
          }

          if (payload.type === "tool_call" && typeof payload.id === "number" && typeof payload.tool === "string") {
            const callId = payload.id;
            const toolName = payload.tool;
            const toolArgs = (payload.args && typeof payload.args === "object"
              ? payload.args
              : {}) as Record<string, unknown>;

            const callPromise = (async () => {
              if (aborted || runFinished) {
                safePostMessage({ type: "tool_result", id: callId, ok: false, error: abortReason });
                return;
              }
              callCount += 1;
              if (callCount > MAX_CALLS_PER_SCRIPT) {
                safePostMessage({
                  type: "tool_result",
                  id: callId,
                  ok: false,
                  error: `Code Mode script exceeded limit of ${MAX_CALLS_PER_SCRIPT} tool calls.`,
                });
                return;
              }

              const t0 = Date.now();
              try {
                if (toolName === "glob" || toolName === "grep" || toolName === "tree") {
                  const sessionWorkspace = this.bridge.getWorkspace(execution.mcpSessionId);
                  const policy = this.bridge.getPathGuardPolicy(execution.mcpSessionId) ?? {
                    workspace: sessionWorkspace,
                    allowedRoots: [sessionWorkspace],
                    deniedPaths: [],
                  };
                  const searchRes = toolName === "glob"
                    ? executeCodeModeGlob(toolArgs, policy)
                    : toolName === "grep"
                      ? executeCodeModeGrep(toolArgs, policy)
                      : executeCodeModeTree(toolArgs, policy);
                  const durationMs = Date.now() - t0;
                  execution.calls.push({ tool: toolName, durationMs, isError: false });
                  safePostMessage({ type: "tool_result", id: callId, ok: true, result: searchRes });
                  return;
                }

                if (
                  !execution.dryRun
                  && batchCheckpointId === undefined
                  && (toolName === "write_file" || toolName === "edit_file" || (toolName === "multi_edit" && toolArgs.DryRun !== true) || (toolName === "apply_edits" && toolArgs.dryRun !== true))
                ) {
                  const ckptStore = this.bridge.getCheckpointStore();
                  if (ckptStore) {
                    try {
                      const meta = ckptStore.captureCheckpoint({
                        mcpSessionId: execution.mcpSessionId,
                        workspaceRoot: this.bridge.getWorkspace(execution.mcpSessionId),
                        summary: `Code Mode execute (${execution.id.slice(0, 8)})`,
                      });
                      batchCheckpointId = meta.id;
                    } catch {
                      batchCheckpointId = null;
                    }
                  } else {
                    batchCheckpointId = null;
                  }
                }
                if (aborted || runFinished) {
                  safePostMessage({ type: "tool_result", id: callId, ok: false, error: abortReason });
                  return;
                }
                const effectiveToolArgs =
                  execution.dryRun && toolName === "apply_edits"
                    ? { ...toolArgs, dryRun: true }
                    : toolArgs;
                const res = this.mcpHub?.isHubTool(toolName)
                  ? await this.mcpHub.callTool(toolName, effectiveToolArgs)
                  : await this.bridge.callTool(execution.mcpSessionId, toolName, effectiveToolArgs, {
                      onBeforeWrite: (committedPath) => captureRollbackSnapshot(committedPath),
                      checkpointId: batchCheckpointId,
                    });
                const durationMs = Date.now() - t0;
                const text = redactSecrets(
                  res.content
                    .map((c) => (c.type === "text" ? c.text : ""))
                    .filter(Boolean)
                    .join("\n"),
                );
                execution.calls.push({
                  tool: toolName,
                  durationMs,
                  isError: Boolean(res.isError),
                });
                if (res.isError) {
                  safePostMessage({ type: "tool_result", id: callId, ok: false, error: `${toolName} failed: ${text}` });
                } else {
                  safePostMessage({
                    type: "tool_result",
                    id: callId,
                    ok: true,
                    result: { text, isError: false, content: res.content },
                  });
                }
              } catch (err) {
                const durationMs = Date.now() - t0;
                execution.calls.push({ tool: toolName, durationMs, isError: true });
                safePostMessage({
                  type: "tool_result",
                  id: callId,
                  ok: false,
                  error: redactSecrets(err instanceof Error ? err.message : String(err)),
                });
              }
            })().finally(() => {
              inFlightToolCalls.delete(callPromise);
            });
            inFlightToolCalls.add(callPromise);
            return;
          }

          if (payload.type === "done") {
            if (aborted) {
              execution.error = abortReason;
              finishRun("cancelled");
            } else {
              execution.result = normalizeSerializable(payload.result);
              finishRun("completed");
            }
            return;
          }

          if (payload.type === "error") {
            if (aborted || payload.cancelled === true) {
              execution.error = abortReason;
              finishRun("cancelled");
            } else {
              execution.error = redactSecrets(
                typeof payload.error === "string" ? payload.error : "Worker execution failed.",
              );
              finishRun("failed");
            }
          }
        });

        worker.on("error", (err: unknown) => {
          if (aborted) {
            execution.error = abortReason;
            finishRun("cancelled");
          } else {
            execution.error = redactSecrets(err instanceof Error ? err.message : String(err));
            finishRun("failed");
          }
        });

        worker.on("exit", (code) => {
          workerExited = true;
          if (!finished) {
            if (aborted) {
              execution.error = abortReason;
              finishRun("cancelled");
            } else if (code !== 0) {
              execution.error = `Code Mode worker exited unexpectedly with code ${code}.`;
              finishRun("failed");
            } else {
              finishRun("completed");
            }
          }
        });
      });

      if (execution.dryRun || finalStatus !== "completed") {
        await drainInFlightToolCalls();
        await restoreRollbackSnapshots();
      }
      execution.status = finalStatus;
    } finally {
      if (execution.status === "running") {
        execution.status = finalStatus;
      }
      clearTimeout(scriptTimeout);
      if (forceKillTimer) clearTimeout(forceKillTimer);
      workerExited = true;
      void worker.terminate();
      for (const w of [...execution.waiters]) w();
      execution.cleanupTimer = setTimeout(() => {
        this.executions.delete(execution.id);
      }, COMPLETED_TTL_MS);
      execution.cleanupTimer.unref();
    }
  }
}

function clampYieldMs(raw: unknown, maxMs: number): number {
  const n = typeof raw === "number" && Number.isFinite(raw) ? raw : maxMs;
  return Math.max(500, Math.min(maxMs, Math.round(n)));
}

function normalizeSerializable(value: unknown): unknown {
  if (value === undefined) return undefined;
  try {
    return JSON.parse(redactSecrets(JSON.stringify(value)));
  } catch {
    return redactSecrets(String(value));
  }
}

function safeStringify(value: unknown): string {
  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
}

function snapshotToResult(snap: CodeExecutionSnapshot): BridgeToolCallResult {
  return {
    content: [{ type: "text", text: redactSecrets(JSON.stringify(snap, null, 2)) }],
    ...(snap.status === "failed" || snap.status === "cancelled" ? { isError: true } : {}),
  };
}

function errorResult(message: string): BridgeToolCallResult {
  return {
    content: [{ type: "text", text: redactSecrets(message) }],
    isError: true,
  };
}
