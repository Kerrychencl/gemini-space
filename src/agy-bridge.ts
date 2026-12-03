import { randomUUID } from "node:crypto";
import { mkdirSync } from "node:fs";
import {
  executeManageTask,
  executeRunCommand,
  killAllSessionTasks,
  type ManagedTaskRecord,
  type SessionNoticeItem,
  type SessionTaskContext,
} from "./agy-command-runner.js";
import {
  executeEditFile,
  executeMultiEditFile,
  executeReadFile,
  executeWriteFile,
  type InlineMediaItem,
} from "./agy-file-tools.js";
import { executeRunDiagnostics } from "./diagnostics.js";
import { executeExploreWorkspace } from "./explore-workspace.js";
import { executeFastTool, fastToolDefinitions, isFastTool } from "./fast-tools.js";
import {
  AGY_BUILTIN_DECLARATIONS,
  AgyToolExecutionError,
  AgyToolValidationError,
  validateAgyToolArgs,
  type AgyFunctionDeclaration,
} from "./agy-tool-schemas.js";
import type { AgyBridgeConfig, DiagnosticsConfig, SecurityConfig, ShellSandboxConfig, WorkspaceProfileConfig } from "./config.js";
import type { HitlGate } from "./hitl-gate.js";
import { commandPreview, logEvent, type LoggingConfig } from "./logger.js";
import type { ImagePreviewStore } from "./multimodal.js";
import { describeActiveShell } from "./pty-provider.js";
import { cleanGeminiToolSchema } from "./schema-clean.js";
import { normalizeLockKey, redactSecrets, resolveSafePath, type PathGuardPolicy } from "./security.js";
import type { CheckpointStore } from "./checkpoint-store.js";
import type { SnapshotStore } from "./snapshot-store.js";

export type { AgyFunctionDeclaration };

export interface RunningTaskSnapshot {
  sessionId: string;
  taskId: string;
  commandLine: string;
  elapsedMs: number;
  backgrounded: boolean;
  last20Lines: string;
}

export interface ExposedMcpTool {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
}

export type McpContentBlock =
  | { type: "text"; text: string }
  | { type: "image"; data: string; mimeType: string }
  | { type: "audio"; data: string; mimeType: string }
  | { type: "resource"; resource: { uri: string; mimeType: string; blob: string } };

export interface BridgeToolCallResult {
  [key: string]: unknown;
  content: McpContentBlock[];
  isError?: boolean;
}

class McpSessionEntry implements SessionTaskContext {
  readonly sessionUuid = randomUUID();
  lastUsedAt = Date.now();
  private stepCounter = -2;
  readonly tasksByStep = new Map<number, ManagedTaskRecord>();
  readonly notices: SessionNoticeItem[] = [];

  workspaceName: string;
  workspace: string;

  constructor(
    readonly mcpSessionId: string,
    readonly stateRoot: string,
    workspace: string,
    workspaceName = "default",
  ) {
    this.workspace = workspace;
    this.workspaceName = workspaceName;
  }

  nextStepIndex(): number {
    this.stepCounter += 4;
    return this.stepCounter;
  }

  currentStepCount(): number {
    return Math.max(1, this.stepCounter + 2);
  }

  hasRunningTasks(): boolean {
    for (const t of this.tasksByStep.values()) {
      if (t.status === "RUNNING") return true;
    }
    return false;
  }

  pushNotice(notice: SessionNoticeItem): void {
    this.notices.push(notice);
  }

  markNoticeDelivered(sender: string): void {
    for (const n of this.notices) {
      if (n.sender === sender) {
        n.delivered = true;
      }
    }
  }

  takeFreshNotices(excludeTaskId?: string): string {
    const fresh = this.notices.filter((n) => !n.delivered);
    for (const n of fresh) {
      n.delivered = true;
    }
    const extra = excludeTaskId ? fresh.filter((n) => n.sender !== excludeTaskId) : fresh;
    if (extra.length === 0) return "";
    return "\n\n" + extra.map((n) => `[Notice ${n.ts}] ${n.text}`).join("\n\n");
  }
}

export function buildServerInstructions(
  holdMs: number,
  options: { skillsSection?: string; codeModeEnabled?: boolean } = {},
): string {
  const holdSeconds = Math.round(holdMs / 1000);
  const { os, shell } = describeActiveShell();
  const parts = [
    `These tools run directly on the owner's ${os} machine with full local filesystem and ${shell} permissions, matching Antigravity (agy) tool semantics.`,
    "Always pass absolute file paths to read_file, write_file, and edit_file; no workspace-open step is needed.",
    "Before making changes in an unfamiliar repository, check whether AGENTS.md or CLAUDE.md exists at its root with read_file and follow its rules.",
    `Non-daemon run_command calls automatically wait on the server for up to ${holdSeconds} seconds so most commands finish in one call.`,
    `If run_command exceeds ${holdSeconds} seconds and returns a background task id, call manage_task with Action "status" and that TaskId: the server holds each status check up to ${holdSeconds} seconds until the task finishes. Repeat until completion when your task depends on the output.`,
    "Completion notices for background tasks in your session are also appended to subsequent tool results.",
  ];

  if (options.codeModeEnabled) {
    parts.push(
      "When you need to chain or fan out many local file/command operations in a single turn, prefer `execute` (Code Mode) to run an async JS snippet calling `tools.read_file` / `tools.edit_file` / `tools.run_command` and return the aggregated result.",
    );
  }

  if (options.skillsSection) {
    parts.push(options.skillsSection);
  }

  return parts.join("\n\n");
}

export class AgyBridge {
  private readonly mcpSessions = new Map<string, McpSessionEntry>();
  private readonly sessionsByUuid = new Map<string, McpSessionEntry>();
  private readonly fileWriteLocks = new Map<string, Promise<void>>();
  private readonly pathGuardPolicy: PathGuardPolicy | undefined;
  private readonly securityConfig: SecurityConfig | undefined;
  private readonly workspaces: Record<string, WorkspaceProfileConfig>;
  private readonly shellSandbox: ShellSandboxConfig | undefined;
  private readonly diagnosticsConfig: DiagnosticsConfig | undefined;
  private readonly hitl: HitlGate | undefined;
  private readonly previewStore: ImagePreviewStore | undefined;
  private readonly snapshotStore: SnapshotStore | undefined;
  private readonly checkpointStore: CheckpointStore | undefined;
  private gcTimer: NodeJS.Timeout | undefined;
  private closing = false;

  constructor(
    private readonly config: AgyBridgeConfig,
    private readonly logging: LoggingConfig,
    options?: {
      security?: SecurityConfig;
      diagnostics?: DiagnosticsConfig;
      workspaces?: Record<string, WorkspaceProfileConfig>;
      hitl?: HitlGate;
      previewStore?: ImagePreviewStore;
      snapshotStore?: SnapshotStore;
      checkpointStore?: CheckpointStore;
    },
  ) {
    this.securityConfig = options?.security;
    this.workspaces = options?.workspaces ?? {};
    if (options?.security) {
      this.pathGuardPolicy = {
        workspace: config.workspace,
        allowedRoots: options.security.allowedRoots,
        readOnlyAllowedRoots: options.security.readOnlyAllowedRoots,
        deniedPaths: options.security.deniedPaths,
      };
      this.shellSandbox = options.security.shellSandbox;
    }
    this.diagnosticsConfig = options?.diagnostics;
    this.hitl = options?.hitl;
    this.previewStore = options?.previewStore;
    this.snapshotStore = options?.snapshotStore;
    this.checkpointStore = options?.checkpointStore;
  }

  getPathGuardPolicy(mcpSessionId?: string): PathGuardPolicy | undefined {
    if (mcpSessionId) {
      const entry = this.mcpSessions.get(mcpSessionId.trim());
      if (entry && entry.workspaceName !== "default") {
        return this.lookupWorkspaceProfile(entry.workspaceName).policy;
      }
    }
    return this.pathGuardPolicy;
  }

  /**
   * Builds a combined PathGuardPolicy covering the default workspace and all
   * configured named workspaces for /web/ Diff and Undo endpoints.
   */
  getWebPathGuardPolicy(): PathGuardPolicy | undefined {
    const profileValues = Object.values(this.workspaces);
    if (!this.pathGuardPolicy && profileValues.length === 0) {
      return undefined;
    }
    const allowedRoots = new Set<string>(
      this.pathGuardPolicy?.allowedRoots ?? [this.config.workspace],
    );
    const readOnlyAllowedRoots = new Set<string>(
      this.pathGuardPolicy?.readOnlyAllowedRoots ?? [],
    );
    const deniedPaths = new Set<string>(this.pathGuardPolicy?.deniedPaths ?? []);

    for (const profile of profileValues) {
      allowedRoots.add(profile.path);
      for (const root of profile.allowedRoots) {
        allowedRoots.add(root);
      }
    }

    return {
      workspace: this.config.workspace,
      allowedRoots: [...allowedRoots],
      ...(readOnlyAllowedRoots.size > 0 ? { readOnlyAllowedRoots: [...readOnlyAllowedRoots] } : {}),
      ...(deniedPaths.size > 0 ? { deniedPaths: [...deniedPaths] } : {}),
    };
  }

  getCheckpointStore(): CheckpointStore | undefined {
    return this.checkpointStore;
  }

  getWorkspace(mcpSessionId?: string): string {
    if (mcpSessionId) {
      const entry = this.mcpSessions.get(mcpSessionId.trim());
      if (entry) return entry.workspace;
    }
    return this.config.workspace;
  }

  setSessionWorkspace(mcpSessionId: string | undefined, workspaceName: string): { name: string; workspace: string } {
    const key = mcpSessionId?.trim();
    if (!key) {
      throw new AgyToolExecutionError("setSessionWorkspace requires a non-empty Mcp-Session-Id");
    }
    const resolved = this.lookupWorkspaceProfile(workspaceName);
    let entry = this.mcpSessions.get(key);
    if (!entry) {
      entry = new McpSessionEntry(key, this.config.agyHome, resolved.workspace, resolved.name);
      this.mcpSessions.set(key, entry);
      this.sessionsByUuid.set(entry.sessionUuid, entry);
    } else {
      entry.workspaceName = resolved.name;
      entry.workspace = resolved.workspace;
      entry.lastUsedAt = Date.now();
    }
    return { name: resolved.name, workspace: resolved.workspace };
  }

  private lookupWorkspaceProfile(workspaceName: string): { name: string; workspace: string; policy: PathGuardPolicy } {
    const trimmed = workspaceName.trim();
    if (trimmed === "default") {
      return {
        name: "default",
        workspace: this.config.workspace,
        policy: this.pathGuardPolicy ?? {
          workspace: this.config.workspace,
          allowedRoots: [this.config.workspace],
          deniedPaths: [],
        },
      };
    }
    const profile = this.workspaces[trimmed];
    if (!profile) {
      const available = ["default", ...Object.keys(this.workspaces)];
      throw new AgyToolExecutionError(
        `Unknown workspace "${trimmed}". Configured workspaces: ${available.join(", ")}`,
      );
    }
    const policy: PathGuardPolicy = {
      workspace: profile.path,
      allowedRoots: [profile.path, ...profile.allowedRoots],
      readOnlyAllowedRoots: this.securityConfig?.readOnlyAllowedRoots,
      deniedPaths: this.securityConfig?.deniedPaths ?? [],
    };
    return { name: trimmed, workspace: profile.path, policy };
  }

  private resolveCallWorkspace(
    entry: McpSessionEntry,
    explicitWorkspace?: unknown,
  ): { name: string; workspace: string; policy: PathGuardPolicy | undefined } {
    const override = typeof explicitWorkspace === "string" && explicitWorkspace.trim().length > 0
      ? explicitWorkspace.trim()
      : undefined;
    if (override) {
      return this.lookupWorkspaceProfile(override);
    }
    if (entry.workspaceName !== "default") {
      return this.lookupWorkspaceProfile(entry.workspaceName);
    }
    return {
      name: "default",
      workspace: entry.workspace,
      policy: this.pathGuardPolicy,
    };
  }

  async start(): Promise<void> {
    mkdirSync(this.config.agyHome, { recursive: true, mode: 0o700 });
    mkdirSync(this.config.workspace, { recursive: true });

    this.gcTimer = setInterval(() => this.pruneIdleSessions(), 5 * 60_000);
    this.gcTimer.unref();

    logEvent(this.logging, "info", "agy_bridge_ready", {
      mode: "native-deterministic",
      workspace: this.config.workspace,
      exposedTools: this.config.exposedTools.join(","),
    });
  }

  async close(): Promise<void> {
    this.closing = true;
    if (this.gcTimer) {
      clearInterval(this.gcTimer);
      this.gcTimer = undefined;
    }
    for (const entry of this.mcpSessions.values()) {
      killAllSessionTasks(entry.tasksByStep);
    }
    this.mcpSessions.clear();
    this.sessionsByUuid.clear();
  }

  async listTools(): Promise<ExposedMcpTool[]> {
    const allowed = new Set(this.config.exposedTools);
    const builtin = AGY_BUILTIN_DECLARATIONS
      .filter((d) => allowed.has(d.name) && d.name !== "ask_question")
      .map((d) => ({
        name: d.name,
        description: d.description ?? "",
        inputSchema: cleanGeminiToolSchema(d.parameters ?? d.parametersJsonSchema ?? { type: "object" }),
      }));
    const fast = fastToolDefinitions().filter((d) => allowed.has(d.name));
    return [...builtin, ...fast];
  }

  isToolExposed(name: string): boolean {
    return name !== "ask_question" && this.config.exposedTools.includes(name);
  }

  dropMcpSession(mcpSessionId: string | undefined): void {
    const key = mcpSessionId?.trim();
    if (!key) return;
    const entry = this.mcpSessions.get(key);
    if (!entry || entry.hasRunningTasks()) return;
    this.sessionsByUuid.delete(entry.sessionUuid);
    this.mcpSessions.delete(key);
  }

  activeSessionCount(): number {
    return this.mcpSessions.size;
  }

  async callTool(
    mcpSessionId: string | undefined,
    name: string,
    rawArgs: Record<string, unknown> | undefined,
    callOptions?: { onBeforeWrite?: (safePath: string) => void; checkpointId?: number | null },
  ): Promise<BridgeToolCallResult> {
    if (this.closing) {
      return {
        content: [{ type: "text", text: "AGY bridge is shutting down" }],
        isError: true,
      };
    }

    if (!this.isToolExposed(name)) {
      return {
        content: [{ type: "text", text: `Unknown or disabled tool: ${name}` }],
        isError: true,
      };
    }

    const args = rawArgs ?? {};
    const targetEntry = this.resolveTargetSession(mcpSessionId, name, args);
    targetEntry.lastUsedAt = Date.now();
    const callStart = Date.now();

    const execute = async (): Promise<BridgeToolCallResult> => {
      let outText = "";
      let isError = false;
      let images: InlineMediaItem[] = [];
      let suppressNoticeForTask: string | undefined;

      try {
        validateAgyToolArgs(name, args);

        const wsCtx = this.resolveCallWorkspace(targetEntry, args.Workspace);
        const callPolicy = wsCtx.policy;

        if (name === "read_file") {
          targetEntry.nextStepIndex();
          const res = await executeReadFile(args, {
            policy: callPolicy,
            multimodalMode: this.config.multimodalMode ?? "raw",
            multimodal: this.config.multimodal,
            previewStore: this.previewStore,
          });
          outText = res.text;
          images = res.images;
        } else if (name === "write_file") {
          targetEntry.nextStepIndex();
          const safeTarget = callPolicy
            ? resolveSafePath(String(args.Path ?? ""), callPolicy)
            : String(args.Path ?? "");
          if (this.hitl) {
            const contentStr = String(args.Content ?? "");
            await this.hitl.checkOrAwaitApproval({
              tool: "write_file",
              targetOrCommand: safeTarget,
              contentForFingerprint: `${args.Overwrite === true ? "overwrite" : "create"}:${args.Append === true ? "append" : "replace"}:${contentStr}`,
              summary: `write_file ${safeTarget} (${Buffer.byteLength(contentStr, "utf8")} bytes)`,
              holdMs: this.config.holdMs,
            });
          }
          const res = executeWriteFile(args, {
            policy: callPolicy,
            onBeforeWrite: (committedPath) => {
              this.snapshotStore?.captureBeforeWrite({
                mcpSessionId: targetEntry.mcpSessionId,
                tool: "write_file",
                filePath: committedPath,
                checkpointId: callOptions?.checkpointId,
              });
              callOptions?.onBeforeWrite?.(committedPath);
            },
          });
          outText = res.text;
        } else if (name === "edit_file") {
          targetEntry.nextStepIndex();
          const safeTarget = callPolicy
            ? resolveSafePath(String(args.Path ?? ""), callPolicy)
            : String(args.Path ?? "");
          if (this.hitl) {
            const targetStr = String(args.Target ?? "");
            const replStr = String(args.Replacement ?? "");
            await this.hitl.checkOrAwaitApproval({
              tool: "edit_file",
              targetOrCommand: safeTarget,
              contentForFingerprint: `${targetStr}\0${replStr}`,
              summary: `edit_file ${safeTarget}: replace ${targetStr.slice(0, 120)} -> ${replStr.slice(0, 120)}`,
              holdMs: this.config.holdMs,
            });
          }
          const res = executeEditFile(args, {
            policy: callPolicy,
            onBeforeWrite: (committedPath) => {
              this.snapshotStore?.captureBeforeWrite({
                mcpSessionId: targetEntry.mcpSessionId,
                tool: "edit_file",
                filePath: committedPath,
                checkpointId: callOptions?.checkpointId,
              });
              callOptions?.onBeforeWrite?.(committedPath);
            },
          });
          outText = res.text;
        } else if (name === "multi_edit") {
          targetEntry.nextStepIndex();
          const safeTarget = callPolicy
            ? resolveSafePath(String(args.Path ?? ""), callPolicy)
            : String(args.Path ?? "");
          if (this.hitl && args.DryRun !== true) {
            const editsSummary = JSON.stringify(args.Edits ?? []);
            await this.hitl.checkOrAwaitApproval({
              tool: "edit_file",
              targetOrCommand: safeTarget,
              contentForFingerprint: editsSummary,
              summary: `multi_edit ${safeTarget} (${Array.isArray(args.Edits) ? args.Edits.length : 0} edits)`,
              holdMs: this.config.holdMs,
            });
          }
          const res = executeMultiEditFile(args, {
            policy: callPolicy,
            onBeforeWrite: (committedPath) => {
              this.snapshotStore?.captureBeforeWrite({
                mcpSessionId: targetEntry.mcpSessionId,
                tool: "multi_edit",
                filePath: committedPath,
                checkpointId: callOptions?.checkpointId,
              });
              callOptions?.onBeforeWrite?.(committedPath);
            },
          });
          outText = res.text;
        } else if (name === "explore_workspace") {
          targetEntry.nextStepIndex();
          const effectivePolicy: PathGuardPolicy = callPolicy ?? {
            workspace: wsCtx.workspace,
            allowedRoots: [wsCtx.workspace],
            deniedPaths: [],
          };
          const res = executeExploreWorkspace(args, {
            activeWorkspaceName: wsCtx.name,
            activeWorkspaceRoot: wsCtx.workspace,
            policy: effectivePolicy,
            configuredWorkspaces: this.workspaces,
          });
          outText = res.text;
        } else if (name === "run_diagnostics") {
          targetEntry.nextStepIndex();
          const res = await executeRunDiagnostics(args, {
            workspace: wsCtx.workspace,
            stateRoot: targetEntry.stateRoot,
            sessionUuid: targetEntry.sessionUuid,
            holdMs: this.config.holdMs,
            config: this.diagnosticsConfig,
            policy: callPolicy,
            sandbox: this.shellSandbox,
          });
          outText = res.text;
          isError = Boolean(res.isError);
        } else if (name === "run_command") {
          if (this.hitl) {
            const cmdLine = String(args.CommandLine ?? "");
            await this.hitl.checkOrAwaitApproval({
              tool: "run_command",
              targetOrCommand: cmdLine,
              cwd: wsCtx.workspace,
              contentForFingerprint: cmdLine,
              summary: `run_command (cwd=${wsCtx.workspace}): ${cmdLine}`,
              holdMs: this.config.holdMs,
            });
          }
          const cmdCtx: SessionTaskContext = wsCtx.workspace === targetEntry.workspace
            ? targetEntry
            : {
                sessionUuid: targetEntry.sessionUuid,
                stateRoot: targetEntry.stateRoot,
                workspace: wsCtx.workspace,
                tasksByStep: targetEntry.tasksByStep,
                nextStepIndex: () => targetEntry.nextStepIndex(),
                currentStepCount: () => targetEntry.currentStepCount(),
                pushNotice: (n) => targetEntry.pushNotice(n),
                markNoticeDelivered: (s) => targetEntry.markNoticeDelivered(s),
              };
          const res = await executeRunCommand(
            cmdCtx,
            args,
            this.config.holdMs,
            callPolicy,
            this.shellSandbox,
          );
          outText = res.text;
          isError = Boolean(res.isError);
        } else if (name === "manage_task") {
          targetEntry.nextStepIndex();
          const res = await executeManageTask(targetEntry, args, this.config.holdMs);
          outText = res.text;
          suppressNoticeForTask = res.suppressNoticeTaskId;
        } else if (isFastTool(name)) {
          targetEntry.nextStepIndex();
          const res = await executeFastTool(name, args, {
            mcpSessionId: targetEntry.mcpSessionId,
            workspace: wsCtx.workspace,
            holdMs: this.config.holdMs,
            policy: callPolicy,
            sandbox: this.shellSandbox,
            hitl: this.hitl,
            snapshotStore: this.snapshotStore,
            checkpointStore: this.checkpointStore,
            checkpointId: callOptions?.checkpointId,
            onBeforeWrite: callOptions?.onBeforeWrite,
            withFileWriteLock: (p, fn) => this.withFileWriteLock(p, fn),
          });
          outText = res.content.map((c) => (c.type === "text" ? c.text : "")).join("\n");
          isError = Boolean(res.isError);
        } else {
          throw new AgyToolExecutionError(`unsupported tool: ${name}`);
        }
      } catch (err) {
        isError = true;
        if (err instanceof AgyToolValidationError || err instanceof AgyToolExecutionError) {
          outText = err.message;
        } else {
          outText = `Encountered error in tool execution: ${err instanceof Error ? err.message : String(err)}`;
        }
      }

      const extraNotices = targetEntry.takeFreshNotices(suppressNoticeForTask);
      const content: McpContentBlock[] = [
        { type: "text", text: outText + extraNotices },
        ...images.map((media): McpContentBlock => this.mediaToContentBlock(media, args)),
      ];

      logEvent(this.logging, "info", "tool_call", {
        tool: name,
        mcpSessionId: targetEntry.mcpSessionId.slice(0, 12),
        agySessionId: targetEntry.sessionUuid.slice(0, 12),
        durationMs: Date.now() - callStart,
        isError,
        ...(name === "run_command" && this.logging.shellCommands && typeof args.CommandLine === "string"
          ? { command: commandPreview(args.CommandLine) }
          : {}),
      });

      return isError ? { content, isError: true } : { content };
    };

    if ((name === "write_file" || name === "edit_file" || name === "multi_edit") && typeof args.Path === "string" && args.Path.length > 0) {
      return this.withFileWriteLock(args.Path, execute);
    }

    return execute();
  }

  private mediaToContentBlock(media: InlineMediaItem, args: Record<string, unknown>): McpContentBlock {
    if (media.mimeType.startsWith("image/")) {
      return { type: "image", data: media.data, mimeType: media.mimeType };
    }
    if (media.mimeType.startsWith("audio/")) {
      return { type: "audio", data: media.data, mimeType: media.mimeType };
    }
    const filePath = typeof args.Path === "string" ? args.Path : "/attachment";
    return {
      type: "resource",
      resource: {
        uri: `file://${filePath}`,
        mimeType: media.mimeType,
        blob: media.data,
      },
    };
  }

  private resolveTargetSession(
    mcpSessionId: string | undefined,
    toolName: string,
    args: Record<string, unknown>,
  ): McpSessionEntry {
    const trimmedMcpId = mcpSessionId?.trim();
    // Stateless fallback: if caller omitted Mcp-Session-Id, route manage_task by TaskId prefix
    if (
      !trimmedMcpId
      && toolName === "manage_task"
      && typeof args.TaskId === "string"
      && args.TaskId.includes("/")
    ) {
      const prefix = args.TaskId.split("/")[0]!;
      const owner = this.sessionsByUuid.get(prefix);
      if (owner) return owner;
    }

    const key = trimmedMcpId || "stateless";
    let entry = this.mcpSessions.get(key);
    if (!entry) {
      entry = new McpSessionEntry(key, this.config.agyHome, this.config.workspace);
      this.mcpSessions.set(key, entry);
      this.sessionsByUuid.set(entry.sessionUuid, entry);
    }
    return entry;
  }

  withPathWriteLock<T>(rawPath: string, fn: () => Promise<T>): Promise<T> {
    return this.withFileWriteLock(rawPath, fn);
  }

  listRunningTasks(): RunningTaskSnapshot[] {
    const out: RunningTaskSnapshot[] = [];
    const now = Date.now();
    for (const entry of this.mcpSessions.values()) {
      for (const record of entry.tasksByStep.values()) {
        if (record.status !== "RUNNING") continue;
        const startedAt = Date.parse(record.startTimeIsoUtc);
        const elapsedMs = Number.isFinite(startedAt) ? Math.max(0, now - startedAt) : 0;
        const rawOut = Buffer.concat(record.cleanChunks).toString("utf8");
        const lines = rawOut.split(/\r?\n/);
        const tail20 = redactSecrets(lines.slice(-20).join("\n"));
        out.push({
          sessionId: entry.mcpSessionId,
          taskId: record.taskId,
          commandLine: redactSecrets(record.commandLine),
          elapsedMs,
          backgrounded: record.backgrounded,
          last20Lines: tail20,
        });
      }
    }
    return out.sort((a, b) => b.elapsedMs - a.elapsedMs);
  }

  killRunningTask(sessionId: string, taskId: string): boolean {
    const entry = this.mcpSessions.get(sessionId);
    if (!entry) return false;
    for (const record of entry.tasksByStep.values()) {
      if (record.taskId === taskId && record.status === "RUNNING") {
        record.killedByUser = true;
        record.proc.killTree(record.shellPid);
        record.status = "CANCELED";
        for (const w of [...record.waiters]) w();
        record.waiters.clear();
        return true;
      }
    }
    return false;
  }

  private async withFileWriteLock<T>(rawPath: string, fn: () => Promise<T>): Promise<T> {
    const normalized = normalizeLockKey(rawPath, this.config.workspace);
    const prev = this.fileWriteLocks.get(normalized) ?? Promise.resolve();
    let release!: () => void;
    const gate = new Promise<void>((r) => {
      release = r;
    });
    const chained = prev.then(() => gate);
    this.fileWriteLocks.set(normalized, chained);

    await prev;
    try {
      return await fn();
    } finally {
      release();
      if (this.fileWriteLocks.get(normalized) === chained) {
        this.fileWriteLocks.delete(normalized);
      }
    }
  }

  private pruneIdleSessions(): void {
    const now = Date.now();
    for (const [key, entry] of this.mcpSessions) {
      if (!entry.hasRunningTasks() && now - entry.lastUsedAt > this.config.sessionIdleTtlMs) {
        this.sessionsByUuid.delete(entry.sessionUuid);
        this.mcpSessions.delete(key);
      }
    }
  }
}
