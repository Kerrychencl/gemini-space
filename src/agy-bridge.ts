import { randomUUID } from "node:crypto";
import { mkdirSync } from "node:fs";
import { basename, dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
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
import { DEFAULT_BLOCKED_BROWSER_HOSTS } from "./browser-egress-proxy.js";
import { BrowserPreviewManager, type PreviewWebArgs } from "./browser-preview.js";
import { SECURITY_PROFILES, TOOL_POLICIES, type AgyBridgeConfig, type BrowserConfig, type DiagnosticsConfig, type SecurityConfig, type SecurityProfile, type ShellSandboxConfig, type ToolPolicy, type WorkspaceProfileConfig } from "./config.js";
import type { HitlGate } from "./hitl-gate.js";
import { commandPreview, logEvent, type LoggingConfig } from "./logger.js";
import { describeActiveShell } from "./pty-provider.js";
import { cleanGeminiToolSchema } from "./schema-clean.js";
import {
  isCaseInsensitivePlatform,
  normalizeLockKey,
  redactSecrets,
  resolveCanonicalPath,
  resolveSafePath,
  stripExtendedPathPrefix,
  type PathGuardPolicy,
} from "./security.js";
import type { CheckpointStore } from "./checkpoint-store.js";
import {
  ChoiceStore,
  DEFAULT_CHOICE_WAIT_MS,
  formatChoicePromptText,
  type ChoicePrompt,
} from "./choice-store.js";
import { formatPlanText, PlanStore } from "./plan-store.js";
import type { PreviewMediaStore } from "./preview-media-store.js";
import { ProjectMemoryStore } from "./project-memory.js";
import type { SnapshotStore } from "./snapshot-store.js";

export type { AgyFunctionDeclaration };

export interface ActiveWorkspaceState {
  activeWorkspace: string;
  activePath: string;
  workspaceLocked: boolean;
  workspaces: Array<{ name: string; path: string }>;
}

export interface RunningTaskSnapshot {
  sessionId: string;
  taskId: string;
  toolSummary?: string;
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
  options: { skillsSection?: string; codeModeEnabled?: boolean; browserEnabled?: boolean } = {},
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
    "For multi-step tasks, use manage_plan (Action: 'set' | 'get' | 'clear') to track your goal, step statuses, and key findings in real time on the owner's /web/ dashboard.",
    "When you need the owner to choose between approaches or confirm a decision, use ask_user_choice to show an interactive clickable choice card on /web/ and the Gemini Web extension (holds up to 45s).",
    "Use local_memory (Action: 'read' | 'append' | 'replace' | 'list' | 'delete') to store and recall concise cross-conversation project notes.",
    "When filling in toolSummary, manage_plan (Goal and step titles), and ask_user_choice (Title and options), prefer short plain Traditional Chinese (avoiding stiff English jargon and raw code symbol names) so the owner can understand current progress at a glance on the dashboard.",
  ];

  if (options.browserEnabled) {
    parts.push(
      "Use preview_web to inspect web pages with headless Chromium (console/network errors, DOM text, lightweight interactions, and optional PNG screenshots) routed through a local SSRF-protected egress proxy; call preview_web with Action 'close' when finished to release browser resources.",
    );
  }

  if (options.codeModeEnabled) {
    parts.push(
      "When you need to chain or fan out many local file/command operations in a single turn, prefer `execute` (Code Mode) to run an async JS snippet calling `tools.read_file` / `tools.edit_file` / `tools.run_command` / `tools.batch_search` / `tools.apply_edits` / `tools.read_slices` / `tools.quick_outline` / `tools.run_checks` and return the aggregated result.",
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
  private cachedTools: ExposedMcpTool[] | undefined;
  private readonly pathGuardPolicy: PathGuardPolicy | undefined;
  private readonly securityConfig: SecurityConfig | undefined;
  private readonly workspaces: Record<string, WorkspaceProfileConfig>;
  private readonly shellSandbox: ShellSandboxConfig | undefined;
  private readonly diagnosticsConfig: DiagnosticsConfig | undefined;
  private readonly hitl: HitlGate | undefined;
  private readonly snapshotStore: SnapshotStore | undefined;
  private readonly checkpointStore: CheckpointStore | undefined;
  private readonly planStore: PlanStore;
  private readonly choiceStore: ChoiceStore;
  private readonly projectMemory: ProjectMemoryStore;
  private readonly previewMediaStore: PreviewMediaStore | undefined;
  private readonly publicBaseUrl: string | undefined;
  private readonly browserConfig: BrowserConfig;
  private readonly browserPreview: BrowserPreviewManager;
  private gcTimer: NodeJS.Timeout | undefined;
  private closing = false;
  private writesPaused = false;
  private securityProfile: SecurityProfile = "power";
  private activeWorkspaceName = "default";
  private activeWorkspaceLocked = false;
  private readonly toolPolicies = new Map<string, ToolPolicy>();

  constructor(
    private readonly config: AgyBridgeConfig,
    private readonly logging: LoggingConfig,
    options?: {
      security?: SecurityConfig;
      diagnostics?: DiagnosticsConfig;
      workspaces?: Record<string, WorkspaceProfileConfig>;
      hitl?: HitlGate;
      snapshotStore?: SnapshotStore;
      checkpointStore?: CheckpointStore;
      planStore?: PlanStore;
      choiceStore?: ChoiceStore;
      projectMemory?: ProjectMemoryStore;
      previewMediaStore?: PreviewMediaStore;
      publicBaseUrl?: string;
      browser?: BrowserConfig;
      selfServerPort?: number;
      browserPreview?: BrowserPreviewManager;
    },
  ) {
    this.securityConfig = options?.security;
    this.securityProfile = options?.security?.profile ?? "power";
    if (options?.security?.toolPolicies) {
      for (const [toolName, policy] of Object.entries(options.security.toolPolicies)) {
        const trimmed = toolName.trim();
        if (trimmed && (TOOL_POLICIES as readonly string[]).includes(policy)) {
          this.toolPolicies.set(trimmed, policy);
        }
      }
    }
    this.workspaces = options?.workspaces ?? {};
    if (options?.security) {
      this.pathGuardPolicy = {
        workspace: config.workspace,
        allowedRoots: options.security.allowedRoots,
        readOnlyAllowedRoots: options.security.readOnlyAllowedRoots,
        deniedPaths: options.security.deniedPaths,
        ...(options.security.allowedWriteGlobs && options.security.allowedWriteGlobs.length > 0
          ? { allowedWriteGlobs: options.security.allowedWriteGlobs }
          : {}),
      };
      this.shellSandbox = options.security.shellSandbox;
    }
    this.diagnosticsConfig = options?.diagnostics;
    this.hitl = options?.hitl;
    this.snapshotStore = options?.snapshotStore;
    this.checkpointStore = options?.checkpointStore;
    this.planStore = options?.planStore ?? new PlanStore();
    this.choiceStore = options?.choiceStore ?? new ChoiceStore();
    this.projectMemory = options?.projectMemory ?? new ProjectMemoryStore(dirname(config.agyHome));
    this.previewMediaStore = options?.previewMediaStore;
    this.publicBaseUrl = options?.publicBaseUrl;
    this.browserConfig = options?.browser ?? {
      enabled: true,
      allowedLoopbackPorts: [],
      blockedHosts: [...DEFAULT_BLOCKED_BROWSER_HOSTS],
      timeoutMs: 20_000,
      idleCloseMs: 120_000,
      maxTextChars: 4_000,
      executablePath: null,
    };
    this.browserPreview = options?.browserPreview ?? new BrowserPreviewManager(this.browserConfig, {
      selfServerPort: options?.selfServerPort,
    });
  }

  getPlanStore(): PlanStore {
    return this.planStore;
  }

  getChoiceStore(): ChoiceStore {
    return this.choiceStore;
  }

  getProjectMemoryStore(): ProjectMemoryStore {
    return this.projectMemory;
  }

  getPreviewMediaStore(): PreviewMediaStore | undefined {
    return this.previewMediaStore;
  }

  getWorkspaceState(): ActiveWorkspaceState {
    const active = this.lookupWorkspaceProfile(this.activeWorkspaceName);
    const workspaces: Array<{ name: string; path: string }> = [
      { name: "default", path: this.config.workspace },
      ...Object.entries(this.workspaces).map(([name, profile]) => ({
        name,
        path: profile.path,
      })),
    ];
    return {
      activeWorkspace: active.name,
      activePath: active.workspace,
      workspaceLocked: this.activeWorkspaceLocked,
      workspaces,
    };
  }

  setActiveWorkspaceLock(workspaceName: string | null | undefined, locked: boolean): ActiveWorkspaceState {
    if (typeof workspaceName === "string" && workspaceName.trim().length > 0) {
      const resolved = this.lookupWorkspaceProfile(workspaceName);
      this.activeWorkspaceName = resolved.name;
    }
    this.activeWorkspaceLocked = Boolean(locked);
    return this.getWorkspaceState();
  }

  setServerPort(port: number): void {
    this.browserPreview.setSelfServerPort(port);
  }

  getBrowserPreviewManager(): BrowserPreviewManager {
    return this.browserPreview;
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
    const globalWriteGlobs = this.securityConfig?.allowedWriteGlobs ?? [];
    const wsWriteGlobs = profile.allowedWriteGlobs ?? [];
    const writeFenceLayers: Array<readonly string[]> = [];
    if (globalWriteGlobs.length > 0) writeFenceLayers.push(globalWriteGlobs);
    if (wsWriteGlobs.length > 0) writeFenceLayers.push(wsWriteGlobs);
    const policy: PathGuardPolicy = {
      workspace: profile.path,
      allowedRoots: [profile.path, ...profile.allowedRoots],
      readOnlyAllowedRoots: this.securityConfig?.readOnlyAllowedRoots,
      deniedPaths: this.securityConfig?.deniedPaths ?? [],
      ...(writeFenceLayers.length > 0 ? { writeFenceLayers } : {}),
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

    let resolved: { name: string; workspace: string; policy: PathGuardPolicy | undefined };
    if (override) {
      resolved = this.lookupWorkspaceProfile(override);
    } else if (entry.workspaceName !== "default") {
      resolved = this.lookupWorkspaceProfile(entry.workspaceName);
    } else if (this.activeWorkspaceName !== "default") {
      resolved = this.lookupWorkspaceProfile(this.activeWorkspaceName);
    } else {
      resolved = {
        name: "default",
        workspace: entry.workspace,
        policy: this.pathGuardPolicy,
      };
    }

    if (!this.activeWorkspaceLocked) {
      return resolved;
    }

    const lockedProfile = this.lookupWorkspaceProfile(this.activeWorkspaceName);
    const basePolicy = lockedProfile.policy;
    const readOnlyRoots = Array.from(
      new Set([
        ...(this.pathGuardPolicy?.readOnlyAllowedRoots ?? []),
        ...(this.pathGuardPolicy?.allowedRoots ?? [this.config.workspace]),
        ...(lockedProfile.policy.readOnlyAllowedRoots ?? []),
        ...(lockedProfile.policy.allowedRoots ?? [lockedProfile.workspace]),
        ...(resolved.policy?.readOnlyAllowedRoots ?? []),
        ...(resolved.policy?.allowedRoots ?? [resolved.workspace]),
      ]),
    );
    return {
      name: lockedProfile.name,
      workspace: lockedProfile.workspace,
      policy: {
        ...basePolicy,
        workspace: lockedProfile.workspace,
        allowedRoots: [lockedProfile.workspace],
        readOnlyAllowedRoots: readOnlyRoots,
      },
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
    this.planStore.clearAll();
    this.choiceStore.close();
    await this.browserPreview.close();
  }

  async listTools(): Promise<ExposedMcpTool[]> {
    if (!this.cachedTools) {
      const allowed = new Set(this.config.exposedTools);
      if (!this.browserConfig.enabled) {
        allowed.delete("preview_web");
      }
      for (const [toolName, policy] of this.toolPolicies.entries()) {
        if (policy === "deny") {
          allowed.delete(toolName);
        }
      }
      const builtin = AGY_BUILTIN_DECLARATIONS
        .filter((d) => allowed.has(d.name) && d.name !== "ask_question")
        .map((d) => ({
          name: d.name,
          description: d.description ?? "",
          inputSchema: cleanGeminiToolSchema(d.parameters ?? d.parametersJsonSchema ?? { type: "object" }),
        }));
      const fast = fastToolDefinitions().filter((d) => allowed.has(d.name));
      this.cachedTools = [...builtin, ...fast];
    }
    return this.cachedTools;
  }

  isToolExposed(name: string): boolean {
    if (name === "preview_web" && !this.browserConfig.enabled) {
      return false;
    }
    if (this.toolPolicies.get(name) === "deny") {
      return false;
    }
    return name !== "ask_question" && this.config.exposedTools.includes(name);
  }

  getToolPolicies(): Record<string, ToolPolicy> {
    return Object.fromEntries(this.toolPolicies.entries());
  }

  getToolPolicy(name: string): ToolPolicy | undefined {
    return this.toolPolicies.get(name.trim());
  }

  setToolPolicy(name: string, policy: ToolPolicy | "default" | null | undefined): void {
    const trimmed = name.trim();
    if (!trimmed) {
      throw new AgyToolExecutionError("Tool name is required");
    }
    if (policy === null || policy === undefined || policy === "default") {
      this.toolPolicies.delete(trimmed);
      this.cachedTools = undefined;
      return;
    }
    if (!(TOOL_POLICIES as readonly string[]).includes(policy)) {
      throw new AgyToolExecutionError(
        `Invalid tool policy "${String(policy)}". Expected one of: ${TOOL_POLICIES.join(", ")}, default`,
      );
    }
    this.toolPolicies.set(trimmed, policy);
    this.cachedTools = undefined;
  }

  listConfiguredToolNames(): string[] {
    const names = new Set<string>();
    for (const tool of this.config.exposedTools) {
      if (tool === "ask_question") continue;
      if (tool === "preview_web" && !this.browserConfig.enabled) continue;
      names.add(tool);
    }
    return [...names];
  }

  dropMcpSession(mcpSessionId: string | undefined): void {
    const key = mcpSessionId?.trim();
    if (!key) return;
    const entry = this.mcpSessions.get(key);
    if (!entry || entry.hasRunningTasks()) return;
    this.sessionsByUuid.delete(entry.sessionUuid);
    this.mcpSessions.delete(key);
    this.planStore.clear(key);
  }

  activeSessionCount(): number {
    return this.mcpSessions.size;
  }

  isWritesPaused(): boolean {
    return this.writesPaused;
  }

  setWritesPaused(paused: boolean): void {
    this.writesPaused = Boolean(paused);
  }

  getSecurityProfile(): SecurityProfile {
    return this.securityProfile;
  }

  setSecurityProfile(profile: SecurityProfile): void {
    if (!(SECURITY_PROFILES as readonly string[]).includes(profile)) {
      throw new AgyToolExecutionError(
        `Invalid security profile "${String(profile)}". Expected one of: ${SECURITY_PROFILES.join(", ")}`,
      );
    }
    this.securityProfile = profile;
    this.cachedTools = undefined;
  }

  private isAllowedWhileWritesPaused(name: string, args: Record<string, unknown>): boolean {
    if (
      name === "read_file"
      || name === "explore_workspace"
      || name === "batch_search"
      || name === "quick_outline"
      || name === "read_slices"
      || name === "manage_plan"
      || name === "ask_user_choice"
    ) {
      return true;
    }
    if (name === "local_memory") {
      const action = typeof args.Action === "string" && args.Action.trim() ? args.Action.trim().toLowerCase() : "read";
      return action === "read" || action === "list";
    }
    if (name === "manage_task") {
      const action = typeof args.Action === "string" ? args.Action : "";
      return action === "list" || action === "status" || action === "kill";
    }
    if (name === "preview_web") {
      const hasScreenshot = typeof args.ScreenshotPath === "string" && args.ScreenshotPath.trim().length > 0;
      return !hasScreenshot;
    }
    return false;
  }

  private isRootGovernanceFile(rawPath: string, workspaceRoot: string): boolean {
    if (!rawPath || !rawPath.trim()) return false;
    let candidatePath = rawPath.trim();
    if (candidatePath.startsWith("file://")) {
      try {
        candidatePath = fileURLToPath(candidatePath);
      } catch {
        // fall through to path resolution
      }
    }
    const resolvedTarget = resolve(workspaceRoot, candidatePath);
    const resolvedRoot = resolve(workspaceRoot);

    let canonicalTarget = resolvedTarget;
    try {
      canonicalTarget = resolveCanonicalPath(resolvedTarget);
    } catch {
      canonicalTarget = resolvedTarget;
    }

    let canonicalRoot = resolvedRoot;
    try {
      canonicalRoot = resolveCanonicalPath(resolvedRoot);
    } catch {
      canonicalRoot = resolvedRoot;
    }

    const caseInsensitive = isCaseInsensitivePlatform();
    const normalizePathKey = (p: string): string => {
      const cleaned = resolve(stripExtendedPathPrefix(p));
      return caseInsensitive ? cleaned.toLowerCase() : cleaned;
    };

    const isDirectRootGovernance = (targetPath: string, rootPath: string): boolean => {
      if (normalizePathKey(dirname(targetPath)) !== normalizePathKey(rootPath)) return false;
      const base = basename(targetPath).toLowerCase();
      return base === "agents.md" || base === "claude.md";
    };

    return (
      isDirectRootGovernance(canonicalTarget, canonicalRoot)
      || isDirectRootGovernance(resolvedTarget, resolvedRoot)
    );
  }

  private checkSecurityProfile(
    name: string,
    args: Record<string, unknown>,
    workspaceRoot: string,
  ): string | null {
    const profile = this.securityProfile;
    if (profile === "power") return null;

    if (profile === "readonly") {
      if (
        name === "read_file"
        || name === "explore_workspace"
        || name === "batch_search"
        || name === "quick_outline"
        || name === "read_slices"
        || name === "manage_plan"
        || name === "ask_user_choice"
      ) {
        return null;
      }
      if (name === "local_memory") {
        const action = typeof args.Action === "string" && args.Action.trim() ? args.Action.trim().toLowerCase() : "read";
        if (action === "read" || action === "list") {
          return null;
        }
        return `[PROFILE_FORBIDDEN] (profile=readonly) local_memory(${action}) is not allowed in readonly security profile.`;
      }
      if (name === "manage_task") {
        const action = typeof args.Action === "string" ? args.Action : "";
        if (action === "list" || action === "status") {
          return null;
        }
      }
      if (name === "preview_web") {
        const hasScreenshot = typeof args.ScreenshotPath === "string" && args.ScreenshotPath.trim().length > 0;
        if (!hasScreenshot) {
          return null;
        }
        return `[PROFILE_FORBIDDEN] (profile=readonly) preview_web with ScreenshotPath is not allowed in readonly security profile.`;
      }
      return `[PROFILE_FORBIDDEN] (profile=readonly) Tool "${name}" is not allowed in readonly security profile.`;
    }

    // profile === "standard"
    if (name === "run_command" || name === "run_checks") {
      return `[PROFILE_FORBIDDEN] (profile=standard) Free shell execution tool "${name}" is disabled in standard security profile. Use run_diagnostics or switch to power profile.`;
    }
    if (name === "manage_task") {
      const action = typeof args.Action === "string" ? args.Action : "";
      if (action === "send_input") {
        return `[PROFILE_FORBIDDEN] (profile=standard) manage_task(send_input) is disabled in standard security profile.`;
      }
    }
    if (name === "preview_web") {
      const screenshotPath = typeof args.ScreenshotPath === "string" ? args.ScreenshotPath.trim() : "";
      if (screenshotPath && this.isRootGovernanceFile(screenshotPath, workspaceRoot)) {
        return `[PROFILE_FORBIDDEN] (profile=standard) Modifying root governance file "${basename(screenshotPath)}" is blocked in standard security profile.`;
      }
    }
    if (name === "write_file" || name === "edit_file" || name === "multi_edit") {
      const targetPath = typeof args.Path === "string" ? args.Path : "";
      if (this.isRootGovernanceFile(targetPath, workspaceRoot)) {
        return `[PROFILE_FORBIDDEN] (profile=standard) Modifying root governance file "${basename(targetPath)}" is blocked in standard security profile.`;
      }
    }
    if (name === "apply_edits") {
      if (args.verify !== undefined && args.verify !== null && args.verify !== "") {
        return `[PROFILE_FORBIDDEN] (profile=standard) apply_edits.verify shell execution is disabled in standard security profile.`;
      }
      const baseCwd = typeof args.cwd === "string" && args.cwd.trim()
        ? resolve(workspaceRoot, args.cwd.trim())
        : workspaceRoot;
      const edits = Array.isArray(args.edits) ? args.edits : [];
      for (const e of edits) {
        if (e && typeof e === "object" && typeof (e as { path?: unknown }).path === "string") {
          const editPath = resolve(baseCwd, (e as { path: string }).path);
          if (this.isRootGovernanceFile(editPath, workspaceRoot)) {
            return `[PROFILE_FORBIDDEN] (profile=standard) Modifying root governance file "${basename(editPath)}" is blocked in standard security profile.`;
          }
        }
      }
    }
    return null;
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

    if (this.toolPolicies.get(name) === "deny") {
      return {
        content: [{ type: "text", text: `[TOOL_POLICY_DENIED] Tool "${name}" is denied by owner tool policy.` }],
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
    if (this.writesPaused && !this.isAllowedWhileWritesPaused(name, args)) {
      return {
        content: [
          {
            type: "text",
            text: `[WRITES_PAUSED] (423 Locked) Tool "${name}" is blocked because remote writes and command execution are currently paused by the owner. Read-only inspection and task termination remain available.`,
          },
        ],
        isError: true,
      };
    }
    const targetEntry = this.resolveTargetSession(mcpSessionId, name, args);
    targetEntry.lastUsedAt = Date.now();
    const callStart = Date.now();

    let resolvedWorkspace = targetEntry.workspace;
    try {
      resolvedWorkspace = this.resolveCallWorkspace(targetEntry, args.Workspace).workspace;
    } catch {
      resolvedWorkspace = targetEntry.workspace;
    }
    const profileRejection = this.checkSecurityProfile(name, args, resolvedWorkspace);
    if (profileRejection) {
      return {
        content: [{ type: "text", text: profileRejection }],
        isError: true,
      };
    }

    const execute = async (): Promise<BridgeToolCallResult> => {
      let outText = "";
      let isError = false;
      let images: InlineMediaItem[] = [];
      let suppressNoticeForTask: string | undefined;

      try {
        validateAgyToolArgs(name, args);

        const wsCtx = this.resolveCallWorkspace(targetEntry, args.Workspace);
        const callPolicy = wsCtx.policy;

        if (this.toolPolicies.get(name) === "ask") {
          if (!this.hitl) {
            throw new AgyToolExecutionError(
              `[TOOL_POLICY_ASK_UNAVAILABLE] Tool "${name}" requires approval (policy=ask), but HITL approval gate is not configured.`,
            );
          }
          const targetHint = typeof args.Path === "string"
            ? args.Path
            : typeof args.CommandLine === "string"
              ? args.CommandLine
              : typeof args.Url === "string"
                ? args.Url
                : name;
          await this.hitl.checkOrAwaitApproval({
            tool: name,
            targetOrCommand: targetHint,
            cwd: wsCtx.workspace,
            contentForFingerprint: JSON.stringify(args),
            summary: `tool_policy(ask) ${name}: ${targetHint.slice(0, 160)}`,
            holdMs: this.config.holdMs,
            forceApproval: true,
            forceReason: `tool policy "${name}" set to ask`,
          });
        }

        if (name === "read_file") {
          targetEntry.nextStepIndex();
          const res = await executeReadFile(args, {
            policy: callPolicy,
            multimodalMode: this.config.multimodalMode ?? "raw",
            multimodal: this.config.multimodal,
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
          const res = await executeWriteFile(args, {
            policy: callPolicy,
            onBeforeWrite: (committedPath) => {
              callOptions?.onBeforeWrite?.(committedPath);
              this.snapshotStore?.captureBeforeWrite({
                mcpSessionId: targetEntry.mcpSessionId,
                tool: "write_file",
                filePath: committedPath,
                checkpointId: callOptions?.checkpointId,
              });
            },
          });
          outText = res.text;
        } else if (name === "edit_file") {
          targetEntry.nextStepIndex();
          const safeTarget = callPolicy
            ? resolveSafePath(String(args.Path ?? ""), callPolicy)
            : String(args.Path ?? "");
          if (this.hitl) {
            const hasBatchEdits = Array.isArray(args.Edits) && args.Edits.length > 0;
            const fingerprintContent = hasBatchEdits
              ? JSON.stringify(args.Edits)
              : `${String(args.Target ?? "")}\0${String(args.Replacement ?? "")}`;
            const summary = hasBatchEdits
              ? `edit_file ${safeTarget} (${(args.Edits as unknown[]).length} edits)`
              : `edit_file ${safeTarget}: replace ${String(args.Target ?? "").slice(0, 120)} -> ${String(args.Replacement ?? "").slice(0, 120)}`;
            await this.hitl.checkOrAwaitApproval({
              tool: "edit_file",
              targetOrCommand: safeTarget,
              contentForFingerprint: fingerprintContent,
              summary,
              holdMs: this.config.holdMs,
            });
          }
          const res = await executeEditFile(args, {
            policy: callPolicy,
            onBeforeWrite: (committedPath) => {
              callOptions?.onBeforeWrite?.(committedPath);
              this.snapshotStore?.captureBeforeWrite({
                mcpSessionId: targetEntry.mcpSessionId,
                tool: "edit_file",
                filePath: committedPath,
                checkpointId: callOptions?.checkpointId,
              });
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
          const res = await executeMultiEditFile(args, {
            policy: callPolicy,
            onBeforeWrite: (committedPath) => {
              callOptions?.onBeforeWrite?.(committedPath);
              this.snapshotStore?.captureBeforeWrite({
                mcpSessionId: targetEntry.mcpSessionId,
                tool: "multi_edit",
                filePath: committedPath,
                checkpointId: callOptions?.checkpointId,
              });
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
            withFileWriteLock: (p, fn) => this.withFileWriteLock(p, fn, wsCtx.workspace),
          });
          outText = res.content.map((c) => (c.type === "text" ? c.text : "")).join("\n");
          isError = Boolean(res.isError);
        } else if (name === "manage_plan") {
          const action = String(args.Action ?? "");
          if (action === "set") {
            const rawSteps = Array.isArray(args.Steps)
              ? args.Steps.map((s) => {
                  const obj = s as Record<string, unknown>;
                  return {
                    title: String(obj.Title ?? ""),
                    status: String(obj.Status ?? ""),
                    ...(typeof obj.Note === "string" ? { note: obj.Note } : {}),
                  };
                })
              : undefined;
            const rawFindings = Array.isArray(args.Findings)
              ? args.Findings.map((f) => String(f ?? ""))
              : undefined;
            const plan = this.planStore.set(targetEntry.mcpSessionId, {
              ...(typeof args.Goal === "string" ? { goal: args.Goal } : {}),
              ...(rawSteps !== undefined ? { steps: rawSteps } : {}),
              ...(rawFindings !== undefined ? { findings: rawFindings } : {}),
            });
            outText = `Plan updated.\n\n${formatPlanText(plan)}`;
          } else if (action === "get") {
            const plan = this.planStore.get(targetEntry.mcpSessionId);
            outText = formatPlanText(plan);
          } else if (action === "clear") {
            const cleared = this.planStore.clear(targetEntry.mcpSessionId);
            outText = cleared ? "Execution plan cleared." : "No active execution plan to clear.";
          } else {
            throw new AgyToolExecutionError(`Unsupported manage_plan Action: "${action}"`);
          }
        } else if (name === "ask_user_choice") {
          const action = typeof args.Action === "string" && args.Action.trim()
            ? args.Action.trim().toLowerCase()
            : "ask";
          const waitSecRaw = typeof args.WaitSec === "number" && Number.isFinite(args.WaitSec)
            ? Math.floor(args.WaitSec)
            : Math.round(DEFAULT_CHOICE_WAIT_MS / 1000);
          const waitMs = Math.max(1_000, Math.min(55_000, waitSecRaw * 1000));
          if (action === "cancel") {
            const promptId = typeof args.PromptId === "string" ? args.PromptId.trim() : "";
            if (!promptId) throw new AgyToolExecutionError("ask_user_choice(cancel) requires PromptId.");
            const res = this.choiceStore.answerPrompt(promptId, {
              cancelled: true,
              note: "Cancelled by assistant",
            });
            outText = res.prompt ? formatChoicePromptText(res.prompt) : `Choice prompt not found: ${promptId}`;
          } else if (action === "wait") {
            const promptId = typeof args.PromptId === "string" ? args.PromptId.trim() : "";
            if (!promptId) throw new AgyToolExecutionError("ask_user_choice(wait) requires PromptId.");
            const prompt = await this.choiceStore.waitForPrompt(promptId, waitMs);
            outText = formatChoicePromptText(prompt);
          } else if (action === "ask") {
            const questions: Array<{ question: string; options: string[]; multiSelect?: boolean }> = [];
            if (Array.isArray(args.Questions) && args.Questions.length > 0) {
              for (const item of args.Questions) {
                if (!item || typeof item !== "object") continue;
                const rec = item as Record<string, unknown>;
                const q = typeof rec.Question === "string" ? rec.Question.trim() : "";
                const opts = Array.isArray(rec.Options)
                  ? rec.Options.map((o) => String(o ?? "").trim()).filter(Boolean)
                  : [];
                if (q && opts.length > 0) {
                  questions.push({
                    question: q,
                    options: opts,
                    multiSelect: Boolean(rec.MultiSelect),
                  });
                }
              }
            }
            if (questions.length === 0) {
              const q = typeof args.Question === "string" ? args.Question.trim() : "";
              const opts = Array.isArray(args.Options)
                ? args.Options.map((o) => String(o ?? "").trim()).filter(Boolean)
                : [];
              if (q && opts.length > 0) {
                questions.push({
                  question: q,
                  options: opts,
                  multiSelect: Boolean(args.MultiSelect),
                });
              }
            }
            if (questions.length === 0) {
              throw new AgyToolExecutionError("ask_user_choice requires Question+Options or non-empty Questions.");
            }
            const created: ChoicePrompt = this.choiceStore.createPrompt({
              sessionId: targetEntry.mcpSessionId,
              title: typeof args.Title === "string" ? args.Title : undefined,
              questions,
              allowCustom: typeof args.AllowCustom === "boolean" ? args.AllowCustom : true,
            });
            const resolvedPrompt = await this.choiceStore.waitForPrompt(created.id, waitMs);
            outText = formatChoicePromptText(resolvedPrompt);
          } else {
            throw new AgyToolExecutionError(`Unsupported ask_user_choice Action: "${action}"`);
          }
        } else if (name === "local_memory") {
          const action = typeof args.Action === "string" && args.Action.trim()
            ? args.Action.trim().toLowerCase()
            : "read";
          const topic = typeof args.Topic === "string" ? args.Topic : undefined;
          if (action === "list") {
            const topics = this.projectMemory.listTopics();
            const wsState = this.getWorkspaceState();
            outText = JSON.stringify({
              activeWorkspace: wsState.activeWorkspace,
              activePath: wsState.activePath,
              workspaceLocked: wsState.workspaceLocked,
              topics,
            }, null, 2);
          } else if (action === "read") {
            const mem = this.projectMemory.read(topic);
            const wsState = this.getWorkspaceState();
            outText = JSON.stringify({
              activeWorkspace: wsState.activeWorkspace,
              activePath: wsState.activePath,
              workspaceLocked: wsState.workspaceLocked,
              ...mem,
            }, null, 2);
          } else if (action === "append") {
            const content = typeof args.Content === "string" ? args.Content : "";
            const res = this.projectMemory.append(topic, content);
            outText = JSON.stringify({ ok: true, action: "append", topic: res.topic, bytes: res.bytes }, null, 2);
          } else if (action === "replace") {
            const content = typeof args.Content === "string" ? args.Content : "";
            const res = this.projectMemory.replace(topic, content);
            outText = JSON.stringify({ ok: true, action: "replace", topic: res.topic, bytes: res.bytes }, null, 2);
          } else if (action === "delete") {
            const res = this.projectMemory.remove(topic ?? "global");
            outText = JSON.stringify({ ok: true, action: "delete", ...res }, null, 2);
          } else {
            throw new AgyToolExecutionError(`Unsupported local_memory Action: "${action}"`);
          }
        } else if (name === "preview_web") {
          targetEntry.nextStepIndex();
          const screenshotPath = typeof args.ScreenshotPath === "string" && args.ScreenshotPath.trim().length > 0
            ? args.ScreenshotPath.trim()
            : undefined;
          if (screenshotPath && this.hitl) {
            const safeTarget = callPolicy
              ? resolveSafePath(screenshotPath, callPolicy)
              : screenshotPath;
            await this.hitl.checkOrAwaitApproval({
              tool: "write_file",
              targetOrCommand: safeTarget,
              contentForFingerprint: `preview_web:screenshot:${String(args.Url ?? "")}:${safeTarget}`,
              summary: `preview_web screenshot -> ${safeTarget}`,
              holdMs: this.config.holdMs,
            });
          }
          outText = await this.browserPreview.execute(args as PreviewWebArgs, {
            policy: callPolicy,
            previewMediaStore: this.previewMediaStore,
            publicBaseUrl: this.publicBaseUrl,
            withFileWriteLock: (p, fn) => this.withFileWriteLock(p, fn, wsCtx.workspace),
            onBeforeWrite: (committedPath) => {
              callOptions?.onBeforeWrite?.(committedPath);
              this.snapshotStore?.captureBeforeWrite({
                mcpSessionId: targetEntry.mcpSessionId,
                tool: "preview_web",
                filePath: committedPath,
                checkpointId: callOptions?.checkpointId,
              });
            },
          });
        } else {
          throw new AgyToolExecutionError(`unsupported tool: ${name}`);
        }
      } catch (err) {
        isError = true;
        if (err instanceof AgyToolValidationError || err instanceof AgyToolExecutionError) {
          outText = redactSecrets(err.message);
        } else {
          outText = redactSecrets(
            `Encountered error in tool execution: ${err instanceof Error ? err.message : String(err)}`,
          );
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
      return this.withFileWriteLock(args.Path, execute, resolvedWorkspace);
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

  withPathWriteLock<T>(
    rawPath: string,
    fn: () => Promise<T>,
    workspaceRoot?: string,
  ): Promise<T> {
    return this.withFileWriteLock(rawPath, fn, workspaceRoot ?? this.config.workspace);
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
          toolSummary: record.toolSummary ? redactSecrets(record.toolSummary) : "",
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

  private async withFileWriteLock<T>(
    rawPath: string,
    fn: () => Promise<T>,
    workspaceRoot: string = this.config.workspace,
  ): Promise<T> {
    let lockPath = rawPath;
    if (lockPath.startsWith("file://")) {
      try {
        lockPath = fileURLToPath(lockPath);
      } catch {
        // fall through to normalizeLockKey
      }
    }
    const normalized = normalizeLockKey(lockPath, workspaceRoot);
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
        this.planStore.clear(key);
      }
    }
  }
}
