import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { readFileSync } from "node:fs";
import express, { type NextFunction, type Request, type Response, type Router } from "express";
import type { ActivityStore } from "./activity-store.js";
import { renderDashboardHtml, renderLoginHtml, renderPreviewViewerHtml } from "./activity-web-ui.js";
import type { ActiveWorkspaceState, RunningTaskSnapshot } from "./agy-bridge.js";
import type { CfTunnelStatus } from "./cf-tunnel.js";
import type { ChoiceStore } from "./choice-store.js";
import { SECURITY_PROFILES, TOOL_POLICIES, type SecurityProfile, type ToolPolicy } from "./config-schema.js";
import type { HitlGate } from "./hitl-gate.js";
import type { McpHubStatusSnapshot } from "./mcp-hub.js";
import { redactSecrets, resolveSafePath, type PathGuardPolicy } from "./security.js";
import { requestIp, type TrustProxyMode } from "./logger.js";
import type { CheckpointStore } from "./checkpoint-store.js";
import type { PlanStore } from "./plan-store.js";
import type { PreviewMediaStore } from "./preview-media-store.js";
import type { SnapshotStore } from "./snapshot-store.js";
import type { SqliteDatabase } from "./db/sqlite.js";

export const WORKSPACE_WEB_PATH = "/web";
export const DEFAULT_MAX_WEB_SESSIONS = 256;
const MAX_EXTENSION_TOKENS = 8;
const EXTENSION_TOKEN_TTL_MS = 30 * 24 * 60 * 60 * 1_000;
const SESSION_COOKIE = "devspace_web_session";
const SESSION_TTL_MS = 12 * 60 * 60 * 1_000;
const LOGIN_WINDOW_MS = 15 * 60 * 1_000;
const MAX_FAILED_LOGINS = 10;
const MAX_FAILED_LOGIN_IPS = 1024;
const MAX_SSE_CLIENTS = 10;
const SSE_PUSH_MS = 1_000;
const SSE_KEEPALIVE_MS = 15_000;

export interface ActivityWebOptions {
  ownerToken: string;
  activity: ActivityStore;
  hitl?: HitlGate;
  snapshotStore?: SnapshotStore;
  checkpointStore?: CheckpointStore;
  planStore?: PlanStore;
  choiceStore?: ChoiceStore;
  previewMediaStore?: PreviewMediaStore;
  workspace?: string;
  getWorkspaceState?: () => ActiveWorkspaceState;
  setWorkspaceLock?: (workspace: string | null | undefined, locked: boolean) => ActiveWorkspaceState;
  getCfTunnelStatus?: () => CfTunnelStatus;
  pathGuardPolicy?: PathGuardPolicy;
  withPathWriteLock?: <T>(filePath: string, fn: () => Promise<T>) => Promise<T>;
  listRunningTasks?: () => RunningTaskSnapshot[];
  killRunningTask?: (sessionId: string, taskId: string) => boolean;
  holdMs?: number;
  publicBaseUrl?: string;
  activeMcpSessions: () => number;
  createPairingCode?: (ttlSec?: number) => { code: string; expiresAt: number; ttlSec: number };
  isWritesPaused?: () => boolean;
  setWritesPaused?: (paused: boolean) => void;
  getSecurityProfile?: () => SecurityProfile;
  setSecurityProfile?: (profile: SecurityProfile) => void;
  revokeAllSessions?: () => number;
  getMcpHubStatus?: () => McpHubStatusSnapshot;
  toggleMcpHubServer?: (id: string, enabled: boolean) => Promise<boolean> | boolean;
  getToolPolicies?: () => Record<string, ToolPolicy>;
  setToolPolicy?: (tool: string, policy: ToolPolicy | "default" | null) => void;
  listKnownTools?: () => string[];
  trustProxy?: TrustProxyMode;
  maxWebSessions?: number;
  sessionTtlMs?: number;
  sqlite?: SqliteDatabase;
  extraAllowedHosts?: readonly string[];
}

export type ActivityWebRouter = Router & { close: () => void };

export function createActivityWebRouter(options: ActivityWebOptions): ActivityWebRouter {
  const {
    ownerToken,
    activity,
    hitl,
    snapshotStore,
    checkpointStore,
    planStore,
    choiceStore,
    previewMediaStore,
    workspace,
    getWorkspaceState,
    setWorkspaceLock,
    getCfTunnelStatus,
    pathGuardPolicy,
    withPathWriteLock,
    listRunningTasks,
    killRunningTask,
    holdMs = 45_000,
    publicBaseUrl,
    activeMcpSessions,
    createPairingCode,
    isWritesPaused,
    setWritesPaused,
    getSecurityProfile,
    setSecurityProfile,
    revokeAllSessions,
    getMcpHubStatus,
    toggleMcpHubServer,
    getToolPolicies,
    setToolPolicy,
    listKnownTools,
    trustProxy,
    maxWebSessions,
    sessionTtlMs,
    sqlite,
    extraAllowedHosts,
  } = options;
  const effectiveMaxWebSessions = Math.max(1, Math.floor(maxWebSessions ?? DEFAULT_MAX_WEB_SESSIONS));
  const effectiveSessionTtlMs = Math.max(1, Math.floor(sessionTtlMs ?? SESSION_TTL_MS));
  const allowedOriginHosts = new Set<string>();
  if (publicBaseUrl) {
    try {
      allowedOriginHosts.add(new URL(publicBaseUrl).host.toLowerCase());
    } catch {
      // Ignore invalid publicBaseUrl.
    }
  }
  if (extraAllowedHosts) {
    for (const raw of extraAllowedHosts) {
      const trimmed = raw.trim();
      if (!trimmed) continue;
      if (trimmed.includes("://")) {
        try {
          allowedOriginHosts.add(new URL(trimmed).host.toLowerCase());
        } catch {
          allowedOriginHosts.add(trimmed.toLowerCase());
        }
      } else {
        allowedOriginHosts.add(trimmed.toLowerCase());
      }
    }
  }

  const router = express.Router() as ActivityWebRouter;
  const webSessions = new Map<string, number>();
  const extensionTokens = new Map<string, { createdAt: string; expiresAt: number }>();
  const failedLoginsByIp = new Map<string, number[]>();
  const sseClients = new Set<Response>();
  let ssePushTimer: NodeJS.Timeout | undefined;
  let sseKeepaliveTimer: NodeJS.Timeout | undefined;
  let closed = false;

  const stopSseTimersIfEmpty = () => {
    if (sseClients.size > 0) return;
    if (ssePushTimer) {
      clearInterval(ssePushTimer);
      ssePushTimer = undefined;
    }
    if (sseKeepaliveTimer) {
      clearInterval(sseKeepaliveTimer);
      sseKeepaliveTimer = undefined;
    }
  };

  const writeSseToClient = (client: Response, chunk: string): boolean => {
    try {
      if (client.writableEnded || client.destroyed) {
        sseClients.delete(client);
        return false;
      }
      client.write(chunk);
      return true;
    } catch {
      sseClients.delete(client);
      return false;
    }
  };

  const buildPreviewList = () => {
    if (!previewMediaStore) return [];
    const base = (publicBaseUrl ?? "").replace(/\/+$/, "");
    return previewMediaStore.listActive(20).map((item) => ({
      id: item.id,
      title: item.title,
      fileName: item.fileName,
      width: item.width,
      height: item.height,
      bytes: item.bytes,
      createdAt: item.createdAt,
      expiresAt: item.expiresAt,
      previewUrl: base
        ? `${base}${WORKSPACE_WEB_PATH}/preview/${item.signedToken}`
        : `${WORKSPACE_WEB_PATH}/preview/${item.signedToken}`,
      imageUrl: base
        ? `${base}${WORKSPACE_WEB_PATH}/preview/${item.signedToken}/raw`
        : `${WORKSPACE_WEB_PATH}/preview/${item.signedToken}/raw`,
      visualAudit: item.visualAudit,
      domAudit: item.domAudit,
    }));
  };

  const TOOL_LABELS: Record<string, string> = {
    read_file: "讀取檔案",
    edit_file: "修改檔案",
    multi_edit: "批次修改檔案",
    apply_edits: "多檔原子修改",
    write_file: "寫入檔案",
    batch_search: "搜尋程式碼",
    run_command: "執行指令",
    run_checks: "並行檢查",
    run_diagnostics: "執行診斷",
    manage_task: "管理背景任務",
    manage_plan: "更新計畫",
    preview_web: "預覽網頁",
    execute: "批次腳本",
    poll_execution: "查詢批次腳本",
    cancel_execution: "取消批次腳本",
    explore_workspace: "探索工作區",
    read_slices: "讀取符號片段",
    quick_outline: "檢視大綱",
    local_memory: "專案記憶",
    ask_user_choice: "互動選擇卡",
    hub_search: "搜尋外部工具",
    hub_call: "呼叫外部工具",
    pause_writes: "寫入開關",
    security_profile: "權限檔位",
    workspace_lock: "工作區鎖定",
    ask_user_choice_answer: "回覆選擇卡",
    mcp_hub_toggle: "MCP Hub 開關",
    tool_policy: "工具策略",
    oauth_family_revoked: "憑證異常吊銷",
    oauth_revoke_all: "全部工作階段吊銷",
  };

  const compactPathTail = (raw: string): string => {
    const normalized = raw.replace(/\\/g, "/").replace(/\/+$/, "");
    const parts = normalized.split("/").filter(Boolean);
    if (parts.length <= 2) return normalized;
    return parts.slice(-2).join("/");
  };

  const TRUNCATED_SUMMARY_KEYS = [
    "toolSummary",
    "Path",
    "CommandLine",
    "Goal",
    "Url",
    "Title",
    "Topic",
    "path",
  ] as const;

  const EXECUTE_EXTRA_LABELS: Record<string, string> = {
    glob: "搜尋檔名",
    grep: "搜尋內容",
    tree: "檢視目錄",
  };

  const summarizeExecuteCode = (code: string): string => {
    const matches = [...code.matchAll(/\btools\.([a-zA-Z0-9_]+)\b/g)];
    if (matches.length > 0) {
      const seen = new Set<string>();
      const labels: string[] = [];
      for (const m of matches) {
        const name = m[1] ?? "";
        if (!name) continue;
        const mapped = TOOL_LABELS[name] ?? EXECUTE_EXTRA_LABELS[name] ?? name;
        if (!seen.has(mapped)) {
          seen.add(mapped);
          labels.push(mapped);
        }
      }
      if (labels.length > 0) {
        const top = labels.slice(0, 3).join("、");
        return matches.length > 1 ? `批次：${top}（共 ${matches.length} 步）` : `批次：${top}`;
      }
    }
    for (const line of code.split(/\r?\n/)) {
      const cm = /^\s*\/\/\s*(.+)$/.exec(line);
      if (cm && cm[1]) {
        const text = cm[1].trim();
        if (text && !/^[-=*#_~]+$/.test(text)) {
          return text;
        }
      }
    }
    return "執行自訂批次腳本";
  };

  const unescapeJsonString = (raw: string, multiline: boolean): string =>
    raw.replace(/\\(["\\/bfnrt])/g, (_m, ch: string) => {
      switch (ch) {
        case '"': return '"';
        case "\\": return "\\";
        case "/": return "/";
        case "b": return "\b";
        case "f": return "\f";
        case "n": return multiline ? "\n" : " ";
        case "r": return "";
        case "t": return multiline ? "\t" : " ";
        default: return ch;
      }
    });

  const extractTruncatedKey = (rawJson: string, key: string, multiline: boolean): string => {
    const m = new RegExp(`"${key}"\\s*:\\s*"((?:\\\\.|[^"\\\\])*)"?`).exec(rawJson);
    if (!m || !m[1]) return "";
    return unescapeJsonString(m[1], multiline).trim();
  };

  const extractTruncatedField = (rawJson: string, tool?: string): string => {
    for (const key of TRUNCATED_SUMMARY_KEYS) {
      const unescaped = extractTruncatedKey(rawJson, key, false);
      if (unescaped) {
        return key === "Path" || key === "path" ? compactPathTail(unescaped) : unescaped;
      }
    }
    if (tool === "execute") {
      const code = extractTruncatedKey(rawJson, "code", true);
      return code ? summarizeExecuteCode(code) : "執行自訂批次腳本";
    }
    return "";
  };

  const firstString = (...values: unknown[]): string => {
    for (const v of values) {
      if (typeof v === "string" && v.trim()) return v.trim();
    }
    return "";
  };

  const summarizeRecentCall = (
    call: Omit<ReturnType<ActivityStore["listCalls"]>[number], "outputPreview"> & {
      outputSnippet?: string;
      outputPreview?: string;
    },
  ) => {
    const label = TOOL_LABELS[call.tool] ?? call.tool;
    let summary = "";
    let detail = "";
    try {
      const args = JSON.parse(call.argsJson) as Record<string, unknown>;
      const toolSummary = firstString(args.toolSummary);
      const pathVal = firstString(args.Path);
      const cmdVal = firstString(args.CommandLine);
      const goalVal = firstString(args.Goal, args.goal);
      const urlVal = firstString(args.Url, args.url);
      const titleVal = firstString(args.Title);
      const topicVal = firstString(args.Topic, args.topic);
      const codeVal = firstString(args.code);

      if (toolSummary) {
        summary = toolSummary;
      } else if (call.tool === "execute") {
        summary = codeVal ? summarizeExecuteCode(codeVal) : "執行自訂批次腳本";
      } else if (pathVal) {
        summary = compactPathTail(pathVal);
      } else if (cmdVal) {
        summary = cmdVal.split(/\r?\n/)[0] ?? "";
      } else if (goalVal) {
        summary = goalVal;
      } else if (urlVal) {
        summary = urlVal;
      } else if (titleVal) {
        summary = titleVal;
      } else if (topicVal) {
        summary = topicVal;
      } else if (Array.isArray(args.queries) && args.queries.length > 0) {
        const first = args.queries[0] as { pattern?: unknown } | undefined;
        const pat = firstString(first?.pattern);
        summary = args.queries.length > 1
          ? `${pat || "查詢"} 等 ${args.queries.length} 項`
          : pat;
      } else if (Array.isArray(args.edits) && args.edits.length > 0) {
        const first = args.edits[0] as { path?: unknown } | undefined;
        const firstPath = firstString(first?.path) ? compactPathTail(firstString(first?.path)) : "";
        summary = args.edits.length > 1
          ? `${firstPath || "檔案"} 等 ${args.edits.length} 檔`
          : firstPath || `${args.edits.length} 筆修改`;
      } else if (Array.isArray(args.Edits) && args.Edits.length > 0) {
        summary = `${args.Edits.length} 筆修改`;
      } else if (
        (Array.isArray(args.paths) && args.paths.length > 0) ||
        (Array.isArray(args.Paths) && args.Paths.length > 0)
      ) {
        const list = (Array.isArray(args.paths) ? args.paths : args.Paths) as unknown[];
        const firstPath = firstString(list[0]) ? compactPathTail(firstString(list[0])) : "";
        summary = list.length > 1
          ? `${firstPath || "檔案"} 等 ${list.length} 檔`
          : firstPath || `${list.length} 個路徑`;
      } else if (Array.isArray(args.commands) && args.commands.length > 0) {
        const first = args.commands[0] as string | { name?: unknown; command?: unknown } | undefined;
        const firstCmd = typeof first === "string"
          ? first.trim()
          : firstString(first?.name, first?.command);
        summary = args.commands.length > 1
          ? `${firstCmd || "檢查"} 等 ${args.commands.length} 項`
          : firstCmd;
      } else if (Array.isArray(args.symbols) && args.symbols.length > 0) {
        const firstSym = firstString(args.symbols[0]);
        summary = args.symbols.length > 1 ? `${firstSym || "符號"} 等 ${args.symbols.length} 項` : firstSym;
      } else if (Array.isArray(args.lineRanges) && args.lineRanges.length > 0) {
        const firstRange = firstString(args.lineRanges[0]);
        summary = args.lineRanges.length > 1 ? `${firstRange || "區段"} 等 ${args.lineRanges.length} 項` : firstRange;
      } else if (Array.isArray(args.slices) && args.slices.length > 0) {
        const first = args.slices[0] as { path?: unknown } | undefined;
        const firstPath = firstString(first?.path) ? compactPathTail(firstString(first?.path)) : "";
        summary = args.slices.length > 1 ? `${firstPath || "檔案"} 等 ${args.slices.length} 檔` : firstPath;
      } else if (Array.isArray(args.outlines) && args.outlines.length > 0) {
        const firstPath = firstString(args.outlines[0]) ? compactPathTail(firstString(args.outlines[0])) : "";
        summary = args.outlines.length > 1 ? `${firstPath || "檔案"} 等 ${args.outlines.length} 檔` : firstPath;
      } else if (firstString(args.Pattern)) {
        const mode = firstString(args.Mode);
        const pat = firstString(args.Pattern);
        summary = mode ? `${mode}: ${pat}` : pat;
      } else if (firstString(args.Mode)) {
        summary = firstString(args.Mode);
      } else if (firstString(args.profile)) {
        summary = firstString(args.profile);
      } else if (firstString(args.workspace)) {
        const ws = firstString(args.workspace);
        summary = args.locked === true ? `${ws}（已鎖定）` : ws;
      } else if (typeof args.paused === "boolean") {
        summary = args.paused ? "已暫停寫入" : "已恢復寫入";
      } else if (firstString(args.tool) && firstString(args.policy)) {
        summary = `${firstString(args.tool)} -> ${firstString(args.policy)}`;
      } else if (firstString(args.id) && typeof args.enabled === "boolean") {
        summary = `${firstString(args.id)}（${args.enabled ? "啟用" : "停用"}）`;
      } else if (firstString(args.execution_id)) {
        summary = firstString(args.execution_id).slice(0, 12);
      } else if (firstString(args.server) && firstString(args.tool)) {
        summary = `${firstString(args.server)} / ${firstString(args.tool)}`;
      } else if (firstString(args.query)) {
        summary = firstString(args.query);
      } else if (firstString(args.server)) {
        summary = firstString(args.server);
      } else if (firstString(args.Action)) {
        summary = firstString(args.Action);
      }

      if (call.tool === "run_command" && cmdVal) {
        detail = cmdVal;
      } else if (
        call.tool === "read_file" ||
        call.tool === "write_file" ||
        call.tool === "edit_file" ||
        call.tool === "multi_edit"
      ) {
        if (Array.isArray(args.Edits) && args.Edits.length > 0) {
          detail = pathVal ? `${pathVal}（共 ${args.Edits.length} 筆修改）` : `共 ${args.Edits.length} 筆修改`;
        } else if (pathVal) {
          detail = pathVal;
        }
      } else if (call.tool === "apply_edits" && Array.isArray(args.edits) && args.edits.length > 0) {
        const editPaths = args.edits
          .map((e) => firstString((e as { path?: unknown } | undefined)?.path))
          .filter(Boolean);
        if (editPaths.length > 0) {
          const shown = editPaths.slice(0, 6);
          detail = editPaths.length > 6
            ? `${shown.join("\n")}\n...等 ${editPaths.length} 檔`
            : shown.join("\n");
        }
      } else if (call.tool === "batch_search" && Array.isArray(args.queries) && args.queries.length > 0) {
        const queryLines = args.queries
          .map((q) => {
            const qObj = q as { type?: unknown; pattern?: unknown } | undefined;
            const qType = firstString(qObj?.type) || "text";
            const qPat = firstString(qObj?.pattern);
            return qPat ? `${qType}: ${qPat}` : qType;
          })
          .filter(Boolean);
        if (queryLines.length > 0) {
          const shown = queryLines.slice(0, 6);
          detail = queryLines.length > 6
            ? `${shown.join("\n")}\n...等 ${queryLines.length} 項`
            : shown.join("\n");
        }
      } else if (call.tool === "run_checks" && Array.isArray(args.commands) && args.commands.length > 0) {
        const cmdLines = args.commands
          .map((c) => {
            if (typeof c === "string") return c.trim();
            const cObj = c as { name?: unknown; command?: unknown } | undefined;
            const cName = firstString(cObj?.name);
            const cCmd = firstString(cObj?.command);
            if (cName && cCmd && cName !== cCmd) return `${cName}: ${cCmd}`;
            return cCmd || cName;
          })
          .filter(Boolean);
        if (cmdLines.length > 0) {
          const shown = cmdLines.slice(0, 6);
          detail = cmdLines.length > 6
            ? `${shown.join("\n")}\n...等 ${cmdLines.length} 項`
            : shown.join("\n");
        }
      } else if (call.tool === "execute" && codeVal) {
        detail = codeVal;
      } else if (call.tool === "manage_plan") {
        const rawSteps = Array.isArray(args.Steps) ? args.Steps : Array.isArray(args.steps) ? args.steps : [];
        if (rawSteps.length > 0) {
          const stepLines = rawSteps
            .map((s) => {
              if (typeof s === "string") return `- ${s.trim()}`;
              const sObj = s as { title?: unknown; Title?: unknown; status?: unknown; Status?: unknown } | undefined;
              const st = firstString(sObj?.status, sObj?.Status);
              const ti = firstString(sObj?.title, sObj?.Title);
              return st && ti ? `- [${st}] ${ti}` : ti ? `- ${ti}` : "";
            })
            .filter(Boolean);
          if (stepLines.length > 0) {
            detail = goalVal ? `${goalVal}\n${stepLines.join("\n")}` : stepLines.join("\n");
          }
        }
      }
    } catch {
      summary = extractTruncatedField(call.argsJson, call.tool);
      if (call.tool === "execute") {
        detail = extractTruncatedKey(call.argsJson, "code", true);
      } else if (call.tool === "run_command") {
        detail = extractTruncatedKey(call.argsJson, "CommandLine", true);
      } else if (
        call.tool === "read_file" ||
        call.tool === "write_file" ||
        call.tool === "edit_file" ||
        call.tool === "multi_edit"
      ) {
        detail = extractTruncatedKey(call.argsJson, "Path", false);
      }
    }
    const fallbackSummary = call.tool === "execute" ? "執行自訂批次腳本" : "";
    const cleanSummary = redactSecrets(summary).replace(/\s+/g, " ").trim().slice(0, 160) || fallbackSummary;
    const cleanDetail = detail ? redactSecrets(detail).trim().slice(0, 600).trim() : "";
    const rawOutput = firstString(call.outputSnippet, call.outputPreview);
    const cleanOutput = rawOutput
      ? redactSecrets(rawOutput).replace(/\r\n/g, "\n").replace(/\n{3,}/g, "\n\n").trim().slice(0, 320).trim()
      : "";
    const item: {
      id: number;
      createdAt: string;
      tool: string;
      label: string;
      summary: string;
      detail?: string;
      outputSnippet?: string;
      durationMs: number;
      isError: boolean;
    } = {
      id: call.id,
      createdAt: call.createdAt,
      tool: call.tool,
      label,
      summary: cleanSummary,
      durationMs: call.durationMs,
      isError: call.isError,
    };
    if (cleanDetail && cleanDetail !== cleanSummary) {
      item.detail = cleanDetail;
    }
    if (cleanOutput && cleanOutput !== cleanSummary) {
      item.outputSnippet = cleanOutput;
    }
    return item;
  };

  let cachedRecentKey = "";
  let cachedRecentCalls: Array<ReturnType<typeof summarizeRecentCall>> = [];

  const getCachedRecentCalls = () => {
    const rows = typeof activity.listRecentCallMeta === "function"
      ? activity.listRecentCallMeta(8)
      : activity.listCalls({ limit: 8 });
    const key = rows.map((r) => `${r.id}:${r.createdAt}`).join("|");
    if (key !== cachedRecentKey) {
      cachedRecentKey = key;
      cachedRecentCalls = rows.map(summarizeRecentCall);
    }
    return cachedRecentCalls;
  };

  const buildUnifiedStateObject = () => {
    const running = (listRunningTasks ? listRunningTasks() : []).map((t) => ({
      sessionId: t.sessionId,
      taskId: t.taskId,
      toolSummary: redactSecrets(t.toolSummary ?? ""),
      commandLine: redactSecrets(t.commandLine),
      elapsedMs: t.elapsedMs,
      backgrounded: t.backgrounded,
      last20Lines: redactSecrets(t.last20Lines),
    }));
    const pendingApprovals = (hitl ? hitl.listApprovals(30) : [])
      .filter((a) => a.status === "pending")
      .map((a) => ({
        id: a.id,
        tool: a.tool,
        summary: redactSecrets(a.summary),
        expiresAt: a.expiresAt,
      }));
    const recentCalls = getCachedRecentCalls();
    return {
      ok: true,
      activeSessions: activeMcpSessions(),
      writesPaused: Boolean(isWritesPaused?.()),
      securityProfile: getSecurityProfile ? getSecurityProfile() : "power",
      ...(getMcpHubStatus ? { mcpHub: getMcpHubStatus() } : {}),
      ...(getWorkspaceState ? { workspaceState: getWorkspaceState() } : {}),
      ...(getCfTunnelStatus ? { cfTunnel: getCfTunnelStatus() } : {}),
      runningTasks: running,
      pendingApprovals,
      pendingChoices: choiceStore ? choiceStore.listPending() : [],
      plans: planStore ? planStore.listActive() : [],
      previews: buildPreviewList(),
      recentCalls,
    };
  };

  const buildSseStatePayload = () => JSON.stringify(buildUnifiedStateObject());

  const unsubscribePlanUpdates = planStore
    ? planStore.subscribe((ev) => {
        if (closed || sseClients.size === 0) return;
        const msg = `event: plan_updated\ndata: ${JSON.stringify(ev)}\n\n`;
        for (const client of [...sseClients]) {
          writeSseToClient(client, msg);
        }
        stopSseTimersIfEmpty();
      })
    : undefined;

  const unsubscribeChoiceUpdates = choiceStore
    ? choiceStore.subscribe((ev) => {
        if (closed || sseClients.size === 0) return;
        const msg = `event: choice_updated\ndata: ${JSON.stringify(ev)}\n\n`;
        for (const client of [...sseClients]) {
          writeSseToClient(client, msg);
        }
        stopSseTimersIfEmpty();
      })
    : undefined;

  const ensureSseTimers = () => {
    if (closed || sseClients.size === 0) return;
    if (!ssePushTimer) {
      ssePushTimer = setInterval(() => {
        if (closed || sseClients.size === 0) {
          stopSseTimersIfEmpty();
          return;
        }
        const msg = `event: state\ndata: ${buildSseStatePayload()}\n\n`;
        for (const client of [...sseClients]) {
          writeSseToClient(client, msg);
        }
        stopSseTimersIfEmpty();
      }, SSE_PUSH_MS);
    }
    if (!sseKeepaliveTimer) {
      sseKeepaliveTimer = setInterval(() => {
        if (closed || sseClients.size === 0) {
          stopSseTimersIfEmpty();
          return;
        }
        for (const client of [...sseClients]) {
          writeSseToClient(client, ": keepalive\n\n");
        }
        stopSseTimersIfEmpty();
      }, SSE_KEEPALIVE_MS);
    }
  };

  router.close = () => {
    closed = true;
    unsubscribePlanUpdates?.();
    unsubscribeChoiceUpdates?.();
    if (ssePushTimer) {
      clearInterval(ssePushTimer);
      ssePushTimer = undefined;
    }
    if (sseKeepaliveTimer) {
      clearInterval(sseKeepaliveTimer);
      sseKeepaliveTimer = undefined;
    }
    for (const client of [...sseClients]) {
      try {
        if (!client.writableEnded && !client.destroyed) {
          client.end();
        }
      } catch {
        // ignore
      }
    }
    sseClients.clear();
  };

  router.use(express.urlencoded({ extended: false, limit: "32kb" }));
  router.use(express.json({ limit: "32kb" }));

  router.use((_req, res, next) => {
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader("Cache-Control", "no-store");
    next();
  });

  const pruneWebSessions = (now: number): void => {
    for (const [token, expiresAt] of webSessions) {
      if (expiresAt <= now) {
        webSessions.delete(token);
      }
    }
  };

  const pruneExtensionTokens = (now: number): void => {
    if (sqlite) {
      sqlite.prepare("delete from web_extension_tokens where expires_at <= ?").run(now);
      return;
    }
    for (const [hash, meta] of extensionTokens) {
      if (meta.expiresAt <= now) {
        extensionTokens.delete(hash);
      }
    }
  };

  const hashExtensionToken = (raw: string): string =>
    createHash("sha256").update(raw).digest("hex");

  const hasValidSessionCookie = (req: Request): boolean => {
    const now = Date.now();
    pruneWebSessions(now);
    const token = parseCookie(req.header("cookie"), SESSION_COOKIE);
    if (!token) return false;
    const expiresAt = webSessions.get(token);
    if (!expiresAt || expiresAt <= now) {
      webSessions.delete(token);
      return false;
    }
    return true;
  };

  const hasValidExtensionBearer = (req: Request): boolean => {
    const authHeader = req.header("authorization") ?? "";
    if (!authHeader.startsWith("Bearer ")) return false;
    const rawToken = authHeader.slice(7).trim();
    if (!rawToken || rawToken.length < 24) return false;
    const now = Date.now();
    pruneExtensionTokens(now);
    const digest = hashExtensionToken(rawToken);
    if (sqlite) {
      const row = sqlite
        .prepare("select expires_at from web_extension_tokens where token_hash = ?")
        .get(digest) as { expires_at: number } | undefined;
      if (!row || Number(row.expires_at) <= now) {
        sqlite.prepare("delete from web_extension_tokens where token_hash = ?").run(digest);
        return false;
      }
      return true;
    }
    const entry = extensionTokens.get(digest);
    if (!entry || entry.expiresAt <= now) {
      extensionTokens.delete(digest);
      return false;
    }
    return true;
  };

  const isAuthenticated = (req: Request): boolean =>
    hasValidSessionCookie(req) || hasValidExtensionBearer(req);

  const requireAuth = (req: Request, res: Response, next: NextFunction): void => {
    if (!isAuthenticated(req)) {
      res.status(401).json({ error: "Unauthorized" });
      return;
    }
    next();
  };

  const requireSessionOnly = (req: Request, res: Response, next: NextFunction): void => {
    if (!hasValidSessionCookie(req)) {
      res.status(401).json({ error: "Dashboard session required" });
      return;
    }
    next();
  };

  const requireSameOrigin = (req: Request, res: Response, next: NextFunction): void => {
    if (hasValidExtensionBearer(req)) {
      next();
      return;
    }
    if (!isSameOriginRequest(req, allowedOriginHosts)) {
      res.status(403).json({ error: "Cross-origin request rejected" });
      return;
    }
    next();
  };

  router.post("/login", (req, res) => {
    const now = Date.now();
    const appTrustProxy = req.app.get("trust proxy");
    const effectiveTrustProxy: TrustProxyMode =
      trustProxy !== undefined
        ? trustProxy
        : appTrustProxy === true
          ? true
          : appTrustProxy === "loopback"
            ? "loopback"
            : false;
    const clientIp = requestIp(req, effectiveTrustProxy) ?? "unknown";

    let timestamps = failedLoginsByIp.get(clientIp);
    if (timestamps) {
      while (timestamps.length > 0 && now - timestamps[0]! > LOGIN_WINDOW_MS) {
        timestamps.shift();
      }
      if (timestamps.length === 0) {
        failedLoginsByIp.delete(clientIp);
        timestamps = undefined;
      }
    }
    if (timestamps && timestamps.length >= MAX_FAILED_LOGINS) {
      res.status(429).type("html").send(renderLoginHtml(WORKSPACE_WEB_PATH, "登入嘗試次數過多，請稍後再試。"));
      return;
    }

    const candidate = String((req.body as { owner_token?: unknown } | undefined)?.owner_token ?? "");
    if (!safeEquals(candidate, ownerToken)) {
      const updated = timestamps ? [...timestamps, now] : [now];
      failedLoginsByIp.delete(clientIp);
      if (failedLoginsByIp.size >= MAX_FAILED_LOGIN_IPS) {
        for (const [ip, list] of failedLoginsByIp) {
          while (list.length > 0 && now - list[0]! > LOGIN_WINDOW_MS) {
            list.shift();
          }
          if (list.length === 0) {
            failedLoginsByIp.delete(ip);
          }
        }
        while (failedLoginsByIp.size >= MAX_FAILED_LOGIN_IPS) {
          const oldestIp = failedLoginsByIp.keys().next().value;
          if (oldestIp === undefined) break;
          failedLoginsByIp.delete(oldestIp);
        }
      }
      failedLoginsByIp.set(clientIp, updated);
      res.status(401).type("html").send(renderLoginHtml(WORKSPACE_WEB_PATH, "主密碼不正確，請重新輸入。"));
      return;
    }

    pruneWebSessions(now);
    while (webSessions.size >= effectiveMaxWebSessions) {
      const oldestToken = webSessions.keys().next().value;
      if (oldestToken === undefined) break;
      webSessions.delete(oldestToken);
    }
    const sessionToken = randomBytes(32).toString("base64url");
    webSessions.set(sessionToken, now + effectiveSessionTtlMs);
    const secureAttr = isHttpsRequest(req) ? "; Secure" : "";
    res.setHeader(
      "Set-Cookie",
      `${SESSION_COOKIE}=${sessionToken}; HttpOnly; SameSite=Strict; Path=${WORKSPACE_WEB_PATH}; Max-Age=${Math.floor(effectiveSessionTtlMs / 1000)}${secureAttr}`,
    );
    res.redirect(303, `${WORKSPACE_WEB_PATH}/`);
  });

  router.post("/logout", requireSameOrigin, (req, res) => {
    const token = parseCookie(req.header("cookie"), SESSION_COOKIE);
    if (token) webSessions.delete(token);
    res.setHeader(
      "Set-Cookie",
      `${SESSION_COOKIE}=; HttpOnly; SameSite=Strict; Path=${WORKSPACE_WEB_PATH}; Max-Age=0`,
    );
    res.redirect(303, `${WORKSPACE_WEB_PATH}/`);
  });

  router.get("/api/events", requireAuth, (req, res) => {
    if (closed) {
      res.status(503).json({ error: "Server closing" });
      return;
    }
    if (sseClients.size >= MAX_SSE_CLIENTS) {
      res.status(429).json({ error: "Too many SSE connections" });
      return;
    }

    res.status(200);
    res.setHeader("Content-Type", "text/event-stream; charset=utf-8");
    res.setHeader("Cache-Control", "no-cache, no-transform");
    res.setHeader("Connection", "keep-alive");
    res.setHeader("X-Accel-Buffering", "no");
    res.flushHeaders?.();

    sseClients.add(res);
    req.on("close", () => {
      sseClients.delete(res);
      stopSseTimersIfEmpty();
    });

    writeSseToClient(res, `event: state\ndata: ${buildSseStatePayload()}\n\n`);
    ensureSseTimers();
  });

  router.get("/api/plans", requireAuth, (_req, res) => {
    res.json({
      ok: true,
      plans: planStore ? planStore.listActive() : [],
    });
  });

  router.get("/api/calls", requireAuth, (req, res) => {
    const sessionFilter = typeof req.query.session === "string" && req.query.session
      ? req.query.session
      : undefined;
    res.json({
      activeSessions: activeMcpSessions(),
      sessions: activity.listSessions(),
      calls: activity.listCalls({ mcpSessionId: sessionFilter, limit: 150 }),
    });
  });

  router.get("/api/stats", requireAuth, (_req, res) => {
    res.json(activity.getBottleneckStats(holdMs));
  });

  router.get("/api/snapshots", requireAuth, (_req, res) => {
    res.json({
      snapshots: snapshotStore ? snapshotStore.listSnapshots(50) : [],
      totalCompressedBytes: snapshotStore ? snapshotStore.totalCompressedBytes() : 0,
    });
  });

  router.get("/api/snapshots/:id/diff", requireAuth, (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0 || !snapshotStore) {
      res.status(404).json({ error: "Snapshot not found" });
      return;
    }
    try {
      const diff = snapshotStore.getSnapshotDiff(id, { policy: pathGuardPolicy });
      res.json({ ok: true, id, ...diff });
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      res.status(400).json({ ok: false, error: message });
    }
  });

  router.get("/api/checkpoints", requireAuth, (_req, res) => {
    res.json({
      checkpoints: checkpointStore ? checkpointStore.listCheckpoints(30) : [],
      pendingCheckpoints: checkpointStore ? checkpointStore.listPendingCheckpoints(10) : [],
    });
  });

  router.post("/api/checkpoints", requireAuth, requireSameOrigin, (req, res) => {
    if (!checkpointStore || !workspace) {
      res.status(503).json({ error: "CheckpointStore unavailable" });
      return;
    }
    try {
      const body = (req.body ?? {}) as { summary?: unknown };
      const summary = typeof body.summary === "string" && body.summary.trim()
        ? body.summary.trim().slice(0, 120)
        : "Manual Web Checkpoint";
      const checkpoint = checkpointStore.captureCheckpoint({
        mcpSessionId: "web-manual",
        workspaceRoot: workspace,
        summary,
      });
      if (req.accepts(["json", "html"]) === "json") {
        res.json({ ok: true, checkpoint });
        return;
      }
      res.redirect(303, `${WORKSPACE_WEB_PATH}/`);
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      if (req.accepts(["json", "html"]) === "json") {
        res.status(400).json({ ok: false, error: message });
        return;
      }
      res.status(400).type("text").send(message);
    }
  });

  router.get("/api/checkpoints/:id/diff", requireAuth, (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0 || !checkpointStore) {
      res.status(404).json({ error: "Checkpoint not found" });
      return;
    }
    try {
      const diff = checkpointStore.getCheckpointDiff(id, { policy: pathGuardPolicy });
      res.json({ ok: true, ...diff });
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      res.status(400).json({ ok: false, error: message });
    }
  });

  router.post("/api/checkpoints/:id/undo", requireAuth, requireSameOrigin, async (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0 || !checkpointStore) {
      res.status(404).json({ error: "Checkpoint not found" });
      return;
    }
    try {
      const lockFn = withPathWriteLock ?? (async <T>(_p: string, fn: () => Promise<T>) => fn());
      const outcome = await checkpointStore.undoCheckpoint(id, {
        policy: pathGuardPolicy,
        withLock: lockFn,
      });
      if (req.accepts(["json", "html"]) === "json") {
        res.json({ ok: true, ...outcome });
        return;
      }
      res.redirect(303, `${WORKSPACE_WEB_PATH}/`);
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      if (req.accepts(["json", "html"]) === "json") {
        res.status(400).json({ ok: false, error: message });
        return;
      }
      res.status(400).type("text").send(message);
    }
  });

  router.post("/api/snapshots/:id/undo", requireAuth, requireSameOrigin, async (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0 || !snapshotStore) {
      res.status(404).json({ error: "Snapshot not found" });
      return;
    }
    try {
      const lockFn = withPathWriteLock ?? (async <T>(_p: string, fn: () => Promise<T>) => fn());
      const outcome = await snapshotStore.undoSnapshot(id, {
        policy: pathGuardPolicy,
        withLock: lockFn,
      });
      if (req.accepts(["json", "html"]) === "json") {
        res.json({ ok: true, id, ...outcome });
        return;
      }
      res.redirect(303, `${WORKSPACE_WEB_PATH}/`);
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      if (req.accepts(["json", "html"]) === "json") {
        res.status(400).json({ ok: false, error: message });
        return;
      }
      res.status(400).type("text").send(message);
    }
  });

  router.post("/api/tasks/kill", requireAuth, requireSameOrigin, (req, res) => {
    const body = (req.body ?? {}) as { sessionId?: unknown; taskId?: unknown };
    const sessionId = typeof body.sessionId === "string" ? body.sessionId.trim() : "";
    const taskId = typeof body.taskId === "string" ? body.taskId.trim() : "";
    const ok = Boolean(killRunningTask && sessionId && taskId && killRunningTask(sessionId, taskId));
    if (req.accepts(["json", "html"]) === "json") {
      res.status(ok ? 200 : 404).json({ ok, sessionId, taskId });
      return;
    }
    res.redirect(303, `${WORKSPACE_WEB_PATH}/`);
  });

  router.get("/api/approvals", requireAuth, (_req, res) => {
    res.json({
      approvals: hitl ? hitl.listApprovals(50) : [],
    });
  });

  const handleApprovalDecision = (decision: "approved" | "denied") => (req: Request, res: Response) => {
    const id = String(req.params.id ?? "").trim();
    const ok = Boolean(hitl && id && hitl.decide(id, decision));
    if (req.accepts(["json", "html"]) === "json") {
      res.status(ok ? 200 : 404).json({ ok, id, decision });
      return;
    }
    res.redirect(303, `${WORKSPACE_WEB_PATH}/`);
  };

  router.post("/api/approvals/:id/approve", requireAuth, requireSameOrigin, handleApprovalDecision("approved"));
  router.post("/api/approvals/:id/deny", requireAuth, requireSameOrigin, handleApprovalDecision("denied"));

  router.post("/api/pairing-code", requireAuth, requireSameOrigin, (_req, res) => {
    if (!createPairingCode) {
      res.status(501).json({ error: "Pairing code generator is not configured" });
      return;
    }
    res.setHeader("Cache-Control", "no-store");
    const result = createPairingCode(120);
    res.json({
      code: result.code,
      expiresAt: result.expiresAt,
      ttlSec: result.ttlSec,
    });
  });

  router.post("/api/pause-writes", requireAuth, requireSameOrigin, (req, res) => {
    if (!setWritesPaused) {
      res.status(501).json({ error: "Kill switch is not configured" });
      return;
    }
    const body = (req.body ?? {}) as { paused?: unknown };
    const paused = body.paused === true || body.paused === "true";
    setWritesPaused(paused);
    try {
      activity.recordCall({
        mcpSessionId: "web-control-plane",
        tool: "pause_writes",
        args: { paused },
        outputText: paused ? "Writes paused by owner via /web/" : "Writes resumed by owner via /web/",
        durationMs: 0,
        isError: false,
      });
    } catch {
      // Audit journaling must never fail the kill switch toggle.
    }
    if (req.accepts(["json", "html"]) === "json") {
      res.json({ ok: true, writesPaused: paused });
      return;
    }
    res.redirect(303, `${WORKSPACE_WEB_PATH}/`);
  });

  router.post("/api/security-profile", requireAuth, requireSameOrigin, (req, res) => {
    if (!setSecurityProfile) {
      res.status(501).json({ error: "Security profile switching is not configured" });
      return;
    }
    const body = (req.body ?? {}) as { profile?: unknown };
    const rawProfile = typeof body.profile === "string" ? body.profile.trim().toLowerCase() : "";
    if (!(SECURITY_PROFILES as readonly string[]).includes(rawProfile)) {
      res.status(400).json({ error: `Invalid profile. Expected one of: ${SECURITY_PROFILES.join(", ")}` });
      return;
    }
    const profile = rawProfile as SecurityProfile;
    setSecurityProfile(profile);
    try {
      activity.recordCall({
        mcpSessionId: "web-control-plane",
        tool: "security_profile",
        args: { profile },
        outputText: `Security profile switched to "${profile}" via /web/`,
        durationMs: 0,
        isError: false,
      });
    } catch {
      // Audit journaling must never fail profile switching.
    }
    if (req.accepts(["json", "html"]) === "json") {
      res.json({ ok: true, securityProfile: profile });
      return;
    }
    res.redirect(303, `${WORKSPACE_WEB_PATH}/`);
  });

  router.post("/api/revoke-sessions", requireAuth, requireSameOrigin, (req, res) => {
    if (!revokeAllSessions) {
      res.status(501).json({ error: "OAuth session revocation is not configured" });
      return;
    }
    const revokedCount = revokeAllSessions();
    if (sqlite) {
      sqlite.prepare("delete from web_extension_tokens").run();
    } else {
      extensionTokens.clear();
    }
    if (req.accepts(["json", "html"]) === "json") {
      res.json({ ok: true, revokedCount });
      return;
    }
    res.redirect(303, `${WORKSPACE_WEB_PATH}/`);
  });

  router.post("/api/hub/toggle", requireAuth, requireSameOrigin, async (req, res) => {
    if (!toggleMcpHubServer) {
      res.status(501).json({ error: "MCP Hub is not configured" });
      return;
    }
    const body = (req.body ?? {}) as { id?: unknown; enabled?: unknown };
    const id = typeof body.id === "string" ? body.id.trim() : "";
    const enabled = body.enabled === true || body.enabled === "true";
    if (!id) {
      res.status(400).json({ error: "Missing server id" });
      return;
    }
    const ok = await toggleMcpHubServer(id, enabled);
    if (!ok) {
      res.status(404).json({ ok: false, error: `MCP Hub server "${id}" not found` });
      return;
    }
    try {
      activity.recordCall({
        mcpSessionId: "web-control-plane",
        tool: "mcp_hub_toggle",
        args: { id, enabled },
        outputText: `MCP Hub server "${id}" ${enabled ? "enabled" : "disabled"} via /web/`,
        durationMs: 0,
        isError: false,
      });
    } catch {
      // Audit journaling must never fail hub toggle.
    }
    if (req.accepts(["json", "html"]) === "json") {
      res.json({
        ok: true,
        id,
        enabled,
        ...(getMcpHubStatus ? { mcpHub: getMcpHubStatus() } : {}),
      });
      return;
    }
    res.redirect(303, `${WORKSPACE_WEB_PATH}/`);
  });

  router.get("/api/tool-policies", requireAuth, (_req, res) => {
    res.json({
      toolPolicies: getToolPolicies ? getToolPolicies() : {},
      tools: listKnownTools ? listKnownTools() : [],
    });
  });

  router.post("/api/tool-policies", requireAuth, requireSameOrigin, (req, res) => {
    if (!setToolPolicy) {
      res.status(501).json({ error: "Tool policies are not configured" });
      return;
    }
    const body = (req.body ?? {}) as { tool?: unknown; policy?: unknown };
    const tool = typeof body.tool === "string" ? body.tool.trim() : "";
    if (!tool) {
      res.status(400).json({ error: "Missing tool name" });
      return;
    }
    const rawPolicy = body.policy === null || body.policy === undefined
      ? "default"
      : typeof body.policy === "string"
        ? body.policy.trim().toLowerCase()
        : "";
    if (rawPolicy !== "default" && !(TOOL_POLICIES as readonly string[]).includes(rawPolicy)) {
      res.status(400).json({ error: `Invalid policy. Expected one of: ${TOOL_POLICIES.join(", ")}, default` });
      return;
    }
    const normalizedPolicy = rawPolicy === "default" ? null : (rawPolicy as ToolPolicy);
    setToolPolicy(tool, normalizedPolicy);
    try {
      activity.recordCall({
        mcpSessionId: "web-control-plane",
        tool: "tool_policy",
        args: { tool, policy: rawPolicy },
        outputText: `Tool policy for "${tool}" set to "${rawPolicy}" via /web/`,
        durationMs: 0,
        isError: false,
      });
    } catch {
      // Audit journaling must never fail policy update.
    }
    if (req.accepts(["json", "html"]) === "json") {
      res.json({
        ok: true,
        tool,
        policy: rawPolicy,
        toolPolicies: getToolPolicies ? getToolPolicies() : {},
      });
      return;
    }
    res.redirect(303, `${WORKSPACE_WEB_PATH}/`);
  });

  router.get("/api/ext/state", requireAuth, (_req, res) => {
    res.json(buildUnifiedStateObject());
  });

  router.post("/api/extension-token", requireSessionOnly, requireSameOrigin, (_req, res) => {
    const now = Date.now();
    pruneExtensionTokens(now);
    const rawToken = `ds_ext_${randomBytes(24).toString("hex")}`;
    const digest = hashExtensionToken(rawToken);
    const expiresAt = now + EXTENSION_TOKEN_TTL_MS;
    const createdAt = new Date(now).toISOString();
    let activeCount: number;
    if (sqlite) {
      sqlite
        .prepare("insert or replace into web_extension_tokens (token_hash, created_at, expires_at) values (?, ?, ?)")
        .run(digest, createdAt, expiresAt);
      const countRow = sqlite
        .prepare("select count(*) as cnt from web_extension_tokens")
        .get() as { cnt: number } | undefined;
      const total = Number(countRow?.cnt ?? 0);
      if (total > MAX_EXTENSION_TOKENS) {
        const excess = total - MAX_EXTENSION_TOKENS;
        sqlite
          .prepare(
            "delete from web_extension_tokens where token_hash in (select token_hash from web_extension_tokens order by created_at asc, rowid asc limit ?)",
          )
          .run(excess);
      }
      const afterRow = sqlite
        .prepare("select count(*) as cnt from web_extension_tokens")
        .get() as { cnt: number } | undefined;
      activeCount = Number(afterRow?.cnt ?? 0);
    } else {
      extensionTokens.set(digest, { createdAt, expiresAt });
      while (extensionTokens.size > MAX_EXTENSION_TOKENS) {
        const oldest = extensionTokens.keys().next().value;
        if (!oldest) break;
        extensionTokens.delete(oldest);
      }
      activeCount = extensionTokens.size;
    }
    res.setHeader("Cache-Control", "no-store");
    res.json({ ok: true, token: rawToken, createdAt, expiresAt, activeCount });
  });

  router.delete("/api/extension-token", requireSessionOnly, requireSameOrigin, (_req, res) => {
    let revoked: number;
    if (sqlite) {
      const result = sqlite.prepare("delete from web_extension_tokens").run();
      revoked = Number(result.changes);
    } else {
      revoked = extensionTokens.size;
      extensionTokens.clear();
    }
    res.json({ ok: true, revoked });
  });

  router.post("/api/choices/:id/answer", requireAuth, requireSameOrigin, (req, res) => {
    if (!choiceStore) {
      res.status(501).json({ error: "Choice store is not configured" });
      return;
    }
    const id = String(req.params.id ?? "").trim();
    const body = (req.body ?? {}) as {
      answers?: ReadonlyArray<{ question: string; selected?: ReadonlyArray<string>; customText?: string }>;
      note?: string;
      cancelled?: boolean;
    };
    const result = choiceStore.answerPrompt(id, {
      answers: Array.isArray(body.answers) ? body.answers : undefined,
      note: typeof body.note === "string" ? body.note : undefined,
      cancelled: Boolean(body.cancelled),
    });
    if (!result.ok) {
      if (result.status === "not_found") {
        res.status(404).json({ ok: false, error: "Choice prompt not found" });
      } else {
        res.status(409).json({ ok: false, status: result.status, error: `Choice prompt already ${result.status}` });
      }
      return;
    }
    try {
      activity.recordCall({
        mcpSessionId: "web-control-plane",
        tool: "ask_user_choice_answer",
        args: { id, cancelled: Boolean(body.cancelled) },
        outputText: `Choice prompt ${id} ${result.status} via /web/`,
        durationMs: 0,
        isError: false,
      });
    } catch {
      // Audit journaling must never fail choice submission.
    }
    res.json({ ok: true, status: result.status, prompt: result.prompt });
  });

  router.post("/api/workspace-lock", requireAuth, requireSameOrigin, (req, res) => {
    if (!setWorkspaceLock) {
      res.status(501).json({ error: "Workspace lock is not configured" });
      return;
    }
    const body = (req.body ?? {}) as { workspace?: unknown; locked?: unknown };
    const ws = typeof body.workspace === "string" ? body.workspace.trim() : null;
    if (typeof body.locked !== "boolean") {
      res.status(400).json({ error: "Expected boolean field 'locked'" });
      return;
    }
    try {
      const workspaceState = setWorkspaceLock(ws, body.locked);
      try {
        activity.recordCall({
          mcpSessionId: "web-control-plane",
          tool: "workspace_lock",
          args: { workspace: workspaceState.activeWorkspace, locked: workspaceState.workspaceLocked },
          outputText: `Active workspace set to "${workspaceState.activeWorkspace}" (locked=${workspaceState.workspaceLocked}) via /web/`,
          durationMs: 0,
          isError: false,
        });
      } catch {
        // ignore audit failure
      }
      res.json({ ok: true, workspaceState });
    } catch (err) {
      res.status(400).json({ ok: false, error: err instanceof Error ? err.message : String(err) });
    }
  });

  router.get("/preview/:signedToken/raw", (req, res) => {
    if (!previewMediaStore) {
      res.status(404).send("Preview store unavailable");
      return;
    }
    const token = String(req.params.signedToken ?? "").trim();
    const item = previewMediaStore.verifyAndResolve(token);
    if (!item) {
      res.status(404).send("Preview not found or expired");
      return;
    }
    try {
      const safePath = pathGuardPolicy
        ? resolveSafePath(item.filePath, pathGuardPolicy, { readOnly: true })
        : item.filePath;
      const bytes = readFileSync(safePath);
      res.setHeader("Content-Type", item.mimeType || "image/png");
      res.setHeader("Content-Security-Policy", "default-src 'none'; sandbox");
      res.setHeader("Cache-Control", "no-store");
      res.status(200).send(bytes);
    } catch {
      res.status(404).send("Preview file unavailable");
    }
  });

  router.get("/preview/:signedToken", (req, res) => {
    if (!previewMediaStore) {
      res.status(404).send("Preview store unavailable");
      return;
    }
    const token = String(req.params.signedToken ?? "").trim();
    const item = previewMediaStore.verifyAndResolve(token);
    if (!item) {
      res.status(404).type("html").send("<!doctype html><html><body><h2>Preview not found or expired</h2></body></html>");
      return;
    }
    res.setHeader(
      "Content-Security-Policy",
      "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'",
    );
    res.status(200).type("html").send(renderPreviewViewerHtml(WORKSPACE_WEB_PATH, item, token));
  });

  router.get(["/", ""], (req, res) => {
    if (!isAuthenticated(req)) {
      res.status(200).type("html").send(renderLoginHtml(WORKSPACE_WEB_PATH));
      return;
    }
    const sessionFilter = typeof req.query.session === "string" && req.query.session
      ? req.query.session
      : undefined;
    const sessions = activity.listSessions();
    const calls = activity.listCalls({ mcpSessionId: sessionFilter, limit: 100 });
    const approvals = hitl ? hitl.listApprovals(30) : [];
    const checkpoints = checkpointStore ? checkpointStore.listCheckpoints(20) : [];
    const pendingCheckpoints = checkpointStore ? checkpointStore.listPendingCheckpoints(10) : [];
    const snapshots = snapshotStore ? snapshotStore.listSnapshots(30) : [];
    const plans = planStore ? planStore.listActive() : [];
    const pendingChoices = choiceStore ? choiceStore.listPending() : [];
    const previews = buildPreviewList();
    const workspaceState = getWorkspaceState ? getWorkspaceState() : undefined;
    const cfTunnel = getCfTunnelStatus ? getCfTunnelStatus() : undefined;
    const stats = activity.getBottleneckStats(holdMs);
    res.status(200).type("html").send(
      renderDashboardHtml({
        webPath: WORKSPACE_WEB_PATH,
        activeSessions: activeMcpSessions(),
        writesPaused: Boolean(isWritesPaused?.()),
        securityProfile: getSecurityProfile ? getSecurityProfile() : "power",
        mcpHub: getMcpHubStatus ? getMcpHubStatus() : undefined,
        workspaceState,
        cfTunnel,
        pendingChoices,
        previews,
        toolPolicies: getToolPolicies ? getToolPolicies() : {},
        knownTools: listKnownTools ? listKnownTools() : [],
        selectedSession: sessionFilter,
        sessions,
        calls,
        approvals,
        checkpoints,
        pendingCheckpoints,
        snapshots,
        plans,
        stats,
      }),
    );
  });

  return router;
}

function isSameOriginRequest(req: Request, allowedOriginHosts?: ReadonlySet<string>): boolean {
  const secFetchSite = req.header("sec-fetch-site");
  if (secFetchSite && secFetchSite !== "same-origin" && secFetchSite !== "none") {
    return false;
  }
  const allowedHosts = new Set<string>();
  const host = req.header("host")?.toLowerCase();
  if (host) allowedHosts.add(host);
  if (allowedOriginHosts) {
    for (const allowedHost of allowedOriginHosts) {
      allowedHosts.add(allowedHost);
    }
  }
  if (allowedHosts.size === 0) return false;

  const origin = req.header("origin");
  const referer = req.header("referer");
  if (!origin && !referer) {
    return false;
  }

  if (origin) {
    try {
      if (!allowedHosts.has(new URL(origin).host.toLowerCase())) return false;
    } catch {
      return false;
    }
  }
  if (referer) {
    try {
      if (!allowedHosts.has(new URL(referer).host.toLowerCase())) return false;
    } catch {
      return false;
    }
  }
  return true;
}

function safeEquals(a: string, b: string): boolean {
  const left = Buffer.from(a);
  const right = Buffer.from(b);
  if (left.length !== right.length) return false;
  return timingSafeEqual(left, right);
}

function parseCookie(header: string | undefined, name: string): string | undefined {
  if (!header) return undefined;
  for (const part of header.split(";")) {
    const idx = part.indexOf("=");
    if (idx <= 0) continue;
    if (part.slice(0, idx).trim() === name) {
      return part.slice(idx + 1).trim();
    }
  }
  return undefined;
}

function isHttpsRequest(req: Request): boolean {
  return req.secure || req.header("x-forwarded-proto") === "https";
}

