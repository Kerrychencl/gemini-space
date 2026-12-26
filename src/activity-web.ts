import { randomBytes, timingSafeEqual } from "node:crypto";
import express, { type NextFunction, type Request, type Response, type Router } from "express";
import type { ActivityStore, BottleneckStats } from "./activity-store.js";
import type { RunningTaskSnapshot } from "./agy-bridge.js";
import { SECURITY_PROFILES, TOOL_POLICIES, type SecurityProfile, type ToolPolicy } from "./config-schema.js";
import type { HitlApprovalRecord, HitlGate } from "./hitl-gate.js";
import type { McpHubStatusSnapshot } from "./mcp-hub.js";
import { redactSecrets, type PathGuardPolicy } from "./security.js";
import { requestIp, type TrustProxyMode } from "./logger.js";
import type { CheckpointMeta, CheckpointStore } from "./checkpoint-store.js";
import type { PlanStore, SessionPlan } from "./plan-store.js";
import type { FileSnapshotMeta, SnapshotStore } from "./snapshot-store.js";

export const WORKSPACE_WEB_PATH = "/web";
export const DEFAULT_MAX_WEB_SESSIONS = 256;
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
  workspace?: string;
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
    workspace,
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
  } = options;
  const effectiveMaxWebSessions = Math.max(1, Math.floor(maxWebSessions ?? DEFAULT_MAX_WEB_SESSIONS));
  const effectiveSessionTtlMs = Math.max(1, Math.floor(sessionTtlMs ?? SESSION_TTL_MS));
  const publicBaseHost = (() => {
    if (!publicBaseUrl) return undefined;
    try {
      return new URL(publicBaseUrl).host.toLowerCase();
    } catch {
      return undefined;
    }
  })();

  const router = express.Router() as ActivityWebRouter;
  const webSessions = new Map<string, number>();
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

  const buildSseStatePayload = () => {
    const running = (listRunningTasks ? listRunningTasks() : []).map((t) => ({
      sessionId: t.sessionId,
      taskId: t.taskId,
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
    return JSON.stringify({
      activeSessions: activeMcpSessions(),
      writesPaused: Boolean(isWritesPaused?.()),
      securityProfile: getSecurityProfile ? getSecurityProfile() : "power",
      ...(getMcpHubStatus ? { mcpHub: getMcpHubStatus() } : {}),
      runningTasks: running,
      pendingApprovals,
      plans: planStore ? planStore.listActive() : [],
    });
  };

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

  const isAuthenticated = (req: Request): boolean => {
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

  const requireAuth = (req: Request, res: Response, next: NextFunction): void => {
    if (!isAuthenticated(req)) {
      res.status(401).json({ error: "Unauthorized" });
      return;
    }
    next();
  };

  const requireSameOrigin = (req: Request, res: Response, next: NextFunction): void => {
    if (!isSameOriginRequest(req, publicBaseHost)) {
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
      res.status(429).type("html").send(renderLoginHtml("Too many failed attempts. Try again later."));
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
      res.status(401).type("html").send(renderLoginHtml("Invalid owner password."));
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

  router.get(["/", ""], (req, res) => {
    if (!isAuthenticated(req)) {
      res.status(200).type("html").send(renderLoginHtml());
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
    const stats = activity.getBottleneckStats(holdMs);
    res.status(200).type("html").send(
      renderDashboardHtml({
        activeSessions: activeMcpSessions(),
        writesPaused: Boolean(isWritesPaused?.()),
        securityProfile: getSecurityProfile ? getSecurityProfile() : "power",
        mcpHub: getMcpHubStatus ? getMcpHubStatus() : undefined,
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

function isSameOriginRequest(req: Request, publicBaseHost?: string): boolean {
  const secFetchSite = req.header("sec-fetch-site");
  if (secFetchSite && secFetchSite !== "same-origin" && secFetchSite !== "none") {
    return false;
  }
  const allowedHosts = new Set<string>();
  const host = req.header("host")?.toLowerCase();
  if (host) allowedHosts.add(host);
  if (publicBaseHost) allowedHosts.add(publicBaseHost);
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

function esc(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function renderLoginHtml(error?: string): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>DevSpace AGY Activity · Sign In</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; margin: 0; background: #0b1120; color: #e2e8f0; display: grid; place-items: center; min-height: 100vh; }
    form { width: 340px; padding: 28px; border-radius: 12px; background: #111827; border: 1px solid #1f2937; box-shadow: 0 20px 50px rgba(0,0,0,0.45); }
    h1 { margin: 0 0 8px; font-size: 18px; }
    p { margin: 0 0 18px; font-size: 13px; color: #94a3b8; }
    input { width: 100%; box-sizing: border-box; padding: 10px 12px; border-radius: 8px; border: 1px solid #334155; background: #0f172a; color: #f8fafc; font-size: 14px; }
    button { margin-top: 12px; width: 100%; padding: 10px 14px; border: 0; border-radius: 8px; background: #38bdf8; color: #082f49; font-weight: 600; font-size: 14px; cursor: pointer; }
    .err { margin-bottom: 12px; padding: 8px 10px; border-radius: 6px; background: #7f1d1d; color: #fecaca; font-size: 13px; }
  </style>
</head>
<body>
  <form method="post" action="${WORKSPACE_WEB_PATH}/login">
    <h1>DevSpace Control Plane</h1>
    <p>Sign in with your DevSpace owner password.</p>
    ${error ? `<div class="err">${esc(error)}</div>` : ""}
    <input type="password" name="owner_token" placeholder="Owner password" required autofocus />
    <button type="submit">Sign In</button>
  </form>
</body>
</html>`;
}

function renderDashboardHtml(data: {
  activeSessions: number;
  writesPaused: boolean;
  securityProfile: SecurityProfile;
  mcpHub?: McpHubStatusSnapshot;
  toolPolicies?: Record<string, ToolPolicy>;
  knownTools?: string[];
  selectedSession?: string;
  sessions: ReturnType<ActivityStore["listSessions"]>;
  calls: ReturnType<ActivityStore["listCalls"]>;
  approvals: HitlApprovalRecord[];
  checkpoints: CheckpointMeta[];
  pendingCheckpoints?: CheckpointMeta[];
  snapshots: FileSnapshotMeta[];
  plans: SessionPlan[];
  stats: BottleneckStats;
}): string {
  const plansHtml = data.plans.length === 0
    ? `<p class="empty">No active execution plans.</p>`
    : data.plans
        .map((p) => {
          const stepsHtml = p.steps.length === 0
            ? `<p class="empty">No steps recorded.</p>`
            : `<ul class="plan-steps">${p.steps
                .map(
                  (s) =>
                    `<li class="plan-step"><span class="plan-status status-${esc(s.status)}">[${esc(s.status)}]</span> <span class="plan-step-title">${esc(s.title)}</span>${s.note ? ` <span class="plan-step-note">— ${esc(s.note)}</span>` : ""}</li>`,
                )
                .join("")}</ul>`;
          const findingsHtml = p.findings.length === 0
            ? ""
            : `<div class="plan-findings"><div class="lbl">Findings</div><ul>${p.findings
                .map((f) => `<li>${esc(f)}</li>`)
                .join("")}</ul></div>`;
          return `<div class="plan-card">
  <div class="plan-head">
    <strong class="plan-goal">${esc(p.goal || "(Untitled plan)")}</strong>
    <span class="meta">session <code>${esc(p.sessionId.slice(0, 8))}</code> · ${esc(p.updatedAt.replace("T", " ").slice(0, 19))}Z</span>
  </div>
  ${stepsHtml}
  ${findingsHtml}
</div>`;
        })
        .join("");
  const sessionChips = [
    `<a class="chip ${!data.selectedSession ? "active" : ""}" href="${WORKSPACE_WEB_PATH}/">All (${data.sessions.reduce((n, s) => n + s.callCount, 0)})</a>`,
    ...data.sessions.map((s) => {
      const active = data.selectedSession === s.mcpSessionId ? "active" : "";
      const short = s.mcpSessionId === "stateless" ? "stateless" : s.mcpSessionId.slice(0, 8);
      return `<a class="chip ${active}" href="${WORKSPACE_WEB_PATH}/?session=${encodeURIComponent(s.mcpSessionId)}">${esc(short)} (${s.callCount}${s.errorCount ? ` · ${s.errorCount} err` : ""})</a>`;
    }),
  ].join("");

  const rows = data.calls.length === 0
    ? `<p class="empty">No tool calls recorded yet.</p>`
    : data.calls
        .map(
          (c) => `<details class="call ${c.isError ? "err" : ""}">
  <summary>
    <span class="badge ${c.isError ? "bad" : "ok"}">${c.isError ? "ERR" : "OK"}</span>
    <strong class="tool">${esc(c.tool)}</strong>
    <span class="meta">session <code>${esc(c.mcpSessionId.slice(0, 8))}</code> · ${c.durationMs} ms · ${esc(c.createdAt.replace("T", " ").slice(0, 19))}Z</span>
  </summary>
  <div class="payload">
    <div class="lbl">Arguments</div>
    <pre>${esc(c.argsJson)}</pre>
    <div class="lbl">Output Preview</div>
    <pre>${esc(c.outputPreview)}</pre>
  </div>
</details>`,
        )
        .join("\n");

  const pendingApprovals = data.approvals.filter((a) => a.status === "pending");
  const approvalsHtml = pendingApprovals.length === 0
    ? `<p class="empty">No pending HITL approvals.</p>`
    : pendingApprovals.map((a) => `<div class="approval-card">
        <div class="approval-head">
          <span class="badge warn">PENDING</span>
          <strong class="tool">${esc(a.tool)}</strong>
          <span class="meta">id <code>${esc(a.id.slice(0, 8))}</code> · expires ${new Date(a.expiresAt).toISOString().replace("T", " ").slice(0, 19)}Z</span>
        </div>
        <pre>${esc(a.summary)}</pre>
        <div class="approval-actions">
          <form method="post" action="${WORKSPACE_WEB_PATH}/api/approvals/${esc(a.id)}/approve" style="margin:0"><button class="btn approve" type="submit">Approve</button></form>
          <form method="post" action="${WORKSPACE_WEB_PATH}/api/approvals/${esc(a.id)}/deny" style="margin:0"><button class="btn deny" type="submit">Deny</button></form>
        </div>
      </div>`).join("\n");

  const checkpointsHtml = data.checkpoints.length === 0
    ? `<p class="empty">No checkpoints recorded yet.</p>`
    : data.checkpoints.map((c) => `<div class="ckpt-item">
        <div class="snap-row">
          <span class="badge ${c.kind === "git" ? "ok" : "warn"}">${c.kind.toUpperCase()}</span>
          ${c.status === "pending" ? `<span class="badge err">PENDING</span>` : c.status === "aborted" ? `<span class="badge warn">ABORTED</span>` : ""}
          <strong class="tool">#${c.id}</strong>
          <span class="snap-path">${esc(c.summary)}</span>
          <span class="meta">${c.fileCount} files · ${esc(c.mcpSessionId.slice(0, 8))} · ${new Date(c.createdAt).toISOString().replace("T", " ").slice(0, 19)}Z</span>
          <button class="btn diff-btn" type="button" data-diff-url="${WORKSPACE_WEB_PATH}/api/checkpoints/${c.id}/diff" data-diff-target="ckpt-diff-${c.id}">Diff</button>
          <form method="post" action="${WORKSPACE_WEB_PATH}/api/checkpoints/${c.id}/undo" style="margin:0"><button class="btn" type="submit">Batch Undo</button></form>
        </div>
        <div id="ckpt-diff-${c.id}" class="diff-box" hidden></div>
      </div>`).join("\n");

  const pendingWrites = data.pendingCheckpoints ?? [];
  const pendingWritesBannerHtml = pendingWrites.length === 0
    ? ""
    : `<div id="pending-writes-banner" class="pause-banner" style="display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;">
      <span>偵測到 ${pendingWrites.length} 筆未完成的多檔寫入交易（可能因程式中斷造成）：#${pendingWrites.map((p) => p.id).join(", #")}，請確認變更或一鍵還原。</span>
      <div style="display:flex;gap:8px;flex-wrap:wrap;">
        ${pendingWrites.map((p) => `<form method="post" action="${WORKSPACE_WEB_PATH}/api/checkpoints/${p.id}/undo" style="margin:0"><button class="btn" type="submit">還原 #${p.id}</button></form>`).join("")}
      </div>
    </div>`;

  const snapshotsHtml = data.snapshots.length === 0
    ? `<p class="empty">No file snapshots recorded yet.</p>`
    : data.snapshots.map((s) => `<div class="snap-item">
        <div class="snap-row">
          <span class="badge ${s.existedBefore ? "ok" : "warn"}">${s.existedBefore ? "MODIFY" : "CREATE"}</span>
          <code class="snap-path">${esc(s.filePath)}</code>
          <span class="meta">${esc(s.tool)} · ${s.originalSize} B · ${new Date(s.createdAt).toISOString().replace("T", " ").slice(0, 19)}Z</span>
          <button class="btn diff-btn" type="button" data-diff-url="${WORKSPACE_WEB_PATH}/api/snapshots/${s.id}/diff" data-diff-target="snap-diff-${s.id}">Diff</button>
          <form method="post" action="${WORKSPACE_WEB_PATH}/api/snapshots/${s.id}/undo" style="margin:0"><button class="btn" type="submit">Undo</button></form>
        </div>
        <div id="snap-diff-${s.id}" class="diff-box" hidden></div>
      </div>`).join("\n");

  const slowHtml = data.stats.slowCommands.length === 0
    ? `<p class="empty">No commands exceeded ${Math.round(data.stats.slowThresholdMs / 1000)}s.</p>`
    : data.stats.slowCommands.map((c) => `<div class="stat-row"><code>${esc(c.commandPreview)}</code><span class="meta">${Math.round(c.durationMs / 1000)}s · ${esc(c.mcpSessionId.slice(0, 8))}</span></div>`).join("\n");

  const heavyHtml = data.stats.heavySessions.length === 0
    ? `<p class="empty">No session telemetry yet.</p>`
    : data.stats.heavySessions.map((s) => `<div class="stat-row"><code>${esc(s.mcpSessionId.slice(0, 12))}</code><span class="meta">${s.totalOutputBytes} B · ${s.callCount} calls · ${s.errorCount} err · avg ${s.avgDurationMs} ms</span></div>`).join("\n");

  const hubServers = data.mcpHub?.servers ?? [];
  const hubHtml = !data.mcpHub?.enabled && hubServers.length === 0
    ? `<p class="empty">MCP Hub is disabled (opt-in via config.jsonc <code>mcpHub.enabled</code>).</p>`
    : hubServers.length === 0
      ? `<p class="empty">MCP Hub enabled, no downstream servers configured.</p>`
      : hubServers.map((s) => `<div class="stat-row">
          <span class="badge ${s.status === "connected" ? "ok" : s.status === "error" ? "bad" : "warn"}">${esc(s.status.toUpperCase())}</span>
          <strong class="tool">${esc(s.id)}</strong>
          <span class="badge">${esc(s.mode)}</span>
          ${s.readOnly ? `<span class="badge ok">RO</span>` : ""}
          <span class="meta">${s.toolsCount} tools${s.lastError ? ` · ${esc(s.lastError)}` : ""}</span>
          <button class="btn hub-toggle-btn ${s.enabled ? "deny" : "approve"}" type="button" data-hub-id="${esc(s.id)}" data-hub-enabled="${s.enabled ? "true" : "false"}">${s.enabled ? "Disable" : "Enable"}</button>
        </div>`).join("\n");

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>DevSpace AGY Control Plane</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; margin: 0; background: #0b1120; color: #e2e8f0; }
    header { display: flex; align-items: center; justify-content: space-between; padding: 16px 24px; border-bottom: 1px solid #1f2937; background: #0f172a; }
    h1 { margin: 0; font-size: 18px; }
    h2 { margin: 0 0 10px; font-size: 14px; color: #94a3b8; text-transform: uppercase; letter-spacing: 0.04em; }
    .hdr-right { display: flex; gap: 12px; align-items: center; font-size: 13px; color: #94a3b8; }
    .btn { padding: 6px 12px; border-radius: 6px; border: 1px solid #334155; background: #1e293b; color: #e2e8f0; text-decoration: none; cursor: pointer; font-size: 12px; }
    .container { max-width: 1120px; margin: 20px auto; padding: 0 20px; }
    .panel { margin-bottom: 20px; padding: 14px; border-radius: 10px; border: 1px solid #1f2937; background: #111827; }
    .grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 16px; margin-bottom: 20px; }
    .chips { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 18px; }
    .chip { padding: 6px 11px; border-radius: 999px; background: #111827; border: 1px solid #1f2937; color: #cbd5e1; text-decoration: none; font-size: 13px; }
    .chip.active { background: #0284c7; border-color: #38bdf8; color: #fff; }
    details.call { margin-bottom: 8px; border: 1px solid #1f2937; border-radius: 10px; background: #111827; overflow: hidden; }
    details.call.err { border-color: #7f1d1d; }
    summary { display: flex; align-items: center; gap: 10px; padding: 11px 14px; cursor: pointer; list-style: none; }
    .badge { font-size: 11px; font-weight: 700; padding: 2px 7px; border-radius: 5px; }
    .badge.ok { background: #064e3b; color: #6ee7b7; }
    .badge.bad { background: #7f1d1d; color: #fca5a5; }
    .badge.warn { background: #713f12; color: #fde047; }
    .tool { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 14px; }
    .meta { margin-left: auto; color: #94a3b8; font-size: 12px; }
    .payload { padding: 12px 14px; border-top: 1px solid #1f2937; background: #030712; }
    .lbl { font-size: 11px; text-transform: uppercase; color: #64748b; margin: 6px 0 4px; }
    pre { margin: 0 0 10px; white-space: pre-wrap; word-break: break-word; font-size: 12px; color: #cbd5e1; max-height: 280px; overflow: auto; }
    .empty { color: #64748b; font-size: 13px; margin: 4px 0; }
    .approval-card, .task-card { padding: 10px 12px; border-radius: 8px; border: 1px solid #334155; background: #0c0a09; margin-bottom: 8px; }
    .approval-head { display: flex; align-items: center; gap: 10px; margin-bottom: 8px; }
    .approval-actions { display: flex; gap: 8px; }
    .btn.approve { background: #065f46; border-color: #10b981; color: #ecfdf5; }
    .btn.deny { background: #7f1d1d; border-color: #ef4444; color: #fef2f2; }
    .snap-row, .stat-row { display: flex; align-items: center; gap: 10px; padding: 6px 0; border-bottom: 1px solid #1f2937; font-size: 12px; }
    .snap-path { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; max-width: 520px; }
    .panel-head { display: flex; align-items: center; justify-content: space-between; margin-bottom: 10px; }
    .panel-head h2 { margin: 0; }
    .diff-box { margin: 6px 0 10px; padding: 8px; border-radius: 8px; border: 1px solid #1f2937; background: #030712; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; max-height: 360px; overflow: auto; }
    .diff-line { white-space: pre-wrap; word-break: break-word; padding: 1px 6px; }
    .diff-add { background: rgba(16, 185, 129, 0.14); color: #6ee7b7; }
    .diff-del { background: rgba(239, 68, 68, 0.14); color: #fca5a5; }
    .diff-hunk { color: #38bdf8; }
    .diff-hdr { color: #f8fafc; font-weight: 700; }
    .pause-banner { margin-bottom: 16px; padding: 12px 16px; border-radius: 10px; border: 1px solid #ef4444; background: #7f1d1d; color: #fef2f2; font-size: 13px; font-weight: 600; display: flex; align-items: center; justify-content: space-between; gap: 12px; }
    .pause-banner[hidden] { display: none; }
    .error-banner { margin-bottom: 16px; padding: 10px 14px; border-radius: 10px; border: 1px solid #f87171; background: #450a0a; color: #fecaca; font-size: 13px; display: flex; align-items: center; justify-content: space-between; gap: 12px; }
    .error-banner[hidden] { display: none; }
    .pairing-box { margin-bottom: 16px; padding: 12px 16px; border-radius: 10px; border: 1px solid #0284c7; background: #0c4a6e; color: #e0f2fe; font-size: 13px; display: flex; align-items: center; gap: 12px; flex-wrap: wrap; }
    .pairing-box[hidden] { display: none; }
    .pairing-code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 20px; font-weight: 800; letter-spacing: 0.12em; padding: 4px 10px; border-radius: 6px; background: #020617; color: #38bdf8; }
    .profile-group { display: inline-flex; border: 1px solid #334155; border-radius: 6px; overflow: hidden; }
    .profile-btn { padding: 5px 9px; border: 0; border-right: 1px solid #334155; background: #1e293b; color: #94a3b8; cursor: pointer; font-size: 12px; font-weight: 600; }
    .profile-btn:last-child { border-right: 0; }
    .profile-btn.active-power { background: #0369a1; color: #f0f9ff; }
    .plan-card { padding: 12px 14px; border-radius: 8px; border: 1px solid #334155; background: #0c0a09; margin-bottom: 10px; }
    .plan-card:last-child { margin-bottom: 0; }
    .plan-head { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; margin-bottom: 8px; }
    .plan-goal { font-size: 14px; color: #f8fafc; }
    .plan-steps { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 5px; }
    .plan-step { font-size: 13px; color: #e2e8f0; line-height: 1.45; }
    .plan-status { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11px; font-weight: 700; padding: 1px 6px; border-radius: 4px; margin-right: 4px; }
    .status-pending { background: #1e293b; color: #94a3b8; }
    .status-in_progress { background: #0c4a6e; color: #38bdf8; }
    .status-done { background: #064e3b; color: #6ee7b7; }
    .status-skipped { background: #334155; color: #cbd5e1; }
    .status-failed { background: #7f1d1d; color: #fca5a5; }
    .plan-step-note { color: #94a3b8; font-size: 12px; }
    .plan-findings { margin-top: 8px; padding-top: 8px; border-top: 1px solid #1f2937; }
    .plan-findings ul { margin: 4px 0 0 18px; padding: 0; font-size: 12px; color: #cbd5e1; }
    .panel[hidden] { display: none; }
    .profile-btn.active-standard { background: #a16207; color: #fefce8; }
    .profile-btn.active-readonly { background: #065f46; color: #ecfdf5; }
  </style>
</head>
<body>
  <header>
    <h1>DevSpace AGY Control Plane</h1>
    <div class="hdr-right">
      <span>Live sessions: <strong id="live-sessions">${data.activeSessions}</strong></span>
      <span id="sse-status">SSE: connecting</span>
      <div class="profile-group" id="profile-switcher" data-profile="${esc(data.securityProfile)}">
        <button class="profile-btn ${data.securityProfile === "power" ? "active-power" : ""}" type="button" data-profile-val="power">Power</button>
        <button class="profile-btn ${data.securityProfile === "standard" ? "active-standard" : ""}" type="button" data-profile-val="standard">Standard</button>
        <button class="profile-btn ${data.securityProfile === "readonly" ? "active-readonly" : ""}" type="button" data-profile-val="readonly">Readonly</button>
      </div>
      <button id="pairing-code-btn" class="btn" type="button">產生 2 分鐘配對碼</button>
      <button id="pause-writes-btn" class="btn ${data.writesPaused ? "approve" : "deny"}" type="button" data-paused="${data.writesPaused ? "true" : "false"}">${data.writesPaused ? "恢復寫入" : "暫停寫入"}</button>
      <button id="revoke-sessions-btn" class="btn deny" type="button">吊銷全部 OAuth 工作階段</button>
      <a class="btn" href="${WORKSPACE_WEB_PATH}/${data.selectedSession ? `?session=${encodeURIComponent(data.selectedSession)}` : ""}">Refresh</a>
      <form method="post" action="${WORKSPACE_WEB_PATH}/logout" style="margin:0"><button class="btn" type="submit">Sign out</button></form>
    </div>
  </header>
  <div class="container">
    <div id="ui-error-banner" class="error-banner" role="alert" hidden>
      <span id="ui-error-message"></span>
      <button id="ui-error-dismiss" class="btn" type="button" aria-label="Dismiss error">Dismiss</button>
    </div>
    <div id="writes-paused-banner" class="pause-banner"${data.writesPaused ? "" : " hidden"}>
      <span>緊急暫停寫入（Kill Switch）已開啟：所有遠端寫入與指令執行已凍結，唯讀查詢與強制終止任務仍可使用。</span>
    </div>
    ${pendingWritesBannerHtml}
    <div id="pairing-code-box" class="pairing-box" hidden>
      <span>一次性 OAuth 配對碼（限用一次）：</span>
      <code id="pairing-code-value" class="pairing-code"></code>
      <span id="pairing-code-countdown"></span>
    </div>
    <section id="active-plans-panel" class="panel"${data.plans.length === 0 ? " hidden" : ""}>
      <h2>Active Plans / 執行計畫</h2>
      <div id="live-plans">${plansHtml}</div>
    </section>
    <section class="panel">
      <h2>Live Running / Held Commands</h2>
      <div id="live-tasks"><p class="empty">No active commands.</p></div>
    </section>
    <section class="panel">
      <h2>Pending HITL Approvals</h2>
      <div id="live-approvals">${approvalsHtml}</div>
    </section>
    <section class="panel">
      <h2>MCP Hub (${data.mcpHub?.enabled ? "Enabled" : "Disabled"})</h2>
      <div id="live-mcp-hub">${hubHtml}</div>
    </section>
    <div class="grid-2">
      <section class="panel">
        <h2>Slow Commands (&ge; ${Math.round(data.stats.slowThresholdMs / 1000)}s)</h2>
        ${slowHtml}
      </section>
      <section class="panel">
        <h2>Subagent Output &amp; Call Hotspots</h2>
        ${heavyHtml}
      </section>
    </div>
    <section class="panel">
      <div class="panel-head">
        <h2>Checkpoints (Visual Diff &amp; Batch Undo)</h2>
        <form method="post" action="${WORKSPACE_WEB_PATH}/api/checkpoints" style="margin:0"><button class="btn" type="submit">Create Checkpoint</button></form>
      </div>
      ${checkpointsHtml}
    </section>
    <section class="panel" id="tool-policies-panel">
      <h2>Per-Tool Policies (allow / ask / deny)</h2>
      <div id="tool-policies-list" style="display:flex;flex-wrap:wrap;gap:8px;">
        ${(data.knownTools ?? []).length === 0
          ? `<p class="empty">No configurable tools.</p>`
          : (data.knownTools ?? [])
              .map((toolName) => {
                const current = data.toolPolicies?.[toolName] ?? "default";
                const opts = (["default", "allow", "ask", "deny"] as const)
                  .map((v) => `<option value="${v}"${current === v ? " selected" : ""}>${v}</option>`)
                  .join("");
                return `<label style="display:inline-flex;align-items:center;gap:6px;padding:4px 8px;border:1px solid #1f2937;border-radius:6px;background:#0f172a;font-size:12px;"><code>${esc(toolName)}</code><select class="tool-policy-select" data-tool="${esc(toolName)}" style="background:#111827;color:#e2e8f0;border:1px solid #334155;border-radius:4px;font-size:12px;padding:2px 4px;">${opts}</select></label>`;
              })
              .join("")}
      </div>
    </section>
    <section class="panel">
      <h2>Recent File Snapshots (Diff &amp; One-Click Undo)</h2>
      ${snapshotsHtml}
    </section>
    <div class="chips">${sessionChips}</div>
    ${rows}
  </div>
  <script>
    (() => {
      const base = ${JSON.stringify(WORKSPACE_WEB_PATH)};
      const sseStatus = document.getElementById("sse-status");
      const liveSessions = document.getElementById("live-sessions");
      const liveTasks = document.getElementById("live-tasks");
      const liveApprovals = document.getElementById("live-approvals");
      const liveMcpHub = document.getElementById("live-mcp-hub");
      const activePlansPanel = document.getElementById("active-plans-panel");
      const livePlans = document.getElementById("live-plans");
      const pauseWritesBtn = document.getElementById("pause-writes-btn");
      const writesPausedBanner = document.getElementById("writes-paused-banner");
      const pairingCodeBtn = document.getElementById("pairing-code-btn");
      const pairingCodeBox = document.getElementById("pairing-code-box");
      const pairingCodeValue = document.getElementById("pairing-code-value");
      const pairingCodeCountdown = document.getElementById("pairing-code-countdown");
      const profileSwitcher = document.getElementById("profile-switcher");
      const revokeSessionsBtn = document.getElementById("revoke-sessions-btn");
      const uiErrorBanner = document.getElementById("ui-error-banner");
      const uiErrorMessage = document.getElementById("ui-error-message");
      const uiErrorDismiss = document.getElementById("ui-error-dismiss");
      let pairingTimer = null;

      const readErrorText = (err) => (err && err.message ? err.message : String(err || "Unknown error"));

      const showUiError = (msg) => {
        if (!uiErrorBanner || !uiErrorMessage) return;
        uiErrorMessage.textContent = String(msg || "Request failed");
        uiErrorBanner.hidden = false;
      };

      const clearUiError = () => {
        if (!uiErrorBanner || !uiErrorMessage) return;
        uiErrorMessage.textContent = "";
        uiErrorBanner.hidden = true;
      };

      if (uiErrorDismiss) {
        uiErrorDismiss.addEventListener("click", clearUiError);
      }

      const syncProfileUi = (profile) => {
        if (!profileSwitcher) return;
        profileSwitcher.setAttribute("data-profile", String(profile || "power"));
        profileSwitcher.querySelectorAll(".profile-btn").forEach((btn) => {
          const val = btn.getAttribute("data-profile-val");
          btn.className = "profile-btn" + (val === profile ? " active-" + val : "");
        });
      };

      if (profileSwitcher) {
        profileSwitcher.querySelectorAll(".profile-btn").forEach((btn) => {
          btn.addEventListener("click", async () => {
            const nextProfile = btn.getAttribute("data-profile-val");
            if (!nextProfile) return;
            try {
              const resp = await fetch(base + "/api/security-profile", {
                method: "POST",
                headers: { "Content-Type": "application/json", "Accept": "application/json" },
                body: JSON.stringify({ profile: nextProfile }),
              });
              const payload = await resp.json().catch(() => null);
              if (!resp.ok || !payload || !payload.ok) {
                showUiError("Failed to update security profile: " + (payload && payload.error ? payload.error : "HTTP " + resp.status));
                return;
              }
              clearUiError();
              syncProfileUi(payload.securityProfile);
            } catch (err) {
              showUiError("Failed to update security profile: " + readErrorText(err));
            }
          });
        });
      }

      if (revokeSessionsBtn) {
        revokeSessionsBtn.addEventListener("click", async () => {
          try {
            const resp = await fetch(base + "/api/revoke-sessions", {
              method: "POST",
              headers: { "Accept": "application/json" },
            });
            const payload = await resp.json().catch(() => null);
            if (!resp.ok || !payload || !payload.ok) {
              showUiError("Failed to revoke OAuth sessions: " + (payload && payload.error ? payload.error : "HTTP " + resp.status));
              return;
            }
            clearUiError();
            revokeSessionsBtn.textContent = "已吊銷 (" + String(payload.revokedCount ?? 0) + ")";
            setTimeout(() => { revokeSessionsBtn.textContent = "吊銷全部 OAuth 工作階段"; }, 3000);
          } catch (err) {
            showUiError("Failed to revoke OAuth sessions: " + readErrorText(err));
          }
        });
      }

      document.querySelectorAll(".tool-policy-select").forEach((sel) => {
        sel.addEventListener("change", async () => {
          const toolName = sel.getAttribute("data-tool");
          if (!toolName) return;
          try {
            const resp = await fetch(base + "/api/tool-policies", {
              method: "POST",
              headers: { "Content-Type": "application/json", "Accept": "application/json" },
              body: JSON.stringify({ tool: toolName, policy: sel.value }),
            });
            const payload = await resp.json().catch(() => null);
            if (!resp.ok || !payload || !payload.ok) {
              showUiError("Failed to update tool policy for " + toolName + ": " + (payload && payload.error ? payload.error : "HTTP " + resp.status));
              return;
            }
            clearUiError();
          } catch (err) {
            showUiError("Failed to update tool policy for " + toolName + ": " + readErrorText(err));
          }
        });
      });

      const syncWritesPausedUi = (paused) => {
        const isPaused = Boolean(paused);
        if (writesPausedBanner) writesPausedBanner.hidden = !isPaused;
        if (pauseWritesBtn) {
          pauseWritesBtn.setAttribute("data-paused", isPaused ? "true" : "false");
          pauseWritesBtn.textContent = isPaused ? "恢復寫入" : "暫停寫入";
          pauseWritesBtn.className = isPaused ? "btn approve" : "btn deny";
        }
      };

      if (pauseWritesBtn) {
        pauseWritesBtn.addEventListener("click", async () => {
          const current = pauseWritesBtn.getAttribute("data-paused") === "true";
          const nextPaused = !current;
          try {
            const resp = await fetch(base + "/api/pause-writes", {
              method: "POST",
              headers: { "Content-Type": "application/json", "Accept": "application/json" },
              body: JSON.stringify({ paused: nextPaused }),
            });
            const payload = await resp.json().catch(() => null);
            if (!resp.ok || !payload || !payload.ok) {
              showUiError("Failed to toggle write pause: " + (payload && payload.error ? payload.error : "HTTP " + resp.status));
              return;
            }
            clearUiError();
            syncWritesPausedUi(payload.writesPaused);
          } catch (err) {
            showUiError("Failed to toggle write pause: " + readErrorText(err));
          }
        });
      }

      if (pairingCodeBtn) {
        pairingCodeBtn.addEventListener("click", async () => {
          try {
            const resp = await fetch(base + "/api/pairing-code", {
              method: "POST",
              headers: { "Accept": "application/json" },
            });
            const payload = await resp.json().catch(() => null);
            if (!resp.ok || !payload || !payload.code) {
              showUiError("Failed to generate pairing code: " + (payload && payload.error ? payload.error : "HTTP " + resp.status));
              return;
            }
            clearUiError();
            if (pairingTimer) {
              clearInterval(pairingTimer);
              pairingTimer = null;
            }
            if (pairingCodeValue) pairingCodeValue.textContent = String(payload.code);
            if (pairingCodeBox) pairingCodeBox.hidden = false;
            const updateCountdown = () => {
              const remain = Math.max(0, Math.ceil((Number(payload.expiresAt) - Date.now()) / 1000));
              if (pairingCodeCountdown) {
                pairingCodeCountdown.textContent = remain > 0 ? "剩餘 " + remain + " 秒" : "已過期";
              }
              if (remain <= 0 && pairingTimer) {
                clearInterval(pairingTimer);
                pairingTimer = null;
              }
            };
            updateCountdown();
            pairingTimer = setInterval(updateCountdown, 1000);
          } catch (err) {
            showUiError("Failed to generate pairing code: " + readErrorText(err));
          }
        });
      }

      const el = (tag, cls, text) => {
        const node = document.createElement(tag);
        if (cls) node.className = cls;
        if (text !== undefined) node.textContent = String(text);
        return node;
      };

      const bindHubToggleButtons = (root) => {
        root.querySelectorAll(".hub-toggle-btn").forEach((btn) => {
          btn.addEventListener("click", async () => {
            const id = btn.getAttribute("data-hub-id");
            const current = btn.getAttribute("data-hub-enabled") === "true";
            if (!id) return;
            try {
              const resp = await fetch(base + "/api/hub/toggle", {
                method: "POST",
                headers: { "Content-Type": "application/json", "Accept": "application/json" },
                body: JSON.stringify({ id, enabled: !current }),
              });
              const payload = await resp.json().catch(() => null);
              if (!resp.ok || !payload || !payload.ok) {
                showUiError("Failed to toggle MCP Hub server " + id + ": " + (payload && payload.error ? payload.error : "HTTP " + resp.status));
                return;
              }
              clearUiError();
              if (payload.mcpHub) {
                renderMcpHub(payload.mcpHub);
              }
            } catch (err) {
              showUiError("Failed to toggle MCP Hub server " + id + ": " + readErrorText(err));
            }
          });
        });
      };

      const renderMcpHub = (hub) => {
        if (!liveMcpHub || !hub) return;
        liveMcpHub.replaceChildren();
        const servers = Array.isArray(hub.servers) ? hub.servers : [];
        if (servers.length === 0) {
          liveMcpHub.appendChild(el("p", "empty", hub.enabled ? "MCP Hub enabled, no downstream servers configured." : "MCP Hub is disabled."));
          return;
        }
        for (const s of servers) {
          const row = el("div", "stat-row");
          const stCls = s.status === "connected" ? "badge ok" : s.status === "error" ? "badge bad" : "badge warn";
          row.appendChild(el("span", stCls, String(s.status || "disconnected").toUpperCase()));
          row.appendChild(el("strong", "tool", s.id));
          row.appendChild(el("span", "badge", s.mode));
          if (s.readOnly) row.appendChild(el("span", "badge ok", "RO"));
          row.appendChild(el("span", "meta", String(s.toolsCount || 0) + " tools" + (s.lastError ? " · " + s.lastError : "")));
          const btn = el("button", "btn hub-toggle-btn " + (s.enabled ? "deny" : "approve"), s.enabled ? "Disable" : "Enable");
          btn.type = "button";
          btn.setAttribute("data-hub-id", s.id);
          btn.setAttribute("data-hub-enabled", s.enabled ? "true" : "false");
          row.appendChild(btn);
          liveMcpHub.appendChild(row);
        }
        bindHubToggleButtons(liveMcpHub);
      };

      if (liveMcpHub) bindHubToggleButtons(liveMcpHub);

      const renderTasks = (tasks) => {
        liveTasks.replaceChildren();
        if (!Array.isArray(tasks) || tasks.length === 0) {
          liveTasks.appendChild(el("p", "empty", "No active commands."));
          return;
        }
        for (const t of tasks) {
          const card = el("div", "task-card");
          const head = el("div", "approval-head");
          head.appendChild(el("span", "badge warn", t.backgrounded ? "BG" : "HOLD"));
          head.appendChild(el("strong", "tool", t.commandLine));
          head.appendChild(el("span", "meta", Math.round((t.elapsedMs || 0) / 1000) + "s · " + t.taskId));
          const killBtn = el("button", "btn deny", "Kill");
          killBtn.type = "button";
          killBtn.addEventListener("click", async () => {
            try {
              const resp = await fetch(base + "/api/tasks/kill", {
                method: "POST",
                headers: { "Content-Type": "application/json", "Accept": "application/json" },
                body: JSON.stringify({ sessionId: t.sessionId, taskId: t.taskId }),
              });
              const payload = await resp.json().catch(() => null);
              if (!resp.ok || !payload || !payload.ok) {
                showUiError("Failed to kill task " + t.taskId + ": " + (payload && payload.error ? payload.error : "HTTP " + resp.status));
                return;
              }
              clearUiError();
            } catch (err) {
              showUiError("Failed to kill task " + t.taskId + ": " + readErrorText(err));
            }
          });
          head.appendChild(killBtn);
          card.appendChild(head);
          if (t.last20Lines) {
            card.appendChild(el("pre", "", t.last20Lines));
          }
          liveTasks.appendChild(card);
        }
      };

      const renderApprovals = (items) => {
        liveApprovals.replaceChildren();
        if (!Array.isArray(items) || items.length === 0) {
          liveApprovals.appendChild(el("p", "empty", "No pending HITL approvals."));
          return;
        }
        for (const a of items) {
          const card = el("div", "approval-card");
          const head = el("div", "approval-head");
          head.appendChild(el("span", "badge warn", "PENDING"));
          head.appendChild(el("strong", "tool", a.tool));
          head.appendChild(el("span", "meta", "id " + String(a.id).slice(0, 8)));
          card.appendChild(head);
          card.appendChild(el("pre", "", a.summary));
          const actions = el("div", "approval-actions");
          for (const act of ["approve", "deny"]) {
            const btn = el("button", act === "approve" ? "btn approve" : "btn deny", act === "approve" ? "Approve" : "Deny");
            btn.type = "button";
            btn.addEventListener("click", async () => {
              try {
                const resp = await fetch(base + "/api/approvals/" + encodeURIComponent(a.id) + "/" + act, {
                  method: "POST",
                  headers: { "Accept": "application/json" },
                });
                const payload = await resp.json().catch(() => null);
                if (!resp.ok || !payload || !payload.ok) {
                  showUiError("Failed to " + act + " approval: " + (payload && payload.error ? payload.error : "HTTP " + resp.status));
                  return;
                }
                clearUiError();
              } catch (err) {
                showUiError("Failed to " + act + " approval: " + readErrorText(err));
              }
            });
            actions.appendChild(btn);
          }
          card.appendChild(actions);
          liveApprovals.appendChild(card);
        }
      };

      const renderUnifiedDiff = (container, diffText) => {
        container.replaceChildren();
        const lines = String(diffText || "").split("\\n");
        for (const line of lines) {
          let cls = "diff-line";
          if (line.startsWith("+++") || line.startsWith("---") || line.startsWith("diff --git")) {
            cls += " diff-hdr";
          } else if (line.startsWith("@@")) {
            cls += " diff-hunk";
          } else if (line.startsWith("+")) {
            cls += " diff-add";
          } else if (line.startsWith("-")) {
            cls += " diff-del";
          }
          container.appendChild(el("div", cls, line));
        }
      };

      document.querySelectorAll(".diff-btn").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const targetId = btn.getAttribute("data-diff-target");
          const url = btn.getAttribute("data-diff-url");
          const box = targetId ? document.getElementById(targetId) : null;
          if (!box || !url) return;
          if (!box.hidden) {
            box.hidden = true;
            return;
          }
          box.hidden = false;
          box.replaceChildren(el("div", "diff-line", "Loading diff..."));
          try {
            const resp = await fetch(url, { headers: { "Accept": "application/json" } });
            const payload = await resp.json();
            if (!payload.ok) {
              box.replaceChildren(el("div", "diff-line diff-del", payload.error || "Failed to load diff"));
              return;
            }
            renderUnifiedDiff(box, payload.diffText);
          } catch (err) {
            box.replaceChildren(el("div", "diff-line diff-del", String(err)));
          }
        });
      });

      const renderPlans = (plans) => {
        if (!activePlansPanel || !livePlans) return;
        const list = Array.isArray(plans) ? plans : [];
        if (list.length === 0) {
          activePlansPanel.hidden = true;
          livePlans.replaceChildren(el("p", "empty", "No active execution plans."));
          return;
        }
        activePlansPanel.hidden = false;
        const nodes = list.map((p) => {
          const card = el("div", "plan-card");
          const head = el("div", "plan-head");
          head.appendChild(el("strong", "plan-goal", p.goal || "(Untitled plan)"));
          const meta = el("span", "meta");
          meta.appendChild(document.createTextNode("session "));
          meta.appendChild(el("code", "", String(p.sessionId || "").slice(0, 8)));
          const ts = String(p.updatedAt || "").replace("T", " ").slice(0, 19);
          meta.appendChild(document.createTextNode(" · " + ts + "Z"));
          head.appendChild(meta);
          card.appendChild(head);

          const steps = Array.isArray(p.steps) ? p.steps : [];
          if (steps.length === 0) {
            card.appendChild(el("p", "empty", "No steps recorded."));
          } else {
            const ul = el("ul", "plan-steps");
            steps.forEach((s) => {
              const li = el("li", "plan-step");
              const status = String(s.status || "pending");
              li.appendChild(el("span", "plan-status status-" + status, "[" + status + "]"));
              li.appendChild(document.createTextNode(" "));
              li.appendChild(el("span", "plan-step-title", String(s.title || "")));
              if (s.note) {
                li.appendChild(document.createTextNode(" "));
                li.appendChild(el("span", "plan-step-note", "— " + String(s.note)));
              }
              ul.appendChild(li);
            });
            card.appendChild(ul);
          }

          const findings = Array.isArray(p.findings) ? p.findings : [];
          if (findings.length > 0) {
            const fBox = el("div", "plan-findings");
            fBox.appendChild(el("div", "lbl", "Findings"));
            const ful = document.createElement("ul");
            findings.forEach((f) => {
              ful.appendChild(el("li", "", String(f)));
            });
            fBox.appendChild(ful);
            card.appendChild(fBox);
          }
          return card;
        });
        livePlans.replaceChildren(...nodes);
      };

      const es = new EventSource(base + "/api/events");
      es.addEventListener("open", () => { sseStatus.textContent = "SSE: live"; });
      es.addEventListener("error", () => { sseStatus.textContent = "SSE: reconnecting"; });
      es.addEventListener("plan_updated", (ev) => {
        try {
          const data = JSON.parse(ev.data);
          if (Array.isArray(data.plans)) {
            renderPlans(data.plans);
          }
        } catch (err) {
          showUiError("Failed to parse plan update: " + readErrorText(err));
        }
      });
      es.addEventListener("state", (ev) => {
        try {
          const data = JSON.parse(ev.data);
          liveSessions.textContent = String(data.activeSessions ?? 0);
          if (typeof data.writesPaused === "boolean") {
            syncWritesPausedUi(data.writesPaused);
          }
          if (typeof data.securityProfile === "string") {
            syncProfileUi(data.securityProfile);
          }
          if (data.mcpHub) {
            renderMcpHub(data.mcpHub);
          }
          if (Array.isArray(data.plans)) {
            renderPlans(data.plans);
          }
          renderTasks(data.runningTasks);
          renderApprovals(data.pendingApprovals);
        } catch (err) {
          showUiError("Failed to parse live state update: " + readErrorText(err));
        }
      });
    })();
  </script>
</body>
</html>`;
}
