import { readFileSync } from "node:fs";
import { randomBytes, timingSafeEqual } from "node:crypto";
import express, { type Request, type Response, type Router } from "express";
import type { ActivityStore, BottleneckStats } from "./activity-store.js";
import type { RunningTaskSnapshot } from "./agy-bridge.js";
import type { HitlApprovalRecord, HitlGate } from "./hitl-gate.js";
import { ALLOWED_PREVIEW_MIMES, type ImagePreviewStore } from "./multimodal.js";
import { redactSecrets, resolveSafePath, type PathGuardPolicy } from "./security.js";
import type { CheckpointMeta, CheckpointStore } from "./checkpoint-store.js";
import type { FileSnapshotMeta, SnapshotStore } from "./snapshot-store.js";

export const WORKSPACE_WEB_PATH = "/web";
const SESSION_COOKIE = "devspace_web_session";
const SESSION_TTL_MS = 12 * 60 * 60 * 1_000;
const LOGIN_WINDOW_MS = 15 * 60 * 1_000;
const MAX_FAILED_LOGINS = 10;
const MAX_SSE_CLIENTS = 10;
const SSE_PUSH_MS = 1_000;
const SSE_KEEPALIVE_MS = 15_000;

export interface ActivityWebOptions {
  ownerToken: string;
  activity: ActivityStore;
  hitl?: HitlGate;
  previewStore?: ImagePreviewStore;
  snapshotStore?: SnapshotStore;
  checkpointStore?: CheckpointStore;
  workspace?: string;
  pathGuardPolicy?: PathGuardPolicy;
  withPathWriteLock?: <T>(filePath: string, fn: () => Promise<T>) => Promise<T>;
  listRunningTasks?: () => RunningTaskSnapshot[];
  killRunningTask?: (sessionId: string, taskId: string) => boolean;
  holdMs?: number;
  publicBaseUrl?: string;
  activeMcpSessions: () => number;
}

export type ActivityWebRouter = Router & { close: () => void };

export function createActivityWebRouter(options: ActivityWebOptions): ActivityWebRouter {
  const {
    ownerToken,
    activity,
    hitl,
    previewStore,
    snapshotStore,
    checkpointStore,
    workspace,
    pathGuardPolicy,
    withPathWriteLock,
    listRunningTasks,
    killRunningTask,
    holdMs = 45_000,
    publicBaseUrl,
    activeMcpSessions,
  } = options;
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
  const failedTimestamps: number[] = [];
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
      runningTasks: running,
      pendingApprovals,
    });
  };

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

  const isAuthenticated = (req: Request): boolean => {
    const token = parseCookie(req.header("cookie"), SESSION_COOKIE);
    if (!token) return false;
    const expiresAt = webSessions.get(token);
    if (!expiresAt || expiresAt < Date.now()) {
      webSessions.delete(token);
      return false;
    }
    return true;
  };

  router.post("/login", (req, res) => {
    const now = Date.now();
    while (failedTimestamps.length > 0 && now - failedTimestamps[0]! > LOGIN_WINDOW_MS) {
      failedTimestamps.shift();
    }
    if (failedTimestamps.length >= MAX_FAILED_LOGINS) {
      res.status(429).type("html").send(renderLoginHtml("Too many failed attempts. Try again later."));
      return;
    }

    const candidate = String((req.body as { owner_token?: unknown } | undefined)?.owner_token ?? "");
    if (!safeEquals(candidate, ownerToken)) {
      failedTimestamps.push(now);
      res.status(401).type("html").send(renderLoginHtml("Invalid owner password."));
      return;
    }

    const sessionToken = randomBytes(32).toString("base64url");
    webSessions.set(sessionToken, now + SESSION_TTL_MS);
    const secureAttr = isHttpsRequest(req) ? "; Secure" : "";
    res.setHeader(
      "Set-Cookie",
      `${SESSION_COOKIE}=${sessionToken}; HttpOnly; SameSite=Strict; Path=${WORKSPACE_WEB_PATH}; Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}${secureAttr}`,
    );
    res.redirect(303, `${WORKSPACE_WEB_PATH}/`);
  });

  router.post("/logout", (req, res) => {
    if (!isSameOriginRequest(req, publicBaseHost)) {
      res.status(403).json({ error: "Cross-origin request rejected" });
      return;
    }
    const token = parseCookie(req.header("cookie"), SESSION_COOKIE);
    if (token) webSessions.delete(token);
    res.setHeader(
      "Set-Cookie",
      `${SESSION_COOKIE}=; HttpOnly; SameSite=Strict; Path=${WORKSPACE_WEB_PATH}; Max-Age=0`,
    );
    res.redirect(303, `${WORKSPACE_WEB_PATH}/`);
  });

  router.get("/api/events", (req, res) => {
    if (!isAuthenticated(req)) {
      res.status(401).json({ error: "Unauthorized" });
      return;
    }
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

  router.get("/api/calls", (req, res) => {
    if (!isAuthenticated(req)) {
      res.status(401).json({ error: "Unauthorized" });
      return;
    }
    const sessionFilter = typeof req.query.session === "string" && req.query.session
      ? req.query.session
      : undefined;
    res.json({
      activeSessions: activeMcpSessions(),
      sessions: activity.listSessions(),
      calls: activity.listCalls({ mcpSessionId: sessionFilter, limit: 150 }),
    });
  });

  router.get("/api/stats", (req, res) => {
    if (!isAuthenticated(req)) {
      res.status(401).json({ error: "Unauthorized" });
      return;
    }
    res.json(activity.getBottleneckStats(holdMs));
  });

  router.get("/api/snapshots", (req, res) => {
    if (!isAuthenticated(req)) {
      res.status(401).json({ error: "Unauthorized" });
      return;
    }
    res.json({
      snapshots: snapshotStore ? snapshotStore.listSnapshots(50) : [],
      totalCompressedBytes: snapshotStore ? snapshotStore.totalCompressedBytes() : 0,
    });
  });

  router.get("/api/snapshots/:id/diff", (req, res) => {
    if (!isAuthenticated(req)) {
      res.status(401).json({ error: "Unauthorized" });
      return;
    }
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

  router.get("/api/checkpoints", (req, res) => {
    if (!isAuthenticated(req)) {
      res.status(401).json({ error: "Unauthorized" });
      return;
    }
    res.json({
      checkpoints: checkpointStore ? checkpointStore.listCheckpoints(30) : [],
    });
  });

  router.post("/api/checkpoints", (req, res) => {
    if (!isAuthenticated(req)) {
      res.status(401).json({ error: "Unauthorized" });
      return;
    }
    if (!isSameOriginRequest(req, publicBaseHost)) {
      res.status(403).json({ error: "Cross-origin request rejected" });
      return;
    }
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

  router.get("/api/checkpoints/:id/diff", (req, res) => {
    if (!isAuthenticated(req)) {
      res.status(401).json({ error: "Unauthorized" });
      return;
    }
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

  router.post("/api/checkpoints/:id/undo", async (req, res) => {
    if (!isAuthenticated(req)) {
      res.status(401).json({ error: "Unauthorized" });
      return;
    }
    if (!isSameOriginRequest(req, publicBaseHost)) {
      res.status(403).json({ error: "Cross-origin request rejected" });
      return;
    }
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

  router.post("/api/snapshots/:id/undo", async (req, res) => {
    if (!isAuthenticated(req)) {
      res.status(401).json({ error: "Unauthorized" });
      return;
    }
    if (!isSameOriginRequest(req, publicBaseHost)) {
      res.status(403).json({ error: "Cross-origin request rejected" });
      return;
    }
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

  router.post("/api/tasks/kill", (req, res) => {
    if (!isAuthenticated(req)) {
      res.status(401).json({ error: "Unauthorized" });
      return;
    }
    if (!isSameOriginRequest(req, publicBaseHost)) {
      res.status(403).json({ error: "Cross-origin request rejected" });
      return;
    }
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

  router.get("/api/approvals", (req, res) => {
    if (!isAuthenticated(req)) {
      res.status(401).json({ error: "Unauthorized" });
      return;
    }
    res.json({
      approvals: hitl ? hitl.listApprovals(50) : [],
    });
  });

  const handleApprovalDecision = (decision: "approved" | "denied") => (req: Request, res: Response) => {
    if (!isAuthenticated(req)) {
      res.status(401).json({ error: "Unauthorized" });
      return;
    }
    if (!isSameOriginRequest(req, publicBaseHost)) {
      res.status(403).json({ error: "Cross-origin request rejected" });
      return;
    }
    const id = String(req.params.id ?? "").trim();
    const ok = Boolean(hitl && id && hitl.decide(id, decision));
    if (req.accepts(["json", "html"]) === "json") {
      res.status(ok ? 200 : 404).json({ ok, id, decision });
      return;
    }
    res.redirect(303, `${WORKSPACE_WEB_PATH}/`);
  };

  router.post("/api/approvals/:id/approve", handleApprovalDecision("approved"));
  router.post("/api/approvals/:id/deny", handleApprovalDecision("denied"));

  router.get("/preview/:token", (req, res) => {
    if (!isAuthenticated(req)) {
      res.status(401).json({ error: "Unauthorized" });
      return;
    }
    const token = String(req.params.token ?? "").trim();
    const entry = previewStore?.resolve(token);
    if (!entry || !ALLOWED_PREVIEW_MIMES.has(entry.mimeType)) {
      res.status(404).json({ error: "Preview not found or expired" });
      return;
    }
    try {
      const safePath = pathGuardPolicy
        ? resolveSafePath(entry.path, pathGuardPolicy)
        : entry.path;
      const bytes = readFileSync(safePath);
      res.setHeader("X-Content-Type-Options", "nosniff");
      res.setHeader("Cache-Control", "no-store");
      res.type(entry.mimeType).send(bytes);
    } catch {
      res.status(404).json({ error: "Preview file unavailable" });
    }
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
    const snapshots = snapshotStore ? snapshotStore.listSnapshots(30) : [];
    const stats = activity.getBottleneckStats(holdMs);
    res.status(200).type("html").send(
      renderDashboardHtml({
        activeSessions: activeMcpSessions(),
        selectedSession: sessionFilter,
        sessions,
        calls,
        approvals,
        checkpoints,
        snapshots,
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
  selectedSession?: string;
  sessions: ReturnType<ActivityStore["listSessions"]>;
  calls: ReturnType<ActivityStore["listCalls"]>;
  approvals: HitlApprovalRecord[];
  checkpoints: CheckpointMeta[];
  snapshots: FileSnapshotMeta[];
  stats: BottleneckStats;
}): string {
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
          <strong class="tool">#${c.id}</strong>
          <span class="snap-path">${esc(c.summary)}</span>
          <span class="meta">${c.fileCount} files · ${esc(c.mcpSessionId.slice(0, 8))} · ${new Date(c.createdAt).toISOString().replace("T", " ").slice(0, 19)}Z</span>
          <button class="btn diff-btn" type="button" data-diff-url="${WORKSPACE_WEB_PATH}/api/checkpoints/${c.id}/diff" data-diff-target="ckpt-diff-${c.id}">Diff</button>
          <form method="post" action="${WORKSPACE_WEB_PATH}/api/checkpoints/${c.id}/undo" style="margin:0"><button class="btn" type="submit">Batch Undo</button></form>
        </div>
        <div id="ckpt-diff-${c.id}" class="diff-box" hidden></div>
      </div>`).join("\n");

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
  </style>
</head>
<body>
  <header>
    <h1>DevSpace AGY Control Plane</h1>
    <div class="hdr-right">
      <span>Live sessions: <strong id="live-sessions">${data.activeSessions}</strong></span>
      <span id="sse-status">SSE: connecting</span>
      <a class="btn" href="${WORKSPACE_WEB_PATH}/${data.selectedSession ? `?session=${encodeURIComponent(data.selectedSession)}` : ""}">Refresh</a>
      <form method="post" action="${WORKSPACE_WEB_PATH}/logout" style="margin:0"><button class="btn" type="submit">Sign out</button></form>
    </div>
  </header>
  <div class="container">
    <section class="panel">
      <h2>Live Running / Held Commands</h2>
      <div id="live-tasks"><p class="empty">No active commands.</p></div>
    </section>
    <section class="panel">
      <h2>Pending HITL Approvals</h2>
      <div id="live-approvals">${approvalsHtml}</div>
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

      const el = (tag, cls, text) => {
        const node = document.createElement(tag);
        if (cls) node.className = cls;
        if (text !== undefined) node.textContent = String(text);
        return node;
      };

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
          killBtn.addEventListener("click", () => {
            fetch(base + "/api/tasks/kill", {
              method: "POST",
              headers: { "Content-Type": "application/json", "Accept": "application/json" },
              body: JSON.stringify({ sessionId: t.sessionId, taskId: t.taskId }),
            });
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
            btn.addEventListener("click", () => {
              fetch(base + "/api/approvals/" + encodeURIComponent(a.id) + "/" + act, {
                method: "POST",
                headers: { "Accept": "application/json" },
              });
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

      const es = new EventSource(base + "/api/events");
      es.addEventListener("open", () => { sseStatus.textContent = "SSE: live"; });
      es.addEventListener("error", () => { sseStatus.textContent = "SSE: reconnecting"; });
      es.addEventListener("state", (ev) => {
        try {
          const data = JSON.parse(ev.data);
          liveSessions.textContent = String(data.activeSessions ?? 0);
          renderTasks(data.runningTasks);
          renderApprovals(data.pendingApprovals);
        } catch {}
      });
    })();
  </script>
</body>
</html>`;
}
