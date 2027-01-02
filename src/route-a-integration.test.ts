import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { ActivityStore } from "./activity-store.js";
import { DEFAULT_AGY_EXPOSED_TOOLS } from "./config-schema.js";
import type { ServerConfig } from "./config.js";
import { executeFastTool } from "./fast-tools.js";
import { createServer } from "./server.js";

const TINY_PNG = Buffer.from(
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==",
  "base64",
);

function makeTestConfig(rootDir: string, port: number, ownerToken: string): ServerConfig {
  const stateDir = join(rootDir, "state");
  const wsDefault = join(rootDir, "ws-default");
  const wsBeta = join(rootDir, "ws-beta");
  mkdirSync(stateDir, { recursive: true });
  mkdirSync(wsDefault, { recursive: true });
  mkdirSync(wsBeta, { recursive: true });

  return {
    configDir: join(rootDir, "config"),
    stateDir,
    host: "127.0.0.1",
    port,
    listenPort: port,
    oauth: {
      ownerToken,
      accessTokenTtlSeconds: 3600,
      refreshTokenTtlSeconds: 86400,
      refreshTokenGraceSeconds: 10,
      scopes: ["devspace"],
      allowedResourceUrls: [],
      allowedRedirectHosts: ["localhost", "127.0.0.1"],
    },
    allowedHosts: ["127.0.0.1", "localhost"],
    publicBaseUrl: `http://127.0.0.1:${port}`,
    agy: {
      bin: "agy",
      workspace: wsDefault,
      agyHome: join(stateDir, "agy-home"),
      modelId: "gemini-3.1-pro-preview",
      wireProtocol: "genai",
      holdMs: 5_000,
      callTimeoutMs: 10_000,
      maxTurnsPerSession: 20,
      sessionIdleTtlMs: 600_000,
      exposedTools: [...DEFAULT_AGY_EXPOSED_TOOLS],
      multimodalMode: "text_fallback",
    },
    skills: { enabled: false, paths: [] },
    codeMode: { enabled: false, allowFetch: false, memoryLimitMb: 128, timeoutMs: 15_000 },
    security: {
      profile: "power",
      allowedRoots: [wsDefault, wsBeta],
      deniedPaths: [],
      hitl: {
        enabled: false,
        approvalTtlSeconds: 60,
        protectedBranches: ["main"],
        dangerousCommandPatterns: [],
        protectedWritePaths: [],
      },
    },
    workspaces: {
      beta: {
        path: wsBeta,
        allowedRoots: [wsBeta],
      },
    },
    browser: {
      enabled: true,
      allowedLoopbackPorts: [],
      blockedHosts: [],
      timeoutMs: 10_000,
      idleCloseMs: 30_000,
      maxTextChars: 4_000,
      executablePath: null,
    },
    cfTunnel: {
      enabled: false,
      relayBaseUrl: "https://example.workers.dev",
      relayTokenEnv: "",
      relayToken: "cf-super-secret-relay-token-9876543210",
      pingIntervalMs: 15_000,
      pongTimeoutMs: 8_000,
    },
    ui: { enabled: true },
    activity: { enabled: true, maxCalls: 200 },
    logging: {
      level: "silent",
      format: "json",
      requests: false,
      assets: false,
      toolCalls: false,
      shellCommands: false,
      trustProxy: false,
    },
  };
}

async function loginWebSession(baseUrl: string, ownerToken: string): Promise<string> {
  const res = await fetch(`${baseUrl}/web/login`, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      Origin: baseUrl,
    },
    body: `owner_token=${encodeURIComponent(ownerToken)}`,
    redirect: "manual",
  });
  assert.equal(res.status, 303, "login should redirect with 303");
  const setCookie = res.headers.get("set-cookie") ?? "";
  const match = setCookie.match(/devspace_web_session=[^;]+/);
  assert.ok(match, "login should set devspace_web_session cookie");
  return match[0];
}

test("Route A integration: choice cards, extension bearer auth, workspace lock, local_memory, signed previews, and healthz", async (t) => {
  const rootDir = mkdtempSync(join(tmpdir(), "devspace-route-a-"));
  const ownerToken = "route-a-test-owner-token-1234567890";
  const cfg = makeTestConfig(rootDir, 0, ownerToken);
  const running = await createServer(cfg);
  const httpServer = running.app.listen(0, "127.0.0.1");
  await new Promise<void>((resolveReady) => httpServer.once("listening", resolveReady));
  const addr = httpServer.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  t.after(async () => {
    httpServer.closeAllConnections?.();
    await new Promise<void>((resolveClose) => httpServer.close(() => resolveClose()));
    await running.close();
    rmSync(rootDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  });

  // 1. /healthz exposes workspaceState & cfTunnel without leaking relayToken
  const healthRes = await fetch(`${baseUrl}/healthz`);
  assert.equal(healthRes.status, 200);
  const healthBody = await healthRes.text();
  assert.ok(!healthBody.includes("cf-super-secret-relay-token"), "relayToken must never appear in /healthz");
  const health = JSON.parse(healthBody);
  assert.equal(health.workspaceState.activeWorkspace, "default");
  assert.equal(health.workspaceState.workspaceLocked, false);
  assert.equal(health.cfTunnel.enabled, false);

  // 2. Unauthenticated /web/api/ext/state must return 401 and no wildcard CORS
  const unauthState = await fetch(`${baseUrl}/web/api/ext/state`);
  assert.equal(unauthState.status, 401);
  assert.equal(unauthState.headers.get("access-control-allow-origin"), null);

  // 3. Login via cookie and mint an Extension Bearer token
  const cookie = await loginWebSession(baseUrl, ownerToken);
  const mintRes = await fetch(`${baseUrl}/web/api/extension-token`, {
    method: "POST",
    headers: { Cookie: cookie, Origin: baseUrl, Accept: "application/json" },
  });
  assert.equal(mintRes.status, 200);
  const mintJson = (await mintRes.json()) as { ok: boolean; token: string };
  assert.equal(mintJson.ok, true);
  assert.ok(mintJson.token.startsWith("ds_ext_"));

  // Extension Bearer token cannot mint additional tokens (dashboard session only)
  const mintViaBearer = await fetch(`${baseUrl}/web/api/extension-token`, {
    method: "POST",
    headers: { Authorization: `Bearer ${mintJson.token}`, Accept: "application/json" },
  });
  assert.equal(mintViaBearer.status, 401);

  // Extension Bearer token CAN read /web/api/ext/state without cookies
  const extStateRes = await fetch(`${baseUrl}/web/api/ext/state`, {
    headers: { Authorization: `Bearer ${mintJson.token}` },
  });
  assert.equal(extStateRes.status, 200);
  const extState = (await extStateRes.json()) as {
    ok: boolean;
    workspaceState: { activeWorkspace: string; workspaces: Array<{ name: string }> };
  };
  assert.equal(extState.ok, true);
  assert.equal(extState.workspaceState.activeWorkspace, "default");
  assert.ok(extState.workspaceState.workspaces.some((w) => w.name === "beta"));

  // 4. ask_user_choice end-to-end: AI waits while Extension Bearer submits answer
  const choiceCallPromise = running.bridge.callTool(
    "sess-choice-1",
    "ask_user_choice",
    {
      Title: "Pick deployment target",
      Question: "Which region?",
      Options: ["Tokyo", "Singapore"],
      WaitSec: 10,
    },
  );
  await new Promise((r) => setTimeout(r, 40));
  const pendingChoices = running.bridge.getChoiceStore().listPending();
  assert.equal(pendingChoices.length, 1);
  const promptId = pendingChoices[0]!.id;

  const ansRes = await fetch(`${baseUrl}/web/api/choices/${encodeURIComponent(promptId)}/answer`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${mintJson.token}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      answers: [{ question: "Which region?", selected: ["Tokyo"] }],
      note: "Low latency",
    }),
  });
  assert.equal(ansRes.status, 200);

  const choiceResult = await choiceCallPromise;
  assert.notEqual(choiceResult.isError, true);
  const choiceText = choiceResult.content.map((c) => (c.type === "text" ? c.text : "")).join("\n");
  assert.match(choiceText, /Tokyo/);
  assert.match(choiceText, /Low latency/);

  // 5. local_memory CRUD + readonly/writesPaused protection
  const appendRes = await running.bridge.callTool(
    "sess-mem-1",
    "local_memory",
    { Action: "append", Topic: "beta", Content: "Build command is npm run build" },
  );
  assert.notEqual(appendRes.isError, true);

  running.bridge.setSecurityProfile("readonly");
  const blockedAppend = await running.bridge.callTool(
    "sess-mem-1",
    "local_memory",
    { Action: "append", Topic: "beta", Content: "Should be blocked" },
  );
  assert.equal(blockedAppend.isError, true);
  assert.match(
    blockedAppend.content.map((c) => (c.type === "text" ? c.text : "")).join("\n"),
    /PROFILE_FORBIDDEN/,
  );

  // Read still works in readonly!
  const readMem = await running.bridge.callTool(
    "sess-mem-1",
    "local_memory",
    { Action: "read", Topic: "beta" },
  );
  assert.notEqual(readMem.isError, true);
  assert.match(
    readMem.content.map((c) => (c.type === "text" ? c.text : "")).join("\n"),
    /Build command is npm run build/,
  );
  running.bridge.setSecurityProfile("power");

  // 6. Active Workspace Lock: lock to "beta" -> writes to default blocked, reads to default allowed, writes to beta allowed
  const defaultFile = join(cfg.agy.workspace, "default-note.txt");
  writeFileSync(defaultFile, "hello-default", "utf8");
  const betaFile = join(cfg.workspaces!.beta!.path, "beta-note.txt");

  const lockRes = await fetch(`${baseUrl}/web/api/workspace-lock`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${mintJson.token}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ workspace: "beta", locked: true }),
  });
  assert.equal(lockRes.status, 200);

  const writeBlockedDefault = await running.bridge.callTool(
    "sess-lock-1",
    "write_file",
    { Path: defaultFile, Content: "should fail" },
  );
  assert.equal(writeBlockedDefault.isError, true);
  assert.match(
    writeBlockedDefault.content.map((c) => (c.type === "text" ? c.text : "")).join("\n"),
    /outside allowedRoots/i,
  );

  const readAllowedDefault = await running.bridge.callTool(
    "sess-lock-1",
    "read_file",
    { Path: defaultFile },
  );
  assert.notEqual(readAllowedDefault.isError, true);
  assert.match(
    readAllowedDefault.content.map((c) => (c.type === "text" ? c.text : "")).join("\n"),
    /hello-default/,
  );

  const writeAllowedBeta = await running.bridge.callTool(
    "sess-lock-1",
    "write_file",
    { Path: betaFile, Content: "hello-beta" },
  );
  assert.notEqual(writeAllowedBeta.isError, true);
  assert.equal(readFileSync(betaFile, "utf8"), "hello-beta");

  // Unlock workspace
  const unlockRes = await fetch(`${baseUrl}/web/api/workspace-lock`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${mintJson.token}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ workspace: "default", locked: false }),
  });
  assert.equal(unlockRes.status, 200);

  // 7. Signed Preview Media URLs (/web/preview/:signedToken & /raw)
  const pngPath = join(cfg.agy.workspace, "sample-preview.png");
  const pngBytes = TINY_PNG;
  writeFileSync(pngPath, pngBytes);
  const store = running.bridge.getPreviewMediaStore();
  assert.ok(store, "previewMediaStore must be wired");
  const reg = store.register({
    filePath: pngPath,
    title: "Dashboard Shot",
    width: 1,
    height: 1,
  });

  const viewerRes = await fetch(`${baseUrl}/web/preview/${encodeURIComponent(reg.signedToken)}`);
  assert.equal(viewerRes.status, 200);
  assert.match(viewerRes.headers.get("content-security-policy") ?? "", /default-src 'none'/);
  const viewerHtml = await viewerRes.text();
  assert.match(viewerHtml, /Dashboard Shot/);

  const rawRes = await fetch(`${baseUrl}/web/preview/${encodeURIComponent(reg.signedToken)}/raw`);
  assert.equal(rawRes.status, 200);
  assert.equal(rawRes.headers.get("content-type"), "image/png");
  const rawBuf = Buffer.from(await rawRes.arrayBuffer());
  assert.equal(Buffer.compare(rawBuf, pngBytes), 0);

  // Tampered token rejected
  const badRes = await fetch(`${baseUrl}/web/preview/${encodeURIComponent(reg.signedToken + "00")}`);
  assert.equal(badRes.status, 404);

  // 8. Revoking extension tokens invalidates Bearer token immediately
  const revokeRes = await fetch(`${baseUrl}/web/api/extension-token`, {
    method: "DELETE",
    headers: { Cookie: cookie, Origin: baseUrl, Accept: "application/json" },
  });
  assert.equal(revokeRes.status, 200);
  const afterRevoke = await fetch(`${baseUrl}/web/api/ext/state`, {
    headers: { Authorization: `Bearer ${mintJson.token}` },
  });
  assert.equal(afterRevoke.status, 401);
});

test("Route A regressions: locked allowedWriteGlobs anti-bypass, cfTunnel CSRF allowlist, SQLite token persistence, and 409 duplicate choice answer", async (t) => {
  const rootDir = mkdtempSync(join(tmpdir(), "devspace-route-a-reg-"));
  const ownerToken = "reg-owner-pass-001";
  const cfg = makeTestConfig(rootDir, 0, ownerToken);
  cfg.workspaces!.beta!.allowedWriteGlobs = ["src/**"];
  cfg.cfTunnel = {
    enabled: true,
    relayBaseUrl: "https://relay.example.workers.dev",
    relayTokenEnv: "",
    relayToken: "reg-relay-pass-001",
    pingIntervalMs: 15_000,
    pongTimeoutMs: 8_000,
  };

  let running = await createServer(cfg);
  let httpServer = running.app.listen(0, "127.0.0.1");
  await new Promise<void>((resolveReady) => httpServer.once("listening", resolveReady));
  let addr = httpServer.address() as AddressInfo;
  let baseUrl = `http://127.0.0.1:${addr.port}`;

  t.after(async () => {
    httpServer.closeAllConnections?.();
    await new Promise<void>((resolveClose) => httpServer.close(() => resolveClose()));
    await running.close();
    rmSync(rootDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  });

  // #1: Lock to beta with allowedWriteGlobs: ["src/**"], try bypassing with Workspace: "default"
  running.bridge.setActiveWorkspaceLock("beta", true);
  const betaRootFile = join(cfg.workspaces!.beta!.path, "root-blocked.txt");
  const betaSrcFile = join(cfg.workspaces!.beta!.path, "src", "ok.txt");
  mkdirSync(join(cfg.workspaces!.beta!.path, "src"), { recursive: true });

  const bypassAttempt = await running.bridge.callTool(
    "sess-fence-1",
    "write_file",
    { Workspace: "default", Path: betaRootFile, Content: "should-be-blocked" },
  );
  assert.equal(bypassAttempt.isError, true, "Workspace: default must not bypass locked beta allowedWriteGlobs");

  const allowedWrite = await running.bridge.callTool(
    "sess-fence-1",
    "write_file",
    { Workspace: "default", Path: betaSrcFile, Content: "allowed-in-src" },
  );
  assert.notEqual(allowedWrite.isError, true);
  assert.equal(readFileSync(betaSrcFile, "utf8"), "allowed-in-src");

  // #4: cfTunnel enabled -> Origin: https://relay.example.workers.dev passes CSRF check on /web/api/pause-writes
  const cookie = await loginWebSession(baseUrl, ownerToken);
  const cfOriginRes = await fetch(`${baseUrl}/web/api/pause-writes`, {
    method: "POST",
    headers: {
      Cookie: cookie,
      Origin: "https://relay.example.workers.dev",
      "Content-Type": "application/json",
      Accept: "application/json",
    },
    body: JSON.stringify({ paused: true }),
  });
  assert.equal(cfOriginRes.status, 200);
  const cfOriginJson = (await cfOriginRes.json()) as { ok: boolean; writesPaused: boolean };
  assert.equal(cfOriginJson.ok, true);
  assert.equal(cfOriginJson.writesPaused, true);

  // #9: Answering an already-answered choice card returns 409 (not 404)
  const prompt = running.bridge.getChoiceStore().createPrompt({
    sessionId: "sess-dup-choice",
    title: "Duplicate test",
    questions: [{ question: "Pick one", options: ["A", "B"] }],
  });
  const firstAns = await fetch(`${baseUrl}/web/api/choices/${encodeURIComponent(prompt.id)}/answer`, {
    method: "POST",
    headers: {
      Cookie: cookie,
      Origin: baseUrl,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ answers: [{ question: "Pick one", selected: ["A"] }] }),
  });
  assert.equal(firstAns.status, 200);

  const dupAns = await fetch(`${baseUrl}/web/api/choices/${encodeURIComponent(prompt.id)}/answer`, {
    method: "POST",
    headers: {
      Cookie: cookie,
      Origin: baseUrl,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ answers: [{ question: "Pick one", selected: ["B"] }] }),
  });
  assert.equal(dupAns.status, 409);
  const dupJson = (await dupAns.json()) as { ok: boolean; status: string; error: string };
  assert.equal(dupJson.ok, false);
  assert.equal(dupJson.status, "answered");

  // #5: Extension Bearer token persists in SQLite across createServer restart on same stateDir
  const mintRes = await fetch(`${baseUrl}/web/api/extension-token`, {
    method: "POST",
    headers: { Cookie: cookie, Origin: baseUrl, Accept: "application/json" },
  });
  assert.equal(mintRes.status, 200);
  const { token: persistedToken } = (await mintRes.json()) as { ok: boolean; token: string };
  assert.ok(persistedToken.startsWith("ds_ext_"));

  // Shut down first server instance and restart a fresh instance on the same stateDir
  httpServer.closeAllConnections?.();
  await new Promise<void>((resolveClose) => httpServer.close(() => resolveClose()));
  await running.close();

  running = await createServer(cfg);
  httpServer = running.app.listen(0, "127.0.0.1");
  await new Promise<void>((resolveReady) => httpServer.once("listening", resolveReady));
  addr = httpServer.address() as AddressInfo;
  baseUrl = `http://127.0.0.1:${addr.port}`;

  const persistedCheck = await fetch(`${baseUrl}/web/api/ext/state`, {
    headers: { Authorization: `Bearer ${persistedToken}` },
  });
  assert.equal(persistedCheck.status, 200, "extension token must remain valid after server restart via SQLite");
  const persistedJson = (await persistedCheck.json()) as {
    ok: boolean;
    recentCalls: Array<{ tool: string; label: string; summary: string; durationMs: number; isError: boolean }>;
  };
  assert.equal(persistedJson.ok, true);
  assert.ok(Array.isArray(persistedJson.recentCalls), "ext/state must include recentCalls array");

  // Record a tool call with a secret-like token and verify recentCalls exposes human label + redacts secrets
  const testActivity = new ActivityStore(cfg.stateDir);
  try {
    testActivity.recordCall({
      mcpSessionId: "sess-recent-1",
      tool: "read_file",
      args: { Path: "/workspace/demo/src/app.ts" },
      outputText: "ok",
      durationMs: 42,
      isError: false,
    });
    testActivity.recordCall({
      mcpSessionId: "sess-recent-1",
      tool: "run_command",
      args: {
        toolSummary: "Deploy with token ghp_1234567890abcdefghijklmnopqrstuvwx",
        CommandLine: "echo ghp_1234567890abcdefghijklmnopqrstuvwx",
      },
      outputText: "done ghp_1234567890abcdefghijklmnopqrstuvwx",
      durationMs: 1200,
      isError: false,
    });
    testActivity.recordCall({
      mcpSessionId: "sess-recent-1",
      tool: "manage_plan",
      args: { Action: "set", Goal: "重構認證模組" },
      outputText: "ok",
      durationMs: 15,
      isError: false,
    });
    testActivity.recordCall({
      mcpSessionId: "sess-recent-1",
      tool: "preview_web",
      args: { Url: "https://example.com/demo" },
      outputText: "ok",
      durationMs: 250,
      isError: false,
    });
    testActivity.recordCall({
      mcpSessionId: "sess-recent-1",
      tool: "apply_edits",
      args: { edits: [{ path: "/workspace/demo/src/foo.ts", hunks: [] }] },
      outputText: "ok",
      durationMs: 35,
      isError: false,
    });
    testActivity.recordCall({
      mcpSessionId: "sess-recent-1",
      tool: "write_file",
      args: { Path: "/workspace/demo/src/huge.ts", Content: "x".repeat(9000) },
      outputText: "ok",
      durationMs: 60,
      isError: false,
    });
    testActivity.recordCall({
      mcpSessionId: "sess-recent-1",
      tool: "execute",
      args: {
        code: "const a = await tools.read_file({ Path: '/workspace/demo/src/a.ts' });\nconst b = await tools.batch_search({ queries: [] });\nreturn { a, b };",
      },
      outputText: "{\"ok\":true}",
      durationMs: 95,
      isError: false,
    });
    testActivity.recordCall({
      mcpSessionId: "sess-recent-1",
      tool: "execute",
      args: {
        toolSummary: "批次讀取並比對設定檔",
        code: "const cfg = await tools.read_file({ Path: '/workspace/demo/config.json' });\nreturn cfg;",
      },
      outputText: "{\"ok\":true}",
      durationMs: 80,
      isError: false,
    });
  } finally {
    testActivity.close();
  }

  const recentRes = await fetch(`${baseUrl}/web/api/ext/state`, {
    headers: { Authorization: `Bearer ${persistedToken}` },
  });
  assert.equal(recentRes.status, 200);
  const recentJson = (await recentRes.json()) as {
    recentCalls: Array<{
      tool: string;
      label: string;
      summary: string;
      detail?: string;
      outputSnippet?: string;
      durationMs: number;
      isError: boolean;
    }>;
  };
  assert.ok(recentJson.recentCalls.length >= 8);
  const byTool = new Map(recentJson.recentCalls.map((c) => [c.tool, c]));
  const runCmdCall = byTool.get("run_command");
  assert.equal(runCmdCall?.label, "執行指令");
  assert.ok(runCmdCall?.summary && !runCmdCall.summary.includes("ghp_1234567890"), "recentCalls summary must redact secrets");
  assert.ok(runCmdCall?.detail && runCmdCall.detail.includes("echo"), "run_command recentCall must include CommandLine detail");
  assert.ok(!runCmdCall!.detail!.includes("ghp_1234567890"), "recentCalls detail must redact secrets");
  assert.ok(runCmdCall?.outputSnippet && runCmdCall.outputSnippet.includes("done"), "run_command recentCall must include outputSnippet");
  assert.ok(!runCmdCall!.outputSnippet!.includes("ghp_1234567890"), "recentCalls outputSnippet must redact secrets");
  assert.equal(byTool.get("read_file")?.label, "讀取檔案");
  assert.equal(byTool.get("read_file")?.summary, "src/app.ts");
  assert.equal(byTool.get("manage_plan")?.label, "更新計畫");
  assert.equal(byTool.get("manage_plan")?.summary, "重構認證模組");
  assert.equal(byTool.get("preview_web")?.label, "預覽網頁");
  assert.equal(byTool.get("preview_web")?.summary, "https://example.com/demo");
  assert.equal(byTool.get("apply_edits")?.label, "多檔原子修改");
  assert.equal(byTool.get("apply_edits")?.summary, "src/foo.ts");
  assert.equal(byTool.get("write_file")?.label, "寫入檔案");
  assert.equal(byTool.get("write_file")?.summary, "src/huge.ts");

  const execCalls = recentJson.recentCalls.filter((c) => c.tool === "execute");
  assert.equal(execCalls.length, 2, "should include both execute calls");
  const execWithSummary = execCalls.find((c) => c.summary === "批次讀取並比對設定檔");
  assert.ok(execWithSummary, "execute call with toolSummary should prefer toolSummary");
  assert.equal(execWithSummary?.label, "批次腳本");
  assert.ok(execWithSummary?.detail?.includes("config.json"), "execute call with toolSummary should include code detail");
  const execWithoutSummary = execCalls.find((c) => c !== execWithSummary);
  assert.ok(execWithoutSummary, "execute call without toolSummary should exist");
  assert.equal(execWithoutSummary?.label, "批次腳本");
  assert.ok(execWithoutSummary!.summary.length > 0, "execute summary must not be empty");
  assert.ok(
    execWithoutSummary!.summary.includes("讀取檔案") && execWithoutSummary!.summary.includes("搜尋程式碼"),
    `execute fallback summary should identify Chinese tool labels, got: ${execWithoutSummary!.summary}`,
  );
  assert.ok(execWithoutSummary?.detail?.includes("tools.read_file"), "execute call without toolSummary should include code detail");

  // Extension Bearer token must pass auth + CSRF when invoking POST /web/api/tasks/kill
  const killRes = await fetch(`${baseUrl}/web/api/tasks/kill`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${persistedToken}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ sessionId: "none", taskId: "none" }),
  });
  assert.equal(killRes.status, 404, "extension bearer token should reach kill handler (404 for unknown task, not 401/403)");
  const killJson = (await killRes.json()) as { ok: boolean };
  assert.equal(killJson.ok, false);
});

test("Route A regressions: toolSummary stripping in fast tools, single-pass truncated JSON decoding, and non-duplicated unmapped summaries", async (t) => {
  const rootDir = mkdtempSync(join(tmpdir(), "devspace-route-a-recent-"));
  const ownerToken = "reg-owner-pass-002";
  const cfg = makeTestConfig(rootDir, 0, ownerToken);
  const running = await createServer(cfg);
  const httpServer = running.app.listen(0, "127.0.0.1");
  await new Promise<void>((resolveReady) => httpServer.once("listening", resolveReady));
  const addr = httpServer.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  t.after(async () => {
    httpServer.closeAllConnections?.();
    await new Promise<void>((resolveClose) => httpServer.close(() => resolveClose()));
    await running.close();
    rmSync(rootDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  });

  // 1. executeFastTool strips toolSummary cleanly before vendored schema validation
  const sampleFile = join(cfg.agy.workspace, "sample.txt");
  writeFileSync(sampleFile, "hello from fast tool test\n", "utf8");
  const fastRes = await executeFastTool(
    "batch_search",
    {
      toolSummary: "搜尋關鍵字",
      queries: [{ type: "text", pattern: "hello" }],
    },
    {
      mcpSessionId: "sess-fast-strip-1",
      workspace: cfg.agy.workspace,
      holdMs: 5_000,
      withFileWriteLock: async (_filePath, fn) => fn(),
    },
  );
  assert.notEqual(fastRes.isError, true, "batch_search with toolSummary must not fail schema validation");
  const fastText = fastRes.content.map((c) => (c.type === "text" ? c.text : "")).join("\n");
  assert.match(fastText, /hello from fast tool test/);

  // 2. Record truncated & unmapped calls in a clean DB (6 calls <= listRecentCallMeta(8))
  const testActivity = new ActivityStore(cfg.stateDir);
  try {
    const longExecuteCode = [
      "// 檢查 ghp_1234567890abcdefghijklmnopqrstuvwx",
      'const doc = await tools.read_file({ Path: "D:\\Tempwork\\notes.txt" });',
      `const pad = "${"a".repeat(9_000)}";`,
      "return { doc, pad };",
    ].join("\n");
    testActivity.recordCall({
      mcpSessionId: "sess-reg-2",
      tool: "execute",
      args: { code: longExecuteCode },
      outputText: "{\"ok\":true}",
      durationMs: 90,
      isError: false,
    });
    testActivity.recordCall({
      mcpSessionId: "sess-reg-2",
      tool: "write_file",
      args: {
        Path: "D:\\Tempwork\\new_notes.ts",
        Content: "x".repeat(9_000),
      },
      outputText: "ok",
      durationMs: 45,
      isError: false,
    });
    testActivity.recordCall({
      mcpSessionId: "sess-reg-2",
      tool: "run_command",
      args: {
        CommandLine: `echo start_win_path D:\\Tempwork\\notes.txt && echo ${"z".repeat(9_000)}`,
      },
      outputText: "ok",
      durationMs: 120,
      isError: false,
    });
    testActivity.recordCall({
      mcpSessionId: "sess-reg-2",
      tool: "poll_execution",
      args: { execution_id: "exec-1234567890ab" },
      outputText: "running",
      durationMs: 10,
      isError: false,
    });
    testActivity.recordCall({
      mcpSessionId: "sess-reg-2",
      tool: "hub_call",
      args: { server: "docs", tool: "search" },
      outputText: "results",
      durationMs: 25,
      isError: false,
    });
    testActivity.recordCall({
      mcpSessionId: "sess-reg-2",
      tool: "oauth_revoke_all",
      args: {},
      outputText: "revoked",
      durationMs: 5,
      isError: false,
    });
  } finally {
    testActivity.close();
  }

  const cookie = await loginWebSession(baseUrl, ownerToken);
  const mintRes = await fetch(`${baseUrl}/web/api/extension-token`, {
    method: "POST",
    headers: { Cookie: cookie, Origin: baseUrl, Accept: "application/json" },
  });
  assert.equal(mintRes.status, 200);
  const { token } = (await mintRes.json()) as { ok: boolean; token: string };

  const stateRes = await fetch(`${baseUrl}/web/api/ext/state`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  assert.equal(stateRes.status, 200);
  const stateJson = (await stateRes.json()) as {
    recentCalls: Array<{
      tool: string;
      label: string;
      summary: string;
      detail?: string;
      outputSnippet?: string;
      durationMs: number;
      isError: boolean;
    }>;
  };
  const byTool = new Map(stateJson.recentCalls.map((c) => [c.tool, c]));

  // Truncated >8000-char execute: Chinese summary, intact Windows path in detail, redacted secret
  const execCall = byTool.get("execute");
  assert.ok(execCall, "truncated execute call should be present");
  assert.equal(execCall.label, "批次腳本");
  assert.ok(execCall.summary.length > 0 && /[\u4e00-\u9fff]/.test(execCall.summary), `expected non-empty Chinese summary, got: ${execCall.summary}`);
  assert.ok(execCall.detail?.includes("D:\\Tempwork\\notes.txt"), `expected intact Windows path in execute detail, got: ${execCall.detail}`);
  assert.ok(!execCall.summary.includes("ghp_1234567890"), "execute summary must redact secrets");
  assert.ok(!execCall.detail!.includes("ghp_1234567890"), "execute detail must redact secrets");

  // Truncated >8000-char write_file: intact full Windows path in detail (no \n -> space corruption)
  const writeCall = byTool.get("write_file");
  assert.ok(writeCall, "truncated write_file call should be present");
  assert.equal(writeCall.label, "寫入檔案");
  assert.equal(writeCall.summary, "Tempwork/new_notes.ts");
  assert.equal(writeCall.detail, "D:\\Tempwork\\new_notes.ts");

  // Truncated >8000-char run_command (cut off mid-CommandLine): keeps both summary and detail
  const runCmdCall = byTool.get("run_command");
  assert.ok(runCmdCall, "truncated run_command call should be present");
  assert.equal(runCmdCall.label, "執行指令");
  assert.ok(runCmdCall.summary.includes("echo start_win_path D:\\Tempwork\\notes.txt"), `expected run_command summary prefix, got: ${runCmdCall.summary}`);
  assert.ok(runCmdCall.detail?.includes("echo start_win_path D:\\Tempwork\\notes.txt"), `expected run_command detail prefix, got: ${runCmdCall.detail}`);

  // Unmapped tools must not duplicate their label in summary
  const pollCall = byTool.get("poll_execution");
  assert.ok(pollCall, "poll_execution call should be present");
  assert.equal(pollCall.label, "查詢批次腳本");
  assert.equal(pollCall.summary, "exec-1234567");
  assert.notEqual(pollCall.summary, pollCall.label);

  const hubCall = byTool.get("hub_call");
  assert.ok(hubCall, "hub_call should be present");
  assert.equal(hubCall.label, "呼叫外部工具");
  assert.equal(hubCall.summary, "docs / search");
  assert.notEqual(hubCall.summary, hubCall.label);

  const revokeCall = byTool.get("oauth_revoke_all");
  assert.ok(revokeCall, "oauth_revoke_all call should be present");
  assert.equal(revokeCall.label, "全部工作階段吊銷");
  assert.equal(revokeCall.summary, "");
  assert.notEqual(revokeCall.summary, revokeCall.label);
});
