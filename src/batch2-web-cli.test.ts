import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import express from "express";
import { ActivityStore } from "./activity-store.js";
import { createActivityWebRouter, WORKSPACE_WEB_PATH } from "./activity-web.js";
import { CheckpointStore } from "./checkpoint-store.js";
import { isNodeVersionSupported, sanitizeConfigForDisplay } from "./cli.js";
import type { ServerConfig } from "./config.js";
import { openDatabase } from "./db/client.js";
import { SqliteOAuthStore } from "./oauth-store.js";
import { createServer } from "./server.js";
import { SnapshotStore } from "./snapshot-store.js";

function makeTempDir(prefix: string): string {
  return mkdtempSync(join(tmpdir(), prefix));
}

function makeMinimalServerConfig(dir: string, ws: string, stateDir: string, ownerToken: string): ServerConfig {
  return {
    configDir: dir,
    host: "127.0.0.1",
    port: 0,
    listenPort: 0,
    publicBaseUrl: "http://127.0.0.1:18777",
    allowedHosts: ["*"],
    stateDir,
    oauth: {
      ownerToken,
      accessTokenTtlSeconds: 3600,
      refreshTokenTtlSeconds: 86400,
      scopes: ["devspace"],
      allowedResourceUrls: ["http://127.0.0.1:18777/mcp"],
      allowedRedirectHosts: ["127.0.0.1", "localhost"],
    },
    agy: {
      bin: "agy",
      workspace: ws,
      agyHome: join(stateDir, "agy-home"),
      modelId: "gemini-2.5-pro",
      wireProtocol: "genai",
      holdMs: 3000,
      callTimeoutMs: 30000,
      maxTurnsPerSession: 50,
      sessionIdleTtlMs: 300000,
      exposedTools: ["read_file", "write_file"],
    },
    codeMode: { enabled: false, allowFetch: false, memoryLimitMb: 128, timeoutMs: 30000 },
    skills: { enabled: false, paths: [] },
    security: {
      profile: "power",
      allowedRoots: [ws],
      deniedPaths: [],
      hitl: {
        enabled: false,
        approvalTtlSeconds: 60,
        protectedBranches: [],
        dangerousCommandPatterns: [],
        protectedWritePaths: [],
      },
    },
    activity: { enabled: true, maxCalls: 100 },
    ui: { enabled: true },
    logging: {
      level: "error",
      format: "json",
      requests: false,
      assets: false,
      toolCalls: false,
      shellCommands: false,
      trustProxy: false,
    },
  };
}

async function loginWeb(base: string, ownerToken: string): Promise<string> {
  const resp = await fetch(`${base}${WORKSPACE_WEB_PATH}/login`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: `owner_token=${encodeURIComponent(ownerToken)}`,
    redirect: "manual",
  });
  assert.equal(resp.status, 303);
  const setCookie = resp.headers.get("set-cookie") ?? "";
  const pair = setCookie.split(";")[0] ?? "";
  assert.ok(pair.startsWith("devspace_web_session="), `Expected session cookie, got: ${setCookie}`);
  return pair;
}

// ---------------------------------------------------------------------------
// 1. CLI config show redaction & native semver check
// ---------------------------------------------------------------------------
test("CLI: sanitizeConfigForDisplay redacts mcpHub.servers[].env and secrets without mutating original config", () => {
  const original = {
    server: {
      host: "127.0.0.1",
      port: 8787,
      publicBaseUrl: "https://dev.example.com",
    },
    oauth: {
      ownerToken: "super-secret-owner-token-12345",
    },
    agy: {
      workspace: "C:/projects/demo",
      multimodal: {
        visionApi: {
          endpoint: "https://api.example.com/v1",
          apiKey: "sk-live-vision-secret-99999",
        },
      },
    },
    mcpHub: {
      enabled: true,
      servers: [
        {
          id: "github",
          command: "npx",
          args: ["-y", "@modelcontextprotocol/server-github"],
          env: {
            GITHUB_PERSONAL_ACCESS_TOKEN: "ghp_1234567890abcdef1234567890abcdef1234",
            CUSTOM_SECRET: "my-custom-secret-value",
          },
        },
      ],
    },
    nested: {
      password: "db-password-42",
      authorization: "Bearer top-secret-jwt",
      keepMe: "plain-text-value",
    },
  };

  const snapshotBefore = JSON.stringify(original);
  const redacted = sanitizeConfigForDisplay(original) as typeof original;

  // Original config must remain completely untouched
  assert.equal(JSON.stringify(original), snapshotBefore);

  // Non-sensitive fields preserved
  assert.equal(redacted.server.host, "127.0.0.1");
  assert.equal(redacted.server.port, 8787);
  assert.equal(redacted.mcpHub.servers[0]?.id, "github");
  assert.equal(redacted.nested.keepMe, "plain-text-value");

  // Sensitive fields and env maps redacted
  assert.equal(redacted.oauth.ownerToken, "[REDACTED:SECRET]");
  assert.equal(redacted.agy.multimodal.visionApi.apiKey, "[REDACTED:SECRET]");
  assert.equal(redacted.mcpHub.servers[0]?.env.GITHUB_PERSONAL_ACCESS_TOKEN, "[REDACTED:ENV]");
  assert.equal(redacted.mcpHub.servers[0]?.env.CUSTOM_SECRET, "[REDACTED:ENV]");
  assert.equal(redacted.nested.password, "[REDACTED:SECRET]");
  assert.equal(redacted.nested.authorization, "[REDACTED:SECRET]");

  const serialized = JSON.stringify(redacted);
  assert.equal(serialized.includes("super-secret-owner-token-12345"), false);
  assert.equal(serialized.includes("sk-live-vision-secret-99999"), false);
  assert.equal(serialized.includes("ghp_1234567890abcdef1234567890abcdef1234"), false);
  assert.equal(serialized.includes("my-custom-secret-value"), false);
  assert.equal(serialized.includes("db-password-42"), false);
  assert.equal(serialized.includes("top-secret-jwt"), false);
});

test("CLI: `config show` subprocess never leaks mcpHub env or visionApi.apiKey", () => {
  const dir = makeTempDir("devspace-cli-show-");
  try {
    writeFileSync(
      join(dir, "config.jsonc"),
      JSON.stringify(
        {
          configVersion: 1,
          agy: {
            multimodal: {
              visionApi: {
                apiKey: "sk-cli-test-vision-key-secret",
              },
            },
          },
          mcpHub: {
            enabled: true,
            servers: [
              {
                id: "my-mcp",
                command: "node",
                env: {
                  API_TOKEN: "tok-cli-secret-env-value",
                },
              },
            ],
          },
        },
        null,
        2,
      ),
      "utf8",
    );

    const cliPath = resolve("src/cli.ts");
    const stdout = execFileSync(process.execPath, ["--import", "tsx", cliPath, "config", "show"], {
      encoding: "utf8",
      env: { ...process.env, DEVSPACE_CONFIG_DIR: dir },
      stdio: ["ignore", "pipe", "pipe"],
    });

    assert.equal(stdout.includes("sk-cli-test-vision-key-secret"), false);
    assert.equal(stdout.includes("tok-cli-secret-env-value"), false);
    assert.match(stdout, /\[REDACTED:ENV\]/);
    assert.match(stdout, /\[REDACTED:SECRET\]/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("CLI: native isNodeVersionSupported enforces semver ranges accurately", () => {
  assert.equal(isNodeVersionSupported("22.5.0", ">=22.5.0"), true);
  assert.equal(isNodeVersionSupported("22.4.9", ">=22.5.0"), false);
  assert.equal(isNodeVersionSupported("23.0.0", ">=22.5.0"), true);

  assert.equal(isNodeVersionSupported("22.19.0", ">=22.19 <27"), true);
  assert.equal(isNodeVersionSupported("22.18.9", ">=22.19 <27"), false);
  assert.equal(isNodeVersionSupported("24.2.1", ">=22.19 <27"), true);
  assert.equal(isNodeVersionSupported("26.99.99", ">=22.19 <27"), true);
  assert.equal(isNodeVersionSupported("27.0.0", ">=22.19 <27"), false);
  assert.equal(isNodeVersionSupported("20.18.0", ">=22.19 <27"), false);
  assert.equal(isNodeVersionSupported("not-a-version", ">=22.5.0"), false);
});

// ---------------------------------------------------------------------------
// 2. Bounded webSessions: expiration pruning & oldest-session cap eviction
// ---------------------------------------------------------------------------
test("Web UI: webSessions prunes expired sessions and evicts oldest session on cap overflow", async () => {
  const dir = makeTempDir("devspace-web-sessions-");
  const activity = new ActivityStore(dir, 50);
  const ownerToken = "owner-token-session-bounds";

  const router = createActivityWebRouter({
    ownerToken,
    activity,
    activeMcpSessions: () => 0,
    maxWebSessions: 3,
    sessionTtlMs: 250,
  });
  const app = express();
  app.use(WORKSPACE_WEB_PATH, router);

  const httpServer = await new Promise<import("node:http").Server>((res) => {
    const s = app.listen(0, "127.0.0.1", () => res(s));
  });
  const port = (httpServer.address() as AddressInfo).port;
  const base = `http://127.0.0.1:${port}`;

  try {
    // Create 4 sessions when maxWebSessions is 3 -> session 1 must be evicted
    const c1 = await loginWeb(base, ownerToken);
    const c2 = await loginWeb(base, ownerToken);
    const c3 = await loginWeb(base, ownerToken);
    const c4 = await loginWeb(base, ownerToken);

    assert.equal(
      (await fetch(`${base}${WORKSPACE_WEB_PATH}/api/calls`, { headers: { Cookie: c1 } })).status,
      401,
      "Oldest session c1 must be evicted when cap is exceeded",
    );
    assert.equal((await fetch(`${base}${WORKSPACE_WEB_PATH}/api/calls`, { headers: { Cookie: c2 } })).status, 200);
    assert.equal((await fetch(`${base}${WORKSPACE_WEB_PATH}/api/calls`, { headers: { Cookie: c3 } })).status, 200);
    assert.equal((await fetch(`${base}${WORKSPACE_WEB_PATH}/api/calls`, { headers: { Cookie: c4 } })).status, 200);

    // Wait for TTL (250ms) to expire -> all previous sessions must be pruned
    await new Promise((r) => setTimeout(r, 320));
    assert.equal(
      (await fetch(`${base}${WORKSPACE_WEB_PATH}/api/calls`, { headers: { Cookie: c4 } })).status,
      401,
      "Expired session c4 must be pruned and rejected",
    );

    // After expiration pruning, 3 fresh logins must all remain valid
    const fresh1 = await loginWeb(base, ownerToken);
    const fresh2 = await loginWeb(base, ownerToken);
    const fresh3 = await loginWeb(base, ownerToken);
    assert.equal((await fetch(`${base}${WORKSPACE_WEB_PATH}/api/calls`, { headers: { Cookie: fresh1 } })).status, 200);
    assert.equal((await fetch(`${base}${WORKSPACE_WEB_PATH}/api/calls`, { headers: { Cookie: fresh2 } })).status, 200);
    assert.equal((await fetch(`${base}${WORKSPACE_WEB_PATH}/api/calls`, { headers: { Cookie: fresh3 } })).status, 200);
  } finally {
    router.close();
    httpServer.closeAllConnections?.();
    await new Promise<void>((res) => httpServer.close(() => res()));
    activity.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 3. Middleware auth (401) + CSRF (403) + HTML error banner & zero empty catch {}
// ---------------------------------------------------------------------------
test("Web UI: extracted middleware enforces 401 auth and 403 same-origin CSRF, and HTML exposes visible error banner with zero empty catch blocks", async () => {
  const dir = makeTempDir("devspace-web-mw-");
  const ws = join(dir, "ws");
  mkdirSync(ws, { recursive: true });
  const sharedDb = openDatabase(dir);
  const activity = new ActivityStore(sharedDb, 50);
  const snapshotStore = new SnapshotStore(sharedDb);
  const checkpointStore = new CheckpointStore(sharedDb, snapshotStore);
  const ownerToken = "owner-token-middleware-test";

  let writesPaused = false;
  const policies: Record<string, "allow" | "ask" | "deny"> = {};

  const router = createActivityWebRouter({
    ownerToken,
    activity,
    snapshotStore,
    checkpointStore,
    workspace: ws,
    activeMcpSessions: () => 1,
    isWritesPaused: () => writesPaused,
    setWritesPaused: (p) => { writesPaused = p; },
    getToolPolicies: () => ({ ...policies }),
    setToolPolicy: (tool, policy) => {
      if (policy === null || policy === "default") delete policies[tool];
      else policies[tool] = policy;
    },
    listKnownTools: () => ["read_file", "write_file"],
    createPairingCode: (ttlSec = 120) => ({ code: "ABCD-EFGH", expiresAt: Date.now() + ttlSec * 1000, ttlSec }),
  });

  const app = express();
  app.use(WORKSPACE_WEB_PATH, router);
  const httpServer = await new Promise<import("node:http").Server>((res) => {
    const s = app.listen(0, "127.0.0.1", () => res(s));
  });
  const port = (httpServer.address() as AddressInfo).port;
  const base = `http://127.0.0.1:${port}`;

  try {
    // 1. Unauthenticated requests -> 401 across GET & POST API routes
    for (const path of ["/api/calls", "/api/stats", "/api/plans", "/api/snapshots", "/api/checkpoints", "/api/approvals", "/api/tool-policies"]) {
      const r = await fetch(`${base}${WORKSPACE_WEB_PATH}${path}`);
      assert.equal(r.status, 401, `GET ${path} should require auth`);
      assert.deepEqual(await r.json(), { error: "Unauthorized" });
    }
    for (const path of ["/api/pause-writes", "/api/tool-policies", "/api/pairing-code", "/api/checkpoints", "/api/tasks/kill"]) {
      const r = await fetch(`${base}${WORKSPACE_WEB_PATH}${path}`, { method: "POST" });
      assert.equal(r.status, 401, `POST ${path} should require auth`);
      assert.deepEqual(await r.json(), { error: "Unauthorized" });
    }

    // 2. Authenticate
    const cookie = await loginWeb(base, ownerToken);

    // 3. Authenticated POST with cross-origin or missing Origin/Referer -> 403
    for (const path of ["/api/pause-writes", "/api/tool-policies", "/api/pairing-code", "/api/checkpoints", "/api/tasks/kill", "/logout"]) {
      const crossOriginResp = await fetch(`${base}${WORKSPACE_WEB_PATH}${path}`, {
        method: "POST",
        headers: { Cookie: cookie, Origin: "https://evil.example", "Content-Type": "application/json" },
        body: JSON.stringify({}),
      });
      assert.equal(crossOriginResp.status, 403, `POST ${path} must reject cross-origin with 403`);
      assert.deepEqual(await crossOriginResp.json(), { error: "Cross-origin request rejected" });

      const missingOriginResp = await fetch(`${base}${WORKSPACE_WEB_PATH}${path}`, {
        method: "POST",
        headers: { Cookie: cookie, "Content-Type": "application/json" },
        body: JSON.stringify({}),
      });
      assert.equal(missingOriginResp.status, 403, `POST ${path} must reject missing Origin/Referer with 403`);
    }

    // 4. Same-origin authenticated POST succeeds and updates state
    const pauseResp = await fetch(`${base}${WORKSPACE_WEB_PATH}/api/pause-writes`, {
      method: "POST",
      headers: {
        Cookie: cookie,
        Origin: base,
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify({ paused: true }),
    });
    assert.equal(pauseResp.status, 200);
    assert.deepEqual(await pauseResp.json(), { ok: true, writesPaused: true });
    assert.equal(writesPaused, true);

    const policyResp = await fetch(`${base}${WORKSPACE_WEB_PATH}/api/tool-policies`, {
      method: "POST",
      headers: {
        Cookie: cookie,
        Origin: base,
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify({ tool: "write_file", policy: "ask" }),
    });
    assert.equal(policyResp.status, 200);
    const policyJson = (await policyResp.json()) as { ok: boolean; toolPolicies: Record<string, string> };
    assert.equal(policyJson.ok, true);
    assert.equal(policyJson.toolPolicies.write_file, "ask");

    // 5. Inspect rendered /web/ HTML: visible error banner + zero empty catch blocks + valid JS syntax
    const htmlResp = await fetch(`${base}${WORKSPACE_WEB_PATH}/`, {
      headers: { Cookie: cookie },
    });
    assert.equal(htmlResp.status, 200);
    const html = await htmlResp.text();
    assert.match(html, /id="ui-error-banner"[^>]*role="alert"/);
    assert.match(html, /id="ui-error-message"/);
    assert.match(html, /id="ui-error-dismiss"/);

    const scriptMatch = html.match(/<script>([\s\S]*?)<\/script>/);
    assert.ok(scriptMatch && scriptMatch[1], "Dashboard HTML must contain inline <script>");
    const scriptBody = scriptMatch[1];

    assert.match(scriptBody, /showUiError/);
    assert.match(scriptBody, /clearUiError/);
    const emptyCatchMatches = scriptBody.match(/catch\s*(?:\([^)]*\))?\s*\{\s*\}/g);
    assert.equal(emptyCatchMatches, null, `Inline script must have zero empty catch blocks, found: ${JSON.stringify(emptyCatchMatches)}`);

    // Ensure inline JS parses cleanly with zero syntax errors
    assert.doesNotThrow(() => new Function(scriptBody), "Inline dashboard script must be valid JS");

    // 6. Same-origin logout invalidates session
    const logoutResp = await fetch(`${base}${WORKSPACE_WEB_PATH}/logout`, {
      method: "POST",
      headers: { Cookie: cookie, Origin: base },
      redirect: "manual",
    });
    assert.equal(logoutResp.status, 303);
    assert.equal((await fetch(`${base}${WORKSPACE_WEB_PATH}/api/calls`, { headers: { Cookie: cookie } })).status, 401);
  } finally {
    router.close();
    httpServer.closeAllConnections?.();
    await new Promise<void>((res) => httpServer.close(() => res()));
    checkpointStore.close();
    snapshotStore.close();
    activity.close();
    sharedDb.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 4. Shared single SQLite DatabaseHandle across stores & createServer shutdown
// ---------------------------------------------------------------------------
test("SQLite shared handle: all SQLite stores share one DatabaseHandle and close cleanly without locked handles", () => {
  const dir = makeTempDir("devspace-shared-db-");
  const ws = join(dir, "ws");
  mkdirSync(ws, { recursive: true });
  const targetFile = join(ws, "sample.txt");
  writeFileSync(targetFile, "hello shared db\n", "utf8");

  const sharedDb = openDatabase(dir);
  const activity = new ActivityStore(sharedDb, 50);
  const snapshots = new SnapshotStore(sharedDb);
  const checkpoints = new CheckpointStore(sharedDb, snapshots);
  const oauth = new SqliteOAuthStore(sharedDb);

  try {
    activity.recordCall({
      mcpSessionId: "sess-shared",
      tool: "read_file",
      args: { Path: targetFile },
      outputText: "ok",
      durationMs: 5,
      isError: false,
    });
    const ckpt = checkpoints.captureCheckpoint({
      mcpSessionId: "sess-shared",
      workspaceRoot: ws,
      summary: "shared-db checkpoint",
      preferGit: false,
    });
    const snapId = snapshots.captureBeforeWrite({
      mcpSessionId: "sess-shared",
      tool: "write_file",
      filePath: targetFile,
      checkpointId: ckpt.id,
    });
    const pairing = oauth.createPairingCode(60);

    assert.equal(activity.listCalls({ limit: 10 }).length, 1);
    assert.ok(snapId !== null && snapshots.listSnapshots(10).length === 1);
    assert.equal(checkpoints.listCheckpoints(10).length, 1);
    assert.equal(oauth.consumePairingCode(pairing.code), true);

    // Closing non-owning stores must NOT close the shared handle
    activity.close();
    snapshots.close();
    checkpoints.close();
    oauth.close();

    const row = sharedDb.sqlite.prepare("select 1 as alive").get() as { alive: number };
    assert.equal(row.alive, 1, "Shared DatabaseHandle must stay open after non-owning stores close");
  } finally {
    sharedDb.close();
  }

  // On Windows, removing stateDir immediately verifies zero leaked/locked SQLite handles
  rmSync(dir, { recursive: true, force: true });
});

test("SQLite shared handle: createServer operates on shared handle and releases all handles cleanly on close", async () => {
  const dir = makeTempDir("devspace-server-shared-db-");
  const ws = join(dir, "ws");
  const stateDir = join(dir, "state");
  mkdirSync(ws, { recursive: true });
  writeFileSync(join(ws, "readme.txt"), "hello\n", "utf8");
  const ownerToken = "owner-token-server-shared-db";

  const config = makeMinimalServerConfig(dir, ws, stateDir, ownerToken);
  const running = await createServer(config);
  const httpServer = await new Promise<import("node:http").Server>((res) => {
    const s = running.app.listen(0, "127.0.0.1", () => res(s));
  });
  const port = (httpServer.address() as AddressInfo).port;
  const base = `http://127.0.0.1:${port}`;

  try {
    const cookie = await loginWeb(base, ownerToken);

    // Trigger writes into ActivityStore & CheckpointStore via HTTP
    const pauseResp = await fetch(`${base}${WORKSPACE_WEB_PATH}/api/pause-writes`, {
      method: "POST",
      headers: {
        Cookie: cookie,
        Origin: base,
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify({ paused: true }),
    });
    assert.equal(pauseResp.status, 200);

    const ckptResp = await fetch(`${base}${WORKSPACE_WEB_PATH}/api/checkpoints`, {
      method: "POST",
      headers: {
        Cookie: cookie,
        Origin: base,
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify({ summary: "server shared db test" }),
    });
    assert.equal(ckptResp.status, 200);
    const ckptJson = (await ckptResp.json()) as { ok: boolean; checkpoint: { id: number } };
    assert.equal(ckptJson.ok, true);
    assert.ok(ckptJson.checkpoint.id > 0);

    const callsResp = await fetch(`${base}${WORKSPACE_WEB_PATH}/api/calls`, {
      headers: { Cookie: cookie },
    });
    assert.equal(callsResp.status, 200);
    const callsJson = (await callsResp.json()) as { calls: Array<{ tool: string }> };
    assert.ok(callsJson.calls.some((c) => c.tool === "pause_writes"));
  } finally {
    httpServer.closeAllConnections?.();
    await new Promise<void>((res) => httpServer.close(() => res()));
    await running.close();
  }

  // Must delete cleanly without EBUSY/EPERM on Windows
  rmSync(dir, { recursive: true, force: true });
});
