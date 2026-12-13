import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { InvalidGrantError, InvalidTokenError } from "@modelcontextprotocol/sdk/server/auth/errors.js";
import { AgyBridge } from "./agy-bridge.js";
import { CodeModeManager } from "./code-mode.js";
import type { ServerConfig } from "./config.js";
import { devspaceConfigSchema } from "./config-schema.js";
import { databasePath } from "./db/client.js";
import { openSqlite } from "./db/sqlite.js";
import { SingleUserOAuthProvider, type OAuthConfig } from "./oauth-provider.js";
import { SqliteOAuthStore } from "./oauth-store.js";
import { createServer } from "./server.js";
import { SnapshotStore } from "./snapshot-store.js";

function makeTempDir(prefix: string): string {
  return mkdtempSync(join(tmpdir(), prefix));
}

function makeTestBridge(workspace: string, stateDir: string, options?: {
  profile?: "power" | "standard" | "readonly";
  snapshotStore?: SnapshotStore;
}) {
  return new AgyBridge(
    {
      bin: "agy",
      workspace,
      agyHome: join(stateDir, "agy-home"),
      modelId: "gemini-2.5-pro",
      wireProtocol: "genai",
      holdMs: 5_000,
      callTimeoutMs: 30_000,
      maxTurnsPerSession: 50,
      sessionIdleTtlMs: 300_000,
      exposedTools: [
        "read_file",
        "write_file",
        "edit_file",
        "multi_edit",
        "run_command",
        "manage_task",
        "explore_workspace",
        "batch_search",
        "apply_edits",
        "read_slices",
        "quick_outline",
        "run_checks",
        "run_diagnostics",
      ],
    },
    {
      level: "error",
      format: "json",
      requests: false,
      assets: false,
      toolCalls: false,
      shellCommands: false,
      trustProxy: false,
    },
    {
      security: {
        profile: options?.profile ?? "power",
        allowedRoots: [workspace],
        readOnlyAllowedRoots: [],
        deniedPaths: [],
        hitl: {
          enabled: false,
          approvalTtlSeconds: 60,
          protectedBranches: [],
          dangerousCommandPatterns: [],
          protectedWritePaths: [],
        },
      },
      snapshotStore: options?.snapshotStore,
    },
  );
}

// ---------------------------------------------------------------------------
// 1. P2-1: Security profile matrix + Code Mode enforcement + writesPaused priority
// ---------------------------------------------------------------------------
test("P2-1: security profile matrix (power -> standard -> readonly) enforces direct calls, Code Mode, and writesPaused priority", async () => {
  const parsedDefault = devspaceConfigSchema.parse({});
  assert.equal(parsedDefault.security.profile, "power");

  const dir = makeTempDir("devspace-p2-profile-");
  const ws = join(dir, "ws");
  const stateDir = join(dir, "state");
  mkdirSync(ws, { recursive: true });
  const normalFile = join(ws, "notes.txt");
  const agentsMd = join(ws, "AGENTS.md");
  const claudeMd = join(ws, "CLAUDE.md");
  writeFileSync(normalFile, "initial\n", "utf8");
  writeFileSync(agentsMd, "# rules\n", "utf8");
  writeFileSync(claudeMd, "# claude\n", "utf8");

  const snapshotStore = new SnapshotStore(stateDir);
  const bridge = makeTestBridge(ws, stateDir, { profile: "power", snapshotStore });
  const codeMode = new CodeModeManager(bridge, 5_000, {
    allowFetch: false,
    memoryLimitMb: 128,
    timeoutMs: 15_000,
  });
  await bridge.start();

  try {
    assert.equal(bridge.getSecurityProfile(), "power");

    // --- Switch to standard ---
    bridge.setSecurityProfile("standard");
    assert.equal(bridge.getSecurityProfile(), "standard");

    // Standard blocks run_command, run_checks, manage_task(send_input)
    const stdCmd = await bridge.callTool("s1", "run_command", {
      CommandLine: "echo blocked",
      toolSummary: "Blocked shell",
      WaitMsBeforeAsync: 5000,
    });
    assert.equal(stdCmd.isError, true);
    assert.match(stdCmd.content[0]?.type === "text" ? stdCmd.content[0].text : "", /PROFILE_FORBIDDEN.*standard/);

    const stdChecks = await bridge.callTool("s1", "run_checks", {
      cwd: ws,
      commands: [{ command: "echo hi" }],
    });
    assert.equal(stdChecks.isError, true);
    assert.match(stdChecks.content[0]?.type === "text" ? stdChecks.content[0].text : "", /PROFILE_FORBIDDEN/);

    const stdSendInput = await bridge.callTool("s1", "manage_task", {
      Action: "send_input",
      TaskId: "fake/task-1",
      Input: "y\n",
    });
    assert.equal(stdSendInput.isError, true);
    assert.match(stdSendInput.content[0]?.type === "text" ? stdSendInput.content[0].text : "", /PROFILE_FORBIDDEN/);

    // Standard blocks writing root governance files AGENTS.md / CLAUDE.md
    const snapBeforeAgents = snapshotStore.listSnapshots(50).length;
    const stdAgents = await bridge.callTool("s1", "write_file", {
      Path: agentsMd,
      Content: "tampered",
      Overwrite: true,
    });
    assert.equal(stdAgents.isError, true);
    assert.match(stdAgents.content[0]?.type === "text" ? stdAgents.content[0].text : "", /PROFILE_FORBIDDEN/);
    assert.equal(readFileSync(agentsMd, "utf8"), "# rules\n");
    assert.equal(snapshotStore.listSnapshots(50).length, snapBeforeAgents, "Blocked profile write must not leave snapshots");

    const stdClaude = await bridge.callTool("s1", "edit_file", {
      Path: claudeMd,
      Target: "# claude",
      Replacement: "# hacked",
    });
    assert.equal(stdClaude.isError, true);
    assert.match(stdClaude.content[0]?.type === "text" ? stdClaude.content[0].text : "", /PROFILE_FORBIDDEN/);

    // Standard allows writing normal workspace files
    const stdWriteOk = await bridge.callTool("s1", "write_file", {
      Path: normalFile,
      Content: "updated in standard\n",
      Overwrite: true,
    });
    assert.notEqual(stdWriteOk.isError, true);
    assert.equal(readFileSync(normalFile, "utf8"), "updated in standard\n");

    // --- Switch to readonly ---
    bridge.setSecurityProfile("readonly");
    assert.equal(bridge.getSecurityProfile(), "readonly");

    const snapBeforeReadonly = snapshotStore.listSnapshots(50).length;
    const roWrite = await bridge.callTool("s1", "write_file", {
      Path: join(ws, "ro-blocked.txt"),
      Content: "nope",
      Overwrite: true,
    });
    assert.equal(roWrite.isError, true);
    assert.match(roWrite.content[0]?.type === "text" ? roWrite.content[0].text : "", /PROFILE_FORBIDDEN.*readonly/);

    const roEdit = await bridge.callTool("s1", "edit_file", {
      Path: normalFile,
      Target: "updated",
      Replacement: "nope",
    });
    assert.equal(roEdit.isError, true);
    assert.match(roEdit.content[0]?.type === "text" ? roEdit.content[0].text : "", /PROFILE_FORBIDDEN/);

    const roCmd = await bridge.callTool("s1", "run_command", {
      CommandLine: "echo nope",
      toolSummary: "Nope",
      WaitMsBeforeAsync: 5000,
    });
    assert.equal(roCmd.isError, true);
    assert.match(roCmd.content[0]?.type === "text" ? roCmd.content[0].text : "", /PROFILE_FORBIDDEN/);
    assert.equal(snapshotStore.listSnapshots(50).length, snapBeforeReadonly);

    // Readonly allows read_file, batch_search, manage_task(list|status)
    const roRead = await bridge.callTool("s1", "read_file", { Path: normalFile });
    assert.notEqual(roRead.isError, true);
    assert.match(roRead.content[0]?.type === "text" ? roRead.content[0].text : "", /updated in standard/);

    const roSearch = await bridge.callTool("s1", "batch_search", {
      cwd: ws,
      queries: [{ type: "text", pattern: "updated" }],
    });
    assert.notEqual(roSearch.isError, true);

    const roList = await bridge.callTool("s1", "manage_task", { Action: "list" });
    assert.notEqual(roList.isError, true);

    // Code Mode Worker calling tools.write_file in readonly must be blocked with PROFILE_FORBIDDEN
    const cmRes = await codeMode.callTool("s1", "execute", {
      code: `const r = await tools.write_file({ Path: ${JSON.stringify(join(ws, "cm-blocked.txt"))}, Content: "nope", Overwrite: true }); return r;`,
    });
    const cmText = cmRes.content[0]?.type === "text" ? cmRes.content[0].text : "";
    assert.match(cmText, /PROFILE_FORBIDDEN/);

    // --- writesPaused has highest priority even when switched back to power ---
    bridge.setWritesPaused(true);
    bridge.setSecurityProfile("power");
    const pausedWrite = await bridge.callTool("s1", "write_file", {
      Path: normalFile,
      Content: "should stay blocked",
      Overwrite: true,
    });
    assert.equal(pausedWrite.isError, true);
    assert.match(pausedWrite.content[0]?.type === "text" ? pausedWrite.content[0].text : "", /WRITES_PAUSED/);
  } finally {
    await codeMode.close();
    await bridge.close();
    snapshotStore.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 2. P2-2: Legacy SQLite ALTER TABLE migration + Grace cache + Family revocation
// ---------------------------------------------------------------------------
test("P2-2: legacy SQLite DB without family_id/rotated_at migrates seamlessly via ALTER TABLE", () => {
  const dir = makeTempDir("devspace-p2-migrate-");
  try {
    mkdirSync(dir, { recursive: true });
    const dbPath = databasePath(dir);
    // Create a legacy schema without family_id or rotated_at
    const legacy = openSqlite(dbPath);
    legacy.exec(`
      create table oauth_clients (
        client_id text primary key,
        client_json text not null,
        issued_at integer not null
      );
      create table oauth_access_tokens (
        token_hash text primary key,
        client_id text not null,
        scopes_json text not null,
        expires_at integer not null,
        resource text
      );
      create table oauth_refresh_tokens (
        token_hash text primary key,
        client_id text not null,
        scopes_json text not null,
        expires_at integer not null,
        resource text
      );
    `);
    const futureSec = Math.floor(Date.now() / 1000) + 3600;
    legacy
      .prepare("insert into oauth_clients (client_id, client_json, issued_at) values (?, ?, ?)")
      .run("legacy-client", JSON.stringify({ client_id: "legacy-client", redirect_uris: ["http://127.0.0.1/cb"] }), futureSec - 3600);
    legacy
      .prepare("insert into oauth_refresh_tokens (token_hash, client_id, scopes_json, expires_at, resource) values (?, ?, ?, ?, ?)")
      .run("legacy-rt-hash", "legacy-client", JSON.stringify(["devspace"]), futureSec, "http://127.0.0.1/mcp");
    legacy.close();

    // Opening via SqliteOAuthStore must run ALTER TABLE and preserve the legacy row
    const store = new SqliteOAuthStore(dir);
    try {
      const rec = store.getRefreshToken("legacy-rt-hash");
      assert.ok(rec, "Legacy refresh token must survive migration");
      assert.equal(rec.clientId, "legacy-client");
      assert.equal(rec.rotatedAt, 0);
    } finally {
      store.close();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("P2-2: refresh token grace cache returns identical pair within graceMs and revokes entire family past graceMs", async () => {
  const dir = makeTempDir("devspace-p2-family-");
  const realDateNow = Date.now;
  let nowMs = 2_000_000_000_000;
  Date.now = () => nowMs;

  const revokedFamilies: string[] = [];
  let revokeAllCount: number | undefined;

  const oauthConfig: OAuthConfig = {
    ownerToken: "owner-password-for-p2-family-test",
    accessTokenTtlSeconds: 3600,
    refreshTokenTtlSeconds: 86400,
    refreshTokenGraceMs: 500,
    scopes: ["devspace"],
    allowedResourceUrls: ["https://tunnel.example.com/mcp"],
    allowedRedirectHosts: ["127.0.0.1", "localhost"],
  };
  const mcpUrl = new URL("https://tunnel.example.com/mcp");
  const provider = new SingleUserOAuthProvider(oauthConfig, mcpUrl, dir, {
    onFamilyRevoked: (fid) => revokedFamilies.push(fid),
    onRevokeAll: (count) => { revokeAllCount = count; },
  });

  try {
    const client = await provider.clientsStore.registerClient?.({
      redirect_uris: ["http://127.0.0.1/cb"],
      client_name: "P2 Client",
    });
    assert.ok(client);

    const code = "auth-code-p2-1";
    provider["codes"].set(code, {
      clientId: client.client_id,
      params: {
        redirectUri: "http://127.0.0.1/cb",
        codeChallenge: "challenge",
        scopes: ["devspace"],
        resource: mcpUrl,
      },
      expiresAtMs: nowMs + 60_000,
    });

    const initial = await provider.exchangeAuthorizationCode(client, code, undefined, "http://127.0.0.1/cb", mcpUrl);
    assert.ok(initial.refresh_token);

    // Normal rotation at t = +100ms
    nowMs += 100;
    const rotated1 = await provider.exchangeRefreshToken(client, initial.refresh_token);
    assert.ok(rotated1.refresh_token);
    assert.notEqual(rotated1.refresh_token, initial.refresh_token);

    // Multi-tab replay WITHIN 500ms grace (at +200ms) -> hits graceCache, returns exact same token pair, NO revocation
    nowMs += 200;
    const rotatedFromGrace = await provider.exchangeRefreshToken(client, initial.refresh_token);
    assert.equal(rotatedFromGrace.access_token, rotated1.access_token);
    assert.equal(rotatedFromGrace.refresh_token, rotated1.refresh_token);
    assert.equal(revokedFamilies.length, 0);

    // Verify newly issued access token is still valid
    const verified = await provider.verifyAccessToken(rotated1.access_token);
    assert.equal(verified.clientId, client.client_id);
    assert.match(String(verified.extra?.familyId ?? ""), /^fam_[0-9a-f]{24}$/);

    // Replay PAST 500ms grace (at +400ms more -> total 600ms after rotation) -> revokes ENTIRE family!
    nowMs += 400;
    await assert.rejects(
      provider.exchangeRefreshToken(client, initial.refresh_token),
      InvalidGrantError,
    );
    assert.equal(revokedFamilies.length, 1);
    assert.equal(revokedFamilies[0], verified.extra?.familyId);

    // Newly issued access token AND refresh token in that family MUST both be dead now
    await assert.rejects(provider.verifyAccessToken(rotated1.access_token), InvalidTokenError);
    await assert.rejects(provider.exchangeRefreshToken(client, rotated1.refresh_token), InvalidGrantError);

    // Issue another session and test revokeAllSessions()
    const code2 = "auth-code-p2-2";
    provider["codes"].set(code2, {
      clientId: client.client_id,
      params: {
        redirectUri: "http://127.0.0.1/cb",
        codeChallenge: "challenge",
        scopes: ["devspace"],
        resource: mcpUrl,
      },
      expiresAtMs: nowMs + 60_000,
    });
    const session2 = await provider.exchangeAuthorizationCode(client, code2, undefined, "http://127.0.0.1/cb", mcpUrl);
    assert.ok((await provider.verifyAccessToken(session2.access_token)).clientId === client.client_id);

    const revoked = provider.revokeAllSessions();
    assert.ok(revoked >= 2);
    assert.equal(revokeAllCount, revoked);
    await assert.rejects(provider.verifyAccessToken(session2.access_token), InvalidTokenError);
  } finally {
    Date.now = realDateNow;
    provider.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 3. HTTP & CSRF verification for /web/api/security-profile & /web/api/revoke-sessions
// ---------------------------------------------------------------------------
test("P2-1 & P2-2 HTTP: /web/api/security-profile and /web/api/revoke-sessions enforce auth/CSRF and update /healthz", async () => {
  const dir = makeTempDir("devspace-p2-http-");
  const ws = join(dir, "ws");
  const stateDir = join(dir, "state");
  mkdirSync(ws, { recursive: true });
  const ownerToken = "owner-password-for-p2-http-test";

  const config: ServerConfig = {
    configDir: dir,
    host: "127.0.0.1",
    port: 0,
    listenPort: 0,
    publicBaseUrl: "http://127.0.0.1:18766",
    allowedHosts: ["*"],
    stateDir,
    oauth: {
      ownerToken,
      accessTokenTtlSeconds: 3600,
      refreshTokenTtlSeconds: 86400,
      scopes: ["devspace"],
      allowedResourceUrls: ["http://127.0.0.1:18766/mcp"],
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

  const running = await createServer(config);
  const httpServer = await new Promise<import("node:http").Server>((resolve) => {
    const s = running.app.listen(0, "127.0.0.1", () => resolve(s));
  });
  const port = (httpServer.address() as AddressInfo).port;
  const base = `http://127.0.0.1:${port}`;

  try {
    // /healthz initially reports securityProfile: "power"
    const h1 = (await (await fetch(`${base}/healthz`)).json()) as { securityProfile: string };
    assert.equal(h1.securityProfile, "power");

    // Unauthenticated -> 401
    assert.equal((await fetch(`${base}/web/api/security-profile`, { method: "POST" })).status, 401);
    assert.equal((await fetch(`${base}/web/api/revoke-sessions`, { method: "POST" })).status, 401);

    // Login
    const loginResp = await fetch(`${base}/web/login`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: `owner_token=${encodeURIComponent(ownerToken)}`,
      redirect: "manual",
    });
    assert.equal(loginResp.status, 303);
    const cookie = (loginResp.headers.get("set-cookie") ?? "").split(";")[0]!;

    // Cross-origin CSRF -> 403
    assert.equal(
      (await fetch(`${base}/web/api/security-profile`, {
        method: "POST",
        headers: { Cookie: cookie, Origin: "https://evil.example", "Content-Type": "application/json" },
        body: JSON.stringify({ profile: "readonly" }),
      })).status,
      403,
    );
    assert.equal(
      (await fetch(`${base}/web/api/revoke-sessions`, {
        method: "POST",
        headers: { Cookie: cookie, Origin: "https://evil.example" },
      })).status,
      403,
    );

    // Same-origin profile switch -> 200 and /healthz updates
    const switchResp = await fetch(`${base}/web/api/security-profile`, {
      method: "POST",
      headers: {
        Cookie: cookie,
        Origin: base,
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify({ profile: "readonly" }),
    });
    assert.equal(switchResp.status, 200);
    const switchJson = (await switchResp.json()) as { ok: boolean; securityProfile: string };
    assert.equal(switchJson.ok, true);
    assert.equal(switchJson.securityProfile, "readonly");

    const h2 = (await (await fetch(`${base}/healthz`)).json()) as { securityProfile: string };
    assert.equal(h2.securityProfile, "readonly");

    // Same-origin revoke-sessions -> 200
    const revokeResp = await fetch(`${base}/web/api/revoke-sessions`, {
      method: "POST",
      headers: {
        Cookie: cookie,
        Origin: base,
        Accept: "application/json",
      },
    });
    assert.equal(revokeResp.status, 200);
    const revokeJson = (await revokeResp.json()) as { ok: boolean; revokedCount: number };
    assert.equal(revokeJson.ok, true);
    assert.equal(typeof revokeJson.revokedCount, "number");
  } finally {
    httpServer.closeAllConnections?.();
    await new Promise<void>((resolve) => httpServer.close(() => resolve()));
    await running.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
