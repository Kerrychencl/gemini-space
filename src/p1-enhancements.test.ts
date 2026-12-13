import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { AgyBridge } from "./agy-bridge.js";
import { openDatabase } from "./db/client.js";
import { HitlGate } from "./hitl-gate.js";
import { SqliteOAuthStore } from "./oauth-store.js";
import { compactCommandOutput } from "./output-compactor.js";
import { createServer } from "./server.js";
import { SnapshotStore } from "./snapshot-store.js";
import type { ServerConfig } from "./config.js";

function makeTempDir(prefix: string): string {
  return mkdtempSync(join(tmpdir(), prefix));
}

function makeTestBridge(workspace: string, stateDir: string, options?: {
  hitl?: HitlGate;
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
      hitl: options?.hitl,
      snapshotStore: options?.snapshotStore,
    },
  );
}

// ---------------------------------------------------------------------------
// 1. P1-1: OAuth 2-minute one-time pairing codes
// ---------------------------------------------------------------------------
test("P1-1: SqliteOAuthStore pairing codes format, SHA-256 storage, single-use, expiry, and max-5 eviction", () => {
  const dir = makeTempDir("devspace-p1-pairing-");
  try {
    const store = new SqliteOAuthStore(dir);
    try {
      const issued = store.createPairingCode(120);
      assert.match(issued.code, /^[23456789ABCDEFGHJKLMNPQRSTUVWXYZ]{4}-[23456789ABCDEFGHJKLMNPQRSTUVWXYZ]{4}$/);
      assert.equal(issued.ttlSec, 120);
      assert.ok(issued.expiresAt > Date.now());

      // Verify DB stores ONLY SHA-256 hex, never plaintext
      const db = openDatabase(dir);
      try {
        const rows = db.sqlite
          .prepare("select code_hash, expires_at, created_at from oauth_pairing_codes")
          .all() as Array<{ code_hash: string; expires_at: number; created_at: number }>;
        assert.equal(rows.length, 1);
        const normalized = issued.code.replace("-", "");
        const expectedHash = createHash("sha256").update(normalized).digest("hex");
        assert.equal(rows[0]!.code_hash, expectedHash);
        assert.notEqual(rows[0]!.code_hash, issued.code);
        assert.notEqual(rows[0]!.code_hash, normalized);
      } finally {
        db.close();
      }

      // Tolerance for lowercase, missing hyphen, and surrounding whitespace
      const messyInput = `  ${issued.code.replace("-", "").toLowerCase()}  `;
      assert.equal(store.consumePairingCode(messyInput), true);

      // Second consumption MUST fail (atomic single-use)
      assert.equal(store.consumePairingCode(issued.code), false);

      // Expired code MUST fail and be deleted
      const expired = store.createPairingCode(-5);
      assert.equal(store.consumePairingCode(expired.code), false);

      // Creating 7 codes must keep only the latest 5 (oldest 2 evicted)
      const batch: string[] = [];
      for (let i = 0; i < 7; i += 1) {
        batch.push(store.createPairingCode(120).code);
      }
      assert.equal(store.consumePairingCode(batch[0]!), false, "oldest code #1 should be evicted");
      assert.equal(store.consumePairingCode(batch[1]!), false, "oldest code #2 should be evicted");
      for (let i = 2; i < 7; i += 1) {
        assert.equal(store.consumePairingCode(batch[i]!), true, `recent code #${i + 1} should succeed`);
      }
    } finally {
      store.close();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 2. P1-2: Emergency Kill Switch (writesPaused)
// ---------------------------------------------------------------------------
test("P1-2: AgyBridge writesPaused blocks write/exec/send_input with 423/WRITES_PAUSED while allowing read-only and task status/kill", async () => {
  const dir = makeTempDir("devspace-p1-killswitch-");
  const ws = join(dir, "ws");
  const stateDir = join(dir, "state");
  mkdirSync(ws, { recursive: true });
  const sampleFile = join(ws, "sample.txt");
  writeFileSync(sampleFile, "hello world\n", "utf8");

  const bridge = makeTestBridge(ws, stateDir);
  await bridge.start();
  try {
    assert.equal(bridge.isWritesPaused(), false);
    bridge.setWritesPaused(true);
    assert.equal(bridge.isWritesPaused(), true);

    // Blocked write/exec tools
    const writeRes = await bridge.callTool("s1", "write_file", {
      Path: join(ws, "blocked.txt"),
      Content: "should not write",
      Overwrite: true,
    });
    assert.equal(writeRes.isError, true);
    const writeText = writeRes.content[0]?.type === "text" ? writeRes.content[0].text : "";
    assert.match(writeText, /WRITES_PAUSED/);
    assert.match(writeText, /423/);

    const editRes = await bridge.callTool("s1", "edit_file", {
      Path: sampleFile,
      Target: "hello",
      Replacement: "bye",
    });
    assert.equal(editRes.isError, true);
    assert.match(editRes.content[0]?.type === "text" ? editRes.content[0].text : "", /WRITES_PAUSED/);

    const cmdRes = await bridge.callTool("s1", "run_command", {
      CommandLine: "echo hi",
      toolSummary: "Echo test",
      WaitMsBeforeAsync: 5000,
    });
    assert.equal(cmdRes.isError, true);
    assert.match(cmdRes.content[0]?.type === "text" ? cmdRes.content[0].text : "", /WRITES_PAUSED/);

    const sendInputRes = await bridge.callTool("s1", "manage_task", {
      Action: "send_input",
      TaskId: "fake/task-1",
      Input: "y\n",
    });
    assert.equal(sendInputRes.isError, true);
    assert.match(sendInputRes.content[0]?.type === "text" ? sendInputRes.content[0].text : "", /WRITES_PAUSED/);

    // Allowed read-only tools & task list/status/kill
    const readRes = await bridge.callTool("s1", "read_file", { Path: sampleFile });
    assert.notEqual(readRes.isError, true);
    assert.match(readRes.content[0]?.type === "text" ? readRes.content[0].text : "", /hello world/);

    const searchRes = await bridge.callTool("s1", "batch_search", {
      cwd: ws,
      queries: [{ type: "text", pattern: "hello" }],
    });
    assert.notEqual(searchRes.isError, true);
    assert.match(searchRes.content[0]?.type === "text" ? searchRes.content[0].text : "", /sample\.txt/);

    const listTasksRes = await bridge.callTool("s1", "manage_task", { Action: "list" });
    assert.notEqual(listTasksRes.isError, true);

    const statusRes = await bridge.callTool("s1", "manage_task", {
      Action: "status",
      TaskId: "nonexistent/task-99",
    });
    // Allowed through kill switch (fails only because task doesn't exist, NOT WRITES_PAUSED)
    assert.doesNotMatch(statusRes.content[0]?.type === "text" ? statusRes.content[0].text : "", /WRITES_PAUSED/);

    const killRes = await bridge.callTool("s1", "manage_task", {
      Action: "kill",
      TaskId: "nonexistent/task-99",
    });
    assert.doesNotMatch(killRes.content[0]?.type === "text" ? killRes.content[0].text : "", /WRITES_PAUSED/);

    // Resume writes -> write_file succeeds again
    bridge.setWritesPaused(false);
    const okWrite = await bridge.callTool("s1", "write_file", {
      Path: join(ws, "resumed.txt"),
      Content: "ok-after-resume",
      Overwrite: true,
    });
    assert.notEqual(okWrite.isError, true);
    assert.equal(readFileSync(join(ws, "resumed.txt"), "utf8"), "ok-after-resume");
  } finally {
    await bridge.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 2b. HTTP integration for /web/api/pairing-code, /web/api/pause-writes, /healthz
// ---------------------------------------------------------------------------
test("P1-1 & P1-2 HTTP: /web/api/pairing-code, /web/api/pause-writes, and /healthz writesPaused", async () => {
  const dir = makeTempDir("devspace-p1-http-");
  const ws = join(dir, "ws");
  const stateDir = join(dir, "state");
  mkdirSync(ws, { recursive: true });
  const ownerToken = "owner-password-for-p1-http-test";

  const config: ServerConfig = {
    configDir: dir,
    host: "127.0.0.1",
    port: 0,
    listenPort: 0,
    publicBaseUrl: "http://127.0.0.1:18765",
    allowedHosts: ["*"],
    stateDir,
    oauth: {
      ownerToken,
      accessTokenTtlSeconds: 3600,
      refreshTokenTtlSeconds: 86400,
      scopes: ["devspace"],
      allowedResourceUrls: ["http://127.0.0.1:18765/mcp"],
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
    // /healthz initially reports writesPaused: false
    const h1 = await fetch(`${base}/healthz`);
    const h1Json = (await h1.json()) as { ok: boolean; writesPaused: boolean };
    assert.equal(h1Json.ok, true);
    assert.equal(h1Json.writesPaused, false);

    // Unauthenticated pairing-code request -> 401
    const unauth = await fetch(`${base}/web/api/pairing-code`, { method: "POST" });
    assert.equal(unauth.status, 401);

    // Login to /web/
    const loginResp = await fetch(`${base}/web/login`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: `owner_token=${encodeURIComponent(ownerToken)}`,
      redirect: "manual",
    });
    assert.equal(loginResp.status, 303);
    const cookie = (loginResp.headers.get("set-cookie") ?? "").split(";")[0]!;
    assert.ok(cookie.startsWith("devspace_web_session="));

    // Cross-origin CSRF rejected -> 403
    const csrfResp = await fetch(`${base}/web/api/pairing-code`, {
      method: "POST",
      headers: { Cookie: cookie, Origin: "https://evil.example" },
    });
    assert.equal(csrfResp.status, 403);

    // Same-origin pairing code generation -> 200 + Cache-Control: no-store
    const pairResp = await fetch(`${base}/web/api/pairing-code`, {
      method: "POST",
      headers: { Cookie: cookie, Origin: base, Accept: "application/json" },
    });
    assert.equal(pairResp.status, 200);
    assert.equal(pairResp.headers.get("cache-control"), "no-store");
    const pairJson = (await pairResp.json()) as { code: string; expiresAt: number; ttlSec: number };
    assert.match(pairJson.code, /^[23456789ABCDEFGHJKLMNPQRSTUVWXYZ]{4}-[23456789ABCDEFGHJKLMNPQRSTUVWXYZ]{4}$/);
    assert.equal(pairJson.ttlSec, 120);

    // Toggle kill switch via /web/api/pause-writes -> true
    const pauseResp = await fetch(`${base}/web/api/pause-writes`, {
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
    const pauseJson = (await pauseResp.json()) as { ok: boolean; writesPaused: boolean };
    assert.equal(pauseJson.ok, true);
    assert.equal(pauseJson.writesPaused, true);

    // /healthz now reports writesPaused: true
    const h2 = await fetch(`${base}/healthz`);
    const h2Json = (await h2.json()) as { writesPaused: boolean };
    assert.equal(h2Json.writesPaused, true);
  } finally {
    httpServer.closeAllConnections?.();
    await new Promise<void>((resolve) => httpServer.close(() => resolve()));
    await running.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 3. P1-3: Framework-aware output compactor
// ---------------------------------------------------------------------------
test("P1-3: compactCommandOutput handles node_test, tsc, pytest, generic, ANSI stripping, and maxChars", () => {
  // 3a. node_test with ANSI codes and many passing tests
  const nodePassing = Array.from({ length: 60 }, (_, i) => `\u001b[32m✔ test case #${i + 1} (1.2ms)\u001b[0m`).join("\n");
  const nodeRaw = [
    "loading...\r100% ready",
    nodePassing,
    "\u001b[31m✖ failing auth test (4.5ms)\u001b[0m",
    "  AssertionError [ERR_ASSERTION]: Expected 200 to equal 401",
    "    actual: 200",
    "    expected: 401",
    "ℹ tests 61",
    "ℹ pass 60",
    "ℹ fail 1",
    "ℹ duration_ms 123.4",
  ].join("\n");
  const nodeRes = compactCommandOutput(nodeRaw, "", { exitCode: 1 });
  assert.equal(nodeRes.framework, "node_test");
  assert.equal(nodeRes.compacted, true);
  assert.ok(nodeRes.savedPct > 0);
  assert.doesNotMatch(nodeRes.summary, /\u001b\[/);
  assert.match(nodeRes.summary, /failing auth test/);
  assert.match(nodeRes.summary, /AssertionError/);
  assert.match(nodeRes.summary, /ℹ fail 1/);

  // 3b. tsc
  const tscNoise = Array.from({ length: 40 }, (_, i) => `Checking file src/mod${i}.ts...`).join("\n");
  const tscRaw = [
    tscNoise,
    "src/app.ts(12,5): error TS2322: Type 'string' is not assignable to type 'number'.",
    "src/app.ts(45,9): error TS2304: Cannot find name 'foo'.",
    "Found 2 errors in 1 file.",
  ].join("\n");
  const tscRes = compactCommandOutput(tscRaw, "", { command: "pnpm typecheck", exitCode: 2 });
  assert.equal(tscRes.framework, "tsc");
  assert.ok(tscRes.savedPct > 0);
  assert.match(tscRes.summary, /error TS2322/);
  assert.match(tscRes.summary, /error TS2304/);
  assert.match(tscRes.summary, /Found 2 errors/);

  // 3c. pytest
  const pytestRaw = [
    "============================= test session starts ==============================",
    "platform linux -- Python 3.12.0, pytest-8.0.0",
    ...Array.from({ length: 50 }, (_, i) => `tests/test_ok.py::test_pass_${i} PASSED`),
    "tests/test_auth.py::test_token_expiry FAILED",
    "E       AssertionError: assert 401 == 200",
    "=========================== short test summary info ============================",
    "FAILED tests/test_auth.py::test_token_expiry - AssertionError: assert 401 == 200",
    "========================= 1 failed, 50 passed in 1.42s =========================",
  ].join("\n");
  const pytestRes = compactCommandOutput(pytestRaw, "", { command: "pytest -v", exitCode: 1 });
  assert.equal(pytestRes.framework, "pytest");
  assert.ok(pytestRes.savedPct > 0);
  assert.match(pytestRes.summary, /short test summary info/);
  assert.match(pytestRes.summary, /FAILED tests\/test_auth\.py::test_token_expiry/);
  assert.match(pytestRes.summary, /1 failed, 50 passed/);

  // 3d. generic + maxChars hard cap
  const genericLines = [
    ...Array.from({ length: 120 }, (_, i) => `info: processing item ${i} ${"x".repeat(40)}`),
    "ERROR: database connection timed out",
    "fatal: aborting batch job",
  ].join("\n");
  const genericRes = compactCommandOutput(genericLines, "", { exitCode: 1, maxChars: 400 });
  assert.equal(genericRes.framework, "generic");
  assert.ok(genericRes.savedPct > 0);
  assert.ok(genericRes.summary.length <= 400, `Expected <= 400 chars, got ${genericRes.summary.length}`);
  assert.match(genericRes.summary, /ERROR: database connection timed out/);
});

test("P1-3: run_command Compact=true emits compacted header and pure sleep is rejected", async () => {
  const dir = makeTempDir("devspace-p1-runcmd-");
  const ws = join(dir, "ws");
  const stateDir = join(dir, "state");
  mkdirSync(ws, { recursive: true });
  const bridge = makeTestBridge(ws, stateDir);
  await bridge.start();
  try {
    // Pure sleep blocked with manage_task advice
    const sleepRes = await bridge.callTool("s1", "run_command", {
      CommandLine: "sleep 10",
      toolSummary: "Idle sleep",
      WaitMsBeforeAsync: 5000,
    });
    assert.equal(sleepRes.isError, true);
    assert.match(sleepRes.content[0]?.type === "text" ? sleepRes.content[0].text : "", /manage_task/);

    // Compact: true produces [compacted: ...] header
    const noisyCmd = `node -e "for (let i = 0; i < 60; i++) console.log('line ' + i + ' verbose output padding');"`;
    const compactRes = await bridge.callTool("s1", "run_command", {
      CommandLine: noisyCmd,
      toolSummary: "Noisy output test",
      WaitMsBeforeAsync: 5000,
      Compact: true,
    });
    assert.notEqual(compactRes.isError, true);
    const out = compactRes.content[0]?.type === "text" ? compactRes.content[0].text : "";
    assert.match(out, /\[compacted: generic, \d+ -> \d+ chars, saved \d+(?:\.\d+)?%\]/);
  } finally {
    await bridge.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 4. Two cleanup regression tests
// ---------------------------------------------------------------------------
test("Cleanup 1: HitlGate protectedWritePaths dotfile basename (.npmrc) matches sub/.npmrc", () => {
  const dir = makeTempDir("devspace-p1-hitl-");
  const ws = join(dir, "ws");
  const sub = join(ws, "sub");
  mkdirSync(sub, { recursive: true });
  const gate = new HitlGate(
    join(dir, "state"),
    {
      enabled: true,
      approvalTtlSeconds: 60,
      dangerousCommandPatterns: [],
      protectedWritePaths: [".npmrc", ".gitignore"],
      protectedBranches: [],
    },
    { workspace: ws },
  );
  try {
    const hit1 = gate.isHighRisk({ tool: "write_file", targetOrCommand: join(sub, ".npmrc") });
    assert.ok(hit1, "Expected .npmrc rule to match sub/.npmrc");
    const hit2 = gate.isHighRisk({ tool: "edit_file", targetOrCommand: join(sub, ".gitignore") });
    assert.ok(hit2, "Expected .gitignore rule to match sub/.gitignore");
    const miss = gate.isHighRisk({ tool: "write_file", targetOrCommand: join(sub, "index.ts") });
    assert.equal(miss, null);
  } finally {
    gate.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Cleanup 2: onBeforeWrite aborting before disk write leaves 0 new snapshotStore records", async () => {
  const dir = makeTempDir("devspace-p1-snaporder-");
  const ws = join(dir, "ws");
  const stateDir = join(dir, "state");
  mkdirSync(ws, { recursive: true });
  const target = join(ws, "code-mode-abort.txt");
  writeFileSync(target, "original content", "utf8");

  const snapshotStore = new SnapshotStore(stateDir);
  const bridge = makeTestBridge(ws, stateDir, { snapshotStore });
  await bridge.start();
  try {
    const beforeCount = snapshotStore.listSnapshots(50).length;
    const res = await bridge.callTool(
      "s1",
      "write_file",
      { Path: target, Content: "new content", Overwrite: true },
      {
        onBeforeWrite: () => {
          throw new Error("Code Mode rollback snapshot limit exceeded");
        },
      },
    );
    assert.equal(res.isError, true);
    assert.match(res.content[0]?.type === "text" ? res.content[0].text : "", /snapshot limit exceeded/);
    const afterCount = snapshotStore.listSnapshots(50).length;
    assert.equal(afterCount, beforeCount, "snapshotStore must not record a snapshot when onBeforeWrite aborts");
    assert.equal(readFileSync(target, "utf8"), "original content");
  } finally {
    await bridge.close();
    snapshotStore.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
