import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import express from "express";
import { ActivityStore } from "./activity-store.js";
import { createActivityWebRouter } from "./activity-web.js";
import { SnapshotStore } from "./snapshot-store.js";

test("P2-2 & P2-3: SnapshotStore skips >2MB/binary, bounds count & bytes, and handles missing parent / ENOENT on Undo", async () => {
  const base = mkdtempSync(join(tmpdir(), "devspace-p2-snap-"));
  const stateDir = join(base, "state");
  const ws = join(base, "ws");
  mkdirSync(stateDir, { recursive: true });
  mkdirSync(ws, { recursive: true });

  const store = new SnapshotStore(stateDir, 3, 2_000);
  const policy = { workspace: ws, allowedRoots: [ws], deniedPaths: ["**/.env"] };
  const noLock = async <T>(_p: string, fn: () => Promise<T>) => fn();

  try {
    // 1. > 2 MB file skipped
    const huge = join(ws, "huge.txt");
    writeFileSync(huge, Buffer.alloc(2 * 1024 * 1024 + 64, 0x41));
    assert.equal(store.captureBeforeWrite({ mcpSessionId: "s1", tool: "write_file", filePath: huge }), null);

    // 2. Binary file skipped
    const bin = join(ws, "bin.png");
    writeFileSync(bin, Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00]));
    assert.equal(store.captureBeforeWrite({ mcpSessionId: "s1", tool: "write_file", filePath: bin }), null);

    // 3. New file snapshot (existedBefore=false) -> Undo unlinks, and second Undo is idempotent on ENOENT
    const createdFile = join(ws, "created.txt");
    const createdId = store.captureBeforeWrite({ mcpSessionId: "s1", tool: "write_file", filePath: createdFile })!;
    assert.ok(createdId > 0);
    writeFileSync(createdFile, "new-content", "utf8");

    const undo1 = await store.undoSnapshot(createdId, { policy, withLock: noLock });
    assert.equal(undo1.action, "unlinked");
    assert.equal(existsSync(createdFile), false);

    // Repeat undo when file is already gone (ENOENT must be idempotent)
    const undoAgain = await store.undoSnapshot(createdId, { policy, withLock: noLock });
    assert.equal(undoAgain.action, "unlinked");

    // 4. Existing file snapshot -> delete parent dir -> Undo recreates parent dir & restores content
    const nestedDir = join(ws, "nested", "sub");
    mkdirSync(nestedDir, { recursive: true });
    const nestedFile = join(nestedDir, "notes.txt");
    writeFileSync(nestedFile, "original-notes", "utf8");
    const nestedId = store.captureBeforeWrite({ mcpSessionId: "s1", tool: "edit_file", filePath: nestedFile })!;
    rmSync(join(ws, "nested"), { recursive: true, force: true });

    const undoNested = await store.undoSnapshot(nestedId, { policy, withLock: noLock });
    assert.equal(undoNested.action, "restored");
    assert.equal(readFileSync(nestedFile, "utf8"), "original-notes");

    // 5. Path Guard re-validation blocks Undo if file is now outside allowedRoots
    const strictPolicy = { workspace: join(ws, "other"), allowedRoots: [join(ws, "other")], deniedPaths: [] };
    mkdirSync(strictPolicy.workspace, { recursive: true });
    await assert.rejects(() => store.undoSnapshot(nestedId, { policy: strictPolicy, withLock: noLock }), /outside allowedRoots/);

    // 6. Rolling count cap (maxCount = 3) & metadata-only listSnapshots
    for (let i = 0; i < 5; i += 1) {
      const f = join(ws, `roll-${i}.txt`);
      writeFileSync(f, `content-${i}`, "utf8");
      store.captureBeforeWrite({ mcpSessionId: "s1", tool: "write_file", filePath: f });
    }
    const list = store.listSnapshots(50);
    assert.equal(list.length <= 3, true);
    assert.equal("compressedBytes" in (list[0] as unknown as Record<string, unknown>), false);
  } finally {
    store.close();
    rmSync(base, { recursive: true, force: true });
  }
});

test("P2-4: ActivityStore.getBottleneckStats handles empty DB cleanly and aggregates slow commands & heavy sessions", () => {
  const base = mkdtempSync(join(tmpdir(), "devspace-p2-stats-"));
  const store = new ActivityStore(base, 100);
  try {
    const empty = store.getBottleneckStats(45_000);
    assert.equal(empty.slowThresholdMs, 44_500);
    assert.deepEqual(empty.slowCommands, []);
    assert.deepEqual(empty.heavySessions, []);
    assert.deepEqual(empty.toolStats, []);

    store.recordCall({
      mcpSessionId: "sess-heavy",
      tool: "run_command",
      args: { CommandLine: "echo Bearer abcdefghijklmnopqrstuvwxyz123456" },
      outputText: "Z".repeat(12_000),
      durationMs: 44_600,
      isError: false,
    });
    store.recordCall({
      mcpSessionId: "sess-light",
      tool: "read_file",
      args: { Path: "/tmp/a.txt" },
      outputText: "ok",
      durationMs: 12,
      isError: true,
    });

    const stats = store.getBottleneckStats(45_000);
    assert.equal(stats.slowCommands.length, 1);
    assert.ok(stats.slowCommands[0]!.commandPreview.includes("[REDACTED:BEARER_TOKEN]"));
    assert.equal(stats.heavySessions[0]!.mcpSessionId, "sess-heavy");
    assert.equal(stats.heavySessions[0]!.totalOutputBytes, 12_000);
    assert.equal(stats.toolStats.find((t) => t.tool === "read_file")?.errorRate, 100);
  } finally {
    store.close();
    rmSync(base, { recursive: true, force: true });
  }
});

test("P2-1 & P2-5: SSE auth/redaction/limit, graceful close with open SSE, Kill/Undo CSRF, and XSS escaping", async () => {
  const base = mkdtempSync(join(tmpdir(), "devspace-p2-web-"));
  const stateDir = join(base, "state");
  const ws = join(base, "ws");
  mkdirSync(stateDir, { recursive: true });
  mkdirSync(ws, { recursive: true });

  const activity = new ActivityStore(stateDir, 100);
  const snapshots = new SnapshotStore(stateDir, 20, 1024 * 1024);
  const ownerToken = "owner-password-at-least-16-chars";
  let killed: Array<{ sessionId: string; taskId: string }> = [];

  const targetFile = join(ws, "undo-me.txt");
  writeFileSync(targetFile, "v1", "utf8");
  const snapId = snapshots.captureBeforeWrite({ mcpSessionId: "s1", tool: "edit_file", filePath: targetFile })!;
  writeFileSync(targetFile, "v2", "utf8");

  activity.recordCall({
    mcpSessionId: "s1",
    tool: "run_command",
    args: { CommandLine: "<script>alert(1)</script>" },
    outputText: "ok",
    durationMs: 45_000,
    isError: false,
  });

  const webRouter = createActivityWebRouter({
    ownerToken,
    activity,
    snapshotStore: snapshots,
    pathGuardPolicy: { workspace: ws, allowedRoots: [ws], deniedPaths: [] },
    listRunningTasks: () => [
      {
        sessionId: "s1",
        taskId: "s1/task-1",
        commandLine: "curl -H 'Authorization: Bearer secretsecrettoken123456'",
        elapsedMs: 46_000,
        backgrounded: false,
        last20Lines: "line1\nBearer secretsecrettoken123456",
      },
    ],
    killRunningTask: (sessionId, taskId) => {
      killed.push({ sessionId, taskId });
      return true;
    },
    holdMs: 45_000,
    activeMcpSessions: () => 1,
  });

  const app = express();
  app.use("/web", webRouter);
  const server = app.listen(0, "127.0.0.1");
  await new Promise<void>((r) => server.once("listening", r));
  const port = (server.address() as AddressInfo).port;
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    // 1. Unauthenticated SSE -> 401
    const unauthSse = await fetch(`${baseUrl}/web/api/events`);
    assert.equal(unauthSse.status, 401);

    // Log in
    const loginResp = await fetch(`${baseUrl}/web/login`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: `owner_token=${encodeURIComponent(ownerToken)}`,
      redirect: "manual",
    });
    const cookie = (loginResp.headers.get("set-cookie") ?? "").split(";")[0]!;
    assert.ok(cookie.startsWith("devspace_web_session="));

    // 2. Dashboard HTML escapes <script>alert(1)</script> (zero Stored XSS)
    const dashResp = await fetch(`${baseUrl}/web/`, { headers: { Cookie: cookie } });
    const dashHtml = await dashResp.text();
    assert.equal(dashHtml.includes("<script>alert(1)</script>"), false);
    assert.ok(dashHtml.includes("&lt;script&gt;alert(1)&lt;/script&gt;"));

    // 3. Cross-origin / missing-origin POST to Kill and Undo rejected (403)
    const noOriginKill = await fetch(`${baseUrl}/web/api/tasks/kill`, {
      method: "POST",
      headers: { Cookie: cookie, "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({ sessionId: "s1", taskId: "s1/task-1" }),
    });
    assert.equal(noOriginKill.status, 403);

    const evilOriginUndo = await fetch(`${baseUrl}/web/api/snapshots/${snapId}/undo`, {
      method: "POST",
      headers: { Cookie: cookie, Origin: "https://evil.example", Accept: "application/json" },
    });
    assert.equal(evilOriginUndo.status, 403);

    // 4. Same-origin Kill & Undo succeed
    const okKill = await fetch(`${baseUrl}/web/api/tasks/kill`, {
      method: "POST",
      headers: {
        Cookie: cookie,
        Origin: baseUrl,
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify({ sessionId: "s1", taskId: "s1/task-1" }),
    });
    assert.equal(okKill.status, 200);
    assert.deepEqual(killed, [{ sessionId: "s1", taskId: "s1/task-1" }]);

    const okUndo = await fetch(`${baseUrl}/web/api/snapshots/${snapId}/undo`, {
      method: "POST",
      headers: { Cookie: cookie, Origin: baseUrl, Accept: "application/json" },
    });
    assert.equal(okUndo.status, 200);
    assert.equal(readFileSync(targetFile, "utf8"), "v1");

    // 5. Open SSE stream receives redacted initial state, and webRouter.close() ends it cleanly
    const sseResp = await fetch(`${baseUrl}/web/api/events`, {
      headers: { Cookie: cookie },
    });
    assert.equal(sseResp.status, 200);
    assert.match(sseResp.headers.get("content-type") ?? "", /^text\/event-stream/);
    assert.equal(sseResp.headers.get("x-accel-buffering"), "no");

    const reader = sseResp.body!.getReader();
    const firstChunk = await reader.read();
    const textChunk = new TextDecoder().decode(firstChunk.value);
    assert.match(textChunk, /event: state/);
    assert.match(textChunk, /\[REDACTED:BEARER_TOKEN\]/);
    assert.equal(textChunk.includes("secretsecrettoken123456"), false);

    // Graceful close with active SSE stream must resolve immediately
    const closeStart = Date.now();
    webRouter.close();
    const eofChunk = await reader.read();
    assert.equal(eofChunk.done, true);
    assert.ok(Date.now() - closeStart < 500);
  } finally {
    webRouter.close();
    server.closeAllConnections?.();
    await new Promise<void>((r) => server.close(() => r()));
    snapshots.close();
    activity.close();
    rmSync(base, { recursive: true, force: true, maxRetries: 5 });
  }
});
