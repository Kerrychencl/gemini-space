import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import express from "express";
import { ActivityStore } from "./activity-store.js";
import { createActivityWebRouter, WORKSPACE_WEB_PATH } from "./activity-web.js";
import { CheckpointStore } from "./checkpoint-store.js";
import { SnapshotStore } from "./snapshot-store.js";

function initTempGitRepo(dir: string): void {
  const run = (args: string[]) =>
    execFileSync("git", ["-C", dir, ...args], { stdio: ["ignore", "pipe", "pipe"] });
  run(["init"]);
  run(["config", "core.autocrlf", "false"]);
  run(["config", "user.email", "test@example.com"]);
  run(["config", "user.name", "Test User"]);
  writeFileSync(join(dir, "keep.txt"), "line1\nline2\nline3\n");
  writeFileSync(join(dir, "drop.txt"), "delete me later\n");
  run(["add", "-A"]);
  run(["commit", "-m", "init"]);
}

test("P1.5 Git Checkpoint captures diff (M/D/A) and restores full workspace atomically without touching .git/index", async () => {
  const root = mkdtempSync(join(tmpdir(), "p15-git-"));
  const repo = join(root, "repo");
  const stateDir = join(root, "state");
  mkdirSync(repo, { recursive: true });
  mkdirSync(stateDir, { recursive: true });
  initTempGitRepo(repo);

  const snapStore = new SnapshotStore(stateDir);
  const ckptStore = new CheckpointStore(stateDir, snapStore);
  const policy = { workspace: repo, allowedRoots: [repo] };

  try {
    const ckpt = ckptStore.captureCheckpoint({
      mcpSessionId: "sess-git-1",
      workspaceRoot: repo,
      summary: "Before multi-file edit",
    });
    assert.equal(ckpt.kind, "git");
    assert.ok(ckpt.gitTree && ckpt.gitTree.length >= 40);

    // Modify keep.txt, delete drop.txt, create nested/new.txt
    writeFileSync(join(repo, "keep.txt"), "line1\nline2-edited\nline3\n");
    rmSync(join(repo, "drop.txt"));
    mkdirSync(join(repo, "測試目錄"), { recursive: true });
    writeFileSync(join(repo, "測試目錄", "中文檔案.txt"), "brand new file\n");

    const diff = ckptStore.getCheckpointDiff(ckpt.id, { policy });
    assert.equal(diff.kind, "git");
    assert.equal(diff.files.length, 3);
    assert.ok(diff.diffText.includes("-line2"));
    assert.ok(diff.diffText.includes("+line2-edited"));
    assert.ok(diff.diffText.includes("+brand new file"));

    const undoRes = await ckptStore.undoCheckpoint(ckpt.id, {
      policy,
      withLock: async (_p, fn) => fn(),
    });
    assert.equal(undoRes.kind, "git");
    assert.equal(undoRes.removedCount, 1);
    assert.equal(undoRes.restoredCount, 2);
    assert.ok(undoRes.reverseCheckpointId !== null);

    assert.equal(readFileSync(join(repo, "keep.txt"), "utf8"), "line1\nline2\nline3\n");
    assert.equal(readFileSync(join(repo, "drop.txt"), "utf8"), "delete me later\n");
    assert.equal(existsSync(join(repo, "測試目錄", "中文檔案.txt")), false);
    assert.equal(existsSync(join(repo, "測試目錄")), false);
  } finally {
    ckptStore.close();
    snapStore.close();
    rmSync(root, { recursive: true, force: true });
  }
});

test("P1.5 SQLite fallback batch checkpoint diffs and undoes non-Git workspace changes", async () => {
  const root = mkdtempSync(join(tmpdir(), "p15-sqlite-"));
  const work = join(root, "work");
  const stateDir = join(root, "state");
  mkdirSync(work, { recursive: true });
  mkdirSync(stateDir, { recursive: true });

  const fileA = join(work, "a.txt");
  const fileB = join(work, "sub", "b.txt");
  writeFileSync(fileA, "alpha\nbeta\n");

  const snapStore = new SnapshotStore(stateDir);
  const ckptStore = new CheckpointStore(stateDir, snapStore);
  const policy = { workspace: work, allowedRoots: [work] };

  try {
    const ckpt = ckptStore.captureCheckpoint({
      mcpSessionId: "sess-sql-1",
      workspaceRoot: work,
      summary: "Non-Git batch",
    });
    assert.equal(ckpt.kind, "sqlite");

    const snapA = snapStore.captureBeforeWrite({
      mcpSessionId: "sess-sql-1",
      tool: "edit_file",
      filePath: fileA,
      checkpointId: ckpt.id,
    });
    writeFileSync(fileA, "alpha\nBETA_NEW\n");

    snapStore.captureBeforeWrite({
      mcpSessionId: "sess-sql-1",
      tool: "write_file",
      filePath: fileB,
      checkpointId: ckpt.id,
    });
    mkdirSync(join(work, "sub"), { recursive: true });
    writeFileSync(fileB, "created b\n");

    // Single snapshot diff
    assert.ok(snapA !== null);
    const singleDiff = snapStore.getSnapshotDiff(snapA, { policy });
    assert.ok(singleDiff.diffText.includes("-beta"));
    assert.ok(singleDiff.diffText.includes("+BETA_NEW"));

    // Batch diff
    const batchDiff = ckptStore.getCheckpointDiff(ckpt.id, { policy });
    assert.equal(batchDiff.kind, "sqlite");
    assert.equal(batchDiff.files.length, 2);
    assert.ok(batchDiff.diffText.includes("+BETA_NEW"));
    assert.ok(batchDiff.diffText.includes("+created b"));

    // Batch undo
    const undoRes = await ckptStore.undoCheckpoint(ckpt.id, {
      policy,
      withLock: async (_p, fn) => fn(),
    });
    assert.equal(undoRes.kind, "sqlite");
    assert.equal(undoRes.restoredCount, 1);
    assert.equal(undoRes.removedCount, 1);
    assert.equal(readFileSync(fileA, "utf8"), "alpha\nbeta\n");
    assert.equal(existsSync(fileB), false);
    assert.equal(existsSync(join(work, "sub")), false);
  } finally {
    ckptStore.close();
    snapStore.close();
    rmSync(root, { recursive: true, force: true });
  }
});

test("P1.5 /web/ checkpoint & diff endpoints enforce auth/CSRF and return unified diff", async () => {
  const root = mkdtempSync(join(tmpdir(), "p15-web-"));
  const repo = join(root, "repo");
  const stateDir = join(root, "state");
  mkdirSync(repo, { recursive: true });
  mkdirSync(stateDir, { recursive: true });
  initTempGitRepo(repo);

  const activity = new ActivityStore(stateDir);
  const snapStore = new SnapshotStore(stateDir);
  const ckptStore = new CheckpointStore(stateDir, snapStore);
  const router = createActivityWebRouter({
    ownerToken: "secret-owner-pw",
    activity,
    snapshotStore: snapStore,
    checkpointStore: ckptStore,
    workspace: repo,
    pathGuardPolicy: { workspace: repo, allowedRoots: [repo] },
    activeMcpSessions: () => 0,
  });

  const app = express();
  app.use(WORKSPACE_WEB_PATH, router);
  const srv = await new Promise<import("node:http").Server>((res) => {
    const s = app.listen(0, "127.0.0.1", () => res(s));
  });

  try {
    const addr = srv.address() as { port: number };
    const base = `http://127.0.0.1:${addr.port}${WORKSPACE_WEB_PATH}`;

    const loginResp = await fetch(`${base}/login`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: "owner_token=secret-owner-pw",
      redirect: "manual",
    });
    const cookie = (loginResp.headers.get("set-cookie") ?? "").split(";")[0]!;
    assert.ok(cookie.startsWith("devspace_web_session="));

    // CSRF rejection on POST /api/checkpoints without Origin/Referer
    const csrfResp = await fetch(`${base}/api/checkpoints`, {
      method: "POST",
      headers: { Cookie: cookie, Accept: "application/json" },
    });
    assert.equal(csrfResp.status, 403);

    // Valid same-origin POST /api/checkpoints
    const createResp = await fetch(`${base}/api/checkpoints`, {
      method: "POST",
      headers: {
        Cookie: cookie,
        Origin: `http://127.0.0.1:${addr.port}`,
        Accept: "application/json",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ summary: "Web UI Checkpoint" }),
    });
    assert.equal(createResp.status, 200);
    const createdJson = await createResp.json() as { ok: boolean; checkpoint: { id: number } };
    assert.equal(createdJson.ok, true);

    writeFileSync(join(repo, "keep.txt"), "line1\nWEB_EDIT\nline3\n");

    const diffResp = await fetch(`${base}/api/checkpoints/${createdJson.checkpoint.id}/diff`, {
      headers: { Cookie: cookie },
    });
    assert.equal(diffResp.status, 200);
    const diffJson = await diffResp.json() as { ok: boolean; diffText: string };
    assert.equal(diffJson.ok, true);
    assert.ok(diffJson.diffText.includes("+WEB_EDIT"));

    const undoResp = await fetch(`${base}/api/checkpoints/${createdJson.checkpoint.id}/undo`, {
      method: "POST",
      headers: {
        Cookie: cookie,
        Origin: `http://127.0.0.1:${addr.port}`,
        Accept: "application/json",
      },
    });
    assert.equal(undoResp.status, 200);
    assert.equal(readFileSync(join(repo, "keep.txt"), "utf8"), "line1\nline2\nline3\n");
  } finally {
    router.close();
    await new Promise<void>((res) => srv.close(() => res()));
    ckptStore.close();
    snapStore.close();
    activity.close();
    rmSync(root, { recursive: true, force: true });
  }
});
