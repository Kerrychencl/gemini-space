import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { AgyBridge } from "./agy-bridge.js";
import { CodeModeManager } from "./code-mode.js";
import type { LoggingConfig } from "./logger.js";

const SILENT_LOG: LoggingConfig = {
  level: "silent",
  format: "json",
  requests: false,
  assets: false,
  toolCalls: false,
  shellCommands: false,
  trustProxy: false,
};

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitForCondition(predicate: () => boolean, timeoutMs = 5_000, pollMs = 15): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await sleep(pollMs);
  }
  throw new Error(`Timed out after ${timeoutMs}ms waiting for condition`);
}

function createBridgeWithSecondaryWorkspace(root: string): {
  bridge: AgyBridge;
  defaultWs: string;
  secondaryWs: string;
} {
  const defaultWs = join(root, "default-ws");
  const secondaryWs = join(root, "secondary-ws");
  const agyHome = join(root, "agy-home");
  mkdirSync(defaultWs, { recursive: true });
  mkdirSync(secondaryWs, { recursive: true });

  const bridge = new AgyBridge(
    {
      bin: join(root, "nonexistent-agy"),
      workspace: defaultWs,
      agyHome,
      modelId: "gemini-3.1-pro-preview",
      wireProtocol: "genai",
      holdMs: 10_000,
      callTimeoutMs: 20_000,
      maxTurnsPerSession: 20,
      sessionIdleTtlMs: 60_000,
      exposedTools: [
        "read_file",
        "write_file",
        "edit_file",
        "multi_edit",
        "apply_edits",
        "batch_search",
        "read_slices",
      ],
    },
    SILENT_LOG,
    {
      security: {
        allowedRoots: [defaultWs],
        deniedPaths: ["**/.env"],
        hitl: {
          enabled: false,
          approvalTtlSeconds: 300,
          protectedBranches: ["main"],
          dangerousCommandPatterns: [],
          protectedWritePaths: [],
        },
      },
      workspaces: {
        secondary: {
          path: secondaryWs,
          allowedRoots: [secondaryWs],
        },
      },
    },
  );

  return { bridge, defaultWs, secondaryWs };
}

test("Named-workspace write locks serialize relative and absolute paths on the same file without lost updates", async () => {
  const root = mkdtempSync(join(tmpdir(), "devspace-ws-lock-"));
  const { bridge, defaultWs, secondaryWs } = createBridgeWithSecondaryWorkspace(root);
  await bridge.start();

  try {
    const targetFile = join(secondaryWs, "shared.txt");
    const initialContent = "line1: A\nline2: B\nline3: C\n";
    writeFileSync(targetFile, initialContent, "utf8");

    const events: string[] = [];
    let releaseLock!: () => void;
    const lockGate = new Promise<void>((resolve) => {
      releaseLock = resolve;
    });

    // Hold lock via relative path scoped to the named secondary workspace
    const heldLock = bridge.withPathWriteLock(
      "shared.txt",
      async () => {
        events.push("holder:enter");
        await lockGate;
        // File must remain untouched while the relative-path lock is held
        assert.equal(readFileSync(targetFile, "utf8"), initialContent);
        events.push("holder:exit");
      },
      secondaryWs,
    );

    await waitForCondition(() => events.includes("holder:enter"));

    // Concurrently fire edits targeting the exact same file via:
    //  1) edit_file using absolute path + explicit Workspace selector
    //  2) apply_edits using relative path + explicit Workspace selector
    //  3) multi_edit using absolute path + explicit Workspace selector
    const editPromise = bridge.callTool(
      "session-a",
      "edit_file",
      {
        Workspace: "secondary",
        Path: targetFile,
        Target: "line1: A",
        Replacement: "line1: A-updated",
      },
      { onBeforeWrite: () => events.push("edit_file:write") },
    );

    const applyPromise = bridge.callTool(
      "session-b",
      "apply_edits",
      {
        Workspace: "secondary",
        edits: [
          {
            path: "shared.txt",
            hunks: [{ target: "line2: B", replacement: "line2: B-updated" }],
          },
        ],
      },
      { onBeforeWrite: () => events.push("apply_edits:write") },
    );

    const multiEditPromise = bridge.callTool(
      "session-c",
      "multi_edit",
      {
        Workspace: "secondary",
        Path: targetFile,
        Edits: [{ Target: "line3: C", Replacement: "line3: C-updated" }],
      },
      { onBeforeWrite: () => events.push("multi_edit:write") },
    );

    // Give queued calls ample time to race if they had taken different lock keys
    await sleep(80);
    assert.deepEqual(events, ["holder:enter"], "no concurrent writer may enter before the relative-path lock releases");

    releaseLock();
    const [editRes, applyRes, multiRes] = await Promise.all([
      editPromise,
      applyPromise,
      multiEditPromise,
    ]);
    await heldLock;

    assert.equal(editRes.isError, undefined, JSON.stringify(editRes));
    assert.equal(applyRes.isError, undefined, JSON.stringify(applyRes));
    assert.equal(multiRes.isError, undefined, JSON.stringify(multiRes));

    // All three writes must occur strictly after holder:exit
    const exitIdx = events.indexOf("holder:exit");
    assert.ok(exitIdx >= 1);
    for (const marker of ["edit_file:write", "apply_edits:write", "multi_edit:write"]) {
      const idx = events.indexOf(marker);
      assert.ok(idx > exitIdx, `expected ${marker} (${idx}) after holder:exit (${exitIdx}); events=${events.join(",")}`);
    }

    // All three updates must be preserved without lost updates or corruption
    assert.equal(
      readFileSync(targetFile, "utf8"),
      "line1: A-updated\nline2: B-updated\nline3: C-updated\n",
    );
    // Default workspace must never have been touched
    assert.equal(existsSync(join(defaultWs, "shared.txt")), false);
  } finally {
    await bridge.close();
    rmSync(root, { recursive: true, force: true });
  }
});

test("Session-switched named workspace aligns relative and absolute locks without explicit Workspace parameter", async () => {
  const root = mkdtempSync(join(tmpdir(), "devspace-ws-session-lock-"));
  const { bridge, secondaryWs } = createBridgeWithSecondaryWorkspace(root);
  await bridge.start();

  try {
    const targetFile = join(secondaryWs, "session-shared.txt");
    writeFileSync(targetFile, "alpha=0\nbeta=0\n", "utf8");
    bridge.setSessionWorkspace("s-secondary", "secondary");

    const events: string[] = [];
    let releaseLock!: () => void;
    const lockGate = new Promise<void>((resolve) => {
      releaseLock = resolve;
    });

    // Lock using the absolute path while writers use both relative (apply_edits) and absolute (edit_file/write_file)
    const heldLock = bridge.withPathWriteLock(targetFile, async () => {
      events.push("abs-holder:enter");
      await lockGate;
      assert.equal(readFileSync(targetFile, "utf8"), "alpha=0\nbeta=0\n");
      events.push("abs-holder:exit");
    });

    await waitForCondition(() => events.includes("abs-holder:enter"));

    const applyRelPromise = bridge.callTool(
      "s-secondary",
      "apply_edits",
      {
        edits: [
          {
            path: "session-shared.txt",
            hunks: [{ target: "alpha=0", replacement: "alpha=1" }],
          },
        ],
      },
      { onBeforeWrite: () => events.push("apply_rel:write") },
    );

    const editAbsPromise = bridge.callTool(
      "s-secondary",
      "edit_file",
      {
        Path: targetFile,
        Target: "beta=0",
        Replacement: "beta=2",
      },
      { onBeforeWrite: () => events.push("edit_abs:write") },
    );

    const appendAbsPromise = bridge.callTool(
      "s-secondary",
      "write_file",
      {
        Path: targetFile,
        Content: "gamma=3\n",
        Append: true,
      },
      { onBeforeWrite: () => events.push("append_abs:write") },
    );

    await sleep(80);
    assert.deepEqual(events, ["abs-holder:enter"]);

    releaseLock();
    const [r1, r2, r3] = await Promise.all([applyRelPromise, editAbsPromise, appendAbsPromise]);
    await heldLock;

    assert.equal(r1.isError, undefined, JSON.stringify(r1));
    assert.equal(r2.isError, undefined, JSON.stringify(r2));
    assert.equal(r3.isError, undefined, JSON.stringify(r3));
    assert.equal(readFileSync(targetFile, "utf8"), "alpha=1\nbeta=2\ngamma=3\n");
  } finally {
    await bridge.close();
    rmSync(root, { recursive: true, force: true });
  }
});

test("Code Mode cancel waits for in-flight file writes before rollback and never crashes posting to exited worker", async () => {
  const workspace = mkdtempSync(join(tmpdir(), "devspace-cm-cancel-race-"));
  const agyHome = join(workspace, ".agy-home");
  const bridge = new AgyBridge(
    {
      bin: join(workspace, "nonexistent-agy"),
      workspace,
      agyHome,
      modelId: "gemini-3.1-pro-preview",
      wireProtocol: "genai",
      holdMs: 10_000,
      callTimeoutMs: 20_000,
      maxTurnsPerSession: 20,
      sessionIdleTtlMs: 60_000,
      exposedTools: ["read_file", "write_file", "edit_file", "multi_edit", "apply_edits"],
    },
    SILENT_LOG,
    {
      security: {
        allowedRoots: [workspace],
        deniedPaths: ["**/.env"],
        hitl: {
          enabled: false,
          approvalTtlSeconds: 300,
          protectedBranches: ["main"],
          dangerousCommandPatterns: [],
          protectedWritePaths: [],
        },
      },
    },
  );
  await bridge.start();
  const codeMode = new CodeModeManager(bridge, 10_000, {
    allowFetch: false,
    memoryLimitMb: 128,
    timeoutMs: 15_000,
  });

  const unhandledErrors: unknown[] = [];
  const onUnhandledRejection = (reason: unknown) => unhandledErrors.push(reason);
  const onUncaughtException = (err: Error) => unhandledErrors.push(err);
  process.on("unhandledRejection", onUnhandledRejection);
  process.on("uncaughtException", onUncaughtException);

  try {
    const markerFile = join(workspace, "marker.txt");
    const targetFile = join(workspace, "target.txt");
    const originalContent = "ORIGINAL_PRE_EXECUTION_CONTENT\n";
    writeFileSync(targetFile, originalContent, "utf8");

    // Hold the real file write lock on targetFile so the worker's write_file call is
    // guaranteed to be in-flight at the exact moment cancellation triggers.
    let lockEntered = false;
    let releaseTargetLock!: () => void;
    const targetLockGate = new Promise<void>((resolve) => {
      releaseTargetLock = resolve;
    });
    const heldLock = bridge.withPathWriteLock(targetFile, async () => {
      lockEntered = true;
      await targetLockGate;
    });
    await waitForCondition(() => lockEntered);

    const startSnap = await codeMode.start(
      "s-race",
      `
      await tools.write_file({ Path: ${JSON.stringify(markerFile)}, Content: "started", Overwrite: true });
      await tools.write_file({ Path: ${JSON.stringify(targetFile)}, Content: "LATE_OVERWRITE_CORRUPTION", Overwrite: true });
      await sleep(30_000);
      return "should-not-complete";
      `,
      500,
      false,
    );
    assert.equal(startSnap.status, "running");

    // Wait until markerFile is written, confirming the script has moved on to the blocked targetFile write
    await waitForCondition(() => existsSync(markerFile));
    // Allow IPC message for the second write_file to reach main thread and enter inFlightToolCalls
    await sleep(100);

    // Cancel while targetFile write_file is still in-flight waiting behind heldLock
    const cancelPromise = codeMode.cancel(startSnap.execution_id);

    // Keep targetFile locked for 150ms after cancel starts so worker exits BEFORE the in-flight write completes
    await sleep(150);
    releaseTargetLock();
    await heldLock;

    const cancelSnap = await cancelPromise;
    assert.equal(cancelSnap.status, "cancelled");

    // Wait briefly to confirm no late async write overwrites disk after cancel returned
    await sleep(100);
    assert.equal(
      readFileSync(targetFile, "utf8"),
      originalContent,
      "targetFile must be cleanly restored to its pre-execution content after in-flight write drains",
    );
    assert.equal(
      existsSync(markerFile),
      false,
      "markerFile created before cancellation must also be rolled back",
    );
    assert.deepEqual(unhandledErrors, [], `unexpected unhandled errors: ${String(unhandledErrors)}`);
  } finally {
    process.off("unhandledRejection", onUnhandledRejection);
    process.off("uncaughtException", onUncaughtException);
    await codeMode.close();
    await bridge.close();
    rmSync(workspace, { recursive: true, force: true });
  }
});

test("Code Mode timeout and error abort drain in-flight writes before rollback without post-exit postMessage errors", async () => {
  const workspace = mkdtempSync(join(tmpdir(), "devspace-cm-timeout-race-"));
  const agyHome = join(workspace, ".agy-home");
  const bridge = new AgyBridge(
    {
      bin: join(workspace, "nonexistent-agy"),
      workspace,
      agyHome,
      modelId: "gemini-3.1-pro-preview",
      wireProtocol: "genai",
      holdMs: 10_000,
      callTimeoutMs: 20_000,
      maxTurnsPerSession: 20,
      sessionIdleTtlMs: 60_000,
      exposedTools: ["read_file", "write_file", "edit_file"],
    },
    SILENT_LOG,
    {
      security: {
        allowedRoots: [workspace],
        deniedPaths: ["**/.env"],
        hitl: {
          enabled: false,
          approvalTtlSeconds: 300,
          protectedBranches: ["main"],
          dangerousCommandPatterns: [],
          protectedWritePaths: [],
        },
      },
    },
  );
  await bridge.start();
  const codeMode = new CodeModeManager(bridge, 10_000, {
    allowFetch: false,
    memoryLimitMb: 128,
    timeoutMs: 600,
  });

  const unhandledErrors: unknown[] = [];
  const onUnhandledRejection = (reason: unknown) => unhandledErrors.push(reason);
  const onUncaughtException = (err: Error) => unhandledErrors.push(err);
  process.on("unhandledRejection", onUnhandledRejection);
  process.on("uncaughtException", onUncaughtException);

  try {
    // Case 1: Fire-and-forget write_file in-flight when script throws an error
    const lateNewFile = join(workspace, "late-created.txt");
    let lock1Entered = false;
    let releaseLock1!: () => void;
    const gate1 = new Promise<void>((resolve) => {
      releaseLock1 = resolve;
    });
    const held1 = bridge.withPathWriteLock(lateNewFile, async () => {
      lock1Entered = true;
      await gate1;
    });
    await waitForCondition(() => lock1Entered);

    const errRunPromise = codeMode.start(
      "s-err",
      `
      void tools.write_file({ Path: ${JSON.stringify(lateNewFile)}, Content: "SHOULD_NOT_SURVIVE", Overwrite: true });
      await sleep(80);
      throw new Error("boom-while-write-in-flight");
      `,
      5_000,
      false,
    );

    // Release lock AFTER the worker has already thrown and posted its error
    await sleep(250);
    releaseLock1();
    await held1;

    const errSnap = await errRunPromise;
    assert.equal(errSnap.status, "failed");
    await sleep(80);
    assert.equal(
      existsSync(lateNewFile),
      false,
      "late in-flight newly created file must be unlinked by rollback after draining",
    );

    // Case 2: Timeout fires while an edit_file call is blocked behind the file write lock
    const timeoutFile = join(workspace, "timeout-target.txt");
    const timeoutMarker = join(workspace, "timeout-marker.txt");
    writeFileSync(timeoutFile, "BEFORE_TIMEOUT\n", "utf8");

    let lock2Entered = false;
    let releaseLock2!: () => void;
    const gate2 = new Promise<void>((resolve) => {
      releaseLock2 = resolve;
    });
    const held2 = bridge.withPathWriteLock(timeoutFile, async () => {
      lock2Entered = true;
      await gate2;
    });
    await waitForCondition(() => lock2Entered);

    const timeoutRunPromise = codeMode.start(
      "s-timeout",
      `
      await tools.write_file({ Path: ${JSON.stringify(timeoutMarker)}, Content: "ok", Overwrite: true });
      await tools.edit_file({
        Path: ${JSON.stringify(timeoutFile)},
        Target: "BEFORE_TIMEOUT",
        Replacement: "AFTER_TIMEOUT_CORRUPTION",
      });
      return "done";
      `,
      5_000,
      false,
    );

    await waitForCondition(() => existsSync(timeoutMarker));
    // Wait past the 600ms script timeout so abort fires while edit_file is still blocked on held2
    await sleep(750);
    releaseLock2();
    await held2;

    const timeoutSnap = await timeoutRunPromise;
    assert.equal(timeoutSnap.status, "cancelled");
    await sleep(80);
    assert.equal(readFileSync(timeoutFile, "utf8"), "BEFORE_TIMEOUT\n");
    assert.equal(existsSync(timeoutMarker), false);
    assert.deepEqual(unhandledErrors, [], `unexpected unhandled errors: ${String(unhandledErrors)}`);
  } finally {
    process.off("unhandledRejection", onUnhandledRejection);
    process.off("uncaughtException", onUncaughtException);
    await codeMode.close();
    await bridge.close();
    rmSync(workspace, { recursive: true, force: true });
  }
});
