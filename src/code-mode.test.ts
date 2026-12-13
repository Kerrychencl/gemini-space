import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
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

test("CodeModeManager isolates execution in worker_threads, blocks fetch when allowFetch=false, and rolls back on dryRun/error", async () => {
  const workspace = mkdtempSync(join(tmpdir(), "devspace-cm-"));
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
      exposedTools: ["read_file", "write_file", "edit_file", "run_command", "manage_task"],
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
    timeoutMs: 10_000,
  });

  try {
    // 1. fetch is blocked when allowFetch=false
    const fetchSnap = await codeMode.start("s1", "return typeof fetch;", 5_000);
    assert.equal(fetchSnap.status, "completed");
    assert.equal(fetchSnap.result, "undefined");

    // 2. dryRun rolls back created and edited files
    const existingFile = join(workspace, "existing.txt");
    const newFile = join(workspace, "created-in-dryrun.txt");
    writeFileSync(existingFile, "before", "utf8");

    const drySnap = await codeMode.start(
      "s1",
      `
      await tools.write_file({ Path: ${JSON.stringify(newFile)}, Content: "temp" });
      await tools.edit_file({ Path: ${JSON.stringify(existingFile)}, Target: "before", Replacement: "after" });
      return "ok";
      `,
      5_000,
      true,
    );
    assert.equal(drySnap.status, "completed");
    assert.equal(existsSync(newFile), false);
    assert.equal(readFileSync(existingFile, "utf8"), "before");
    assert.ok(drySnap.logs.some((l) => l.includes("[rollback]")));

    // 3. Error mid-script rolls back partial edits
    const errSnap = await codeMode.start(
      "s1",
      `
      await tools.edit_file({ Path: ${JSON.stringify(existingFile)}, Target: "before", Replacement: "mutated" });
      throw new Error("boom");
      `,
      5_000,
      false,
    );
    assert.equal(errSnap.status, "failed");
    assert.equal(readFileSync(existingFile, "utf8"), "before");

    // 4. cancel_execution aborts running worker cleanly
    const runningSnap = await codeMode.start(
      "s1",
      "await sleep(30_000); return 'never';",
      500,
      false,
    );
    assert.equal(runningSnap.status, "running");
    const cancelSnap = await codeMode.cancel(runningSnap.execution_id);
    assert.equal(cancelSnap.status, "cancelled");

    // 5. 2 MB per-file rollback snapshot limit is enforced
    const hugeFile = join(workspace, "huge.bin");
    writeFileSync(hugeFile, Buffer.alloc(2 * 1024 * 1024 + 128, 0x41));
    const hugeSnap = await codeMode.start(
      "s1",
      `await tools.write_file({ Path: ${JSON.stringify(hugeFile)}, Content: "overwrite", Overwrite: true });`,
      5_000,
      true,
    );
    assert.equal(hugeSnap.status, "failed");
    assert.match(hugeSnap.error ?? "", /2 MB per-file snapshot limit/);
  } finally {
    await codeMode.close();
    await bridge.close();
    rmSync(workspace, { recursive: true, force: true });
  }
});

test("CodeModeManager exposes fast tools (batch_search, read_slices, apply_edits) under SecurityProfile and dryRun", async () => {
  const workspace = mkdtempSync(join(tmpdir(), "devspace-cm-fast-"));
  const agyHome = join(workspace, ".agy-home");
  const sampleFile = join(workspace, "demo.ts");
  writeFileSync(sampleFile, "export const greeting = 'hello';\nexport const count = 1;\n", "utf8");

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
      exposedTools: [
        "read_file",
        "write_file",
        "edit_file",
        "batch_search",
        "read_slices",
        "apply_edits",
        "quick_outline",
        "run_checks",
      ],
    },
    SILENT_LOG,
    {
      security: {
        profile: "standard",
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
    timeoutMs: 10_000,
  });

  try {
    // 1. batch_search + read_slices + apply_edits work inside Code Mode
    const okSnap = await codeMode.start(
      "s-fast",
      `
      const searchRes = await tools.batch_search({ queries: [{ type: "text", pattern: "greeting" }] });
      const sliceRes = await tools.read_slices({ lineRanges: ["demo.ts:1-2"] });
      const applyRes = await tools.apply_edits({
        edits: [{ path: "demo.ts", hunks: [{ target: "count = 1", replacement: "count = 2" }] }],
      });
      return {
        searched: searchRes.text.includes("greeting"),
        sliced: sliceRes.text.includes("export const greeting"),
        applied: !applyRes.isError,
      };
      `,
      10_000,
      false,
    );
    assert.equal(okSnap.status, "completed", okSnap.error);
    assert.deepEqual(okSnap.result, { searched: true, sliced: true, applied: true });
    assert.equal(readFileSync(sampleFile, "utf8"), "export const greeting = 'hello';\nexport const count = 2;\n");

    // 2. dryRun: true forces apply_edits not to mutate disk
    const drySnap = await codeMode.start(
      "s-fast",
      `
      const res = await tools.apply_edits({
        edits: [{ path: "demo.ts", hunks: [{ target: "count = 2", replacement: "count = 999" }] }],
      });
      return res.text;
      `,
      10_000,
      true,
    );
    assert.equal(drySnap.status, "completed", drySnap.error);
    assert.equal(readFileSync(sampleFile, "utf8"), "export const greeting = 'hello';\nexport const count = 2;\n");

    // 3. readonly SecurityProfile blocks apply_edits inside Code Mode
    bridge.setSecurityProfile("readonly");
    const readonlySnap = await codeMode.start(
      "s-fast",
      `
      await tools.apply_edits({
        edits: [{ path: "demo.ts", hunks: [{ target: "count = 2", replacement: "count = 3" }] }],
      });
      return "should-not-succeed";
      `,
      10_000,
      false,
    );
    assert.equal(readonlySnap.status, "failed");
    assert.match(readonlySnap.error ?? "", /readonly/i);
    assert.equal(readFileSync(sampleFile, "utf8"), "export const greeting = 'hello';\nexport const count = 2;\n");
  } finally {
    await codeMode.close();
    await bridge.close();
    rmSync(workspace, { recursive: true, force: true });
  }
});
