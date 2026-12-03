import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { pathToFileURL } from "node:url";
import express from "express";
import { ActivityStore } from "./activity-store.js";
import { createActivityWebRouter } from "./activity-web.js";
import { AgyBridge } from "./agy-bridge.js";
import { CodeModeManager } from "./code-mode.js";
import { HitlGate } from "./hitl-gate.js";
import type { LoggingConfig } from "./logger.js";
import { SnapshotStore } from "./snapshot-store.js";

const SILENT_LOG: LoggingConfig = {
  level: "silent",
  format: "json",
  requests: false,
  assets: false,
  toolCalls: false,
  shellCommands: false,
  trustProxy: false,
};

test("Audit #1: readOnlyAllowedRoots allows read_file on SKILL.md but blocks write_file/edit_file", async () => {
  const base = mkdtempSync(join(tmpdir(), "devspace-audit1-"));
  const ws = join(base, "ws");
  const skillsDir = join(base, "skills");
  const skillFile = join(skillsDir, "demo", "SKILL.md");
  mkdirSync(ws, { recursive: true });
  mkdirSync(join(skillsDir, "demo"), { recursive: true });
  writeFileSync(skillFile, "---\nname: demo\n---\n# Demo Skill\n", "utf8");

  const bridge = new AgyBridge(
    {
      bin: join(base, "none"),
      workspace: ws,
      agyHome: join(base, "agy"),
      modelId: "gemini-3.1-pro-preview",
      wireProtocol: "genai",
      holdMs: 5_000,
      callTimeoutMs: 10_000,
      maxTurnsPerSession: 10,
      sessionIdleTtlMs: 60_000,
      exposedTools: ["read_file", "write_file", "edit_file", "run_command", "manage_task"],
    },
    SILENT_LOG,
    {
      security: {
        allowedRoots: [ws],
        readOnlyAllowedRoots: [skillsDir],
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
  try {
    const r = await bridge.callTool("s1", "read_file", { Path: skillFile });
    assert.equal(r.isError, undefined);
    assert.match((r.content[0] as { text: string }).text, /# Demo Skill/);

    const w = await bridge.callTool("s1", "write_file", {
      Path: skillFile,
      Content: "hacked",
      Overwrite: true,
    });
    assert.equal(w.isError, true);
    assert.match((w.content[0] as { text: string }).text, /outside allowedRoots/);

    const e = await bridge.callTool("s1", "edit_file", {
      Path: skillFile,
      Target: "Demo Skill",
      Replacement: "Hacked",
    });
    assert.equal(e.isError, true);
    assert.match((e.content[0] as { text: string }).text, /outside allowedRoots/);
    assert.match(readFileSync(skillFile, "utf8"), /# Demo Skill/);
  } finally {
    await bridge.close();
    rmSync(base, { recursive: true, force: true });
  }
});

test("Audit #3: protectedWritePaths matches uppercase basename (Dockerfile) and directory prefix (config/)", () => {
  const base = mkdtempSync(join(tmpdir(), "devspace-audit3-"));
  const stateDir = join(base, "state");
  const ws = join(base, "ws");
  mkdirSync(stateDir, { recursive: true });
  mkdirSync(join(ws, "config"), { recursive: true });

  const gate = new HitlGate(
    stateDir,
    {
      enabled: true,
      approvalTtlSeconds: 300,
      protectedBranches: ["main"],
      dangerousCommandPatterns: [],
      protectedWritePaths: ["Dockerfile", "config/"],
    },
    { workspace: ws },
  );
  try {
    assert.ok(gate.isHighRisk({ tool: "write_file", targetOrCommand: join(ws, "Dockerfile") }));
    assert.ok(gate.isHighRisk({ tool: "edit_file", targetOrCommand: join(ws, "config", "app.json") }));
    assert.equal(gate.isHighRisk({ tool: "write_file", targetOrCommand: join(ws, "src", "index.ts") }), null);
  } finally {
    gate.close();
    rmSync(base, { recursive: true, force: true });
  }
});

test("Audit #4: HITL rejection & failed edit_file produce zero ghost snapshots and zero rollback mutation", async () => {
  const base = mkdtempSync(join(tmpdir(), "devspace-audit4-"));
  const stateDir = join(base, "state");
  const ws = join(base, "ws");
  mkdirSync(stateDir, { recursive: true });
  mkdirSync(ws, { recursive: true });

  const protectedFile = join(ws, "Dockerfile");
  writeFileSync(protectedFile, "FROM node:22\n", "utf8");
  const normalFile = join(ws, "app.txt");
  writeFileSync(normalFile, "hello\n", "utf8");

  const hitl = new HitlGate(
    stateDir,
    {
      enabled: true,
      approvalTtlSeconds: 300,
      protectedBranches: ["main"],
      dangerousCommandPatterns: [],
      protectedWritePaths: ["Dockerfile"],
    },
    { workspace: ws },
  );
  const snapshots = new SnapshotStore(stateDir, 50, 1024 * 1024);
  const bridge = new AgyBridge(
    {
      bin: join(base, "none"),
      workspace: ws,
      agyHome: join(base, "agy"),
      modelId: "gemini-3.1-pro-preview",
      wireProtocol: "genai",
      holdMs: 1_000,
      callTimeoutMs: 10_000,
      maxTurnsPerSession: 10,
      sessionIdleTtlMs: 60_000,
      exposedTools: ["read_file", "write_file", "edit_file", "run_command", "manage_task"],
    },
    SILENT_LOG,
    {
      security: {
        allowedRoots: [ws],
        deniedPaths: [],
        hitl: {
          enabled: true,
          approvalTtlSeconds: 300,
          protectedBranches: ["main"],
          dangerousCommandPatterns: [],
          protectedWritePaths: ["Dockerfile"],
        },
      },
      hitl,
      snapshotStore: snapshots,
    },
  );
  await bridge.start();
  const cm = new CodeModeManager(bridge, 5_000, { allowFetch: false, memoryLimitMb: 128, timeoutMs: 10_000 });

  try {
    // 1. Failed edit_file (Target not found / ExpectedHash mismatch) -> 0 ghost snapshots
    const badTarget = await bridge.callTool("s1", "edit_file", {
      Path: normalFile,
      Target: "NONEXISTENT",
      Replacement: "x",
    });
    assert.equal(badTarget.isError, true);

    const badHash = await bridge.callTool("s1", "edit_file", {
      Path: normalFile,
      Target: "hello",
      Replacement: "world",
      ExpectedHash: "000000000000",
    });
    assert.equal(badHash.isError, true);
    assert.equal(snapshots.listSnapshots(50).length, 0);

    // 2. Code Mode write_file blocked by HITL -> file untouched, 0 snapshots, 0 rolledBackFiles
    const cmSnap = await cm.start(
      "s1",
      `await tools.write_file({ Path: ${JSON.stringify(protectedFile)}, Content: "FROM evil", Overwrite: true });`,
      5_000,
    );
    assert.equal(cmSnap.status, "failed");
    assert.match(cmSnap.error ?? "", /HITL approval required/);
    assert.equal(readFileSync(protectedFile, "utf8"), "FROM node:22\n");
    assert.equal(cmSnap.rolledBackFiles ?? undefined, undefined);
    assert.equal(snapshots.listSnapshots(50).length, 0);
  } finally {
    await cm.close();
    await bridge.close();
    snapshots.close();
    hitl.close();
    rmSync(base, { recursive: true, force: true });
  }
});

test("Audit #2 & #5: POST /web/logout enforces CSRF, Worker locks fetch, and dist Worker enforces --permission", async () => {
  const base = mkdtempSync(join(tmpdir(), "devspace-audit5-"));
  const stateDir = join(base, "state");
  mkdirSync(stateDir, { recursive: true });
  const activity = new ActivityStore(stateDir, 50);
  const ownerToken = "owner-password-at-least-16-chars";
  const webRouter = createActivityWebRouter({
    ownerToken,
    activity,
    activeMcpSessions: () => 0,
  });
  const app = express();
  app.use("/web", webRouter);
  const server = app.listen(0, "127.0.0.1");
  await new Promise<void>((r) => server.once("listening", r));
  const port = (server.address() as AddressInfo).port;
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    // POST /web/logout without Origin/Referer -> 403
    const logoutBad = await fetch(`${baseUrl}/web/logout`, { method: "POST" });
    assert.equal(logoutBad.status, 403);

    // POST /web/logout with same-origin -> 303
    const logoutOk = await fetch(`${baseUrl}/web/logout`, {
      method: "POST",
      headers: { Origin: baseUrl },
      redirect: "manual",
    });
    assert.equal(logoutOk.status, 303);

    // Compiled dist/code-mode.js Worker test: fetch non-configurable + --permission blocks fs read outside dist/
    const distBridgePath = join(process.cwd(), "dist", "agy-bridge.js");
    const distCodeModePath = join(process.cwd(), "dist", "code-mode.js");
    if (existsSync(distBridgePath) && existsSync(distCodeModePath)) {
      const { AgyBridge: DistBridge } = await import(pathToFileURL(distBridgePath).href);
      const { CodeModeManager: DistCodeMode } = await import(pathToFileURL(distCodeModePath).href);

      const ws = join(base, "ws");
      mkdirSync(ws, { recursive: true });
      const secretFile = join(base, "outside.txt");
      writeFileSync(secretFile, "secret", "utf8");

      const dBridge = new DistBridge(
        {
          bin: join(base, "none"),
          workspace: ws,
          agyHome: join(base, "agy"),
          modelId: "gemini-3.1-pro-preview",
          wireProtocol: "genai",
          holdMs: 5_000,
          callTimeoutMs: 10_000,
          maxTurnsPerSession: 10,
          sessionIdleTtlMs: 60_000,
          exposedTools: ["read_file", "write_file", "edit_file", "run_command", "manage_task"],
        },
        SILENT_LOG,
      );
      await dBridge.start();
      const dCm = new DistCodeMode(dBridge, 5_000, { allowFetch: false, memoryLimitMb: 128, timeoutMs: 10_000 });
      try {
        const snap = await dCm.start(
          "s1",
          `
          let redefineBlocked = false;
          try {
            Object.defineProperty(globalThis, "fetch", { value: () => {} });
          } catch {
            redefineBlocked = true;
          }
          let fsBlocked = false;
          try {
            const p = Buffer.constructor("return process")();
            p.getBuiltinModule("node:fs").readFileSync(${JSON.stringify(secretFile)}, "utf8");
          } catch (e) {
            fsBlocked = /ERR_ACCESS_DENIED|AccessDenied|permission/i.test(String(e));
          }
          return { redefineBlocked, fsBlocked };
          `,
          5_000,
        );
        assert.equal(snap.status, "completed");
        assert.deepEqual(snap.result, { redefineBlocked: true, fsBlocked: true });
      } finally {
        await dCm.close();
        await dBridge.close();
      }
    }
  } finally {
    webRouter.close();
    server.closeAllConnections?.();
    await new Promise<void>((r) => server.close(() => r()));
    activity.close();
    rmSync(base, { recursive: true, force: true, maxRetries: 5 });
  }
});
