import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { AgyBridge } from "./agy-bridge.js";
import { CheckpointStore } from "./checkpoint-store.js";
import { DEFAULT_AGY_EXPOSED_TOOLS } from "./config-schema.js";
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

test("agy-fast: quick_outline, read_slices, batch_search work with PathGuard and redactSecrets", async () => {
  const root = mkdtempSync(join(tmpdir(), "devspace-fast-read-"));
  const ws = join(root, "ws");
  const outside = join(root, "outside");
  mkdirSync(join(ws, "src"), { recursive: true });
  mkdirSync(outside, { recursive: true });

  writeFileSync(
    join(ws, "src", "service.ts"),
    [
      "export class UserService {",
      "  constructor(private readonly token: string) {}",
      "  async fetchUser(id: string): Promise<string> {",
      "    return `user:${id}`;",
      "  }",
      "}",
      "export function helperFn(): number { return 42; }",
    ].join("\n"),
  );
  writeFileSync(join(ws, "src", "secrets.txt"), "API_KEY=sk-proj-abcdefghijklmnopqrstuvwxyz123456\n");
  writeFileSync(join(ws, ".env"), "TOP_SECRET_ENV=should_never_appear\n");
  writeFileSync(join(outside, "escape.txt"), "OUTSIDE_SECRET_LINE\n");
  try {
    symlinkSync(join(outside, "escape.txt"), join(ws, "src", "escape-link.txt"));
  } catch {
    // symlink may require elevated privileges on Windows
  }

  const bridge = new AgyBridge(
    {
      bin: join(root, "none"),
      workspace: ws,
      agyHome: join(root, "agy"),
      modelId: "gemini-3.1-pro-preview",
      wireProtocol: "genai",
      holdMs: 5_000,
      callTimeoutMs: 10_000,
      maxTurnsPerSession: 20,
      sessionIdleTtlMs: 60_000,
      exposedTools: [...DEFAULT_AGY_EXPOSED_TOOLS],
    },
    SILENT_LOG,
    {
      security: {
        allowedRoots: [ws],
        deniedPaths: ["**/.env", "**/.env.*"],
        hitl: {
          enabled: false,
          approvalTtlSeconds: 60,
          protectedBranches: [],
          dangerousCommandPatterns: [],
          protectedWritePaths: [],
        },
      },
    },
  );
  await bridge.start();

  try {
    const tools = await bridge.listTools();
    const names = tools.map((t) => t.name);
    for (const expected of ["batch_search", "apply_edits", "read_slices", "quick_outline", "run_checks"]) {
      assert.ok(names.includes(expected), `Missing fast tool ${expected}`);
    }

    // 1. quick_outline detects TS class + methods with line ranges
    const outlineRes = await bridge.callTool("s1", "quick_outline", { paths: ["src/service.ts"] });
    assert.equal(outlineRes.isError, undefined);
    const outlineTxt = (outlineRes.content[0] as { text: string }).text;
    assert.ok(outlineTxt.includes("UserService"), outlineTxt);
    assert.ok(outlineTxt.includes("fetchUser"), outlineTxt);

    // 2. read_slices reads lineRanges and redacts secrets
    const sliceRes = await bridge.callTool("s1", "read_slices", {
      lineRanges: ["src/service.ts:3-5", "src/secrets.txt:1-1"],
    });
    assert.equal(sliceRes.isError, undefined);
    const sliceTxt = (sliceRes.content[0] as { text: string }).text;
    assert.ok(sliceTxt.includes("fetchUser"));
    assert.ok(sliceTxt.includes("[REDACTED:API_KEY]"));
    assert.equal(sliceTxt.includes("abcdefghijklmnopqrstuvwxyz123456"), false);

    // 3. PathGuard blocks .env, outside paths, and symlink escape
    const envBlocked = await bridge.callTool("s1", "read_slices", { lineRanges: [".env:1-1"] });
    assert.equal(envBlocked.isError, true);
    const outBlocked = await bridge.callTool("s1", "quick_outline", { paths: [join(outside, "escape.txt")] });
    assert.equal(outBlocked.isError, true);
    if (existsSync(join(ws, "src", "escape-link.txt"))) {
      const symBlocked = await bridge.callTool("s1", "read_slices", { lineRanges: ["src/escape-link.txt:1-1"] });
      assert.equal(symBlocked.isError, true);
    }

    // 4. batch_search finds symbols, skips .env & outside secrets, redacts API keys
    const searchRes = await bridge.callTool("s1", "batch_search", {
      queries: [
        { type: "text", pattern: "fetchUser" },
        { type: "text", pattern: "TOP_SECRET_ENV" },
        { type: "text", pattern: "sk-proj-" },
        { type: "glob", pattern: "**/*.ts" },
      ],
    });
    assert.equal(searchRes.isError, undefined);
    const searchTxt = (searchRes.content[0] as { text: string }).text;
    assert.ok(searchTxt.includes("fetchUser"));
    assert.equal(searchTxt.includes("should_never_appear"), false);
    assert.equal(searchTxt.includes("abcdefghijklmnopqrstuvwxyz123456"), false);
  } finally {
    await bridge.close();
    rmSync(root, { recursive: true, force: true });
  }
});

test("agy-fast: apply_edits integrates with CheckpointStore/SnapshotStore/HitlGate and supports Batch Undo", async () => {
  const root = mkdtempSync(join(tmpdir(), "devspace-fast-edit-"));
  const ws = join(root, "ws");
  const stateDir = join(root, "state");
  mkdirSync(ws, { recursive: true });
  mkdirSync(stateDir, { recursive: true });

  const git = (args: string[]) =>
    execFileSync("git", ["-c", `safe.directory=${ws}`, "-C", ws, ...args], {
      stdio: ["ignore", "pipe", "pipe"],
    });
  git(["init"]);
  git(["config", "core.autocrlf", "false"]);
  git(["config", "user.email", "t@example.com"]);
  git(["config", "user.name", "Tester"]);

  writeFileSync(join(ws, "a.txt"), "one\ntwo\n");
  writeFileSync(join(ws, "b.txt"), "hello world\n");
  writeFileSync(join(ws, "Dockerfile"), "FROM node:22\n");
  git(["add", "-A"]);
  git(["commit", "-m", "init"]);

  const snapStore = new SnapshotStore(stateDir);
  const ckptStore = new CheckpointStore(stateDir, snapStore);
  const hitl = new HitlGate(
    stateDir,
    {
      enabled: true,
      approvalTtlSeconds: 60,
      protectedBranches: ["main"],
      dangerousCommandPatterns: ["\\brm\\s+-rf\\b"],
      protectedWritePaths: ["Dockerfile"],
    },
    { workspace: ws },
  );

  const bridge = new AgyBridge(
    {
      bin: join(root, "none"),
      workspace: ws,
      agyHome: join(root, "agy"),
      modelId: "gemini-3.1-pro-preview",
      wireProtocol: "genai",
      holdMs: 300,
      callTimeoutMs: 10_000,
      maxTurnsPerSession: 20,
      sessionIdleTtlMs: 60_000,
      exposedTools: [...DEFAULT_AGY_EXPOSED_TOOLS],
    },
    SILENT_LOG,
    {
      security: {
        allowedRoots: [ws],
        deniedPaths: ["**/.env"],
        hitl: {
          enabled: true,
          approvalTtlSeconds: 60,
          protectedBranches: ["main"],
          dangerousCommandPatterns: ["\\brm\\s+-rf\\b"],
          protectedWritePaths: ["Dockerfile"],
        },
      },
      hitl,
      snapshotStore: snapStore,
      checkpointStore: ckptStore,
    },
  );
  await bridge.start();

  try {
    // 1. Atomic multi-file apply_edits (modify a.txt + b.txt + create c.txt)
    const editRes = await bridge.callTool("s1", "apply_edits", {
      edits: [
        { path: "a.txt", hunks: [{ target: "two", replacement: "TWO_EDITED" }] },
        { path: "b.txt", hunks: [{ target: "world", replacement: "FAST" }] },
        { path: "c.txt", create: "created by apply_edits\n" },
      ],
    });
    assert.equal(editRes.isError, undefined, (editRes.content[0] as { text: string }).text);
    assert.equal(readFileSync(join(ws, "a.txt"), "utf8"), "one\nTWO_EDITED\n");
    assert.equal(readFileSync(join(ws, "b.txt"), "utf8"), "hello FAST\n");
    assert.equal(readFileSync(join(ws, "c.txt"), "utf8"), "created by apply_edits\n");

    // 2. Checkpoint was captured and Batch Undo restores all 3 files cleanly
    const ckpts = ckptStore.listCheckpoints(10);
    assert.ok(ckpts.length >= 1);
    const undoRes = await ckptStore.undoCheckpoint(ckpts[0]!.id, {
      policy: { workspace: ws, allowedRoots: [ws] },
      withLock: async (_p, fn) => fn(),
    });
    assert.equal(undoRes.removedCount, 1);
    assert.equal(readFileSync(join(ws, "a.txt"), "utf8"), "one\ntwo\n");
    assert.equal(readFileSync(join(ws, "b.txt"), "utf8"), "hello world\n");
    assert.equal(existsSync(join(ws, "c.txt")), false);

    // 3. HITL blocks protectedWritePaths (Dockerfile) and dangerous run_checks (rm -rf)
    const hitlEdit = await bridge.callTool("s1", "apply_edits", {
      edits: [{ path: "Dockerfile", hunks: [{ target: "node:22", replacement: "alpine" }] }],
    });
    assert.equal(hitlEdit.isError, true);

    const hitlCheck = await bridge.callTool("s1", "run_checks", {
      commands: [{ name: "bad", command: "rm -rf /tmp/never-run" }],
    });
    assert.equal(hitlCheck.isError, true);
  } finally {
    await bridge.close();
    hitl.close();
    ckptStore.close();
    snapStore.close();
    rmSync(root, { recursive: true, force: true });
  }
});

test("agy-fast: run_checks strips secret env vars and drops to UID 1001 on Linux root", async () => {
  const root = mkdtempSync(join(tmpdir(), "devspace-fast-checks-"));
  const ws = join(root, "ws");
  mkdirSync(ws, { recursive: true });

  const prevToken = process.env.DEVSPACE_OAUTH_OWNER_TOKEN;
  process.env.DEVSPACE_OAUTH_OWNER_TOKEN = "super-secret-fast-check-token";

  const isLinuxRoot = process.platform !== "win32" && typeof process.getuid === "function" && process.getuid() === 0;
  const bridge = new AgyBridge(
    {
      bin: join(root, "none"),
      workspace: ws,
      agyHome: join(root, "agy"),
      modelId: "gemini-3.1-pro-preview",
      wireProtocol: "genai",
      holdMs: 5_000,
      callTimeoutMs: 10_000,
      maxTurnsPerSession: 20,
      sessionIdleTtlMs: 60_000,
      exposedTools: [...DEFAULT_AGY_EXPOSED_TOOLS],
    },
    SILENT_LOG,
    {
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
        shellSandbox: isLinuxRoot
          ? { uid: 1001, gid: 1001, homeDir: "/home/sandbox", windowsAllowedExecutables: [] }
          : { windowsAllowedExecutables: ["node"] },
      },
    },
  );
  await bridge.start();

  try {
    const res = await bridge.callTool("s1", "run_checks", {
      outputMode: "full",
      commands: [
        {
          name: "env-and-id",
          command: "node -e \"console.log('TOK=' + (process.env.DEVSPACE_OAUTH_OWNER_TOKEN ? process.env.DEVSPACE_OAUTH_OWNER_TOKEN : 'MISSING') + (process.getuid ? ' UID=' + process.getuid() : ''))\"",
        },
      ],
    });
    assert.equal(res.isError, undefined);
    const txt = (res.content[0] as { text: string }).text;
    assert.ok(txt.includes("TOK=MISSING"), txt);
    if (isLinuxRoot) {
      assert.ok(txt.includes("UID=1001"), txt);
    }
  } finally {
    if (prevToken === undefined) delete process.env.DEVSPACE_OAUTH_OWNER_TOKEN;
    else process.env.DEVSPACE_OAUTH_OWNER_TOKEN = prevToken;
    await bridge.close();
    rmSync(root, { recursive: true, force: true });
  }
});
