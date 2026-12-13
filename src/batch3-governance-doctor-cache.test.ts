import assert from "node:assert/strict";
import { chmodSync, existsSync, mkdirSync, readdirSync, writeFileSync } from "node:fs";
import http from "node:http";
import { mkdtemp, rm, stat, utimes, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test, { type TestContext } from "node:test";
import { DatabaseSync } from "node:sqlite";
import { AgyBridge } from "./agy-bridge.js";
import { buildWindowsTaskkillArgs, killWindowsProcessTree } from "./agy-command-runner.js";
import { clearReadFileCache, executeReadFile, getReadFileCacheStats } from "./agy-file-tools.js";
import { AGY_BUILTIN_DECLARATIONS } from "./agy-tool-schemas.js";
import { CodeModeManager } from "./code-mode.js";
import { DEFAULT_AGY_EXPOSED_TOOLS } from "./config-schema.js";
import type { AgyBridgeConfig, ServerConfig } from "./config.js";
import { formatDoctorReport, runDoctorReport } from "./doctor.js";
import { HitlGate } from "./hitl-gate.js";
import type { LoggingConfig } from "./logger.js";
import { createServer } from "./server.js";

const SILENT_LOG: LoggingConfig = {
  level: "error",
  format: "json",
  requests: false,
  assets: false,
  toolCalls: false,
  shellCommands: false,
  trustProxy: false,
};

function makeAgyConfig(workspace: string): AgyBridgeConfig {
  return {
    bin: "agy",
    workspace,
    agyHome: join(workspace, ".agy-home"),
    modelId: "test-model",
    wireProtocol: "genai",
    holdMs: 1_500,
    callTimeoutMs: 10_000,
    maxTurnsPerSession: 10,
    sessionIdleTtlMs: 60_000,
    exposedTools: [...DEFAULT_AGY_EXPOSED_TOOLS],
  };
}

test("Module 1: per-tool policies (deny hides & blocks direct/Code Mode, ask triggers HitlGate, allow never bypasses readonly)", async (t: TestContext) => {
  const root = await mkdtemp(join(tmpdir(), "devspace-b3-policies-"));
  const stateDir = await mkdtemp(join(tmpdir(), "devspace-b3-state-"));
  const sampleFile = join(root, "hello.txt");
  writeFileSync(sampleFile, "hello world\n", "utf8");

  const hitl = new HitlGate(
    stateDir,
    {
      enabled: false, // Even when general HITL is disabled, per-tool "ask" must still enforce approval
      approvalTtlSeconds: 60,
      protectedBranches: [],
      dangerousCommandPatterns: [],
      protectedWritePaths: [],
    },
    { workspace: root },
  );

  const bridge = new AgyBridge(makeAgyConfig(root), SILENT_LOG, {
    hitl,
    security: {
      profile: "power",
      toolPolicies: {
        run_command: "deny",
        read_file: "ask",
      },
      allowedRoots: [root],
      deniedPaths: [],
      hitl: {
        enabled: false,
        approvalTtlSeconds: 60,
        protectedBranches: [],
        dangerousCommandPatterns: [],
        protectedWritePaths: [],
      },
    },
  });
  await bridge.start();
  const codeMode = new CodeModeManager(bridge, 2_000, {
    allowFetch: false,
    memoryLimitMb: 64,
    timeoutMs: 5_000,
  });

  t.after(async () => {
    await codeMode.close();
    await bridge.close();
    hitl.close();
    await rm(root, { recursive: true, force: true });
    await rm(stateDir, { recursive: true, force: true });
  });

  // 1. deny hides tool from listTools() and blocks direct calls
  const tools = await bridge.listTools();
  assert.equal(tools.some((tool) => tool.name === "run_command"), false);
  assert.equal(bridge.isToolExposed("run_command"), false);

  const directDenied = await bridge.callTool("s1", "run_command", {
    CommandLine: "echo hi",
    toolSummary: "Echo",
    WaitMsBeforeAsync: 500,
  });
  assert.equal(directDenied.isError, true);
  assert.match(directDenied.content[0]?.type === "text" ? directDenied.content[0].text : "", /TOOL_POLICY_DENIED/);

  // 2. deny also blocks Code Mode internal invocation
  const cmRes = await codeMode.callTool("s1", "execute", {
    code: `return await tools.run_command({ CommandLine: "echo hi", toolSummary: "Echo", WaitMsBeforeAsync: 500 });`,
  });
  const cmText = cmRes.content[0]?.type === "text" ? cmRes.content[0].text : "";
  assert.match(cmText, /TOOL_POLICY_DENIED/);

  // 3. ask triggers HitlGate approval flow even for benign read_file
  const readPromise = bridge.callTool("s1", "read_file", { Path: sampleFile });
  // Wait briefly for pending approval row, then approve it
  let approvalId: string | undefined;
  for (let i = 0; i < 40; i += 1) {
    const pending = hitl.listApprovals(10).find((a) => a.status === "pending" && a.tool === "read_file");
    if (pending) {
      approvalId = pending.id;
      break;
    }
    await new Promise((r) => setTimeout(r, 25));
  }
  assert.ok(approvalId, "Expected read_file with policy=ask to create a pending HITL approval");
  assert.equal(hitl.decide(approvalId, "approved"), true);

  const approvedRead = await readPromise;
  assert.equal(approvedRead.isError, undefined);
  assert.match(approvedRead.content[0]?.type === "text" ? approvedRead.content[0].text : "", /hello world/);

  // 4. allow NEVER bypasses readonly SecurityProfile
  bridge.setToolPolicy("write_file", "allow");
  bridge.setSecurityProfile("readonly");
  const roWrite = await bridge.callTool("s1", "write_file", {
    Path: join(root, "blocked.txt"),
    Content: "nope",
    Overwrite: true,
  });
  assert.equal(roWrite.isError, true);
  assert.match(roWrite.content[0]?.type === "text" ? roWrite.content[0].text : "", /PROFILE_FORBIDDEN/);
  assert.equal(existsSync(join(root, "blocked.txt")), false);

  // 5. Resetting deny back to default restores tool in listTools()
  bridge.setToolPolicy("run_command", "default");
  const toolsAfterReset = await bridge.listTools();
  assert.equal(toolsAfterReset.some((tool) => tool.name === "run_command"), true);
});

test("Module 1 /web/ API: GET & POST /api/tool-policies enforce auth and CSRF", async (t: TestContext) => {
  const root = await mkdtemp(join(tmpdir(), "devspace-b3-web-"));
  const stateDir = await mkdtemp(join(tmpdir(), "devspace-b3-web-state-"));
  const ownerToken = "test-owner-token-1234567890";

  const config: ServerConfig = {
    configDir: stateDir,
    stateDir,
    host: "127.0.0.1",
    port: 0,
    listenPort: 0,
    oauth: {
      ownerToken,
      accessTokenTtlSeconds: 3600,
      refreshTokenTtlSeconds: 86400,
      refreshTokenGraceSeconds: 300,
      scopes: ["devspace"],
      allowedResourceUrls: [],
      allowedRedirectHosts: ["localhost", "127.0.0.1"],
    },
    allowedHosts: ["127.0.0.1", "localhost"],
    publicBaseUrl: "http://127.0.0.1:0",
    agy: makeAgyConfig(root),
    skills: { enabled: false, paths: [] },
    codeMode: { enabled: false, allowFetch: false, memoryLimitMb: 64, timeoutMs: 5_000 },
    security: {
      profile: "power",
      toolPolicies: {},
      allowedRoots: [root],
      deniedPaths: [],
      hitl: {
        enabled: false,
        approvalTtlSeconds: 60,
        protectedBranches: [],
        dangerousCommandPatterns: [],
        protectedWritePaths: [],
      },
    },
    ui: { enabled: true },
    activity: { enabled: true, maxCalls: 100 },
    logging: SILENT_LOG,
  };

  const running = await createServer(config);
  const httpServer = http.createServer(running.app);
  await new Promise<void>((resolve) => httpServer.listen(0, "127.0.0.1", () => resolve()));
  const addr = httpServer.address();
  assert.ok(addr && typeof addr === "object");
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  t.after(async () => {
    httpServer.closeAllConnections?.();
    await new Promise<void>((resolve) => httpServer.close(() => resolve()));
    await running.close();
    await rm(root, { recursive: true, force: true });
    await rm(stateDir, { recursive: true, force: true });
  });

  // Unauthenticated GET -> 401
  const unauth = await fetch(`${baseUrl}/web/api/tool-policies`);
  assert.equal(unauth.status, 401);

  // Login to obtain session cookie
  const loginRes = await fetch(`${baseUrl}/web/login`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: `owner_token=${encodeURIComponent(ownerToken)}`,
    redirect: "manual",
  });
  const setCookie = loginRes.headers.get("set-cookie");
  assert.ok(setCookie);
  const cookie = setCookie.split(";")[0]!;

  // Cross-origin POST -> 403 CSRF
  const csrfRes = await fetch(`${baseUrl}/web/api/tool-policies`, {
    method: "POST",
    headers: {
      cookie,
      "content-type": "application/json",
      accept: "application/json",
      origin: "https://evil.example",
    },
    body: JSON.stringify({ tool: "run_command", policy: "deny" }),
  });
  assert.equal(csrfRes.status, 403);

  // Same-origin POST -> 200 and updates bridge policies
  const okPost = await fetch(`${baseUrl}/web/api/tool-policies`, {
    method: "POST",
    headers: {
      cookie,
      "content-type": "application/json",
      accept: "application/json",
      origin: baseUrl,
    },
    body: JSON.stringify({ tool: "run_command", policy: "deny" }),
  });
  assert.equal(okPost.status, 200);
  const postJson = (await okPost.json()) as { ok: boolean; toolPolicies: Record<string, string> };
  assert.equal(postJson.ok, true);
  assert.equal(postJson.toolPolicies.run_command, "deny");
  assert.equal(running.bridge.isToolExposed("run_command"), false);

  // GET reflects updated policy
  const getRes = await fetch(`${baseUrl}/web/api/tool-policies`, { headers: { cookie } });
  assert.equal(getRes.status, 200);
  const getJson = (await getRes.json()) as { toolPolicies: Record<string, string>; tools: string[] };
  assert.equal(getJson.toolPolicies.run_command, "deny");
  assert.ok(getJson.tools.includes("read_file"));
});

test("Module 2: devspace doctor is strictly read-only, inspects WAL/permissions, and redacts secrets in --json and --bundle", async (t: TestContext) => {
  const tempHome = await mkdtemp(join(tmpdir(), "devspace-b3-doc-"));
  const configDir = join(tempHome, "cfg");
  const stateDir = join(tempHome, "state");
  const workspace = join(tempHome, "ws");
  mkdirSync(configDir, { recursive: true });
  mkdirSync(stateDir, { recursive: true });
  mkdirSync(workspace, { recursive: true });

  const secretOwnerToken = "super-secret-owner-token-999999999";
  const secretApiKey = "sk-proj-abcdefghijklmnopqrstuvwxyz1234567890";
  writeFileSync(
    join(configDir, "config.jsonc"),
    JSON.stringify({
      configVersion: 1,
      storage: { stateDir },
      agy: {
        workspace,
        multimodal: {
          visionApi: {
            enabled: true,
            apiKey: secretApiKey,
          },
        },
      },
      mcpHub: {
        enabled: true,
        servers: [
          { id: "demo", command: "node", env: { GITHUB_TOKEN: "ghp_1234567890abcdefghijklmnopqrstuvwxyz1234" } },
        ],
      },
    }),
    "utf8",
  );
  writeFileSync(join(configDir, "auth.json"), JSON.stringify({ ownerToken: secretOwnerToken }), "utf8");

  // Create a real SQLite DB in WAL mode with 0600 permissions
  const sqlitePath = join(stateDir, "devspace.sqlite");
  const seedDb = new DatabaseSync(sqlitePath);
  seedDb.exec("PRAGMA journal_mode = WAL; CREATE TABLE t (id INTEGER PRIMARY KEY);");
  seedDb.close();
  if (process.platform !== "win32") {
    chmodSync(sqlitePath, 0o600);
  }

  const beforeFiles = readdirSync(stateDir).sort();
  const beforeStat = await stat(sqlitePath);

  t.after(async () => {
    await rm(tempHome, { recursive: true, force: true });
  });

  const report = await runDoctorReport({
    env: {
      ...process.env,
      DEVSPACE_CONFIG_DIR: configDir,
      DEVSPACE_OAUTH_OWNER_TOKEN: secretOwnerToken,
    },
    probeHealthz: false,
    includeBundle: true,
  });

  assert.equal(report.readOnly, true);
  assert.equal(report.system.ownerTokenConfigured, true);
  assert.equal(report.storage.sqliteExists, true);
  assert.equal(report.storage.walEnabled, true);
  assert.equal(report.storage.posixPermissionsOk, true);
  assert.ok(report.configBundle);

  const jsonText = formatDoctorReport(report, { json: true });
  const bundleText = formatDoctorReport(report, { bundle: true });
  const humanText = formatDoctorReport(report);

  for (const output of [jsonText, bundleText, humanText]) {
    assert.doesNotMatch(output, new RegExp(secretOwnerToken));
    assert.doesNotMatch(output, new RegExp(secretApiKey));
    assert.doesNotMatch(output, /ghp_1234567890/);
  }
  assert.match(bundleText, /\[REDACTED:/);

  // Verify strictly read-only: no new files created and SQLite mtime/size unchanged
  const afterFiles = readdirSync(stateDir).sort();
  const afterStat = await stat(sqlitePath);
  assert.deepEqual(afterFiles, beforeFiles);
  assert.equal(afterStat.mtimeMs, beforeStat.mtimeMs);
  assert.equal(afterStat.size, beforeStat.size);
});

test("Module 3: read_file mtime + size LRU cache hits on unchanged file and invalidates cleanly on edit", async (t: TestContext) => {
  clearReadFileCache();
  const root = await mkdtemp(join(tmpdir(), "devspace-b3-cache-"));
  const filePath = join(root, "notes.txt");
  await writeFile(filePath, "line1\nline2\n", "utf8");

  t.after(async () => {
    clearReadFileCache();
    await rm(root, { recursive: true, force: true });
  });

  const policy = { workspace: root, allowedRoots: [root], deniedPaths: [] };

  const first = await executeReadFile({ Path: filePath }, { policy });
  assert.equal(getReadFileCacheStats().misses, 1);
  assert.equal(getReadFileCacheStats().hits, 0);

  const second = await executeReadFile({ Path: filePath }, { policy });
  assert.equal(getReadFileCacheStats().hits, 1);
  assert.equal(second.text, first.text);

  // Modify file content + advance mtime so cache key invalidates deterministically
  await writeFile(filePath, "line1\nline2-updated\nline3\n", "utf8");
  const future = new Date(Date.now() + 5_000);
  await utimes(filePath, future, future);

  const third = await executeReadFile({ Path: filePath }, { policy });
  assert.equal(getReadFileCacheStats().misses, 2);
  assert.notEqual(third.text, first.text);
  assert.match(third.text, /line2-updated/);
});

test("Module 4: Windows taskkill process-tree helper args, fallback absorption, and PowerShell backtick reminder", () => {
  assert.deepEqual(buildWindowsTaskkillArgs(4321), ["/PID", "4321", "/T", "/F"]);

  // Normal taskkill call
  const calls: Array<{ file: string; args: string[] }> = [];
  const okRes = killWindowsProcessTree(4321, {
    execTaskkill: (file, args) => {
      calls.push({ file, args });
    },
    killProcess: () => {
      throw new Error("fallback should not be called when taskkill succeeds");
    },
  });
  assert.deepEqual(okRes, { attempted: true, usedFallback: false });
  assert.deepEqual(calls, [{ file: "taskkill", args: ["/PID", "4321", "/T", "/F"] }]);

  // Fallback when taskkill throws (absorbs fallback error too)
  let fallbackPid: number | undefined;
  const fbRes = killWindowsProcessTree(9876, {
    execTaskkill: () => {
      throw new Error("ENOENT taskkill");
    },
    killProcess: (pid) => {
      fallbackPid = pid;
      throw new Error("ESRCH");
    },
  });
  assert.deepEqual(fbRes, { attempted: true, usedFallback: true });
  assert.equal(fallbackPid, 9876);

  // Invalid PIDs are safely ignored
  assert.deepEqual(killWindowsProcessTree(undefined), { attempted: false, usedFallback: false });
  assert.deepEqual(killWindowsProcessTree(0), { attempted: false, usedFallback: false });

  // run_command schema description includes Windows PowerShell backtick reminder
  const runCmdDecl = AGY_BUILTIN_DECLARATIONS.find((d) => d.name === "run_command");
  assert.ok(runCmdDecl);
  assert.match(runCmdDecl.description ?? "", /PowerShell/i);
  assert.match(runCmdDecl.description ?? "", /backtick/i);
});
