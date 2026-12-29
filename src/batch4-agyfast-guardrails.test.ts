import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import test, { type TestContext } from "node:test";
import { AgyBridge } from "./agy-bridge.js";
import { clearReadFileCache, executeReadFile } from "./agy-file-tools.js";
import { truncateWithByteNotice, truncateWithNotice } from "./agy-fast/utils/output-filter.js";
import { CheckpointStore } from "./checkpoint-store.js";
import { DEFAULT_AGY_EXPOSED_TOOLS } from "./config-schema.js";
import type { AgyBridgeConfig, ServerConfig } from "./config.js";
import { migrateDatabase } from "./db/migrations.js";
import { executeRunDiagnostics } from "./diagnostics.js";
import { HitlGate } from "./hitl-gate.js";
import type { LoggingConfig } from "./logger.js";
import {
  clearRuntimeSecrets,
  detectRedactContextForPath,
  globPatternToRegExp,
  isPathDenied,
  redactSecrets,
  registerRuntimeSecret,
  resolveSafePath,
} from "./security.js";
import { createServer } from "./server.js";
import { SnapshotStore } from "./snapshot-store.js";
import {
  computeWorkspaceFingerprint,
  isCacheableReadOnlyCheckCommand,
  sharedVerificationCache,
} from "./verification-cache.js";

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
    holdMs: 5_000,
    callTimeoutMs: 10_000,
    maxTurnsPerSession: 20,
    sessionIdleTtlMs: 60_000,
    exposedTools: [...DEFAULT_AGY_EXPOSED_TOOLS],
  };
}

function initGitRepo(ws: string): void {
  const git = (args: string[]) =>
    execFileSync("git", ["-c", `safe.directory=${ws}`, "-C", ws, ...args], {
      stdio: ["ignore", "pipe", "pipe"],
    });
  git(["init"]);
  git(["config", "core.autocrlf", "false"]);
  git(["config", "user.email", "test@example.com"]);
  git(["config", "user.name", "Tester"]);
}

function commitAll(ws: string, message: string): void {
  const git = (args: string[]) =>
    execFileSync("git", ["-c", `safe.directory=${ws}`, "-C", ws, ...args], {
      stdio: ["ignore", "pipe", "pipe"],
    });
  git(["add", "-A"]);
  git(["commit", "-m", message]);
}

test("Step 0 (agy-fast v0.4.0): read_slices symbols, quick_outline skeleton, batch_search symbol/related/enclosing, run_checks failFast", async (t: TestContext) => {
  const root = mkdtempSync(join(tmpdir(), "devspace-b4-agyfast-"));
  const ws = join(root, "ws");
  mkdirSync(join(ws, "src"), { recursive: true });
  writeFileSync(
    join(ws, "src", "math.ts"),
    [
      "export function addNumbers(a: number, b: number): number {",
      "  const sum = a + b;",
      "  return sum;",
      "}",
      "",
      "export function multiplyNumbers(a: number, b: number): number {",
      "  return a * b;",
      "}",
      "",
    ].join("\n"),
    "utf8",
  );
  writeFileSync(
    join(ws, "src", "math.test.ts"),
    `import { addNumbers } from "./math.js";\nconsole.log(addNumbers(1, 2));\n`,
    "utf8",
  );
  writeFileSync(join(ws, ".env"), "SECRET_NEEDLE=top-secret-env-value-123456\n", "utf8");

  const bridge = new AgyBridge(makeAgyConfig(ws), SILENT_LOG, {
    security: {
      allowedRoots: [ws],
      deniedPaths: ["**/.env"],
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
  t.after(async () => {
    await bridge.close();
    rmSync(root, { recursive: true, force: true });
  });

  // 1. read_slices direct symbol body reading
  const symRes = await bridge.callTool("s1", "read_slices", {
    symbols: ["src/math.ts::addNumbers"],
  });
  assert.equal(symRes.isError, undefined);
  const symText = (symRes.content[0] as { text: string }).text;
  assert.match(symText, /export function addNumbers/);
  assert.doesNotMatch(symText, /multiplyNumbers/);

  // 2. read_slices symbols enforces deniedPaths
  const deniedSym = await bridge.callTool("s1", "read_slices", {
    symbols: [".env::SECRET_NEEDLE"],
  });
  assert.equal(deniedSym.isError, true);
  assert.match((deniedSym.content[0] as { text: string }).text, /access denied/i);

  // 3. quick_outline skeleton mode
  const skelRes = await bridge.callTool("s1", "quick_outline", {
    paths: ["src/math.ts"],
    mode: "skeleton",
  });
  assert.equal(skelRes.isError, undefined);
  assert.match((skelRes.content[0] as { text: string }).text, /addNumbers/);

  // 4. batch_search symbol + related + enclosing + deniedPaths filtering
  const searchRes = await bridge.callTool("s1", "batch_search", {
    queries: [
      { type: "symbol", pattern: "addNumbers" },
      { type: "related", pattern: "src/math.ts" },
      { type: "text", pattern: "const sum", enclosing: true },
      { type: "text", pattern: "SECRET_NEEDLE" },
    ],
  });
  assert.equal(searchRes.isError, undefined);
  const searchText = (searchRes.content[0] as { text: string }).text;
  assert.match(searchText, /src\/math\.ts/);
  assert.match(searchText, /src\/math\.test\.ts/);
  assert.doesNotMatch(searchText, /top-secret-env-value/);

  // 5. run_checks failFast
  const skipMarker = join(root, "should-not-exist.txt");
  const ffRes = await bridge.callTool("s1", "run_checks", {
    concurrency: 1,
    failFast: true,
    Compact: false,
    commands: [
      { name: "fail1", command: `node -e "process.exit(1)"` },
      { name: "skip2", command: `node -e "require('node:fs').writeFileSync(${JSON.stringify(skipMarker)}, 'ran')"` },
    ],
  });
  assert.equal(ffRes.isError, undefined);
  const ffText = (ffRes.content[0] as { text: string }).text;
  assert.match(ffText, /FAIL/);
  assert.match(ffText, /\[SKIPPED\].*skip2/);
  assert.throws(() => readFileSync(skipMarker));
});

test("Stage 1.1: context-aware redaction preserves line count, scrubs runtime secrets, and distinguishes source/config/output", async (t: TestContext) => {
  const root = mkdtempSync(join(tmpdir(), "devspace-b4-redact-"));
  const pemFile = join(root, "cert.ts");
  const cfgFile = join(root, "app.yaml");

  const ownerSecret = "devspace-owner-secret-9876543210";
  registerRuntimeSecret(ownerSecret);
  clearReadFileCache();

  t.after(() => {
    clearRuntimeSecrets();
    clearReadFileCache();
    rmSync(root, { recursive: true, force: true });
  });

  writeFileSync(
    pemFile,
    [
      "const header = 'before';",
      "const pem = `",
      "-----BEGIN RSA PRIVATE KEY-----",
      "MIIEowIBAAKCAQEAline1secretdata",
      "MIIEowIBAAKCAQEAline2secretdata",
      "-----END RSA PRIVATE KEY-----",
      "`;",
      `const leaked = "${ownerSecret}";`,
      "const marker = 'LINE_9_EXACT';",
      "",
    ].join("\n"),
    "utf8",
  );
  writeFileSync(
    cfgFile,
    [
      "service_name: demo",
      "API_SECRET: super_secret_yaml_value_1234567890",
      "TOKEN_URL: https://example.com/oauth/token/endpoint",
      "",
    ].join("\n"),
    "utf8",
  );

  // Multiline PEM in read_file must preserve exact line numbers (marker stays on line 9)
  const readPem = await executeReadFile({ Path: pemFile }, { workspace: root, allowedRoots: [root] });
  assert.match(readPem.text, /3: \[REDACTED:PRIVATE_KEY\]/);
  assert.match(readPem.text, /4: \[REDACTED:PRIVATE_KEY\]/);
  assert.match(readPem.text, /5: \[REDACTED:PRIVATE_KEY\]/);
  assert.match(readPem.text, /6: \[REDACTED:PRIVATE_KEY\]/);
  assert.match(readPem.text, /8: const leaked = "\[REDACTED:RUNTIME_SECRET\]";/);
  assert.match(readPem.text, /9: const marker = 'LINE_9_EXACT';/);
  assert.doesNotMatch(readPem.text, new RegExp(ownerSecret));
  assert.doesNotMatch(readPem.text, /line1secretdata/);

  // Direct redactSecrets on multiline PEM preserves exact newline count
  const multiPem = "line1\n-----BEGIN PRIVATE KEY-----\nabc\ndef\n-----END PRIVATE KEY-----\nline6";
  const redactedPem = redactSecrets(multiPem, "source");
  assert.equal(redactedPem.split("\n").length, multiPem.split("\n").length);

  // Context distinction: source vs config/output
  assert.equal(detectRedactContextForPath(pemFile), "source");
  assert.equal(detectRedactContextForPath(cfgFile), "config");

  const kvLine = "APP_SECRET=abcdefghijklmnopqrstuvwxyz123456";
  assert.equal(redactSecrets(kvLine, "source"), kvLine);
  assert.equal(redactSecrets(kvLine, "output"), "APP_SECRET=[REDACTED:SECRET_VALUE]");

  const readCfg = await executeReadFile({ Path: cfgFile }, { workspace: root, allowedRoots: [root] });
  assert.match(readCfg.text, /API_SECRET: \[REDACTED:SECRET_VALUE\]/);
  assert.match(readCfg.text, /TOKEN_URL: https:\/\/example\.com\/oauth\/token\/endpoint/);
});

test("Stage 1.2: WriteFence supports globs, win32/darwin case-insensitivity, allowedWriteGlobs (forbid > allow), and HITL glob rules", async (t: TestContext) => {
  const root = mkdtempSync(join(tmpdir(), "devspace-b4-fence-"));
  const stateDir = join(root, "state");
  const ws = join(root, "ws");
  mkdirSync(join(ws, "src", "nested"), { recursive: true });
  mkdirSync(join(ws, ".github", "workflows"), { recursive: true });
  mkdirSync(stateDir, { recursive: true });

  let hitl: HitlGate | undefined;
  t.after(() => {
    hitl?.close();
    rmSync(root, { recursive: true, force: true });
  });

  // 1. '*' must not cross '/'
  const starRe = globPatternToRegExp("src/*.ts", false);
  assert.equal(starRe.test("src/app.ts"), true);
  assert.equal(starRe.test("src/nested/app.ts"), false);

  // 2. deniedPaths glob + case-insensitive match on win32 and darwin
  const ciUpper = join(ws, ".GITHUB", "workflows", "ci.yml");
  assert.equal(isPathDenied(ciUpper, [".github/**"], { workspace: ws, platform: "win32" }), true);
  assert.equal(isPathDenied(ciUpper, [".github/**"], { workspace: ws, platform: "darwin" }), true);
  assert.equal(isPathDenied(ciUpper, [".github/**"], { workspace: ws, platform: "linux" }), false);

  // 3. allowedWriteGlobs restricts writes while allowing reads, and deniedPaths overrides allowedWriteGlobs
  const policy = {
    workspace: ws,
    allowedRoots: [ws],
    deniedPaths: ["**/*.pem", ".github/**"],
    allowedWriteGlobs: ["src/**"],
  };

  // Write inside src/** allowed
  assert.ok(resolveSafePath(join(ws, "src", "ok.ts"), policy, { readOnly: false }));
  // Write outside src/** blocked
  assert.throws(
    () => resolveSafePath(join(ws, "README.md"), policy, { readOnly: false }),
    /outside allowedWriteGlobs/,
  );
  // Read outside src/** still allowed
  assert.ok(resolveSafePath(join(ws, "README.md"), policy, { readOnly: true }));
  // Forbid > allow: deniedPaths overrides allowedWriteGlobs
  assert.throws(
    () => resolveSafePath(join(ws, "src", "key.pem"), policy, { readOnly: false }),
    /matched denied rule/,
  );

  // 4. Multi-layer writeFenceLayers intersection
  const layeredPolicy = {
    workspace: ws,
    allowedRoots: [ws],
    writeFenceLayers: [["src/**"], ["**/*.ts"]],
  };
  assert.ok(resolveSafePath(join(ws, "src", "ok.ts"), layeredPolicy, { readOnly: false }));
  assert.throws(
    () => resolveSafePath(join(ws, "src", "data.json"), layeredPolicy, { readOnly: false }),
    /outside allowedWriteGlobs/,
  );

  // 5. HitlGate protectedWritePaths glob support
  hitl = new HitlGate(
    stateDir,
    {
      enabled: true,
      approvalTtlSeconds: 60,
      protectedBranches: [],
      dangerousCommandPatterns: [],
      protectedWritePaths: [".github/**"],
    },
    { workspace: ws },
  );
  assert.ok(hitl.isHighRisk({ tool: "edit_file", targetOrCommand: join(ws, ".github", "workflows", "ci.yml") }));
  assert.equal(hitl.isHighRisk({ tool: "edit_file", targetOrCommand: join(ws, "src", "ok.ts") }), null);
});

test("Stage 1.3: complete-line truncation and machine-readable JSON continuation footers", async (t: TestContext) => {
  const root = mkdtempSync(join(tmpdir(), "devspace-b4-trunc-"));
  const ws = join(root, "ws");
  mkdirSync(ws, { recursive: true });
  t.after(() => rmSync(root, { recursive: true, force: true }));

  // 1. truncateWithByteNotice / truncateWithNotice never split mid-line when a full line fits
  const multiLine = "short-line-1\n" + "X".repeat(120) + "\nshort-line-3";
  const cutBytes = truncateWithByteNotice(multiLine, 120);
  const firstLineBytes = cutBytes.split("\n")[0];
  assert.equal(firstLineBytes, "short-line-1");
  assert.doesNotMatch(cutBytes, /XXXXX/);

  const cutChars = truncateWithNotice(multiLine, 120);
  assert.equal(cutChars.split("\n")[0], "short-line-1");
  assert.doesNotMatch(cutChars, /XXXXX/);

  // 2. read_file emits JSON continuation footer on 800-line cap and 46KB cap
  const manyLinesPath = join(ws, "many.txt");
  writeFileSync(
    manyLinesPath,
    Array.from({ length: 850 }, (_, i) => `row-${i + 1}`).join("\n") + "\n",
    "utf8",
  );
  const rfLines = await executeReadFile({ Path: manyLinesPath }, { workspace: ws, allowedRoots: [ws] });
  const contLineMatch = /\[continuation: (\{[^\n]+\})\]/.exec(rfLines.text);
  assert.ok(contLineMatch, "Expected JSON continuation footer on 800-line cap");
  const contLine = JSON.parse(contLineMatch[1]!) as Record<string, number>;
  assert.equal(contLine.last_output_line, 800);
  assert.equal(contLine.remaining_start_line, 801);
  assert.equal(contLine.remaining_end_line, 850);

  const bigBytesPath = join(ws, "big.txt");
  writeFileSync(
    bigBytesPath,
    Array.from({ length: 400 }, (_, i) => `LINE_${i + 1}_` + "A".repeat(200)).join("\n") + "\n",
    "utf8",
  );
  const rfBytes = await executeReadFile({ Path: bigBytesPath }, { workspace: ws, allowedRoots: [ws] });
  const contBytesMatch = /\[continuation: (\{[^\n]+\})\]/.exec(rfBytes.text);
  assert.ok(contBytesMatch, "Expected JSON continuation footer on 46KB cap");
  const contBytes = JSON.parse(contBytesMatch[1]!) as Record<string, number>;
  assert.ok(contBytes.last_output_line > 0 && contBytes.last_output_line < 400);
  assert.equal(contBytes.remaining_start_line, contBytes.last_output_line + 1);
  assert.equal(contBytes.remaining_end_line, 400);

  // 3. read_slices emits complete-line cut + JSON continuation footer
  const bridge = new AgyBridge(makeAgyConfig(ws), SILENT_LOG, {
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
  });
  await bridge.start();
  t.after(async () => bridge.close());

  const sliceRes = await bridge.callTool("s1", "read_slices", {
    lineRanges: ["big.txt:1-300"],
    maxChars: 1200,
  });
  assert.equal(sliceRes.isError, undefined);
  const sliceText = (sliceRes.content[0] as { text: string }).text;
  const sliceCont = /\[continuation: (\{[^\n]+\})\]/.exec(sliceText);
  assert.ok(sliceCont, `Expected continuation footer in read_slices, got:\n${sliceText}`);
  const parsed = JSON.parse(sliceCont[1]!) as {
    path: string;
    last_output_line: number;
    remaining_start_line: number;
    remaining_end_line: number;
  };
  assert.equal(parsed.path, "big.txt");
  assert.ok(parsed.last_output_line >= 1 && parsed.last_output_line < 300);
  assert.equal(parsed.remaining_start_line, parsed.last_output_line + 1);
  assert.equal(parsed.remaining_end_line, 300);
});

test("Stage 2: apply_edits reports touched symbols and detects/recovers interrupted pending checkpoints in /web/", async (t: TestContext) => {
  const root = mkdtempSync(join(tmpdir(), "devspace-b4-stage2-"));
  const ws = join(root, "ws");
  const stateDir = join(root, "state");
  mkdirSync(ws, { recursive: true });
  mkdirSync(stateDir, { recursive: true });

  // 1. Legacy DB migration test: checkpoints table without `status` column migrates seamlessly
  const legacyDbPath = join(stateDir, "devspace.sqlite");
  const legacyDb = new DatabaseSync(legacyDbPath);
  legacyDb.exec(`
    create table checkpoints (
      id integer primary key autoincrement,
      created_at integer not null,
      mcp_session_id text not null,
      kind text not null,
      workspace_root text not null,
      git_tree text,
      summary text not null,
      file_count integer not null default 0
    );
    insert into checkpoints (created_at, mcp_session_id, kind, workspace_root, git_tree, summary, file_count)
    values (1700000000000, 'legacy', 'sqlite', '${ws.replace(/\\/g, "\\\\")}', null, 'legacy-ckpt', 1);
  `);
  migrateDatabase(legacyDb);
  const migrated = legacyDb.prepare("select status from checkpoints where summary = 'legacy-ckpt'").get() as { status: string };
  assert.equal(migrated.status, "committed");
  legacyDb.close();

  initGitRepo(ws);
  writeFileSync(
    join(ws, "calc.ts"),
    `export function computeTotal(price: number, qty: number): number {\n  return price * qty;\n}\n`,
    "utf8",
  );
  commitAll(ws, "init");

  const snapStore = new SnapshotStore(stateDir);
  const ckptStore = new CheckpointStore(stateDir, snapStore);
  const bridge = new AgyBridge(makeAgyConfig(ws), SILENT_LOG, {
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
    snapshotStore: snapStore,
    checkpointStore: ckptStore,
  });
  let httpServer: http.Server | undefined;
  let running: Awaited<ReturnType<typeof createServer>> | undefined;
  await bridge.start();
  t.after(async () => {
    if (httpServer) {
      httpServer.closeAllConnections?.();
      await new Promise<void>((r) => httpServer!.close(() => r()));
    }
    if (running) {
      await running.close();
    }
    clearRuntimeSecrets();
    await bridge.close();
    ckptStore.close();
    snapStore.close();
    rmSync(root, { recursive: true, force: true });
  });

  // 2. apply_edits reports touched symbol name and marks checkpoint committed
  const editRes = await bridge.callTool("s1", "apply_edits", {
    edits: [
      {
        path: "calc.ts",
        hunks: [{ target: "return price * qty;", replacement: "return Math.round(price * qty);" }],
      },
    ],
  });
  assert.equal(editRes.isError, undefined);
  const editText = (editRes.content[0] as { text: string }).text;
  assert.match(editText, /touched: computeTotal/);

  const latestCkpt = ckptStore.listCheckpoints(5)[0]!;
  assert.equal(latestCkpt.status, "committed");
  assert.equal(ckptStore.listPendingCheckpoints(5).length, 0);

  // 3. Simulate a crash mid-write (pending checkpoint left in SQLite) -> /web/ shows warning banner
  const pendingMeta = ckptStore.captureCheckpoint({
    mcpSessionId: "crashed-sess",
    workspaceRoot: ws,
    summary: "apply_edits (2 files)",
    status: "pending",
  });
  assert.equal(pendingMeta.status, "pending");
  assert.equal(ckptStore.listPendingCheckpoints(5).length, 1);

  const ownerToken = "stage2-web-owner-token-1234567890";
  const serverCfg: ServerConfig = {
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
    agy: makeAgyConfig(ws),
    skills: { enabled: false, paths: [] },
    codeMode: { enabled: false, allowFetch: false, memoryLimitMb: 64, timeoutMs: 5_000 },
    security: {
      profile: "power",
      toolPolicies: {},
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
    ui: { enabled: true },
    activity: { enabled: true, maxCalls: 100 },
    logging: SILENT_LOG,
  };

  running = await createServer(serverCfg);
  httpServer = http.createServer(running.app);
  await new Promise<void>((r) => httpServer!.listen(0, "127.0.0.1", () => r()));
  const addr = httpServer.address();
  assert.ok(addr && typeof addr === "object");
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  const loginRes = await fetch(`${baseUrl}/web/login`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: `owner_token=${encodeURIComponent(ownerToken)}`,
    redirect: "manual",
  });
  const cookie = loginRes.headers.get("set-cookie")!.split(";")[0]!;

  const apiRes = await fetch(`${baseUrl}/web/api/checkpoints`, { headers: { cookie } });
  const apiJson = (await apiRes.json()) as { pendingCheckpoints: Array<{ id: number; status: string }> };
  assert.equal(apiJson.pendingCheckpoints.length, 1);
  assert.equal(apiJson.pendingCheckpoints[0]!.id, pendingMeta.id);

  const webHtml = await (await fetch(`${baseUrl}/web/`, { headers: { cookie } })).text();
  assert.match(webHtml, /id="pending-writes-banner"/);
  assert.match(webHtml, /未完成|PENDING/);

  // 4. Undoing the pending checkpoint transitions it to 'aborted' and clears pending list
  await ckptStore.undoCheckpoint(pendingMeta.id, {
    policy: { workspace: ws, allowedRoots: [ws] },
    withLock: async (_p, fn) => fn(),
  });
  assert.equal(ckptStore.listPendingCheckpoints(5).length, 0);
});

test("Stage 3: VerificationCache strictly filters read-only commands, tracks Git fingerprint changes, and supports NoCache bypass", async (t: TestContext) => {
  sharedVerificationCache.clear();
  t.after(() => sharedVerificationCache.clear());

  // 1. Command allowlist checks
  assert.equal(isCacheableReadOnlyCheckCommand("pnpm typecheck"), true);
  assert.equal(isCacheableReadOnlyCheckCommand("npx tsc --noEmit"), true);
  assert.equal(isCacheableReadOnlyCheckCommand("eslint src"), true);
  assert.equal(isCacheableReadOnlyCheckCommand("ruff check ."), true);
  assert.equal(isCacheableReadOnlyCheckCommand("cargo clippy"), true);
  assert.equal(isCacheableReadOnlyCheckCommand("go vet ./..."), true);

  // Reject mutating, watch, non-noEmit tsc, chained, or arbitrary commands
  assert.equal(isCacheableReadOnlyCheckCommand("tsc"), false);
  assert.equal(isCacheableReadOnlyCheckCommand("eslint --fix src"), false);
  assert.equal(isCacheableReadOnlyCheckCommand("pnpm typecheck && rm -rf /tmp/x"), false);
  assert.equal(isCacheableReadOnlyCheckCommand("pnpm test"), false);
  assert.equal(isCacheableReadOnlyCheckCommand("node -e 'console.log(1)'"), false);

  // 2. Non-git directory returns null fingerprint (fail-closed)
  const nonGitDir = mkdtempSync(join(tmpdir(), "devspace-b4-nongit-"));
  t.after(() => rmSync(nonGitDir, { recursive: true, force: true }));
  assert.equal(computeWorkspaceFingerprint(nonGitDir), null);

  // 3. Git workspace fingerprint changes on tracked edit & untracked file edit
  const root = mkdtempSync(join(tmpdir(), "devspace-b4-vcache-"));
  const ws = join(root, "ws");
  const stateRoot = join(root, "state");
  mkdirSync(ws, { recursive: true });
  mkdirSync(stateRoot, { recursive: true });
  t.after(() => rmSync(root, { recursive: true, force: true }));

  initGitRepo(ws);
  const srcFile = join(ws, "index.ts");
  writeFileSync(srcFile, "export const x: number = 1;\n", "utf8");
  commitAll(ws, "init");

  const fp1 = computeWorkspaceFingerprint(ws);
  assert.ok(fp1);
  assert.equal(computeWorkspaceFingerprint(ws), fp1);

  writeFileSync(join(ws, "untracked.ts"), "export const u = 1;\n", "utf8");
  const fp2 = computeWorkspaceFingerprint(ws);
  assert.ok(fp2 && fp2 !== fp1);

  writeFileSync(join(ws, "untracked.ts"), "export const u = 2;\n", "utf8");
  const fp3 = computeWorkspaceFingerprint(ws);
  assert.ok(fp3 && fp3 !== fp2);

  // 4. End-to-end executeRunDiagnostics caching + invalidation + NoCache bypass
  const counterFile = join(root, "runs.txt");
  const scriptPath = join(root, "fake-tsc.cjs");
  writeFileSync(
    scriptPath,
    `const fs = require("node:fs");
fs.appendFileSync(${JSON.stringify(counterFile)}, "1\\n");
console.log("index.ts(1,1): error TS2322: Type 'string' is not assignable to type 'number'.");
process.exit(2);
`,
    "utf8",
  );

  const diagOptions = {
    workspace: ws,
    stateRoot,
    sessionUuid: "sess-vcache",
    holdMs: 5_000,
    config: {
      enabled: true,
      timeoutMs: 5_000,
      maxIssues: 50,
      profiles: {
        tsc: { command: [process.execPath, scriptPath], parser: "tsc" as const },
      },
    },
  };

  // Run 1: miss -> executes subprocess
  const r1 = await executeRunDiagnostics({ Profile: "tsc" }, diagOptions);
  assert.doesNotMatch(r1.text, /\[cached verification:/);
  assert.equal(readFileSync(counterFile, "utf8").trim().split("\n").length, 1);

  // Run 2 (unchanged workspace): cache HIT -> does NOT execute subprocess
  const r2 = await executeRunDiagnostics({ Profile: "tsc" }, diagOptions);
  assert.match(r2.text, /\[cached verification: workspace unchanged/);
  assert.equal(readFileSync(counterFile, "utf8").trim().split("\n").length, 1);

  // Run 3 (NoCache: true): bypasses cache -> executes subprocess
  const r3 = await executeRunDiagnostics({ Profile: "tsc", NoCache: true }, diagOptions);
  assert.doesNotMatch(r3.text, /\[cached verification:/);
  assert.equal(readFileSync(counterFile, "utf8").trim().split("\n").length, 2);

  // Run 4 (workspace file changed): auto-invalidated -> executes subprocess
  writeFileSync(srcFile, "export const x: number = 42;\n", "utf8");
  const r4 = await executeRunDiagnostics({ Profile: "tsc" }, diagOptions);
  assert.doesNotMatch(r4.text, /\[cached verification:/);
  assert.equal(readFileSync(counterFile, "utf8").trim().split("\n").length, 3);
});
