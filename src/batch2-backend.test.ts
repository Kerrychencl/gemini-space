import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import net, { type AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import type { Response } from "express";
import {
  clearReadFileCache,
  executeEditFile,
  executeReadFile,
  executeWriteFile,
} from "./agy-file-tools.js";
import { BrowserEgressProxy } from "./browser-egress-proxy.js";
import { executeRunDiagnostics, MAX_DIAGNOSTIC_OUTPUT_BYTES } from "./diagnostics.js";
import {
  isBigintValue,
  isFunctionValue,
  isJsonBoolean,
  isJsonNumber,
  isJsonObject,
  isJsonString,
  isJsonValue,
  isNumberValue,
  isObjectValue,
  isSymbolValue,
  jsonKind,
  jsonObject,
} from "./json-value.js";
import { McpHubManager } from "./mcp-hub.js";
import { SingleUserOAuthProvider } from "./oauth-provider.js";
import { redactSecrets } from "./security.js";

function makeTempDir(prefix: string): string {
  return mkdtempSync(join(tmpdir(), prefix));
}

function extractContentHash(readText: string): string {
  const m = /^ContentHash:\s*(\S+)/m.exec(readText);
  assert.ok(m, `expected ContentHash header in:\n${readText}`);
  return m[1]!;
}

// ---------------------------------------------------------------------------
// Item 9: Redaction hardening (URL credentials + password hashes vs benign values)
// ---------------------------------------------------------------------------
test("Item 9: redactSecrets in output mode redacts URL credentials and password hashes while preserving benign URLs and env vars", () => {
  const urlWithCreds = redactSecrets("API_URL=https://alice:supersecretpass@example.com/api", "output");
  assert.doesNotMatch(urlWithCreds, /alice:supersecretpass/);
  assert.match(urlWithCreds, /REDACTED:/);

  const secretUrlWithCreds = redactSecrets("SECRET_URL=https://alice:supersecretpass@example.com/api", "output");
  assert.doesNotMatch(secretUrlWithCreds, /alice:supersecretpass/);
  assert.match(secretUrlWithCreds, /REDACTED:/);

  const bcryptLine = redactSecrets(
    "PASSWORD_HASH=$2b$10$abcdefghijklmnopqrstuvABCDEFGHIJKLMNOPQRSTUV123456",
    "output",
  );
  assert.doesNotMatch(bcryptLine, /\$2b\$10\$/);
  assert.match(bcryptLine, /REDACTED:/);

  const benignUrl = "API_URL=https://example.com/api";
  assert.equal(redactSecrets(benignUrl, "output"), benignUrl);

  const benignSecretUrl = "SECRET_URL=https://example.com/api";
  assert.equal(redactSecrets(benignSecretUrl, "output"), benignSecretUrl);

  const benignEnvShort = "TOKEN=$MY_ENV_VAR";
  assert.equal(redactSecrets(benignEnvShort, "output"), benignEnvShort);

  const benignEnvLong = "TOKEN=$MY_LONG_ENV_VAR_PLACEHOLDER";
  assert.equal(redactSecrets(benignEnvLong, "output"), benignEnvLong);
});

// ---------------------------------------------------------------------------
// Item 11b: readFileLruCache invalidation & fingerprint on same-length writes/edits
// ---------------------------------------------------------------------------
test("Item 11b: executeReadFile never returns stale cache or ContentHash after same-length write or edit", async (t) => {
  const ws = makeTempDir("devspace-batch2-cache-");
  t.after(() => {
    clearReadFileCache();
    rmSync(ws, { recursive: true, force: true });
  });

  clearReadFileCache();
  const filePath = join(ws, "sample.txt");
  const policy = { workspace: ws, allowedRoots: [ws], deniedPaths: [] as string[] };

  writeFileSync(filePath, "AAAA-1111\n", "utf8");
  const read1 = await executeReadFile({ Path: filePath }, policy);
  const hash1 = extractContentHash(read1.text);
  assert.match(read1.text, /AAAA-1111/);

  // Same byte length overwrite via executeWriteFile
  await executeWriteFile({ Path: filePath, Content: "BBBB-2222\n", Overwrite: true }, policy);
  const read2 = await executeReadFile({ Path: filePath }, policy);
  const hash2 = extractContentHash(read2.text);
  assert.match(read2.text, /BBBB-2222/);
  assert.notEqual(hash2, hash1, "ContentHash must change after same-length overwrite");

  // Same byte length edit via executeEditFile
  await executeEditFile({ Path: filePath, Target: "BBBB-2222", Replacement: "CCCC-3333" }, policy);
  const read3 = await executeReadFile({ Path: filePath }, policy);
  const hash3 = extractContentHash(read3.text);
  assert.match(read3.text, /CCCC-3333/);
  assert.notEqual(hash3, hash2, "ContentHash must change after same-length edit");
});

// ---------------------------------------------------------------------------
// Item 12: OAuthProvider codes cap/pruning, diagnostics 4 MiB output cap, proxy WS upgrade
// ---------------------------------------------------------------------------
test("Item 12: SingleUserOAuthProvider bounds in-memory authorization codes and prunes expired codes", async (t) => {
  const stateDir = makeTempDir("devspace-batch2-oauth-codes-");
  const realDateNow = Date.now;

  let nowMs = 1_900_000_000_000;
  Date.now = () => nowMs;

  const ownerToken = "batch2-owner-secret-token";
  const resourceUrl = new URL("https://agent.example.com/mcp");
  const provider = new SingleUserOAuthProvider(
    {
      ownerToken,
      accessTokenTtlSeconds: 3600,
      refreshTokenTtlSeconds: 86400,
      scopes: ["devspace"],
      allowedResourceUrls: [resourceUrl.href],
      allowedRedirectHosts: ["chatgpt.com"],
    },
    resourceUrl,
    stateDir,
  );
  t.after(() => {
    Date.now = realDateNow;
    provider.close();
    rmSync(stateDir, { recursive: true, force: true, maxRetries: 5 });
  });

  const client = await provider.clientsStore.registerClient!({
    client_name: "batch2-test-client",
    redirect_uris: ["https://chatgpt.com/callback"],
    grant_types: ["authorization_code", "refresh_token"],
    response_types: ["code"],
    token_endpoint_auth_method: "none",
  });

  const issueCode = async (idx: number): Promise<string> => {
    let redirectedTo = "";
    const fakeRes = {
      req: { method: "POST", body: { owner_token: ownerToken } },
      status() {
        return fakeRes;
      },
      setHeader() {
        return fakeRes;
      },
      send() {
        return fakeRes;
      },
      redirect(_status: number, url: string) {
        redirectedTo = url;
      },
    } as unknown as Response;

    await provider.authorize(
      client,
      {
        redirectUri: "https://chatgpt.com/callback",
        codeChallenge: `challenge-${idx}`,
        scopes: ["devspace"],
        resource: resourceUrl,
      },
      fakeRes,
    );
    const parsed = new URL(redirectedTo);
    const code = parsed.searchParams.get("code");
    assert.ok(code, "expected redirect URL to contain authorization code");
    return code;
  };

  const issued: string[] = [];
  for (let i = 0; i < 520; i++) {
    issued.push(await issueCode(i));
  }

  // Earliest codes (>512 ago) must have been evicted
  await assert.rejects(provider.challengeForAuthorizationCode(client, issued[0]!));
  // Most recent code must still be valid
  const latestChallenge = await provider.challengeForAuthorizationCode(client, issued[issued.length - 1]!);
  assert.equal(latestChallenge, "challenge-519");

  // Advance past 5-minute code TTL -> expired codes are pruned and rejected
  nowMs += 6 * 60 * 1000;
  await assert.rejects(provider.challengeForAuthorizationCode(client, issued[issued.length - 1]!));
});

test("Item 12: executeRunDiagnostics caps runaway stdout/stderr at MAX_DIAGNOSTIC_OUTPUT_BYTES with truncation marker", async (t) => {
  const root = makeTempDir("devspace-batch2-diag-");
  const ws = join(root, "ws");
  const stateRoot = join(root, "state");
  mkdirSync(ws, { recursive: true });
  mkdirSync(stateRoot, { recursive: true });
  t.after(() => rmSync(root, { recursive: true, force: true }));

  // Emit ~5 MiB (exceeding 4 MiB hard cap) and exit with code 1 so rawOutputPath is persisted
  const res = await executeRunDiagnostics(
    { Profile: "flood" },
    {
      workspace: ws,
      stateRoot,
      sessionUuid: "sess-batch2-diag",
      holdMs: 20_000,
      config: {
        enabled: true,
        timeoutMs: 20_000,
        maxIssues: 50,
        profiles: {
          flood: {
            command: [
              process.execPath,
              "-e",
              "const fs = require('node:fs'); const chunk = Buffer.from('A'.repeat(65536) + '\\n'); for (let i = 0; i < 85; i++) fs.writeSync(1, chunk); process.exitCode = 1;",
            ],
            parser: "generic",
          },
        },
      },
    },
  );

  assert.equal(res.data.truncated, true, "output exceeding 4 MiB cap must set truncated=true");
  assert.ok(res.data.rawOutputPath, "rawOutputPath should be recorded on truncated diagnostic output");
  const rawText = readFileSync(res.data.rawOutputPath!, "utf8");
  assert.ok(
    rawText.length <= MAX_DIAGNOSTIC_OUTPUT_BYTES + 128,
    `captured output length (${rawText.length}) must stay bounded near ${MAX_DIAGNOSTIC_OUTPUT_BYTES}`,
  );
  assert.match(rawText, /\[output truncated at \d+ bytes\]/);
});

test("Item 12: BrowserEgressProxy normalizes Host header on WebSocket upgrade and tears down upstream on client close", async (t) => {
  let receivedHost: string | undefined;
  let upstreamClosedResolve!: () => void;
  const upstreamClosed = new Promise<void>((resolve) => {
    upstreamClosedResolve = resolve;
  });

  const upgradeSockets = new Set<net.Socket>();
  const upstreamServer = http.createServer((_req, res) => {
    res.writeHead(426);
    res.end();
  });
  upstreamServer.on("upgrade", (req, socket) => {
    const netSock = socket as net.Socket;
    upgradeSockets.add(netSock);
    receivedHost = req.headers.host;
    netSock.write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n");
    netSock.resume();
    netSock.on("end", () => netSock.end());
    netSock.on("close", () => {
      upgradeSockets.delete(netSock);
      upstreamClosedResolve();
    });
  });

  await new Promise<void>((resolve) => upstreamServer.listen(0, "127.0.0.1", () => resolve()));
  const upstreamPort = (upstreamServer.address() as AddressInfo).port;

  const proxy = new BrowserEgressProxy({
    policy: { allowedLoopbackPorts: [upstreamPort] },
    timeoutMs: 5_000,
  });
  const proxyUrl = await proxy.start();
  let client: net.Socket | undefined;
  t.after(async () => {
    client?.destroy();
    for (const sock of upgradeSockets) sock.destroy();
    await proxy.close();
    upstreamServer.closeAllConnections?.();
    await new Promise<void>((resolve) => upstreamServer.close(() => resolve()));
  });

  const parsedProxy = new URL(proxyUrl);
  client = net.connect(Number(parsedProxy.port), parsedProxy.hostname);

  const responseHead = await new Promise<string>((resolve, reject) => {
    let buf = "";
    client.once("error", reject);
    client.on("data", (chunk) => {
      buf += chunk.toString("utf8");
      if (buf.includes("\r\n\r\n")) {
        resolve(buf);
      }
    });
    client.once("connect", () => {
      client.write(
        [
          `GET http://127.0.0.1:${upstreamPort}/ws HTTP/1.1`,
          "Host: spoofed.invalid:9999",
          "Upgrade: websocket",
          "Connection: Upgrade",
          "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
          "Sec-WebSocket-Version: 13",
          "",
          "",
        ].join("\r\n"),
      );
    });
  });

  assert.match(responseHead, /101 Switching Protocols/);
  assert.equal(receivedHost, `127.0.0.1:${upstreamPort}`, "upstream Host header must be normalized to decision.url.host");

  // Closing client socket must promptly tear down the upstream socket
  client.destroy();
  await Promise.race([
    upstreamClosed,
    new Promise<never>((_, reject) =>
      setTimeout(() => reject(new Error("upstream socket did not close after client disconnect")), 2_000),
    ),
  ]);
});

// ---------------------------------------------------------------------------
// Item 13: McpHubManager parallel connect, failure cooldown, and clearing tools on disconnect
// ---------------------------------------------------------------------------
test("Item 13: McpHubManager connects failing servers in parallel, applies cooldown, and clears tool counts on disconnect", async (t) => {
  const dir = makeTempDir("devspace-batch2-hub-");
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  // Part A: 2 slow-failing direct servers should fail concurrently (well under 2x delay)
  const slowFailArgs = ["-e", "setTimeout(() => process.exit(1), 800);"];
  const failHub = new McpHubManager(
    {
      enabled: true,
      servers: [
        {
          id: "dead_a",
          command: process.execPath,
          args: slowFailArgs,
          cwd: dir,
          mode: "direct",
          readOnly: true,
          enabled: true,
          timeoutMs: 3_000,
        },
        {
          id: "dead_b",
          command: process.execPath,
          args: slowFailArgs,
          cwd: dir,
          mode: "direct",
          readOnly: true,
          enabled: true,
          timeoutMs: 3_000,
        },
      ],
    },
    { workspace: dir, isWritesPaused: () => false, getSecurityProfile: () => "power" },
  );
  t.after(async () => {
    await failHub.closeAll();
  });

  const t0 = Date.now();
  const firstTools = await failHub.listExposedTools();
  const elapsedFirst = Date.now() - t0;
  assert.deepEqual(firstTools, []);
  assert.ok(
    elapsedFirst < 1_500,
    `expected parallel failure under 1500ms (2x 800ms = 1600ms), got ${elapsedFirst}ms`,
  );

  // Immediate retry should short-circuit via cooldown without waiting another 700ms
  const t1 = Date.now();
  await failHub.listExposedTools();
  const elapsedCooldown = Date.now() - t1;
  assert.ok(elapsedCooldown < 250, `expected cooldown fast-fail under 250ms, got ${elapsedCooldown}ms`);

  // Part B: Connected server clears tool count on disconnect
  const serverScript = join(dir, "tiny-mcp.mjs");
  writeFileSync(
    serverScript,
    `
process.stdin.setEncoding("utf8");
let buf = "";
process.stdin.on("data", (chunk) => {
  buf += chunk;
  let nl;
  while ((nl = buf.indexOf("\\n")) !== -1) {
    const line = buf.slice(0, nl).trim();
    buf = buf.slice(nl + 1);
    if (!line) continue;
    const msg = JSON.parse(line);
    if (msg.method === "initialize") {
      process.stdout.write(JSON.stringify({
        jsonrpc: "2.0",
        id: msg.id,
        result: {
          protocolVersion: "2024-11-05",
          capabilities: { tools: {} },
          serverInfo: { name: "tiny", version: "1.0.0" },
        },
      }) + "\\n");
    } else if (msg.method === "tools/list") {
      process.stdout.write(JSON.stringify({
        jsonrpc: "2.0",
        id: msg.id,
        result: {
          tools: [{ name: "ping", description: "Ping tool", inputSchema: { type: "object", properties: {} } }],
        },
      }) + "\\n");
    }
  }
});
`,
    "utf8",
  );

  const liveHub = new McpHubManager(
    {
      enabled: true,
      servers: [
        {
          id: "live_srv",
          command: process.execPath,
          args: [serverScript],
          cwd: dir,
          mode: "direct",
          readOnly: true,
          enabled: true,
          timeoutMs: 5_000,
        },
      ],
    },
    { workspace: dir, isWritesPaused: () => false, getSecurityProfile: () => "power" },
  );
  t.after(async () => {
    await liveHub.closeAll();
  });

  const liveTools = await liveHub.listExposedTools();
  assert.equal(liveTools.length, 1);
  assert.equal(liveHub.getHealthSnapshot().directToolsCount, 1);

  await liveHub.setServerEnabled("live_srv", false);
  assert.equal(liveHub.getHealthSnapshot().directToolsCount, 0);
  assert.equal(liveHub.getStatusSnapshot().servers[0]?.toolsCount, 0);
});

// ---------------------------------------------------------------------------
// Item 14b: Lean native json-value.ts predicates & jsonKind
// ---------------------------------------------------------------------------
test("Item 14b: json-value helpers classify primitives, NaN/Infinity, arrays, null, and plain objects identically", () => {
  assert.equal(jsonKind(undefined), "undefined");
  assert.equal(jsonKind("hello"), "string");
  assert.equal(jsonKind(42), "number");
  assert.equal(jsonKind(Number.NaN), "number");
  assert.equal(jsonKind(Number.POSITIVE_INFINITY), "number");
  assert.equal(jsonKind(Number.NEGATIVE_INFINITY), "number");
  assert.equal(jsonKind(true), "boolean");
  assert.equal(jsonKind(1n), "bigint");
  assert.equal(jsonKind(Symbol("s")), "symbol");
  assert.equal(jsonKind(() => {}), "function");
  assert.equal(jsonKind(null), "object");
  assert.equal(jsonKind([1, 2]), "object");
  assert.equal(jsonKind({ a: 1 }), "object");

  assert.equal(isJsonString("x"), true);
  assert.equal(isJsonString(1), false);
  assert.equal(isJsonNumber(3.14), true);
  assert.equal(isJsonNumber(Number.NaN), false);
  assert.equal(isJsonNumber(Number.POSITIVE_INFINITY), false);
  assert.equal(isNumberValue(Number.NaN), true);
  assert.equal(isNumberValue(Number.NEGATIVE_INFINITY), true);
  assert.equal(isNumberValue("3"), false);
  assert.equal(isJsonBoolean(false), true);
  assert.equal(isBigintValue(5n), true);
  assert.equal(isSymbolValue(Symbol("x")), true);
  assert.equal(isFunctionValue(() => {}), true);
  assert.equal(isFunctionValue({}), false);
  assert.equal(isObjectValue({}), true);
  assert.equal(isObjectValue([]), true);
  assert.equal(isObjectValue(null), false);
  assert.equal(isObjectValue(() => {}), false);

  assert.equal(isJsonValue(null), true);
  assert.equal(isJsonValue([1, "a", { b: true }]), true);
  assert.equal(isJsonValue(Number.NaN), false);
  assert.equal(isJsonValue(new Date()), false);
  assert.equal(isJsonObject({ a: 1, b: [true, null] }), true);
  assert.equal(isJsonObject([1, 2]), false);
  assert.equal(isJsonObject(null), false);
  assert.equal(isJsonObject({ bad: Number.POSITIVE_INFINITY }), false);
  assert.deepEqual(jsonObject({ ok: true }, "payload"), { ok: true });
  assert.throws(() => jsonObject([1, 2], "payload"), TypeError);
});
