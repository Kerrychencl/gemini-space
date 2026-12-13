import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import http from "node:http";
import net from "node:net";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test, { type TestContext } from "node:test";
import { AgyBridge, buildServerInstructions } from "./agy-bridge.js";
import { DEFAULT_AGY_EXPOSED_TOOLS } from "./config-schema.js";
import type { AgyBridgeConfig, BrowserConfig } from "./config.js";
import {
  BrowserEgressProxy,
  DEFAULT_BLOCKED_BROWSER_HOSTS,
  evaluateBrowserUrl,
  type BrowserEgressPolicy,
  type DnsResolver,
} from "./browser-egress-proxy.js";
import { BrowserPreviewManager, resolveChromiumExecutablePath } from "./browser-preview.js";
import type { LoggingConfig } from "./logger.js";
import { SnapshotStore } from "./snapshot-store.js";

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
    callTimeoutMs: 15_000,
    maxTurnsPerSession: 10,
    sessionIdleTtlMs: 60_000,
    exposedTools: [...DEFAULT_AGY_EXPOSED_TOOLS],
  };
}

function makeBrowserConfig(overrides: Partial<BrowserConfig> = {}): BrowserConfig {
  return {
    enabled: true,
    allowedLoopbackPorts: [],
    blockedHosts: [...DEFAULT_BLOCKED_BROWSER_HOSTS],
    timeoutMs: 15_000,
    idleCloseMs: 60_000,
    maxTextChars: 4_000,
    executablePath: null,
    ...overrides,
  };
}

async function startLocalServer(
  handler: http.RequestListener,
): Promise<{ server: http.Server; port: number; close: () => Promise<void> }> {
  const server = http.createServer(handler);
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  const addr = server.address();
  assert.ok(addr && typeof addr === "object");
  return {
    server,
    port: addr.port,
    close: async () => {
      server.closeAllConnections?.();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

test("evaluateBrowserUrl enforces fail-closed scheme, private/metadata IP, DNS rebinding, and loopback self-port rules", async () => {
  const publicDns: DnsResolver = async (host) => {
    if (host === "example.com") return [{ address: "93.184.216.34", family: 4 }];
    if (host === "rebind.example") {
      return [
        { address: "93.184.216.34", family: 4 },
        { address: "169.254.169.254", family: 4 },
      ];
    }
    if (host === "localhost") return [{ address: "127.0.0.1", family: 4 }];
    throw new Error(`ENOTFOUND ${host}`);
  };

  const basePolicy: BrowserEgressPolicy = {
    allowedLoopbackPorts: [3000, 4173],
    blockedHosts: [...DEFAULT_BLOCKED_BROWSER_HOSTS],
    selfServerPorts: [4173],
  };

  const blockedCases = [
    "file:///etc/passwd",
    "javascript:alert(1)",
    "data:text/html,<h1>hi</h1>",
    "ftp://example.com/file",
    "http://user:pass@example.com/",
    "http://0.0.0.0/",
    "http://10.0.0.1/",
    "http://100.64.0.1/",
    "http://127.0.0.1:9999/",
    "http://169.254.169.254/latest/meta-data/",
    "http://172.16.0.1/",
    "http://192.168.1.1/",
    "http://224.0.0.1/",
    "http://[::]/",
    "http://[::1]:9999/",
    "http://[fc00::1]/",
    "http://[fe80::1]/",
    "http://[::ffff:127.0.0.1]:9999/",
    "http://[::ffff:169.254.169.254]/",
    "http://[::ffff:10.0.0.5]/",
    "http://metadata.google.internal/computeMetadata/v1/",
    "http://metadata.goog/",
    "http://rebind.example/",
    "http://nonexistent.invalid/",
    // Even though 4173 is in allowedLoopbackPorts, selfServerPorts must ALWAYS win
    "http://127.0.0.1:4173/mcp",
    "http://localhost:4173/web/",
    "http://[::1]:4173/web/",
  ];

  for (const url of blockedCases) {
    const decision = await evaluateBrowserUrl(url, basePolicy, publicDns);
    assert.equal(decision.allowed, false, `Expected URL to be blocked: ${url}`);
  }

  // Allowlisted loopback port (not selfServerPort) succeeds
  const allowedLocal = await evaluateBrowserUrl("http://127.0.0.1:3000/app", basePolicy, publicDns);
  assert.equal(allowedLocal.allowed, true);
  assert.equal(allowedLocal.resolvedIp, "127.0.0.1");
  assert.equal(allowedLocal.port, 3000);

  // Public domain with verified public IP succeeds
  const allowedPublic = await evaluateBrowserUrl("https://example.com/docs", basePolicy, publicDns);
  assert.equal(allowedPublic.allowed, true);
  assert.equal(allowedPublic.resolvedIp, "93.184.216.34");
  assert.equal(allowedPublic.port, 443);
});

test("BrowserEgressProxy enforces connection-time allowlist for HTTP and CONNECT requests", async (t: TestContext) => {
  const allowedSrv = await startLocalServer((_req, res) => {
    res.writeHead(200, { "content-type": "text/plain" });
    res.end("allowed-ok");
  });
  const blockedSrv = await startLocalServer((_req, res) => {
    res.writeHead(200, { "content-type": "text/plain" });
    res.end("should-never-reach");
  });

  const proxy = new BrowserEgressProxy({
    getPolicy: () => ({
      allowedLoopbackPorts: [allowedSrv.port],
      blockedHosts: [...DEFAULT_BLOCKED_BROWSER_HOSTS],
      selfServerPorts: [],
    }),
    timeoutMs: 5_000,
  });

  t.after(async () => {
    await proxy.close();
    await allowedSrv.close();
    await blockedSrv.close();
  });

  const proxyUrl = new URL(await proxy.start());
  const proxyPort = Number(proxyUrl.port);

  // Helper to send raw HTTP proxy request
  const requestViaProxy = (targetUrl: string): Promise<{ status: number; body: string }> =>
    new Promise((resolve, reject) => {
      const req = http.request(
        {
          host: "127.0.0.1",
          port: proxyPort,
          method: "GET",
          path: targetUrl,
          headers: { host: new URL(targetUrl).host },
        },
        (res) => {
          const chunks: Buffer[] = [];
          res.on("data", (c) => chunks.push(Buffer.from(c)));
          res.on("end", () => {
            resolve({
              status: res.statusCode ?? 0,
              body: Buffer.concat(chunks).toString("utf8"),
            });
          });
        },
      );
      req.on("error", reject);
      req.end();
    });

  const okRes = await requestViaProxy(`http://127.0.0.1:${allowedSrv.port}/hello`);
  assert.equal(okRes.status, 200);
  assert.equal(okRes.body, "allowed-ok");

  const blockedRes = await requestViaProxy(`http://127.0.0.1:${blockedSrv.port}/secret`);
  assert.equal(blockedRes.status, 403);
  assert.match(blockedRes.body, /Egress blocked/i);

  // Verify CONNECT tunnel to blocked port returns 403
  const connectStatus = await new Promise<string>((resolve, reject) => {
    const sock = net.connect(proxyPort, "127.0.0.1", () => {
      sock.write(`CONNECT 127.0.0.1:${blockedSrv.port} HTTP/1.1\r\nHost: 127.0.0.1:${blockedSrv.port}\r\n\r\n`);
    });
    let buf = "";
    sock.on("data", (chunk) => {
      buf += chunk.toString("utf8");
      if (buf.includes("\r\n\r\n")) {
        sock.destroy();
        resolve(buf.split("\r\n")[0] ?? "");
      }
    });
    sock.on("error", reject);
  });
  assert.match(connectStatus, /^HTTP\/1\.1 403 /);
});

test("preview_web obeys browser.enabled=false, SecurityProfile, writesPaused, and graceful missing-Playwright error", async (t: TestContext) => {
  const root = await mkdtemp(join(tmpdir(), "devspace-b2-policy-"));
  t.after(async () => {
    await rm(root, { recursive: true, force: true });
  });

  // 1. browser.enabled = false hides tool completely and omits instructions
  const disabledBridge = new AgyBridge(makeAgyConfig(root), SILENT_LOG, {
    browser: makeBrowserConfig({ enabled: false }),
  });
  await disabledBridge.start();
  t.after(() => disabledBridge.close());

  const disabledTools = await disabledBridge.listTools();
  assert.equal(disabledTools.some((tool) => tool.name === "preview_web"), false);
  assert.equal(disabledBridge.isToolExposed("preview_web"), false);
  const disabledCall = await disabledBridge.callTool("s1", "preview_web", { Action: "close" });
  assert.equal(disabledCall.isError, true);
  assert.match(disabledCall.content[0]?.type === "text" ? disabledCall.content[0].text : "", /Unknown or disabled tool/);
  assert.doesNotMatch(buildServerInstructions(5_000, { browserEnabled: false }), /preview_web/);
  assert.match(buildServerInstructions(5_000, { browserEnabled: true }), /preview_web/);

  // 2. SecurityProfile readonly & writesPaused block ScreenshotPath, standard blocks AGENTS.md
  const missingPwManager = new BrowserPreviewManager(makeBrowserConfig({ allowedLoopbackPorts: [3999] }), {
    loadPlaywright: async () => {
      throw new Error("Cannot find package 'playwright-core'");
    },
  });
  const bridge = new AgyBridge(makeAgyConfig(root), SILENT_LOG, {
    security: {
      profile: "readonly",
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
    browser: makeBrowserConfig({ allowedLoopbackPorts: [3999] }),
    browserPreview: missingPwManager,
  });
  await bridge.start();
  t.after(() => bridge.close());

  const roShot = await bridge.callTool("s2", "preview_web", {
    Url: "http://127.0.0.1:3999/",
    ScreenshotPath: join(root, "shot.png"),
  });
  assert.equal(roShot.isError, true);
  assert.match(roShot.content[0]?.type === "text" ? roShot.content[0].text : "", /PROFILE_FORBIDDEN/);

  // readonly without ScreenshotPath reaches BrowserPreviewManager and returns clean missing-playwright error
  const roClose = await bridge.callTool("s2", "preview_web", { Action: "close" });
  assert.equal(roClose.isError, undefined);

  const missingPw = await bridge.callTool("s2", "preview_web", { Url: "http://127.0.0.1:3999/" });
  assert.equal(missingPw.isError, true);
  assert.match(missingPw.content[0]?.type === "text" ? missingPw.content[0].text : "", /Cannot find package/);

  // standard profile blocks overwriting AGENTS.md with screenshot
  bridge.setSecurityProfile("standard");
  const stdGov = await bridge.callTool("s2", "preview_web", {
    Url: "http://127.0.0.1:3999/",
    ScreenshotPath: join(root, "AGENTS.md"),
  });
  assert.equal(stdGov.isError, true);
  assert.match(stdGov.content[0]?.type === "text" ? stdGov.content[0].text : "", /AGENTS\.md/);

  // writesPaused blocks ScreenshotPath
  bridge.setSecurityProfile("power");
  bridge.setWritesPaused(true);
  const pausedShot = await bridge.callTool("s2", "preview_web", {
    Url: "http://127.0.0.1:3999/",
    ScreenshotPath: join(root, "shot.png"),
  });
  assert.equal(pausedShot.isError, true);
  assert.match(pausedShot.content[0]?.type === "text" ? pausedShot.content[0].text : "", /WRITES_PAUSED/);
});

test("preview_web E2E with real headless Chromium: steps, console/404 capture, secret redaction, 302 SSRF block, and screenshot snapshot", async (t: TestContext) => {
  // Check whether playwright-core and a Chromium binary are present in this test environment
  let hasPlaywright = false;
  try {
    const dynImport = new Function("m", "return import(m)") as (m: string) => Promise<unknown>;
    await dynImport("playwright-core");
    hasPlaywright = Boolean(resolveChromiumExecutablePath(null));
  } catch {
    hasPlaywright = false;
  }
  if (!hasPlaywright) {
    t.skip("playwright-core or Chromium binary not available in this test environment");
    return;
  }

  const root = await mkdtemp(join(tmpdir(), "devspace-b2-e2e-"));
  const stateDir = await mkdtemp(join(tmpdir(), "devspace-b2-state-"));
  const snapshotStore = new SnapshotStore(stateDir);

  let blockedHits = 0;
  const blockedSrv = await startLocalServer((_req, res) => {
    blockedHits += 1;
    res.writeHead(200, { "content-type": "text/plain" });
    res.end("INTERNAL_SECRET_DATA");
  });

  const fakeSecret = "ghp_1234567890abcdefghijklmnopqrstuvwxyz1234";
  const appSrv = await startLocalServer((req, res) => {
    const reqUrl = new URL(req.url ?? "/", "http://127.0.0.1");
    if (reqUrl.pathname === "/redirect-ssrf") {
      res.writeHead(302, { location: `http://127.0.0.1:${blockedSrv.port}/internal` });
      res.end();
      return;
    }
    if (reqUrl.pathname === "/missing-asset.js") {
      res.writeHead(404, { "content-type": "text/plain" });
      res.end("not found");
      return;
    }
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    res.end(`<!doctype html>
<html>
  <head><title>DevSpace Preview Test</title></head>
  <body>
    <h1 id="heading">Initial Heading</h1>
    <p id="leak">Token: ${fakeSecret}</p>
    <button id="btn" onclick="document.getElementById('heading').textContent='Clicked OK'; console.error('button-err ' + '${fakeSecret}');">Click Me</button>
    <script>
      console.warn("boot-warn");
      fetch("/missing-asset.js").catch(() => {});
    </script>
  </body>
</html>`);
  });

  const bridge = new AgyBridge(makeAgyConfig(root), SILENT_LOG, {
    security: {
      profile: "power",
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
    snapshotStore,
    browser: makeBrowserConfig({
      allowedLoopbackPorts: [appSrv.port],
      timeoutMs: 20_000,
    }),
  });
  await bridge.start();

  t.after(async () => {
    await bridge.close();
    snapshotStore.close();
    await appSrv.close();
    await blockedSrv.close();
    await rm(root, { recursive: true, force: true });
    await rm(stateDir, { recursive: true, force: true });
  });

  const shotPath = join(root, "screenshots", "preview.png");
  const inspectRes = await bridge.callTool("e2e-session", "preview_web", {
    Url: `http://127.0.0.1:${appSrv.port}/?token=supersecret123`,
    WaitUntil: "networkidle",
    Viewport: { Width: 800, Height: 600 },
    Steps: [{ Type: "click", Selector: "#btn" }],
    ScreenshotPath: shotPath,
  });

  assert.equal(inspectRes.isError, undefined, `Unexpected error: ${JSON.stringify(inspectRes)}`);
  const outText = inspectRes.content[0]?.type === "text" ? inspectRes.content[0].text : "";

  assert.match(outText, /Title: DevSpace Preview Test/);
  assert.match(outText, /Clicked OK/);
  assert.match(outText, /boot-warn/);
  assert.match(outText, /button-err/);
  assert.match(outText, /missing-asset\.js/);
  // Secret redaction in DOM text, console, and URL query param
  assert.doesNotMatch(outText, new RegExp(fakeSecret));
  assert.doesNotMatch(outText, /supersecret123/);
  assert.match(outText, /\[REDACTED:/);
  // Screenshot written & verified
  assert.equal(existsSync(shotPath), true);
  const pngBytes = readFileSync(shotPath);
  assert.deepEqual(pngBytes.subarray(0, 8), Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]));
  assert.match(outText, /Screenshot: .*800x600/);

  // Verify SnapshotStore captured before-write entry
  const snapshots = snapshotStore.listSnapshots(10);
  assert.equal(snapshots.some((s) => s.tool === "preview_web" && s.filePath === shotPath), true);

  // Verify 302 redirect to blocked internal port is blocked and never hits blockedSrv
  const ssrfRes = await bridge.callTool("e2e-session", "preview_web", {
    Url: `http://127.0.0.1:${appSrv.port}/redirect-ssrf`,
    WaitUntil: "load",
  });
  assert.equal(blockedHits, 0, "Blocked server must never receive any request via 302 redirect");
  const ssrfText = ssrfRes.content[0]?.type === "text" ? ssrfRes.content[0].text : "";
  assert.doesNotMatch(ssrfText, /INTERNAL_SECRET_DATA/);

  // Explicit close shuts down headless browser and proxy cleanly
  const closeRes = await bridge.callTool("e2e-session", "preview_web", { Action: "close" });
  assert.equal(closeRes.isError, undefined);
  assert.equal(bridge.getBrowserPreviewManager().isRunning(), false);
});
