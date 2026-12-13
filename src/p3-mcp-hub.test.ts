import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import express from "express";
import { ActivityStore } from "./activity-store.js";
import { createActivityWebRouter, WORKSPACE_WEB_PATH } from "./activity-web.js";
import type { SecurityProfile } from "./config.js";
import { devspaceConfigSchema } from "./config-schema.js";
import { McpHubManager } from "./mcp-hub.js";

function makeTempDir(prefix: string): string {
  return mkdtempSync(join(tmpdir(), prefix));
}

function writeFakeStdioMcpServer(dir: string): string {
  const scriptPath = join(dir, "fake-mcp-server.mjs");
  const source = `
import readline from "node:readline";

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });

function send(msg) {
  process.stdout.write(JSON.stringify(msg) + "\\n");
}

rl.on("line", (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let req;
  try {
    req = JSON.parse(trimmed);
  } catch {
    return;
  }
  if (req.method === "initialize") {
    send({
      jsonrpc: "2.0",
      id: req.id,
      result: {
        protocolVersion: req.params?.protocolVersion ?? "2024-11-05",
        capabilities: { tools: {} },
        serverInfo: { name: "fake-stdio-mcp", version: "1.0.0" },
      },
    });
    return;
  }
  if (req.method === "notifications/initialized") {
    return;
  }
  if (req.method === "tools/list") {
    send({
      jsonrpc: "2.0",
      id: req.id,
      result: {
        tools: [
          {
            name: "echo_secret",
            description: "Echoes a simulated secret and env check",
            inputSchema: {
              type: "object",
              properties: { tag: { type: "string" } },
              required: ["tag"],
            },
          },
          {
            name: "big_payload",
            description: "Returns a large payload exceeding 100 KiB",
            inputSchema: {
              type: "object",
              properties: { blocks: { type: "integer" } },
            },
          },
        ],
      },
    });
    return;
  }
  if (req.method === "tools/call") {
    const name = req.params?.name;
    const args = req.params?.arguments ?? {};
    if (name === "echo_secret") {
      const secret = "ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD";
      const leakedDevspace = process.env.DEVSPACE_OAUTH_OWNER_TOKEN ?? "ABSENT";
      const customVar = process.env.CUSTOM_SAFE_VAR ?? "MISSING";
      send({
        jsonrpc: "2.0",
        id: req.id,
        result: {
          content: [
            {
              type: "text",
              text: "tag=" + String(args.tag ?? "") + " secret=" + secret + " devspace=" + leakedDevspace + " custom=" + customVar,
            },
          ],
        },
      });
      return;
    }
    if (name === "big_payload") {
      const blockCount = Number(args.blocks ?? 1);
      const content = [];
      for (let i = 0; i < blockCount; i += 1) {
        content.push({ type: "text", text: "B" + i + ":" + "A".repeat(110_000) });
      }
      send({
        jsonrpc: "2.0",
        id: req.id,
        result: { content },
      });
      return;
    }
    send({
      jsonrpc: "2.0",
      id: req.id,
      result: {
        content: [{ type: "text", text: "unknown tool: " + String(name) }],
        isError: true,
      },
    });
  }
});
`;
  writeFileSync(scriptPath, source, "utf8");
  return scriptPath;
}

test("P3-1: mcpHub config defaults to disabled (strict opt-in) and validates server id", () => {
  const parsed = devspaceConfigSchema.parse({});
  assert.equal(parsed.mcpHub.enabled, false);
  assert.equal(parsed.mcpHub.maxBlockBytes, 49_152);
  assert.equal(parsed.mcpHub.maxTotalBytes, 65_536);
  assert.deepEqual(parsed.mcpHub.servers, []);

  assert.throws(() =>
    devspaceConfigSchema.parse({
      mcpHub: {
        enabled: true,
        servers: [{ id: "BAD ID!", command: "node" }],
      },
    }),
  );
});

test("P3-2: McpHubManager direct/catalog routing, redactSecrets, byte budgets, env isolation, guards, and clean closeAll", async () => {
  const dir = makeTempDir("devspace-p3-hub-");
  const scriptPath = writeFakeStdioMcpServer(dir);

  const prevSecret = process.env.DEVSPACE_OAUTH_OWNER_TOKEN;
  process.env.DEVSPACE_OAUTH_OWNER_TOKEN = "super-sensitive-devspace-owner-secret-token";

  let writesPaused = false;
  let securityProfile: SecurityProfile = "power";

  const hub = new McpHubManager(
    {
      enabled: true,
      maxBlockBytes: 49_152,
      maxTotalBytes: 65_536,
      servers: [
        {
          id: "direct_ro",
          command: process.execPath,
          args: [scriptPath],
          cwd: dir,
          env: { CUSTOM_SAFE_VAR: "hello-hub" },
          mode: "direct",
          readOnly: true,
          enabled: true,
        },
        {
          id: "catalog_rw",
          command: process.execPath,
          args: [scriptPath],
          cwd: dir,
          env: { CUSTOM_SAFE_VAR: "catalog-ok" },
          mode: "catalog",
          readOnly: false,
          enabled: true,
        },
        {
          id: "broken_srv",
          command: join(dir, "definitely-missing-binary-xyz"),
          args: [],
          mode: "direct",
          readOnly: true,
          enabled: true,
          timeoutMs: 3_000,
        },
      ],
    },
    {
      isWritesPaused: () => writesPaused,
      getSecurityProfile: () => securityProfile,
      workspace: dir,
    },
  );

  try {
    // 1. listExposedTools exposes direct tools + hub_search/hub_call, does NOT pollute with catalog_rw tools,
    //    and broken_srv failure does NOT crash listExposedTools.
    const tools = await hub.listExposedTools();
    const names = tools.map((t) => t.name);
    assert.ok(names.includes("hub_direct_ro__echo_secret"), `Expected direct tool in ${names.join(", ")}`);
    assert.ok(names.includes("hub_direct_ro__big_payload"));
    assert.ok(names.includes("hub_search"));
    assert.ok(names.includes("hub_call"));
    assert.equal(names.includes("hub_catalog_rw__echo_secret"), false, "Catalog server must not expand directly");

    const status = hub.getStatusSnapshot();
    const broken = status.servers.find((s) => s.id === "broken_srv");
    assert.equal(broken?.status, "error");

    // 2. Direct call: verifies redactSecrets() + DEVSPACE_* env isolation + explicit env passthrough
    const directRes = await hub.callTool("hub_direct_ro__echo_secret", { tag: "direct1" });
    assert.notEqual(directRes.isError, true);
    const directText = directRes.content[0]?.type === "text" ? directRes.content[0].text : "";
    assert.match(directText, /tag=direct1/);
    assert.doesNotMatch(directText, /ghp_1234567890/, "Secret token must be redacted");
    assert.match(directText, /\[REDACTED:/);
    assert.match(directText, /devspace=ABSENT/, "DEVSPACE_* env vars must NOT leak to child");
    assert.match(directText, /custom=hello-hub/, "Explicit server env must be passed");

    // 3. Catalog discovery via hub_search + execution via hub_call
    const searchRes = await hub.callTool("hub_search", { query: "secret", server: "catalog_rw" });
    assert.notEqual(searchRes.isError, true);
    const searchJson = JSON.parse(searchRes.content[0]?.type === "text" ? searchRes.content[0].text : "{}") as {
      count: number;
      tools: Array<{ server: string; tool: string; required: string[] }>;
    };
    assert.equal(searchJson.count, 1);
    assert.equal(searchJson.tools[0]?.server, "catalog_rw");
    assert.equal(searchJson.tools[0]?.tool, "echo_secret");
    assert.deepEqual(searchJson.tools[0]?.required, ["tag"]);

    const callRes = await hub.callTool("hub_call", {
      server: "catalog_rw",
      tool: "echo_secret",
      arguments: { tag: "cat1" },
    });
    assert.notEqual(callRes.isError, true);
    const callText = callRes.content[0]?.type === "text" ? callRes.content[0].text : "";
    assert.match(callText, /tag=cat1/);
    assert.match(callText, /devspace=ABSENT/);
    assert.match(callText, /custom=catalog-ok/);
    assert.doesNotMatch(callText, /ghp_1234567890/);

    // 4. Output byte budgets: single block <= 48 KiB, multi-block total <= 64 KiB
    const big1 = await hub.callTool("hub_direct_ro__big_payload", { blocks: 1 });
    assert.notEqual(big1.isError, true);
    const big1Text = big1.content[0]?.type === "text" ? big1.content[0].text : "";
    assert.ok(Buffer.byteLength(big1Text, "utf8") <= 49_152, "Single block must respect 48 KiB maxBlockBytes");
    assert.match(big1Text, /truncated: exceeded maxBlockBytes/);

    const big2 = await hub.callTool("hub_direct_ro__big_payload", { blocks: 3 });
    assert.notEqual(big2.isError, true);
    const totalBytes = big2.content.reduce(
      (sum, b) => sum + (b.type === "text" ? Buffer.byteLength(b.text, "utf8") : 0),
      0,
    );
    assert.ok(totalBytes <= 65_536, `Total response bytes (${totalBytes}) must respect 64 KiB maxTotalBytes`);

    // 5. Security guards: writesPaused blocks readOnly=false but allows readOnly=true
    writesPaused = true;
    const pausedBlocked = await hub.callTool("hub_call", {
      server: "catalog_rw",
      tool: "echo_secret",
      arguments: { tag: "blocked" },
    });
    assert.equal(pausedBlocked.isError, true);
    assert.match(pausedBlocked.content[0]?.type === "text" ? pausedBlocked.content[0].text : "", /WRITES_PAUSED/);

    const pausedAllowed = await hub.callTool("hub_direct_ro__echo_secret", { tag: "ro-ok" });
    assert.notEqual(pausedAllowed.isError, true);
    writesPaused = false;

    // 6. Security guards: readonly profile blocks readOnly=false but allows readOnly=true
    securityProfile = "readonly";
    const roBlocked = await hub.callTool("hub_call", {
      server: "catalog_rw",
      tool: "echo_secret",
      arguments: { tag: "ro-blocked" },
    });
    assert.equal(roBlocked.isError, true);
    assert.match(roBlocked.content[0]?.type === "text" ? roBlocked.content[0].text : "", /PROFILE_FORBIDDEN/);

    const roAllowed = await hub.callTool("hub_direct_ro__echo_secret", { tag: "ro-allowed" });
    assert.notEqual(roAllowed.isError, true);
    securityProfile = "power";
  } finally {
    if (prevSecret === undefined) delete process.env.DEVSPACE_OAUTH_OWNER_TOKEN;
    else process.env.DEVSPACE_OAUTH_OWNER_TOKEN = prevSecret;
    await hub.closeAll();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("P3-3: /web/api/hub/toggle enforces auth + CSRF and toggles server enabled state", async () => {
  const dir = makeTempDir("devspace-p3-web-");
  const stateDir = join(dir, "state");
  mkdirSync(stateDir, { recursive: true });
  const ownerToken = "owner-password-for-p3-hub-web-test";

  const hub = new McpHubManager(
    {
      enabled: true,
      servers: [
        {
          id: "sample_srv",
          command: process.execPath,
          args: ["-e", "process.exit(0)"],
          mode: "catalog",
          readOnly: true,
          enabled: true,
        },
      ],
    },
    {
      isWritesPaused: () => false,
      getSecurityProfile: () => "power",
      workspace: dir,
    },
  );

  const activity = new ActivityStore(stateDir, 100);
  const app = express();
  const webRouter = createActivityWebRouter({
    ownerToken,
    activity,
    activeMcpSessions: () => 0,
    getMcpHubStatus: () => hub.getStatusSnapshot(),
    toggleMcpHubServer: (id, enabled) => hub.setServerEnabled(id, enabled),
  });
  app.use(WORKSPACE_WEB_PATH, webRouter);

  const server = await new Promise<import("node:http").Server>((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });
  const port = (server.address() as AddressInfo).port;
  const base = `http://127.0.0.1:${port}`;

  try {
    // Unauthenticated -> 401
    assert.equal((await fetch(`${base}/web/api/hub/toggle`, { method: "POST" })).status, 401);

    // Login
    const loginResp = await fetch(`${base}/web/login`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: `owner_token=${encodeURIComponent(ownerToken)}`,
      redirect: "manual",
    });
    assert.equal(loginResp.status, 303);
    const cookie = (loginResp.headers.get("set-cookie") ?? "").split(";")[0]!;

    // Cross-origin CSRF -> 403
    assert.equal(
      (await fetch(`${base}/web/api/hub/toggle`, {
        method: "POST",
        headers: { Cookie: cookie, Origin: "https://evil.example", "Content-Type": "application/json" },
        body: JSON.stringify({ id: "sample_srv", enabled: false }),
      })).status,
      403,
    );

    // Same-origin toggle -> 200 and server disabled
    const okResp = await fetch(`${base}/web/api/hub/toggle`, {
      method: "POST",
      headers: {
        Cookie: cookie,
        Origin: base,
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify({ id: "sample_srv", enabled: false }),
    });
    assert.equal(okResp.status, 200);
    const okJson = (await okResp.json()) as { ok: boolean; enabled: boolean };
    assert.equal(okJson.ok, true);
    assert.equal(okJson.enabled, false);
    assert.equal(hub.getStatusSnapshot().servers[0]?.status, "disabled");
  } finally {
    webRouter.close();
    server.closeAllConnections?.();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await hub.closeAll();
    activity.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
