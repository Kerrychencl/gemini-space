import assert from "node:assert/strict";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { AgyBridge } from "./agy-bridge.js";
import { CodeModeManager } from "./code-mode.js";
import type { ServerConfig } from "./config.js";
import { createStdioMcpServer } from "./stdio-server.js";

interface StdioHarness {
  client: Client;
  root: string;
  workspace: string;
  close(): Promise<void>;
}

function buildConfig(root: string, codeModeEnabled: boolean): ServerConfig {
  const workspace = join(root, "workspace");
  return {
    configDir: root,
    stateDir: join(root, "state"),
    host: "127.0.0.1",
    port: 0,
    listenPort: 0,
    publicBaseUrl: "http://127.0.0.1:19999",
    allowedHosts: ["127.0.0.1", "localhost"],
    oauth: {
      ownerToken: "test-owner-password-at-least-16-chars",
      accessTokenTtlSeconds: 3600,
      refreshTokenTtlSeconds: 86_400,
      refreshTokenGraceSeconds: 300,
      scopes: ["devspace"],
      allowedResourceUrls: [],
      allowedRedirectHosts: ["localhost", "127.0.0.1"],
    },
    agy: {
      bin: "/nonexistent/agy-binary-not-required",
      workspace,
      agyHome: join(root, "agy-home"),
      modelId: "gemini-3.1-pro-preview",
      wireProtocol: "genai",
      holdMs: 2_000,
      callTimeoutMs: 10_000,
      maxTurnsPerSession: 80,
      sessionIdleTtlMs: 600_000,
      exposedTools: [
        "read_file",
        "write_file",
        "edit_file",
        "multi_edit",
        "explore_workspace",
        "run_diagnostics",
        "run_command",
        "manage_task",
      ],
    },
    skills: { enabled: false, paths: [] },
    codeMode: { enabled: codeModeEnabled, allowFetch: false, memoryLimitMb: 128, timeoutMs: 10_000 },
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
    ui: { enabled: false },
    activity: { enabled: false, maxCalls: 200 },
    logging: {
      level: "error",
      format: "json",
      requests: false,
      assets: false,
      toolCalls: false,
      shellCommands: false,
      trustProxy: false,
    },
  };
}

async function startStdioHarness(codeModeEnabled: boolean): Promise<StdioHarness> {
  const root = await mkdtemp(join(tmpdir(), "gemini-space-stdio-"));
  const config = buildConfig(root, codeModeEnabled);
  await mkdir(config.agy.workspace, { recursive: true });
  await mkdir(config.agy.agyHome, { recursive: true, mode: 0o700 });

  const bridge = new AgyBridge(config.agy, config.logging, { security: config.security });
  await bridge.start();

  const codeMode = codeModeEnabled
    ? new CodeModeManager(bridge, config.agy.holdMs, {
        allowFetch: config.codeMode.allowFetch,
        memoryLimitMb: config.codeMode.memoryLimitMb,
        timeoutMs: config.codeMode.timeoutMs,
      })
    : undefined;

  const server = createStdioMcpServer({ config, bridge, codeMode });

  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await server.connect(serverTransport);

  const client = new Client({ name: "stdio-test", version: "0.0.0" }, { capabilities: {} });
  await client.connect(clientTransport);

  return {
    client,
    root,
    workspace: config.agy.workspace,
    close: async () => {
      await client.close();
      await codeMode?.close();
      await bridge.close();
      await rm(root, { recursive: true, force: true });
    },
  };
}

test("stdio server exposes agy tools, annotations, and code mode tools", async () => {
  const harness = await startStdioHarness(true);
  try {
    const { tools } = await harness.client.listTools();
    const names = tools.map((tool) => tool.name).sort();

    assert.deepEqual(names, [
      "cancel_execution",
      "edit_file",
      "execute",
      "explore_workspace",
      "manage_task",
      "multi_edit",
      "poll_execution",
      "read_file",
      "run_command",
      "run_diagnostics",
      "write_file",
    ]);
    assert.ok(!names.includes("ask_question"));

    const byName = new Map(tools.map((t) => [t.name, t]));
    assert.equal(byName.get("read_file")?.annotations?.readOnlyHint, true);
    assert.equal(byName.get("explore_workspace")?.annotations?.readOnlyHint, true);
    assert.equal(byName.get("write_file")?.annotations?.destructiveHint, true);
    assert.equal(byName.get("poll_execution")?.annotations?.readOnlyHint, true);
  } finally {
    await harness.close();
  }
});

test("stdio server omits code mode tools when disabled and executes real file/explore calls", async () => {
  const harness = await startStdioHarness(false);
  try {
    const { tools } = await harness.client.listTools();
    const names = tools.map((t) => t.name);
    assert.equal(names.includes("execute"), false);

    const target = join(harness.workspace, "hello.txt");
    await writeFile(target, "hello stdio\n", "utf8");
    const readRes = await harness.client.callTool({ name: "read_file", arguments: { Path: target } });
    assert.equal(readRes.isError, undefined);
    assert.match((readRes.content as Array<{ text: string }>)[0]!.text, /hello stdio/);

    const writeRes = await harness.client.callTool({
      name: "write_file",
      arguments: { Path: join(harness.workspace, "created.txt"), Content: "from stdio\n" },
    });
    assert.equal(writeRes.isError, undefined);
    assert.equal(await readFile(join(harness.workspace, "created.txt"), "utf8"), "from stdio\n");
  } finally {
    await harness.close();
  }
});
