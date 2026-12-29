#!/usr/bin/env node
import { realpath } from "node:fs/promises";
import { createRequire } from "node:module";
import { basename } from "node:path";
import { fileURLToPath } from "node:url";
import { formatDoctorReport, runDoctorReport, sanitizeDoctorValue } from "./doctor.js";
import { createServer } from "./server.js";
import { shutdownHttpServer } from "./server-shutdown.js";
import {
  generateOwnerToken,
  loadDevspaceFiles,
  setDevspaceConfigValue,
  writeDevspaceAuth,
  writeDevspaceConfig,
} from "./user-config.js";
import { DEVSPACE_VERSION } from "./version.js";

type Command =
  | "serve"
  | "init"
  | "doctor"
  | "config"
  | "help"
  | "version";

const require = createRequire(import.meta.url);
const SUPPORTED_NODE_RANGE = (require("../package.json") as { engines: { node: string } }).engines.node;

type SemverTuple = [number, number, number];

function parseSemverTuple(raw: string): SemverTuple | null {
  const cleaned = raw.trim().replace(/^v/i, "").split("-", 1)[0] ?? "";
  const match = /^(\d+)(?:\.(\d+))?(?:\.(\d+))?$/.exec(cleaned);
  if (!match) return null;
  return [
    Number(match[1]),
    match[2] !== undefined ? Number(match[2]) : 0,
    match[3] !== undefined ? Number(match[3]) : 0,
  ];
}

function compareSemver(a: SemverTuple, b: SemverTuple): number {
  if (a[0] !== b[0]) return a[0] - b[0];
  if (a[1] !== b[1]) return a[1] - b[1];
  return a[2] - b[2];
}

export function isNodeVersionSupported(
  nodeVersion: string,
  range: string = SUPPORTED_NODE_RANGE,
): boolean {
  const actual = parseSemverTuple(nodeVersion);
  if (!actual) return false;
  const comparators = range.trim().split(/\s+/).filter(Boolean);
  if (comparators.length === 0) {
    return actual[0] > 22 || (actual[0] === 22 && actual[1] >= 5);
  }
  for (const token of comparators) {
    const m = /^(>=|<=|>|<|=)?(\d+(?:\.\d+){0,2})$/.exec(token);
    if (!m) return false;
    const op = m[1] ?? "=";
    const target = parseSemverTuple(m[2]!);
    if (!target) return false;
    const cmp = compareSemver(actual, target);
    if (op === ">=" && !(cmp >= 0)) return false;
    if (op === "<=" && !(cmp <= 0)) return false;
    if (op === ">" && !(cmp > 0)) return false;
    if (op === "<" && !(cmp < 0)) return false;
    if (op === "=" && cmp !== 0) return false;
  }
  return true;
}

export function sanitizeConfigForDisplay(config: unknown): unknown {
  return sanitizeDoctorValue(config);
}

async function main(argv: string[]): Promise<void> {
  if (!isNodeVersionSupported(process.versions.node, SUPPORTED_NODE_RANGE)) {
    throw new Error(
      `Unsupported Node.js ${process.versions.node}. Supported range: ${SUPPORTED_NODE_RANGE}`,
    );
  }

  const [rawCommand, ...args] = argv;
  const command = normalizeCommand(rawCommand);

  switch (command) {
    case "serve":
      await runServe();
      return;
    case "init":
      runInit(args);
      return;
    case "doctor":
      await runDoctor(args);
      return;
    case "config":
      runConfigCommand(args);
      return;
    case "help":
      printHelp();
      return;
    case "version":
      console.log(DEVSPACE_VERSION);
      return;
  }
}

function normalizeCommand(raw: string | undefined): Command {
  if (!raw || raw === "serve" || raw === "start") return "serve";
  if (raw === "init" || raw === "doctor" || raw === "config") return raw;
  if (raw === "help" || raw === "--help" || raw === "-h") return "help";
  if (raw === "version" || raw === "--version" || raw === "-v") return "version";
  throw new Error(`Unknown command: ${raw}`);
}

async function runServe(): Promise<void> {
  const { app, config, bridge, onListening, close } = await createServer();
  const httpServer = app.listen(config.listenPort, config.host, () => {
    const addr = httpServer.address();
    const actualPort = typeof addr === "object" && addr ? addr.port : config.listenPort;
    bridge.setServerPort(actualPort);
    onListening?.(actualPort);
    console.log(`devspace agy-bridge listening on http://${config.host}:${actualPort}/mcp`);
    console.log(`public base url: ${config.publicBaseUrl}`);
    console.log(`agy binary: ${config.agy.bin}`);
    console.log(`agy workspace: ${config.agy.workspace}`);
    console.log(`exposed tools: ${config.agy.exposedTools.join(", ")}`);
  });

  let shuttingDown = false;
  const shutdown = () => {
    if (shuttingDown) return;
    shuttingDown = true;
    void shutdownHttpServer(httpServer, close)
      .then(() => process.exit(0))
      .catch((error) => {
        console.error("devspace shutdown failed", error);
        process.exit(1);
      });
  };
  process.once("SIGINT", shutdown);
  process.once("SIGTERM", shutdown);
}

function runInit(args: string[]): void {
  const files = loadDevspaceFiles();
  let publicUrl: string | undefined;
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === "--public-url" && args[i + 1]) {
      publicUrl = args[i + 1];
      i += 1;
    }
  }

  if (!files.configExists) {
    writeDevspaceConfig({
      configVersion: 1,
      server: publicUrl ? { publicBaseUrl: publicUrl } : {},
    });
  } else if (publicUrl) {
    setDevspaceConfigValue(["server", "publicBaseUrl"], publicUrl);
  }

  if (!files.auth.ownerToken) {
    const token = generateOwnerToken();
    const authPath = writeDevspaceAuth({ ownerToken: token });
    console.log(`Generated owner token in ${authPath}`);
  } else {
    console.log(`Existing owner token preserved in ${files.authPath}`);
  }
}

async function runDoctor(args: string[] = []): Promise<void> {
  const wantJson = args.includes("--json");
  const wantBundle = args.includes("--bundle");
  const skipHealthz = args.includes("--no-healthz");
  const report = await runDoctorReport({
    probeHealthz: !skipHealthz,
    includeBundle: wantBundle,
  });
  console.log(formatDoctorReport(report, { json: wantJson, bundle: wantBundle }));
  if (report.status === "fail") {
    process.exitCode = 1;
  }
}

function runConfigCommand(args: string[]): void {
  const [sub, key, rawVal] = args;
  const files = loadDevspaceFiles();
  if (!sub || sub === "show" || sub === "path") {
    console.log(files.configPath);
    console.log(JSON.stringify(sanitizeConfigForDisplay(files.config), null, 2));
    return;
  }
  if (sub === "set" && key && rawVal !== undefined) {
    let parsed: unknown = rawVal;
    try {
      parsed = JSON.parse(rawVal);
    } catch {
      // treat as string
    }
    const updatedPath = setDevspaceConfigValue(key.split("."), parsed as Record<string, unknown>);
    console.log(`Updated ${updatedPath}`);
    return;
  }
  throw new Error("Usage: devspace config [show | set <dot.path> <json-or-string>]");
}

function printHelp(): void {
  console.log(
    [
      "devspace — Gemini Web AGY MCP Bridge",
      "",
      "Commands:",
      "  devspace serve              Start the OAuth + AGY MCP bridge server",
      "  devspace doctor [--json] [--bundle] [--no-healthz]  Run strictly read-only redacted diagnostics",
      "  devspace init [--public-url <url>]  Initialize config.jsonc and owner password",
      "  devspace config [show | set <key> <value>]",
      "  devspace version",
    ].join("\n"),
  );
}

async function isCliEntrypoint(): Promise<boolean> {
  if (!process.argv[1]) return false;
  try {
    const entry = await realpath(process.argv[1]);
    const self = await realpath(fileURLToPath(import.meta.url));
    if (entry === self) return true;
    const base = basename(entry).toLowerCase();
    return base === "devspace.js" || base === "gemini-space.js";
  } catch {
    return false;
  }
}

if (await isCliEntrypoint()) {
  main(process.argv.slice(2)).catch((error: unknown) => {
    console.error(error instanceof Error ? error.message : String(error));
    process.exit(1);
  });
}
