import { execFileSync } from "node:child_process";
import { closeSync, existsSync, openSync, readSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import { resolveChromiumExecutablePath } from "./browser-preview.js";
import { expandHomePath } from "./path-utils.js";
import { redactSecrets } from "./security.js";
import { loadDevspaceFiles } from "./user-config.js";
import { DEVSPACE_VERSION } from "./version.js";

export type DoctorCheckStatus = "ok" | "warn" | "fail";

export interface DoctorReport {
  version: string;
  generatedAt: string;
  readOnly: true;
  status: DoctorCheckStatus;
  system: {
    nodeVersion: string;
    platform: NodeJS.Platform;
    arch: string;
    cwd: string;
    configDir: string;
    configExists: boolean;
    authExists: boolean;
    ownerTokenConfigured: boolean;
    stateDir: string;
    stateDirExists: boolean;
    workspace: string;
    workspaceExists: boolean;
  };
  storage: {
    sqlitePath: string;
    sqliteExists: boolean;
    posixMode: string | null;
    posixPermissionsOk: boolean;
    journalMode: string | null;
    walEnabled: boolean;
    error: string | null;
  };
  tooling: {
    rg: { available: boolean; version: string | null };
    git: { available: boolean; version: string | null };
    playwrightCore: { available: boolean };
    chromium: { available: boolean; executablePath: string | null };
  };
  security: {
    profile: string;
    toolPolicies: Record<string, string>;
    allowedRootsCount: number;
    allowedRoots: string[];
    deniedPathsCount: number;
    hitlEnabled: boolean;
    browserEnabled: boolean;
    browserAllowedLoopbackPorts: number[];
    mcpHubEnabled: boolean;
    mcpHubServerCount: number;
  };
  network: {
    host: string;
    listenPort: number;
    publicBaseUrl: string;
    healthz: {
      probed: boolean;
      reachable: boolean;
      statusCode: number | null;
    };
  };
  warnings: string[];
  configBundle?: Record<string, unknown>;
}

export interface RunDoctorOptions {
  env?: NodeJS.ProcessEnv;
  probeHealthz?: boolean;
  includeBundle?: boolean;
  healthzTimeoutMs?: number;
}

const SENSITIVE_KEY_RE = /(token|secret|password|api[_-]?key|authorization|cookie|credential|private[_-]?key)/i;

export function sanitizeDoctorValue(value: unknown, keyName?: string): unknown {
  if (keyName && SENSITIVE_KEY_RE.test(keyName)) {
    if (typeof value === "boolean" || typeof value === "number") return value;
    if (value === null || value === undefined || value === "") return "";
    return "[REDACTED:SECRET]";
  }
  if (typeof value === "string") {
    return redactSecrets(value);
  }
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeDoctorValue(item));
  }
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (k === "env" && v && typeof v === "object" && !Array.isArray(v)) {
        const redactedEnv: Record<string, string> = {};
        for (const envKey of Object.keys(v as Record<string, unknown>)) {
          redactedEnv[envKey] = "[REDACTED:ENV]";
        }
        out[k] = redactedEnv;
        continue;
      }
      out[k] = sanitizeDoctorValue(v, k);
    }
    return out;
  }
  return value;
}

function probeBinaryVersion(bin: string, args: string[] = ["--version"]): { available: boolean; version: string | null } {
  try {
    const out = execFileSync(bin, args, {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
      timeout: 2_000,
    }).trim();
    const firstLine = out.split(/\r?\n/)[0]?.trim() || null;
    return { available: true, version: firstLine ? redactSecrets(firstLine) : null };
  } catch {
    return { available: false, version: null };
  }
}

async function probePlaywrightCore(): Promise<boolean> {
  try {
    const dynImport = new Function("m", "return import(m)") as (m: string) => Promise<unknown>;
    await dynImport("playwright-core");
    return true;
  } catch {
    return false;
  }
}

async function probeLocalHealthz(
  host: string,
  port: number,
  timeoutMs: number,
): Promise<{ probed: boolean; reachable: boolean; statusCode: number | null }> {
  const probeHost = host === "0.0.0.0" || host === "::" ? "127.0.0.1" : host;
  const formattedHost = probeHost.includes(":") && !probeHost.startsWith("[")
    ? `[${probeHost}]`
    : probeHost;
  const url = `http://${formattedHost}:${port}/healthz`;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  timer.unref();
  try {
    const res = await fetch(url, { method: "GET", signal: controller.signal });
    return { probed: true, reachable: res.ok, statusCode: res.status };
  } catch {
    return { probed: true, reachable: false, statusCode: null };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Strictly read-only diagnostic collector. Never creates directories, never writes
 * config/auth files, and opens SQLite exclusively in read-only mode.
 */
export async function runDoctorReport(options: RunDoctorOptions = {}): Promise<DoctorReport> {
  const env = options.env ?? process.env;
  const files = loadDevspaceFiles(env);
  const stored = files.config;
  const stateDir = resolve(expandHomePath(stored.storage.stateDir));
  const workspace = resolve(expandHomePath(env.DEVSPACE_AGY_WORKSPACE ?? stored.agy.workspace));
  const host = env.DEVSPACE_HOST ?? stored.server.host;
  const port = stored.server.port;
  const listenOverride = env.DEVSPACE_LISTEN_PORT ?? env.SYNREX_CORE_LISTEN_PORT;
  const parsedListen = listenOverride ? Number(listenOverride.trim()) : port;
  const listenPort = Number.isInteger(parsedListen) && parsedListen >= 1 && parsedListen <= 65_535
    ? parsedListen
    : port;
  const publicBaseUrl = env.DEVSPACE_PUBLIC_BASE_URL ?? stored.server.publicBaseUrl ?? `http://${host === "0.0.0.0" ? "127.0.0.1" : host}:${port}`;

  const warnings: string[] = [];

  const sqlitePath = join(stateDir, "devspace.sqlite");
  const sqliteExists = existsSync(sqlitePath);
  let posixMode: string | null = null;
  let posixPermissionsOk = true;
  let journalMode: string | null = null;
  let walEnabled = false;
  let storageError: string | null = null;

  if (sqliteExists) {
    try {
      const st = statSync(sqlitePath);
      if (process.platform !== "win32") {
        const modeBits = st.mode & 0o777;
        posixMode = `0${modeBits.toString(8).padStart(3, "0")}`;
        posixPermissionsOk = (modeBits & 0o077) === 0;
        if (!posixPermissionsOk) {
          warnings.push(`SQLite file permissions are ${posixMode}; recommended 0600.`);
        }
      }
    } catch (err) {
      storageError = err instanceof Error ? err.message : String(err);
    }

    try {
      const fd = openSync(sqlitePath, "r");
      try {
        const header = Buffer.alloc(100);
        const bytesRead = readSync(fd, header, 0, 100, 0);
        if (bytesRead >= 20 && header.subarray(0, 16).toString("ascii") === "SQLite format 3\0") {
          const writeVer = header[18];
          const readVer = header[19];
          if (writeVer === 2 && readVer === 2) {
            journalMode = "wal";
            walEnabled = true;
          } else {
            journalMode = "rollback";
            walEnabled = false;
          }
        } else {
          storageError = "File does not have a valid SQLite 3 header";
          warnings.push(`Unable to inspect SQLite in read-only mode: ${storageError}`);
        }
      } finally {
        closeSync(fd);
      }
    } catch (err) {
      storageError = err instanceof Error ? err.message : String(err);
      warnings.push(`Unable to inspect SQLite in read-only mode: ${storageError}`);
    }
  } else {
    warnings.push("SQLite database does not exist yet (will be created on first server start).");
  }

  const rg = probeBinaryVersion("rg", ["--version"]);
  const git = probeBinaryVersion("git", ["--version"]);
  const playwrightCoreAvailable = await probePlaywrightCore();
  let chromiumPath: string | null = null;
  try {
    chromiumPath = resolveChromiumExecutablePath(stored.browser.executablePath) ?? null;
  } catch {
    chromiumPath = null;
  }

  const ownerTokenConfigured = Boolean((env.DEVSPACE_OAUTH_OWNER_TOKEN ?? files.auth.ownerToken)?.trim());
  if (!ownerTokenConfigured) {
    warnings.push("Owner token is not configured. Run `devspace init` to initialize auth.");
  }
  if (!existsSync(workspace)) {
    warnings.push(`Configured workspace directory does not exist: ${workspace}`);
  }

  const healthz = options.probeHealthz
    ? await probeLocalHealthz(host, listenPort, options.healthzTimeoutMs ?? 1_500)
    : { probed: false, reachable: false, statusCode: null };

  const status: DoctorCheckStatus = storageError
    ? "fail"
    : warnings.length > 0
      ? "warn"
      : "ok";

  const rawReport: DoctorReport = {
    version: DEVSPACE_VERSION,
    generatedAt: new Date().toISOString(),
    readOnly: true,
    status,
    system: {
      nodeVersion: process.versions.node,
      platform: process.platform,
      arch: process.arch,
      cwd: process.cwd(),
      configDir: files.dir,
      configExists: files.configExists,
      authExists: existsSync(files.authPath),
      ownerTokenConfigured,
      stateDir,
      stateDirExists: existsSync(stateDir),
      workspace,
      workspaceExists: existsSync(workspace),
    },
    storage: {
      sqlitePath,
      sqliteExists,
      posixMode,
      posixPermissionsOk,
      journalMode,
      walEnabled,
      error: storageError,
    },
    tooling: {
      rg,
      git,
      playwrightCore: { available: playwrightCoreAvailable },
      chromium: { available: Boolean(chromiumPath), executablePath: chromiumPath },
    },
    security: {
      profile: env.DEVSPACE_SECURITY_PROFILE?.trim().toLowerCase() || stored.security.profile,
      toolPolicies: { ...stored.security.toolPolicies },
      allowedRootsCount: stored.security.allowedRoots.length + 1,
      allowedRoots: Array.from(new Set([workspace, ...stored.security.allowedRoots.map((p) => resolve(expandHomePath(p)))])),
      deniedPathsCount: stored.security.deniedPaths.length,
      hitlEnabled: stored.security.hitl.enabled,
      browserEnabled: stored.browser.enabled,
      browserAllowedLoopbackPorts: [...stored.browser.allowedLoopbackPorts],
      mcpHubEnabled: stored.mcpHub.enabled,
      mcpHubServerCount: stored.mcpHub.servers.length,
    },
    network: {
      host,
      listenPort,
      publicBaseUrl,
      healthz,
    },
    warnings,
    ...(options.includeBundle
      ? { configBundle: sanitizeDoctorValue(structuredClone(stored)) as Record<string, unknown> }
      : {}),
  };

  return sanitizeDoctorValue(rawReport) as DoctorReport;
}

export function formatDoctorReport(
  report: DoctorReport,
  options: { json?: boolean; bundle?: boolean } = {},
): string {
  if (options.json || options.bundle) {
    return redactSecrets(JSON.stringify(report, null, 2));
  }

  const lines: string[] = [
    `DevSpace Doctor v${report.version} [${report.status.toUpperCase()}] (read-only)`,
    "",
    "[system]",
    `  node:          ${report.system.nodeVersion} (${report.system.platform}/${report.system.arch})`,
    `  config dir:    ${report.system.configDir} (config=${report.system.configExists ? "yes" : "no"}, auth=${report.system.ownerTokenConfigured ? "configured" : "missing"})`,
    `  state dir:     ${report.system.stateDir} (exists=${report.system.stateDirExists ? "yes" : "no"})`,
    `  workspace:     ${report.system.workspace} (exists=${report.system.workspaceExists ? "yes" : "no"})`,
    "",
    "[storage]",
    `  sqlite:        ${report.storage.sqlitePath} (exists=${report.storage.sqliteExists ? "yes" : "no"})`,
    `  permissions:   ${report.storage.posixMode ?? "n/a"} (${report.storage.posixPermissionsOk ? "ok" : "too-open"})`,
    `  journal_mode:  ${report.storage.journalMode ?? "n/a"} (wal=${report.storage.walEnabled ? "yes" : "no"})`,
    "",
    "[tooling]",
    `  rg:            ${report.tooling.rg.available ? (report.tooling.rg.version ?? "available") : "missing"}`,
    `  git:           ${report.tooling.git.available ? (report.tooling.git.version ?? "available") : "missing"}`,
    `  playwright:    ${report.tooling.playwrightCore.available ? "playwright-core installed" : "not installed"}`,
    `  chromium:      ${report.tooling.chromium.available ? (report.tooling.chromium.executablePath ?? "found") : "not found"}`,
    "",
    "[security]",
    `  profile:       ${report.security.profile}`,
    `  toolPolicies:  ${Object.keys(report.security.toolPolicies).length === 0 ? "(none)" : JSON.stringify(report.security.toolPolicies)}`,
    `  allowedRoots:  ${report.security.allowedRootsCount} root(s)`,
    `  deniedPaths:   ${report.security.deniedPathsCount} rule(s)`,
    `  hitl:          ${report.security.hitlEnabled ? "enabled" : "disabled"}`,
    `  browser:       ${report.security.browserEnabled ? `enabled (loopback ports: ${report.security.browserAllowedLoopbackPorts.join(", ") || "none"})` : "disabled"}`,
    `  mcpHub:        ${report.security.mcpHubEnabled ? `enabled (${report.security.mcpHubServerCount} server(s))` : "disabled"}`,
    "",
    "[network]",
    `  listen:        http://${report.network.host}:${report.network.listenPort}/mcp`,
    `  publicBaseUrl: ${report.network.publicBaseUrl}`,
    `  healthz:       ${!report.network.healthz.probed ? "not probed" : report.network.healthz.reachable ? `ok (HTTP ${report.network.healthz.statusCode})` : "unreachable"}`,
  ];

  if (report.warnings.length > 0) {
    lines.push("", "[warnings]");
    for (const w of report.warnings) {
      lines.push(`  - ${w}`);
    }
  }

  return redactSecrets(lines.join("\n"));
}
