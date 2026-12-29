import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { SECURITY_PROFILES, TOOL_POLICIES, type SecurityProfile, type ToolPolicy } from "./config-schema.js";
import type { LoggingConfig } from "./logger.js";
import type { OAuthConfig } from "./oauth-provider.js";
import { expandHomePath } from "./path-utils.js";
import { resolveSkillCandidateRoots } from "./skills.js";
import { loadDevspaceFiles } from "./user-config.js";

export interface VisionApiConfig {
  enabled: boolean;
  endpoint: string;
  apiKeyEnv: string;
  apiKey: string;
  model: string;
}

export interface MultimodalConfig {
  ocrEnabled: boolean;
  previewTtlSeconds: number;
  visionApi: VisionApiConfig;
}

export interface AgyBridgeConfig {
  bin: string;
  workspace: string;
  agyHome: string;
  modelId: string;
  wireProtocol: "genai" | "openai";
  holdMs: number;
  callTimeoutMs: number;
  maxTurnsPerSession: number;
  sessionIdleTtlMs: number;
  exposedTools: string[];
  multimodalMode?: "text_fallback" | "raw";
  multimodal?: MultimodalConfig;
}

export interface HitlConfig {
  enabled: boolean;
  approvalTtlSeconds: number;
  protectedBranches: string[];
  dangerousCommandPatterns: string[];
  protectedWritePaths: string[];
}

export interface ShellSandboxConfig {
  uid?: number;
  gid?: number;
  homeDir?: string;
  windowsAllowedExecutables: string[];
}

export interface DiagnosticProfileConfig {
  command: string[];
  parser: "tsc" | "ruff" | "pytest" | "eslint" | "generic";
  cwd?: string;
}

export interface DiagnosticsConfig {
  enabled: boolean;
  timeoutMs: number;
  maxIssues: number;
  profiles: Record<string, DiagnosticProfileConfig>;
}

export interface WorkspaceProfileConfig {
  path: string;
  allowedRoots: string[];
  allowedWriteGlobs?: string[];
}

export { SECURITY_PROFILES, TOOL_POLICIES, type SecurityProfile, type ToolPolicy };

export interface SecurityConfig {
  profile?: SecurityProfile;
  toolPolicies?: Record<string, ToolPolicy>;
  allowedRoots: string[];
  readOnlyAllowedRoots?: string[];
  allowedWriteGlobs?: string[];
  deniedPaths: string[];
  hitl: HitlConfig;
  shellSandbox?: ShellSandboxConfig;
}

export interface CodeModeConfig {
  enabled: boolean;
  allowFetch: boolean;
  memoryLimitMb: number;
  timeoutMs: number;
}

export interface McpHubServerConfig {
  id: string;
  command: string;
  args?: string[];
  cwd?: string;
  env?: Record<string, string>;
  mode?: "direct" | "catalog";
  readOnly?: boolean;
  enabled?: boolean;
  timeoutMs?: number;
}

export interface McpHubConfig {
  enabled: boolean;
  maxBlockBytes?: number;
  maxTotalBytes?: number;
  servers: McpHubServerConfig[];
}

export interface BrowserConfig {
  enabled: boolean;
  allowedLoopbackPorts: number[];
  blockedHosts: string[];
  timeoutMs: number;
  idleCloseMs: number;
  maxTextChars: number;
  executablePath: string | null;
}

export interface CfTunnelServerConfig {
  enabled: boolean;
  relayBaseUrl: string;
  relayTokenEnv: string;
  relayToken: string;
  pingIntervalMs: number;
  pongTimeoutMs: number;
}

export interface ServerConfig {
  configDir: string;
  stateDir: string;
  host: string;
  port: number;
  listenPort: number;
  oauth: OAuthConfig;
  allowedHosts: string[];
  publicBaseUrl: string;
  agy: AgyBridgeConfig;
  skills: { enabled: boolean; paths: string[] };
  codeMode: CodeModeConfig;
  security: SecurityConfig;
  diagnostics?: DiagnosticsConfig;
  workspaces?: Record<string, WorkspaceProfileConfig>;
  mcpHub?: McpHubConfig;
  browser?: BrowserConfig;
  cfTunnel?: CfTunnelServerConfig;
  ui: { enabled: boolean };
  activity: { enabled: boolean; maxCalls: number };
  logging: LoggingConfig;
}

export function resolveDefaultAgyBin(env: NodeJS.ProcessEnv = process.env): string {
  if (env.DEVSPACE_AGY_BIN?.trim()) {
    return resolve(expandHomePath(env.DEVSPACE_AGY_BIN));
  }
  return join(homedir(), ".local", "bin", "agy");
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): ServerConfig {
  const files = loadDevspaceFiles(env);
  const stored = files.config;
  const stateDir = resolve(expandHomePath(stored.storage.stateDir));
  const host = env.DEVSPACE_HOST ?? stored.server.host;
  const port = stored.server.port;
  const listenPortOverride = env.DEVSPACE_LISTEN_PORT ?? env.SYNREX_CORE_LISTEN_PORT;
  const listenPort = listenPortOverride !== undefined ? parseListenPort(listenPortOverride) : port;

  const publicBaseUrl = parsePublicBaseUrl(
    env.DEVSPACE_PUBLIC_BASE_URL ?? stored.server.publicBaseUrl ?? localPublicBaseUrl(host, port),
  );

  const envAllowedHosts = env.DEVSPACE_ALLOWED_HOSTS
    ? env.DEVSPACE_ALLOWED_HOSTS.split(",").map((s) => s.trim()).filter(Boolean)
    : [];

  const derivedAllowedHosts = [
    "localhost",
    "127.0.0.1",
    "::1",
    host,
    new URL(publicBaseUrl).hostname,
    ...stored.server.allowedHosts,
    ...envAllowedHosts,
  ];

  const workspace = resolve(
    expandHomePath(env.DEVSPACE_AGY_WORKSPACE ?? stored.agy.workspace),
  );
  const agyHome = resolve(
    expandHomePath(env.DEVSPACE_AGY_HOME ?? stored.agy.agyHome ?? join(stateDir, "agy-home")),
  );
  const agyBin = stored.agy.bin
    ? resolve(expandHomePath(stored.agy.bin))
    : resolveDefaultAgyBin(env);

  return {
    configDir: files.dir,
    stateDir,
    host,
    port,
    listenPort,
    oauth: {
      ownerToken: parseRequiredSecret(
        env.DEVSPACE_OAUTH_OWNER_TOKEN ?? files.auth.ownerToken,
      ),
      accessTokenTtlSeconds: stored.oauth.accessTokenTtlSeconds,
      refreshTokenTtlSeconds: stored.oauth.refreshTokenTtlSeconds,
      refreshTokenGraceSeconds: stored.oauth.refreshTokenGraceSeconds,
      scopes: stored.oauth.scopes,
      allowedResourceUrls: stored.oauth.allowedResourceUrls,
      allowedRedirectHosts: stored.oauth.allowedRedirectHosts,
    },
    allowedHosts: normalizeAllowedHosts(derivedAllowedHosts),
    publicBaseUrl,
    agy: {
      bin: agyBin,
      workspace,
      agyHome,
      modelId: env.DEVSPACE_AGY_MODEL ?? stored.agy.modelId,
      wireProtocol: stored.agy.wireProtocol,
      holdMs: stored.agy.holdMs,
      callTimeoutMs: stored.agy.callTimeoutMs,
      maxTurnsPerSession: stored.agy.maxTurnsPerSession,
      sessionIdleTtlMs: stored.agy.sessionIdleTtlMs,
      exposedTools: env.DEVSPACE_AGY_TOOLS
        ? env.DEVSPACE_AGY_TOOLS.split(",").map((s) => s.trim()).filter(Boolean)
        : stored.agy.exposedTools,
      multimodalMode: stored.agy.multimodalMode,
      multimodal: {
        ocrEnabled: stored.agy.multimodal.ocrEnabled,
        previewTtlSeconds: stored.agy.multimodal.previewTtlSeconds,
        visionApi: {
          enabled: stored.agy.multimodal.visionApi.enabled,
          endpoint: stored.agy.multimodal.visionApi.endpoint,
          apiKeyEnv: stored.agy.multimodal.visionApi.apiKeyEnv,
          apiKey: (stored.agy.multimodal.visionApi.apiKeyEnv && env[stored.agy.multimodal.visionApi.apiKeyEnv]?.trim())
            || stored.agy.multimodal.visionApi.apiKey,
          model: stored.agy.multimodal.visionApi.model,
        },
      },
    },
    skills: {
      enabled: stored.skills.enabled,
      paths: stored.skills.paths,
    },
    codeMode: {
      enabled: env.DEVSPACE_CODE_MODE === "0"
        ? false
        : env.DEVSPACE_CODE_MODE === "1"
          ? true
          : stored.codeMode.enabled,
      allowFetch: stored.codeMode.allowFetch,
      memoryLimitMb: stored.codeMode.memoryLimitMb,
      timeoutMs: stored.codeMode.timeoutMs,
    },
    security: {
      profile: parseSecurityProfile(env.DEVSPACE_SECURITY_PROFILE) ?? stored.security.profile,
      toolPolicies: { ...stored.security.toolPolicies },
      allowedRoots: Array.from(
        new Set([
          workspace,
          ...stored.security.allowedRoots.map((p) => resolve(expandHomePath(p))),
        ]),
      ),
      readOnlyAllowedRoots: stored.skills.enabled
        ? resolveSkillCandidateRoots(stored.skills)
        : [],
      allowedWriteGlobs: env.DEVSPACE_ALLOWED_WRITE_GLOBS
        ? env.DEVSPACE_ALLOWED_WRITE_GLOBS.split(",").map((s) => s.trim()).filter(Boolean)
        : stored.security.allowedWriteGlobs,
      deniedPaths: Array.from(
        new Set([
          ...stored.security.deniedPaths,
          files.authPath,
          join(stateDir, "devspace.sqlite"),
          join(stateDir, "devspace.sqlite-wal"),
          join(stateDir, "devspace.sqlite-shm"),
        ]),
      ),
      hitl: {
        enabled: stored.security.hitl.enabled,
        approvalTtlSeconds: stored.security.hitl.approvalTtlSeconds,
        protectedBranches: stored.security.hitl.protectedBranches,
        dangerousCommandPatterns: stored.security.hitl.dangerousCommandPatterns,
        protectedWritePaths: stored.security.hitl.protectedWritePaths,
      },
      shellSandbox: {
        uid: parseOptionalPositiveInt(env.DEVSPACE_SHELL_UID) ?? stored.security.shellSandbox.uid,
        gid: parseOptionalPositiveInt(env.DEVSPACE_SHELL_GID) ?? stored.security.shellSandbox.gid,
        homeDir: env.DEVSPACE_SHELL_HOME?.trim() || stored.security.shellSandbox.homeDir,
        windowsAllowedExecutables: stored.security.shellSandbox.windowsAllowedExecutables,
      },
    },
    diagnostics: {
      enabled: stored.diagnostics.enabled,
      timeoutMs: Math.min(stored.diagnostics.timeoutMs, stored.agy.holdMs),
      maxIssues: stored.diagnostics.maxIssues,
      profiles: stored.diagnostics.profiles,
    },
    workspaces: Object.fromEntries(
      Object.entries(stored.agy.workspaces ?? {}).map(([name, ws]) => [
        name,
        {
          path: resolve(expandHomePath(ws.path)),
          allowedRoots: (ws.allowedRoots ?? []).map((r) => resolve(expandHomePath(r))),
          ...(ws.allowedWriteGlobs && ws.allowedWriteGlobs.length > 0
            ? { allowedWriteGlobs: ws.allowedWriteGlobs }
            : {}),
        },
      ]),
    ),
    mcpHub: {
      enabled: stored.mcpHub.enabled,
      maxBlockBytes: stored.mcpHub.maxBlockBytes,
      maxTotalBytes: stored.mcpHub.maxTotalBytes,
      servers: stored.mcpHub.servers.map((srv) => ({
        id: srv.id,
        command: srv.command,
        args: srv.args,
        ...(srv.cwd ? { cwd: resolve(expandHomePath(srv.cwd)) } : {}),
        env: srv.env,
        mode: srv.mode,
        readOnly: srv.readOnly,
        enabled: srv.enabled,
        timeoutMs: srv.timeoutMs,
      })),
    },
    browser: {
      enabled: env.DEVSPACE_BROWSER_ENABLED === "0"
        ? false
        : env.DEVSPACE_BROWSER_ENABLED === "1"
          ? true
          : stored.browser.enabled,
      allowedLoopbackPorts: stored.browser.allowedLoopbackPorts,
      blockedHosts: stored.browser.blockedHosts,
      timeoutMs: stored.browser.timeoutMs,
      idleCloseMs: stored.browser.idleCloseMs,
      maxTextChars: stored.browser.maxTextChars,
      executablePath: env.DEVSPACE_BROWSER_EXECUTABLE?.trim() || stored.browser.executablePath,
    },
    cfTunnel: {
      enabled: env.DEVSPACE_CF_TUNNEL_ENABLED === "1"
        ? true
        : env.DEVSPACE_CF_TUNNEL_ENABLED === "0"
          ? false
          : stored.cfTunnel.enabled,
      relayBaseUrl: (env.DEVSPACE_CF_TUNNEL_URL?.trim() || stored.cfTunnel.relayBaseUrl).replace(/\/+$/, ""),
      relayTokenEnv: stored.cfTunnel.relayTokenEnv,
      relayToken: env.DEVSPACE_CF_TUNNEL_TOKEN?.trim()
        || (stored.cfTunnel.relayTokenEnv && env[stored.cfTunnel.relayTokenEnv]?.trim())
        || stored.cfTunnel.relayToken,
      pingIntervalMs: stored.cfTunnel.pingIntervalMs,
      pongTimeoutMs: stored.cfTunnel.pongTimeoutMs,
    },
    ui: {
      enabled: stored.ui.enabled,
    },
    activity: {
      enabled: stored.activity.enabled,
      maxCalls: stored.activity.maxCalls,
    },
    logging: {
      ...stored.logging,
      trustProxy: stored.server.trustProxy,
    },
  };
}

function parseListenPort(raw: string): number {
  const n = Number(raw.trim());
  if (!Number.isInteger(n) || n < 1 || n > 65_535) {
    throw new Error(`Invalid listen port override: ${raw}`);
  }
  return n;
}

function normalizeAllowedHosts(hosts: string[]): string[] {
  if (hosts.includes("*")) return ["*"];
  return Array.from(new Set(hosts.map((h) => h.trim()).filter(Boolean)));
}

function parseRequiredSecret(value: string | undefined): string {
  const secret = value?.trim();
  if (!secret) {
    throw new Error("OAuth owner token is required. Run: devspace init");
  }
  if (secret.length < 16) {
    throw new Error("OAuth owner token must be at least 16 characters long.");
  }
  return secret;
}

function parsePublicBaseUrl(value: string): string {
  const parsed = new URL(value);
  parsed.hash = "";
  parsed.search = "";
  parsed.pathname = parsed.pathname.replace(/\/+$/, "");
  return parsed.toString().replace(/\/$/, "");
}

function localPublicBaseUrl(host: string, port: number): string {
  const publicHost = host === "0.0.0.0" || host === "::" ? "127.0.0.1" : host;
  const formattedHost = publicHost.includes(":") && !publicHost.startsWith("[")
    ? `[${publicHost}]`
    : publicHost;
  return `http://${formattedHost}:${port}`;
}

function parseSecurityProfile(value: string | undefined): SecurityProfile | undefined {
  const trimmed = value?.trim().toLowerCase();
  if (!trimmed) return undefined;
  if ((SECURITY_PROFILES as readonly string[]).includes(trimmed)) {
    return trimmed as SecurityProfile;
  }
  throw new Error(
    `Invalid DEVSPACE_SECURITY_PROFILE "${value}". Expected one of: ${SECURITY_PROFILES.join(", ")}`,
  );
}

function parseOptionalPositiveInt(raw: string | undefined): number | undefined {
  if (!raw || !raw.trim()) return undefined;
  const parsed = Number(raw.trim());
  if (!Number.isInteger(parsed) || parsed < 1) {
    throw new Error(`Invalid positive integer value: "${raw}"`);
  }
  return parsed;
}
