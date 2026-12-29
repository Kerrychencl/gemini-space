import * as z from "zod/v4";

export const DEVSPACE_CONFIG_VERSION = 1 as const;

export const DEVSPACE_CONFIG_SCHEMA_URL =
  "https://raw.githubusercontent.com/Waishnav/devspace/main/schema/v1/devspace.schema.json";

export const DEFAULT_AGY_EXPOSED_TOOLS = [
  "read_file",
  "write_file",
  "edit_file",
  "multi_edit",
  "explore_workspace",
  "run_diagnostics",
  "run_command",
  "manage_task",
  "manage_plan",
  "ask_user_choice",
  "local_memory",
  "preview_web",
  "batch_search",
  "apply_edits",
  "read_slices",
  "quick_outline",
  "run_checks",
] as const;

const serverConfigSchema = z.object({
  host: z.string().trim().min(1).default("127.0.0.1"),
  port: z.number().int().min(1).max(65_535).default(7676),
  publicBaseUrl: z.string().url().nullable().default(null),
  allowedHosts: z.array(z.string().trim().min(1)).default([]),
  trustProxy: z.union([z.boolean(), z.literal("loopback")]).default(false),
}).passthrough().prefault({});

const storageConfigSchema = z.object({
  stateDir: z.string().trim().min(1).default("~/.local/share/devspace"),
}).passthrough().prefault({});

const visionApiConfigSchema = z.object({
  enabled: z.boolean().default(false),
  endpoint: z.string().trim().default(""),
  apiKeyEnv: z.string().trim().default(""),
  apiKey: z.string().trim().default(""),
  model: z.string().trim().default(""),
}).passthrough().prefault({});

const multimodalConfigSchema = z.object({
  ocrEnabled: z.boolean().default(true),
  previewTtlSeconds: z.number().int().min(30).max(3_600).default(300),
  visionApi: visionApiConfigSchema,
}).passthrough().prefault({});

const workspaceProfileSchema = z.object({
  path: z.string().trim().min(1),
  allowedRoots: z.array(z.string().trim().min(1)).default([]),
  allowedWriteGlobs: z.array(z.string().trim().min(1)).default([]),
}).passthrough();

const agyConfigSchema = z.object({
  bin: z.string().trim().min(1).optional(),
  workspace: z.string().trim().min(1).default("~"),
  agyHome: z.string().trim().min(1).optional(),
  modelId: z.string().trim().min(1).default("gemini-3.1-pro-preview"),
  wireProtocol: z.enum(["genai", "openai"]).default("genai"),
  holdMs: z.number().int().min(1_000).max(58_000).default(45_000),
  callTimeoutMs: z.number().int().min(5_000).max(120_000).default(50_000),
  maxTurnsPerSession: z.number().int().min(5).max(1_000).default(80),
  sessionIdleTtlMs: z.number().int().min(60_000).max(24 * 60 * 60_000).default(30 * 60_000),
  exposedTools: z.array(z.string().trim().min(1)).min(1).default([...DEFAULT_AGY_EXPOSED_TOOLS]),
  workspaces: z.record(z.string().trim().min(1), workspaceProfileSchema).default({}),
  multimodalMode: z.enum(["text_fallback", "raw"]).default("text_fallback"),
  multimodal: multimodalConfigSchema,
}).passthrough().prefault({});

const skillsConfigSchema = z.object({
  enabled: z.boolean().default(true),
  paths: z.array(z.string().trim().min(1)).default([]),
}).passthrough().prefault({});

const codeModeConfigSchema = z.object({
  enabled: z.boolean().default(true),
  allowFetch: z.boolean().default(false),
  memoryLimitMb: z.number().int().min(32).max(2_048).default(256),
  timeoutMs: z.number().int().min(5_000).max(600_000).default(300_000),
}).passthrough().prefault({});

const hitlConfigSchema = z.object({
  enabled: z.boolean().default(true),
  approvalTtlSeconds: z.number().int().min(30).max(3_600).default(300),
  protectedBranches: z.array(z.string().trim().min(1)).default(["main", "master", "production"]),
  dangerousCommandPatterns: z.array(z.string().trim().min(1)).default([
    "\\brm\\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\\b",
    "\\brm\\s+-[a-zA-Z]*f[a-zA-Z]*r[a-zA-Z]*\\b",
    "\\bgit\\s+push\\s+.*(--force|-f)\\b",
    "\\bgit\\s+reset\\s+--hard\\b",
    "\\bRemove-Item\\b.*-Recurse.*-Force",
  ]),
  protectedWritePaths: z.array(z.string().trim().min(1)).default([]),
}).passthrough().prefault({});

const shellSandboxConfigSchema = z.object({
  uid: z.number().int().min(1).optional(),
  gid: z.number().int().min(1).optional(),
  homeDir: z.string().trim().min(1).optional(),
  windowsAllowedExecutables: z.array(z.string().trim().min(1)).default([]),
}).passthrough().prefault({});

const diagnosticProfileSchema = z.object({
  command: z.array(z.string().trim().min(1)).min(1),
  parser: z.enum(["tsc", "ruff", "pytest", "eslint", "generic"]).default("generic"),
  cwd: z.string().trim().min(1).optional(),
}).passthrough();

const diagnosticsConfigSchema = z.object({
  enabled: z.boolean().default(true),
  timeoutMs: z.number().int().min(1_000).max(58_000).default(30_000),
  maxIssues: z.number().int().min(1).max(200).default(50),
  profiles: z.record(z.string().trim().min(1), diagnosticProfileSchema).default({}),
}).passthrough().prefault({});

export const SECURITY_PROFILES = ["power", "standard", "readonly"] as const;
export type SecurityProfile = (typeof SECURITY_PROFILES)[number];

export const TOOL_POLICIES = ["allow", "ask", "deny"] as const;
export type ToolPolicy = (typeof TOOL_POLICIES)[number];

const securityConfigSchema = z.object({
  profile: z.enum(SECURITY_PROFILES).default("power"),
  toolPolicies: z.record(z.string().trim().min(1), z.enum(TOOL_POLICIES)).default({}),
  allowedRoots: z.array(z.string().trim().min(1)).default([]),
  allowedWriteGlobs: z.array(z.string().trim().min(1)).default([]),
  deniedPaths: z.array(z.string().trim().min(1)).default([
    "~/.ssh",
    "~/.aws",
    "~/.devspace/auth.json",
    "**/.env",
    "**/.env.*",
  ]),
  hitl: hitlConfigSchema,
  shellSandbox: shellSandboxConfigSchema,
}).passthrough().prefault({});

export const MCP_HUB_SERVER_ID_RE = /^[a-z0-9_-]{1,32}$/;

const mcpHubServerSchema = z.object({
  id: z.string().trim().regex(MCP_HUB_SERVER_ID_RE, "MCP Hub server id must match /^[a-z0-9_-]{1,32}$/"),
  command: z.string().trim().min(1),
  args: z.array(z.string()).default([]),
  cwd: z.string().trim().min(1).optional(),
  env: z.record(z.string(), z.string()).default({}),
  mode: z.enum(["direct", "catalog"]).default("catalog"),
  readOnly: z.boolean().default(false),
  enabled: z.boolean().default(true),
  timeoutMs: z.number().int().min(1_000).max(120_000).default(30_000),
}).passthrough();

const mcpHubConfigSchema = z.object({
  enabled: z.boolean().default(false),
  maxBlockBytes: z.number().int().min(1_024).max(262_144).default(49_152),
  maxTotalBytes: z.number().int().min(2_048).max(524_288).default(65_536),
  servers: z.array(mcpHubServerSchema).default([]),
}).passthrough().prefault({});

const browserConfigSchema = z.object({
  enabled: z.boolean().default(true),
  allowedLoopbackPorts: z.array(z.number().int().min(1).max(65_535)).default([]),
  blockedHosts: z.array(z.string().trim().min(1)).default([
    "metadata.google.internal",
    "metadata.goog",
  ]),
  timeoutMs: z.number().int().min(1_000).max(120_000).default(20_000),
  idleCloseMs: z.number().int().min(5_000).max(3_600_000).default(120_000),
  maxTextChars: z.number().int().min(200).max(16_000).default(4_000),
  executablePath: z.string().trim().min(1).nullable().default(null),
}).passthrough().prefault({});

const cfTunnelConfigSchema = z.object({
  enabled: z.boolean().default(false),
  relayBaseUrl: z.string().trim().default(""),
  relayTokenEnv: z.string().trim().default(""),
  relayToken: z.string().trim().default(""),
  pingIntervalMs: z.number().int().min(5_000).max(120_000).default(15_000),
  pongTimeoutMs: z.number().int().min(2_000).max(60_000).default(8_000),
}).passthrough().prefault({});

const uiConfigSchema = z.object({
  enabled: z.boolean().default(true),
}).passthrough().prefault({});

const activityConfigSchema = z.object({
  enabled: z.boolean().default(true),
  maxCalls: z.number().int().min(50).max(10_000).default(500),
}).passthrough().prefault({});

const loggingConfigSchema = z.object({
  level: z.enum(["silent", "error", "warn", "info", "debug"]).default("info"),
  format: z.enum(["json", "pretty"]).default("json"),
  requests: z.boolean().default(true),
  assets: z.boolean().default(false),
  toolCalls: z.boolean().default(true),
  shellCommands: z.boolean().default(false),
}).passthrough().prefault({});

const oauthConfigSchema = z.object({
  accessTokenTtlSeconds: z.number().int().positive().default(60 * 60),
  refreshTokenTtlSeconds: z.number().int().positive().default(30 * 24 * 60 * 60),
  refreshTokenGraceSeconds: z.number().int().min(0).max(600).default(300),
  scopes: z.array(z.string().trim().min(1)).min(1).default(["devspace"]),
  allowedResourceUrls: z.array(z.string().trim().url().refine((value) => {
    const url = URL.parse(value);
    return url !== null && (url.protocol === "https:"
      || (url.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname)));
  }, "Resource URLs must use HTTPS, or HTTP on localhost, 127.0.0.1, or [::1]"))
    .default([]),
  allowedRedirectHosts: z.array(z.string().trim().min(1)).min(1).default([
    "gemini.google.com",
    "oauth-redirect.googleusercontent.com",
    "oauth-redirect-sandbox.googleusercontent.com",
    "oauth-redirect-test.googleusercontent.com",
    "chatgpt.com",
    "localhost",
    "127.0.0.1",
  ]),
}).passthrough().prefault({});

/**
 * `.passthrough()` allows existing `~/.devspace/config.jsonc` files written by
 * older Synrex/DevSpace versions (`node`, `cluster`, `workspaces`, `tools`, etc.)
 * to load without breaking.
 */
export const devspaceConfigSchema = z.object({
  $schema: z.string().url().default(DEVSPACE_CONFIG_SCHEMA_URL),
  configVersion: z.literal(DEVSPACE_CONFIG_VERSION).default(DEVSPACE_CONFIG_VERSION),
  server: serverConfigSchema,
  storage: storageConfigSchema,
  agy: agyConfigSchema,
  skills: skillsConfigSchema,
  codeMode: codeModeConfigSchema,
  security: securityConfigSchema,
  diagnostics: diagnosticsConfigSchema,
  mcpHub: mcpHubConfigSchema,
  browser: browserConfigSchema,
  cfTunnel: cfTunnelConfigSchema,
  ui: uiConfigSchema,
  activity: activityConfigSchema,
  logging: loggingConfigSchema,
  oauth: oauthConfigSchema,
}).passthrough();

export type DevspaceConfig = z.output<typeof devspaceConfigSchema>;
export type DevspaceConfigInput = z.input<typeof devspaceConfigSchema>;

export function defaultDevspaceConfig(): DevspaceConfig {
  return devspaceConfigSchema.parse({ configVersion: DEVSPACE_CONFIG_VERSION });
}
