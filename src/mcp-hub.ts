import { resolve } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import type { BridgeToolCallResult, ExposedMcpTool, McpContentBlock } from "./agy-bridge.js";
import type { McpHubConfig, McpHubServerConfig, SecurityProfile } from "./config.js";
import { MCP_HUB_SERVER_ID_RE } from "./config-schema.js";
import { cleanGeminiToolSchema } from "./schema-clean.js";
import { redactSecrets, resolveSafePath, type PathGuardPolicy } from "./security.js";
import { DEVSPACE_VERSION } from "./version.js";

export const DEFAULT_HUB_MAX_BLOCK_BYTES = 49_152; // 48 KiB
export const DEFAULT_HUB_MAX_TOTAL_BYTES = 65_536; // 64 KiB
export const DEFAULT_HUB_TIMEOUT_MS = 30_000;

export const HUB_SEARCH_TOOL_NAME = "hub_search";
export const HUB_CALL_TOOL_NAME = "hub_call";

const DIRECT_TOOL_RE = /^hub_([a-z0-9_-]{1,32})__(.+)$/;

const SAFE_INHERITED_ENV_KEYS = new Set([
  "PATH",
  "Path",
  "HOME",
  "LANG",
  "LC_ALL",
  "LC_CTYPE",
  "NODE_ENV",
  "TERM",
  "TMPDIR",
  "TZ",
  // Windows essentials
  "USERPROFILE",
  "SYSTEMROOT",
  "SystemRoot",
  "COMSPEC",
  "ComSpec",
  "PATHEXT",
  "TEMP",
  "TMP",
  "WINDIR",
  "APPDATA",
  "LOCALAPPDATA",
  "HOMEDRIVE",
  "HOMEPATH",
]);

export interface McpHubGuardContext {
  isWritesPaused: () => boolean;
  getSecurityProfile: () => SecurityProfile;
  pathGuardPolicy?: PathGuardPolicy;
  workspace?: string;
}

export type HubServerConnectionStatus =
  | "disconnected"
  | "connecting"
  | "connected"
  | "error"
  | "disabled";

export interface HubServerStatusSnapshot {
  id: string;
  mode: "direct" | "catalog";
  readOnly: boolean;
  enabled: boolean;
  status: HubServerConnectionStatus;
  toolsCount: number;
  lastError?: string;
}

export interface McpHubHealthSnapshot {
  enabled: boolean;
  serversCount: number;
  connectedCount: number;
  directToolsCount: number;
  catalogToolsCount: number;
}

export interface McpHubStatusSnapshot extends McpHubHealthSnapshot {
  servers: HubServerStatusSnapshot[];
}

interface NormalizedHubServer {
  id: string;
  command: string;
  args: string[];
  cwd?: string;
  env: Record<string, string>;
  mode: "direct" | "catalog";
  readOnly: boolean;
  enabled: boolean;
  timeoutMs: number;
}

interface CachedHubTool {
  name: string;
  description?: string;
  inputSchema: Record<string, unknown>;
}

interface HubServerEntry {
  config: NormalizedHubServer;
  status: HubServerConnectionStatus;
  lastError?: string;
  client?: Client;
  transport?: StdioClientTransport;
  connectPromise?: Promise<void>;
  cooldownUntilMs?: number;
  tools: CachedHubTool[];
}

const DEFAULT_HUB_FAILURE_COOLDOWN_MS = 15_000;

export function buildSafeHubEnv(explicitEnv?: Record<string, string>): Record<string, string> {
  const safe: Record<string, string> = {};
  for (const key of SAFE_INHERITED_ENV_KEYS) {
    const val = process.env[key];
    if (typeof val === "string") {
      safe[key] = val;
    }
  }
  if (explicitEnv) {
    for (const [k, v] of Object.entries(explicitEnv)) {
      if (typeof v === "string") {
        safe[k] = v;
      }
    }
  }
  return safe;
}

function truncateUtf8ByBytes(text: string, maxBytes: number, notice: string): { text: string; truncated: boolean } {
  const buf = Buffer.from(text, "utf8");
  if (buf.byteLength <= maxBytes) {
    return { text, truncated: false };
  }
  const noticeBytes = Buffer.byteLength(notice, "utf8");
  if (maxBytes <= noticeBytes) {
    return { text: Buffer.from(notice, "utf8").subarray(0, maxBytes).toString("utf8"), truncated: true };
  }
  const budget = maxBytes - noticeBytes;
  let end = budget;
  // Walk back to avoid splitting a multi-byte UTF-8 character
  while (end > 0 && (buf[end]! & 0xc0) === 0x80) {
    end -= 1;
  }
  return {
    text: buf.subarray(0, end).toString("utf8") + notice,
    truncated: true,
  };
}

function summarizeRequiredFields(schema: Record<string, unknown>): string[] {
  const req = schema.required;
  if (!Array.isArray(req)) return [];
  return req.filter((v): v is string => typeof v === "string");
}

function normalizeServerConfig(raw: McpHubServerConfig): NormalizedHubServer {
  const id = raw.id.trim();
  if (!MCP_HUB_SERVER_ID_RE.test(id)) {
    throw new Error(`Invalid MCP Hub server id "${raw.id}"`);
  }
  const command = raw.command.trim();
  if (!command) {
    throw new Error(`MCP Hub server "${id}" requires a non-empty command`);
  }
  const enabled = raw.enabled !== false;
  return {
    id,
    command,
    args: Array.isArray(raw.args) ? raw.args.map(String) : [],
    cwd: raw.cwd?.trim() || undefined,
    env: raw.env ? { ...raw.env } : {},
    mode: raw.mode === "direct" ? "direct" : "catalog",
    readOnly: raw.readOnly === true,
    enabled,
    timeoutMs: Math.min(120_000, Math.max(1_000, Math.floor(raw.timeoutMs ?? DEFAULT_HUB_TIMEOUT_MS))),
  };
}

export class McpHubManager {
  private readonly enabled: boolean;
  private readonly maxBlockBytes: number;
  private readonly maxTotalBytes: number;
  private readonly servers = new Map<string, HubServerEntry>();
  private closing = false;

  constructor(
    config: McpHubConfig | undefined,
    private readonly guard: McpHubGuardContext,
  ) {
    this.enabled = Boolean(config?.enabled);
    this.maxBlockBytes = Math.max(1_024, Math.floor(config?.maxBlockBytes ?? DEFAULT_HUB_MAX_BLOCK_BYTES));
    this.maxTotalBytes = Math.max(2_048, Math.floor(config?.maxTotalBytes ?? DEFAULT_HUB_MAX_TOTAL_BYTES));

    for (const rawSrv of config?.servers ?? []) {
      const normalized = normalizeServerConfig(rawSrv);
      if (this.servers.has(normalized.id)) {
        throw new Error(`Duplicate MCP Hub server id "${normalized.id}"`);
      }
      this.servers.set(normalized.id, {
        config: normalized,
        status: normalized.enabled ? "disconnected" : "disabled",
        tools: [],
      });
    }
  }

  isEnabled(): boolean {
    return this.enabled;
  }

  isHubTool(name: string): boolean {
    if (!this.enabled) return false;
    return name === HUB_SEARCH_TOOL_NAME || name === HUB_CALL_TOOL_NAME || DIRECT_TOOL_RE.test(name);
  }

  getHealthSnapshot(): McpHubHealthSnapshot {
    let connectedCount = 0;
    let directToolsCount = 0;
    let catalogToolsCount = 0;
    for (const entry of this.servers.values()) {
      if (entry.status === "connected") connectedCount += 1;
      if (entry.config.enabled) {
        if (entry.config.mode === "direct") directToolsCount += entry.tools.length;
        else catalogToolsCount += entry.tools.length;
      }
    }
    return {
      enabled: this.enabled,
      serversCount: this.servers.size,
      connectedCount,
      directToolsCount,
      catalogToolsCount,
    };
  }

  getStatusSnapshot(): McpHubStatusSnapshot {
    const health = this.getHealthSnapshot();
    const servers: HubServerStatusSnapshot[] = [];
    for (const entry of this.servers.values()) {
      servers.push({
        id: entry.config.id,
        mode: entry.config.mode,
        readOnly: entry.config.readOnly,
        enabled: entry.config.enabled,
        status: entry.status,
        toolsCount: entry.tools.length,
        ...(entry.lastError ? { lastError: entry.lastError } : {}),
      });
    }
    return { ...health, servers };
  }

  async setServerEnabled(id: string, enabled: boolean): Promise<boolean> {
    const entry = this.servers.get(id);
    if (!entry) return false;
    entry.config.enabled = enabled;
    entry.cooldownUntilMs = undefined;
    if (!enabled) {
      await this.disconnectEntry(entry);
      entry.status = "disabled";
      entry.lastError = undefined;
    } else if (entry.status === "disabled") {
      entry.status = "disconnected";
      entry.lastError = undefined;
    }
    return true;
  }

  async listExposedTools(): Promise<ExposedMcpTool[]> {
    if (!this.enabled || this.closing) return [];

    const exposed: ExposedMcpTool[] = [];
    let hasEnabledCatalog = false;
    const directEntries: HubServerEntry[] = [];

    for (const entry of this.servers.values()) {
      if (!entry.config.enabled) continue;
      if (entry.config.mode === "catalog") {
        hasEnabledCatalog = true;
        continue;
      }
      directEntries.push(entry);
    }

    if (directEntries.length > 0) {
      // mode === "direct": connect enabled servers in parallel so dead servers do not stack timeouts
      await Promise.allSettled(directEntries.map((entry) => this.ensureConnected(entry)));
      for (const entry of directEntries) {
        if (entry.status !== "connected") continue;
        for (const tool of entry.tools) {
          exposed.push({
            name: `hub_${entry.config.id}__${tool.name}`,
            description: `[hub:${entry.config.id}] ${tool.description ?? tool.name}`,
            inputSchema: cleanGeminiToolSchema(tool.inputSchema),
          });
        }
      }
    }

    if (hasEnabledCatalog) {
      exposed.push(
        {
          name: HUB_SEARCH_TOOL_NAME,
          description:
            "Search available tools from enabled catalog-mode downstream MCP Hub servers. Returns server id, tool name, description, and required parameters.",
          inputSchema: cleanGeminiToolSchema({
            type: "object",
            properties: {
              query: {
                type: "string",
                description: "Optional case-insensitive keyword filter matching tool name, description, or server id.",
              },
              server: {
                type: "string",
                description: "Optional server id to restrict the search to a single downstream server.",
              },
              limit: {
                type: "integer",
                minimum: 1,
                maximum: 100,
                description: "Maximum number of tool summaries to return (default 20).",
              },
            },
          }),
        },
        {
          name: HUB_CALL_TOOL_NAME,
          description:
            "Invoke a tool exposed by an enabled downstream MCP Hub server discovered via hub_search.",
          inputSchema: cleanGeminiToolSchema({
            type: "object",
            properties: {
              server: {
                type: "string",
                minLength: 1,
                description: "Downstream MCP Hub server id.",
              },
              tool: {
                type: "string",
                minLength: 1,
                description: "Tool name on the downstream server.",
              },
              arguments: {
                type: "object",
                description: "Optional JSON object of arguments to pass to the downstream tool.",
              },
            },
            required: ["server", "tool"],
          }),
        },
      );
    }

    return exposed;
  }

  async callTool(name: string, rawArgs?: Record<string, unknown>): Promise<BridgeToolCallResult> {
    if (!this.enabled) {
      return {
        content: [{ type: "text", text: `MCP Hub is disabled (tool: ${name})` }],
        isError: true,
      };
    }
    if (this.closing) {
      return {
        content: [{ type: "text", text: "MCP Hub is shutting down" }],
        isError: true,
      };
    }

    const args = rawArgs ?? {};

    if (name === HUB_SEARCH_TOOL_NAME) {
      return this.handleHubSearch(args);
    }

    if (name === HUB_CALL_TOOL_NAME) {
      const serverId = typeof args.server === "string" ? args.server.trim() : "";
      const toolName = typeof args.tool === "string" ? args.tool.trim() : "";
      if (!serverId || !toolName) {
        return {
          content: [{ type: "text", text: 'hub_call requires non-empty "server" and "tool" strings.' }],
          isError: true,
        };
      }
      const toolArgs =
        args.arguments && typeof args.arguments === "object" && !Array.isArray(args.arguments)
          ? (args.arguments as Record<string, unknown>)
          : {};
      return this.invokeDownstream(serverId, toolName, toolArgs);
    }

    const directMatch = DIRECT_TOOL_RE.exec(name);
    if (directMatch) {
      const serverId = directMatch[1]!;
      const toolName = directMatch[2]!;
      const entry = this.servers.get(serverId);
      if (!entry || entry.config.mode !== "direct") {
        return {
          content: [{ type: "text", text: `Unknown direct MCP Hub tool: ${name}` }],
          isError: true,
        };
      }
      return this.invokeDownstream(serverId, toolName, args);
    }

    return {
      content: [{ type: "text", text: `Unknown MCP Hub tool: ${name}` }],
      isError: true,
    };
  }

  async closeAll(): Promise<void> {
    this.closing = true;
    await Promise.all([...this.servers.values()].map((entry) => this.disconnectEntry(entry)));
  }

  private checkGuard(entry: HubServerEntry): string | null {
    if (this.guard.isWritesPaused() && !entry.config.readOnly) {
      return `[WRITES_PAUSED] (423 Locked) MCP Hub server "${entry.config.id}" is blocked because remote writes are paused (server is not marked readOnly).`;
    }
    const profile = this.guard.getSecurityProfile();
    if (profile === "readonly" && !entry.config.readOnly) {
      return `[PROFILE_FORBIDDEN] (profile=readonly) MCP Hub server "${entry.config.id}" is not allowed in readonly security profile (server is not marked readOnly).`;
    }
    return null;
  }

  private async handleHubSearch(args: Record<string, unknown>): Promise<BridgeToolCallResult> {
    const query = typeof args.query === "string" ? args.query.trim().toLowerCase() : "";
    const serverFilter = typeof args.server === "string" ? args.server.trim() : "";
    const limitRaw = typeof args.limit === "number" ? args.limit : 20;
    const limit = Math.min(100, Math.max(1, Math.floor(limitRaw)));

    const matches: Array<{
      server: string;
      tool: string;
      description: string;
      required: string[];
      readOnly: boolean;
    }> = [];
    const errors: Array<{ server: string; error: string }> = [];

    for (const entry of this.servers.values()) {
      if (!entry.config.enabled || entry.config.mode !== "catalog") continue;
      if (serverFilter && entry.config.id !== serverFilter) continue;

      try {
        await this.ensureConnected(entry);
      } catch (err) {
        errors.push({
          server: entry.config.id,
          error: redactSecrets(err instanceof Error ? err.message : String(err)).slice(0, 200),
        });
        continue;
      }

      for (const tool of entry.tools) {
        const desc = tool.description ?? "";
        if (
          query
          && !tool.name.toLowerCase().includes(query)
          && !desc.toLowerCase().includes(query)
          && !entry.config.id.toLowerCase().includes(query)
        ) {
          continue;
        }
        matches.push({
          server: entry.config.id,
          tool: tool.name,
          description: redactSecrets(desc).slice(0, 240),
          required: summarizeRequiredFields(tool.inputSchema),
          readOnly: entry.config.readOnly,
        });
        if (matches.length >= limit) break;
      }
      if (matches.length >= limit) break;
    }

    const payload = {
      count: matches.length,
      tools: matches,
      ...(errors.length > 0 ? { errors } : {}),
    };
    return this.formatAndBudgetBlocks([{ type: "text", text: JSON.stringify(payload, null, 2) }], false);
  }

  private async invokeDownstream(
    serverId: string,
    toolName: string,
    toolArgs: Record<string, unknown>,
  ): Promise<BridgeToolCallResult> {
    const entry = this.servers.get(serverId);
    if (!entry) {
      return {
        content: [{ type: "text", text: `MCP Hub server "${serverId}" is not configured.` }],
        isError: true,
      };
    }
    if (!entry.config.enabled) {
      return {
        content: [{ type: "text", text: `MCP Hub server "${serverId}" is currently disabled.` }],
        isError: true,
      };
    }

    const guardError = this.checkGuard(entry);
    if (guardError) {
      return {
        content: [{ type: "text", text: guardError }],
        isError: true,
      };
    }

    try {
      await this.ensureConnected(entry);
    } catch (err) {
      const msg = redactSecrets(err instanceof Error ? err.message : String(err), "output");
      return {
        content: [{ type: "text", text: `Failed to connect to MCP Hub server "${serverId}": ${msg}` }],
        isError: true,
      };
    }

    const client = entry.client;
    if (!client) {
      return {
        content: [{ type: "text", text: `MCP Hub server "${serverId}" is not connected.` }],
        isError: true,
      };
    }

    try {
      const rawRes = await client.callTool(
        { name: toolName, arguments: toolArgs },
        undefined,
        { timeout: entry.config.timeoutMs },
      );

      const rawContent = Array.isArray(rawRes.content) ? rawRes.content : [];
      const blocks: McpContentBlock[] = [];
      for (const item of rawContent) {
        if (!item || typeof item !== "object") continue;
        const rec = item as { type?: unknown; text?: unknown; data?: unknown; mimeType?: unknown };
        if (rec.type === "text" && typeof rec.text === "string") {
          blocks.push({ type: "text", text: rec.text });
        } else if (rec.type === "image" && typeof rec.data === "string" && typeof rec.mimeType === "string") {
          blocks.push({ type: "image", data: rec.data, mimeType: rec.mimeType });
        } else if (rec.type === "audio" && typeof rec.data === "string" && typeof rec.mimeType === "string") {
          blocks.push({ type: "audio", data: rec.data, mimeType: rec.mimeType });
        } else {
          blocks.push({ type: "text", text: JSON.stringify(item) });
        }
      }
      if (blocks.length === 0) {
        blocks.push({ type: "text", text: "(empty response from downstream MCP tool)" });
      }
      return this.formatAndBudgetBlocks(blocks, Boolean(rawRes.isError));
    } catch (err) {
      const msg = redactSecrets(err instanceof Error ? err.message : String(err), "output");
      return {
        content: [{ type: "text", text: `MCP Hub tool "${serverId}/${toolName}" failed: ${msg}` }],
        isError: true,
      };
    }
  }

  private formatAndBudgetBlocks(blocks: McpContentBlock[], isError: boolean): BridgeToolCallResult {
    const out: McpContentBlock[] = [];
    let totalBytes = 0;

    for (const block of blocks) {
      const remaining = this.maxTotalBytes - totalBytes;
      if (remaining <= 0) {
        break;
      }

      if (block.type === "text") {
        const redacted = redactSecrets(block.text, "output");
        const blockNotice = `\n... [truncated: exceeded maxBlockBytes (${this.maxBlockBytes} B)]`;
        const perBlock = truncateUtf8ByBytes(redacted, this.maxBlockBytes, blockNotice);

        const totalNotice = `\n... [truncated: exceeded maxTotalBytes (${this.maxTotalBytes} B)]`;
        const bounded = truncateUtf8ByBytes(perBlock.text, remaining, totalNotice);

        out.push({ type: "text", text: bounded.text });
        totalBytes += Buffer.byteLength(bounded.text, "utf8");
        if (bounded.truncated) {
          break;
        }
      } else {
        const rawPayload = block.type === "resource" ? block.resource.blob : block.data;
        const dataBytes = Buffer.byteLength(rawPayload, "utf8");
        if (dataBytes <= remaining) {
          out.push(block);
          totalBytes += dataBytes;
        } else {
          const notice = `[omitted ${block.type} block: ${dataBytes} B exceeds remaining maxTotalBytes budget]`;
          const bounded = truncateUtf8ByBytes(notice, remaining, "");
          if (bounded.text.length > 0) {
            out.push({ type: "text", text: bounded.text });
            totalBytes += Buffer.byteLength(bounded.text, "utf8");
          }
          break;
        }
      }
    }

    return isError ? { content: out, isError: true } : { content: out };
  }

  private resolveServerCwd(entry: HubServerEntry): string | undefined {
    const rawCwd = entry.config.cwd;
    if (!rawCwd) return this.guard.workspace;
    if (this.guard.pathGuardPolicy) {
      return resolveSafePath(rawCwd, this.guard.pathGuardPolicy, {
        allowRelative: true,
        readOnly: entry.config.readOnly,
      });
    }
    return resolve(this.guard.workspace ?? process.cwd(), rawCwd);
  }

  private async ensureConnected(entry: HubServerEntry): Promise<void> {
    if (!entry.config.enabled) {
      throw new Error(`MCP Hub server "${entry.config.id}" is disabled`);
    }
    if (entry.status === "connected" && entry.client) {
      return;
    }
    if (entry.connectPromise) {
      return entry.connectPromise;
    }
    const nowMs = Date.now();
    if (entry.cooldownUntilMs !== undefined && nowMs < entry.cooldownUntilMs) {
      const remainingSec = Math.max(1, Math.ceil((entry.cooldownUntilMs - nowMs) / 1000));
      throw new Error(
        entry.lastError
          ? `${entry.lastError} (retry cooldown ${remainingSec}s)`
          : `MCP Hub server "${entry.config.id}" is in failure cooldown (${remainingSec}s remaining)`,
      );
    }

    entry.status = "connecting";
    entry.lastError = undefined;

    const connectTask = (async () => {
      const safeCwd = this.resolveServerCwd(entry);
      const transport = new StdioClientTransport({
        command: entry.config.command,
        args: entry.config.args,
        ...(safeCwd ? { cwd: safeCwd } : {}),
        env: buildSafeHubEnv(entry.config.env),
        stderr: "pipe",
      });

      let stderrTail = "";
      if (transport.stderr) {
        transport.stderr.on("data", (chunk: Buffer | string) => {
          const str = typeof chunk === "string" ? chunk : chunk.toString("utf8");
          stderrTail = (stderrTail + str).slice(-1024);
        });
      }

      const client = new Client(
        { name: "devspace-mcp-hub", version: DEVSPACE_VERSION },
        { capabilities: {} },
      );

      transport.onclose = () => {
        if (entry.transport === transport) {
          entry.client = undefined;
          entry.transport = undefined;
          entry.tools = [];
          if (entry.config.enabled && !this.closing && entry.status === "connected") {
            entry.status = "disconnected";
          }
        }
      };

      transport.onerror = (err) => {
        if (entry.transport === transport) {
          entry.lastError = redactSecrets(err.message).slice(0, 240);
        }
      };

      entry.transport = transport;
      entry.client = client;

      try {
        await client.connect(transport, { timeout: entry.config.timeoutMs });
        const listRes = await client.listTools(undefined, { timeout: entry.config.timeoutMs });
        entry.tools = (listRes.tools ?? []).map((t) => ({
          name: t.name,
          description: t.description,
          inputSchema: (t.inputSchema && typeof t.inputSchema === "object"
            ? (t.inputSchema as Record<string, unknown>)
            : { type: "object", properties: {} }),
        }));
        entry.status = "connected";
        entry.lastError = undefined;
        entry.cooldownUntilMs = undefined;
      } catch (err) {
        const rawErr = err instanceof Error ? err.message : String(err);
        const detail = stderrTail.trim() ? `${rawErr} (${stderrTail.trim().slice(0, 160)})` : rawErr;
        entry.lastError = redactSecrets(detail).slice(0, 240);
        entry.status = "error";
        entry.tools = [];
        entry.cooldownUntilMs = Date.now() + DEFAULT_HUB_FAILURE_COOLDOWN_MS;
        await this.disconnectEntry(entry);
        throw new Error(entry.lastError);
      }
    })();

    entry.connectPromise = connectTask;
    try {
      await connectTask;
    } finally {
      if (entry.connectPromise === connectTask) {
        entry.connectPromise = undefined;
      }
    }
  }

  private async disconnectEntry(entry: HubServerEntry): Promise<void> {
    const client = entry.client;
    const transport = entry.transport;
    entry.client = undefined;
    entry.transport = undefined;
    entry.tools = [];

    if (transport?.stderr) {
      transport.stderr.removeAllListeners();
      if ("destroy" in transport.stderr && typeof transport.stderr.destroy === "function") {
        transport.stderr.destroy();
      }
    }
    if (client) {
      await client.close().catch(() => {});
    }
    if (transport) {
      await transport.close().catch(() => {});
    }
  }
}
