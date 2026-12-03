import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { AgyBridge, buildServerInstructions, type BridgeToolCallResult } from "./agy-bridge.js";
import { CodeModeManager, codeModeToolDefinitions } from "./code-mode.js";
import type { ServerConfig } from "./config.js";
import { redactSecrets } from "./security.js";
import { discoverLocalSkills, formatSkillsForInstructions } from "./skills.js";
import { DEVSPACE_VERSION } from "./version.js";

/**
 * Tool annotations let a local MCP client decide whether a call needs interactive
 * confirmation. Safe read/search/poll tools are marked readOnlyHint:true, while
 * file mutations, diagnostics, shell commands, and execute remain write/destructive.
 */
const TOOL_ANNOTATIONS: Record<string, Record<string, boolean>> = {
  read_file: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
  write_file: { readOnlyHint: false, destructiveHint: true, openWorldHint: false },
  edit_file: { readOnlyHint: false, destructiveHint: true, openWorldHint: false },
  multi_edit: { readOnlyHint: false, destructiveHint: true, openWorldHint: false },
  explore_workspace: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
  run_diagnostics: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
  run_command: { readOnlyHint: false, destructiveHint: true, openWorldHint: true },
  manage_task: { readOnlyHint: false, destructiveHint: true, openWorldHint: false },
  batch_search: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
  apply_edits: { readOnlyHint: false, destructiveHint: true, openWorldHint: true },
  read_slices: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
  quick_outline: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
  run_checks: { readOnlyHint: false, destructiveHint: true, openWorldHint: true },
  execute: { readOnlyHint: false, destructiveHint: true, openWorldHint: true },
  poll_execution: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
  cancel_execution: { readOnlyHint: false, destructiveHint: true, openWorldHint: false },
};

interface AnnotatedTool {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
  annotations?: Record<string, boolean>;
}

function withAnnotations(tool: AnnotatedTool): AnnotatedTool {
  const annotations = TOOL_ANNOTATIONS[tool.name];
  return annotations ? { ...tool, annotations } : tool;
}

export interface StdioServerOptions {
  config: ServerConfig;
  bridge: AgyBridge;
  codeMode?: CodeModeManager;
  /**
   * Stable pseudo-session id. stdio is one client per process, so every call
   * shares a single session entry in the bridge.
   */
  sessionId?: string;
}

/**
 * Builds the same MCP `Server` that `createServer()` mounts on `/mcp`, but with
 * no HTTP layer and no OAuth: a local stdio client spawns this process and owns it.
 */
export function createStdioMcpServer(options: StdioServerOptions): Server {
  const { config, bridge, codeMode, sessionId = "stdio" } = options;

  const discoveredSkills = discoverLocalSkills(config.skills);
  const instructions = buildServerInstructions(config.agy.holdMs, {
    skillsSection: formatSkillsForInstructions(discoveredSkills),
    codeModeEnabled: Boolean(codeMode),
  });

  const server = new Server(
    { name: "gemini-space", version: DEVSPACE_VERSION },
    { capabilities: { tools: {} }, instructions },
  );

  server.setRequestHandler(ListToolsRequestSchema, async () => {
    const agyTools = await bridge.listTools();
    const extraTools = codeMode
      ? codeModeToolDefinitions(config.agy.holdMs, { allowFetch: config.codeMode.allowFetch })
      : [];
    return { tools: [...agyTools, ...extraTools].map(withAnnotations) };
  });

  server.setRequestHandler(CallToolRequestSchema, async (callReq) => {
    const { name, arguments: rawToolArgs } = callReq.params;
    const toolArgs = rawToolArgs as Record<string, unknown> | undefined;
    let result: BridgeToolCallResult;

    try {
      if (codeMode?.isCodeModeTool(name)) {
        result = await codeMode.callTool(sessionId, name, toolArgs);
      } else {
        result = await bridge.callTool(sessionId, name, toolArgs);
      }
    } catch (error) {
      result = {
        content: [
          {
            type: "text" as const,
            text: redactSecrets(error instanceof Error ? error.message : String(error)),
          },
        ],
        isError: true,
      };
    }

    return result;
  });

  return server;
}
