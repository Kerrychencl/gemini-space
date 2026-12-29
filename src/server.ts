import { createHmac, randomUUID } from "node:crypto";
import { realpath } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { mcpAuthRouter, getOAuthProtectedResourceMetadataUrl } from "@modelcontextprotocol/sdk/server/auth/router.js";
import { requireBearerAuth } from "@modelcontextprotocol/sdk/server/auth/middleware/bearerAuth.js";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { hostHeaderValidation, localhostHostValidation } from "@modelcontextprotocol/sdk/server/middleware/hostHeaderValidation.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { resourceUrlFromServerUrl } from "@modelcontextprotocol/sdk/shared/auth-utils.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import express, { type NextFunction, type Request, type Response } from "express";
import { ActivityStore } from "./activity-store.js";
import { createActivityWebRouter, type ActivityWebRouter, WORKSPACE_WEB_PATH } from "./activity-web.js";
import { AgyBridge, buildServerInstructions, type BridgeToolCallResult } from "./agy-bridge.js";
import { CfTunnelClient } from "./cf-tunnel.js";
import { ChoiceStore } from "./choice-store.js";
import { CodeModeManager, codeModeToolDefinitions } from "./code-mode.js";
import { loadConfig, type ServerConfig } from "./config.js";
import { openDatabase } from "./db/client.js";
import { HitlGate } from "./hitl-gate.js";
import { logEvent, requestIp, requestPath } from "./logger.js";
import { McpHubManager } from "./mcp-hub.js";
import { SingleUserOAuthProvider } from "./oauth-provider.js";
import { PreviewMediaStore } from "./preview-media-store.js";
import { ProjectMemoryStore } from "./project-memory.js";
import { redactSecrets, registerRuntimeSecret } from "./security.js";
import { shutdownHttpServer } from "./server-shutdown.js";
import { SkillRegistry } from "./skills.js";
import { CheckpointStore } from "./checkpoint-store.js";
import { SnapshotStore } from "./snapshot-store.js";
import { DEVSPACE_VERSION } from "./version.js";

export interface RunningServer {
  app: express.Express;
  config: ServerConfig;
  bridge: AgyBridge;
  onListening?: (actualPort: number) => void;
  close(): Promise<void>;
}

export interface CreateServerOptions {
  bridge?: AgyBridge;
}

export async function createServer(
  config: ServerConfig = loadConfig(),
  options: CreateServerOptions = {},
): Promise<RunningServer> {
  registerRuntimeSecret(config.oauth.ownerToken);
  registerRuntimeSecret(config.agy.multimodal?.visionApi.apiKey);
  registerRuntimeSecret(config.cfTunnel?.relayToken);
  const app = express();
  if (config.logging.trustProxy !== false) {
    app.set("trust proxy", config.logging.trustProxy);
  }

  app.use((req, res, next) => {
    const startedAt = performance.now();
    res.on("finish", () => {
      const path = requestPath(req);
      if (!config.logging.requests) return;
      logEvent(config.logging, "info", "http_request", {
        method: req.method,
        path,
        status: res.statusCode,
        durationMs: Math.round(performance.now() - startedAt),
        ip: requestIp(req, config.logging.trustProxy) ?? null,
        host: req.header("host") ?? null,
        userAgent: req.header("user-agent") ?? null,
      });
    });
    next();
  });

  app.use(express.json({ limit: "16mb" }));

  const allowedHosts = config.allowedHosts.includes("*")
    ? undefined
    : Array.from(new Set([config.host, ...config.allowedHosts]));
  if (allowedHosts) {
    app.use(hostHeaderValidation(allowedHosts));
  } else if (["127.0.0.1", "localhost", "::1"].includes(config.host)) {
    app.use(localhostHostValidation());
  }

  const mcpUrl = new URL("/mcp", config.publicBaseUrl);
  const resourceServerUrl = resourceUrlFromServerUrl(mcpUrl);

  interface ActiveMcpConnection {
    familyId?: string;
    mcpServer: Server;
    transport: StreamableHTTPServerTransport;
    res: Response;
  }
  const activeMcpConnections = new Set<ActiveMcpConnection>();
  const closeActiveMcpConnections = (familyId?: string) => {
    for (const conn of [...activeMcpConnections]) {
      if (familyId && conn.familyId !== familyId) continue;
      activeMcpConnections.delete(conn);
      void conn.transport.close().catch(() => {});
      void conn.mcpServer.close().catch(() => {});
      if (!conn.res.writableEnded && !conn.res.destroyed) {
        conn.res.destroy();
      }
    }
  };
  const notifyToolListChanged = () => {
    for (const conn of [...activeMcpConnections]) {
      void conn.mcpServer.sendToolListChanged().catch(() => {});
    }
  };

  let activityStore: ActivityStore | undefined;
  const sharedDb = openDatabase(config.stateDir);

  const oauthProvider = new SingleUserOAuthProvider(config.oauth, mcpUrl, sharedDb, {
    onFamilyRevoked: (familyId) => {
      closeActiveMcpConnections(familyId);
      logEvent(config.logging, "warn", "oauth_family_revoked", { familyId });
      try {
        activityStore?.recordCall({
          mcpSessionId: "oauth-security",
          tool: "oauth_family_revoked",
          args: { familyId },
          outputText: `OAuth refresh token replay detected; revoked token family ${familyId} and closed active MCP connections.`,
          durationMs: 0,
          isError: true,
        });
      } catch {
        // Audit journaling must never fail revocation handling.
      }
    },
    onRevokeAll: (revokedCount) => {
      closeActiveMcpConnections();
      logEvent(config.logging, "warn", "oauth_revoke_all", { revokedCount });
      try {
        activityStore?.recordCall({
          mcpSessionId: "web-control-plane",
          tool: "oauth_revoke_all",
          args: { revokedCount },
          outputText: `Revoked all ${revokedCount} OAuth tokens and closed active MCP connections.`,
          durationMs: 0,
          isError: false,
        });
      } catch {
        // Audit journaling must never fail revocation handling.
      }
    },
  });

  const bearerAuth = requireBearerAuth({
    verifier: oauthProvider,
    requiredScopes: [config.oauth.scopes[0] ?? "devspace"],
    resourceMetadataUrl: getOAuthProtectedResourceMetadataUrl(resourceServerUrl),
  });

  const ownsBridge = !options.bridge;
  const hitlGate = config.security?.hitl
    ? new HitlGate(config.stateDir, config.security.hitl, { workspace: config.agy.workspace })
    : undefined;
  const snapshotStore = new SnapshotStore(sharedDb);
  const checkpointStore = new CheckpointStore(sharedDb, snapshotStore);
  const choiceStore = new ChoiceStore();
  const projectMemory = new ProjectMemoryStore(config.stateDir);
  const previewMediaStore = new PreviewMediaStore({
    signingSecret: createHmac("sha256", config.oauth.ownerToken)
      .update("devspace-preview-media-v1")
      .digest("hex"),
    ttlSeconds: Math.max(300, config.agy.multimodal?.previewTtlSeconds ?? 1_800),
  });
  const bridge = options.bridge ?? new AgyBridge(config.agy, config.logging, {
    security: config.security,
    diagnostics: config.diagnostics,
    workspaces: config.workspaces,
    hitl: hitlGate,
    snapshotStore,
    checkpointStore,
    choiceStore,
    projectMemory,
    previewMediaStore,
    publicBaseUrl: config.publicBaseUrl,
    browser: config.browser,
    selfServerPort: config.listenPort,
  });
  if (ownsBridge) {
    try {
      await bridge.start();
    } catch (err) {
      hitlGate?.close();
      oauthProvider.close();
      sharedDb.close();
      throw err;
    }
  }

  const mcpHub = new McpHubManager(config.mcpHub, {
    isWritesPaused: () => bridge.isWritesPaused(),
    getSecurityProfile: () => bridge.getSecurityProfile(),
    pathGuardPolicy: bridge.getPathGuardPolicy(),
    workspace: config.agy.workspace,
  });

  const codeMode = config.codeMode.enabled
    ? new CodeModeManager(bridge, config.agy.holdMs, {
      allowFetch: config.codeMode.allowFetch,
      memoryLimitMb: config.codeMode.memoryLimitMb,
      timeoutMs: config.codeMode.timeoutMs,
      mcpHub,
    })
    : undefined;

  activityStore = config.activity.enabled || config.ui.enabled
    ? new ActivityStore(sharedDb, config.activity.maxCalls)
    : undefined;

  const skillRegistry = new SkillRegistry(config.skills);
  const buildDynamicInstructions = () =>
    buildServerInstructions(config.agy.holdMs, {
      skillsSection: skillRegistry.getInstructionsSection(),
      codeModeEnabled: Boolean(codeMode),
      browserEnabled: bridge.isToolExposed("preview_web"),
    });
  const cachedCodeModeTools = codeMode
    ? codeModeToolDefinitions(config.agy.holdMs, { allowFetch: config.codeMode.allowFetch })
    : [];

  app.use(
    mcpAuthRouter({
      provider: oauthProvider,
      issuerUrl: new URL(config.publicBaseUrl),
      baseUrl: new URL(config.publicBaseUrl),
      resourceServerUrl,
      scopesSupported: config.oauth.scopes,
      resourceName: "DevSpace",
    }),
  );

  const cfTunnel = config.cfTunnel?.enabled && config.cfTunnel.relayBaseUrl && config.cfTunnel.relayToken
    ? new CfTunnelClient({
      enabled: true,
      relayBaseUrl: config.cfTunnel.relayBaseUrl,
      relayToken: config.cfTunnel.relayToken,
      localBaseUrl: `http://127.0.0.1:${config.listenPort}`,
      pingIntervalMs: config.cfTunnel.pingIntervalMs,
      pongTimeoutMs: config.cfTunnel.pongTimeoutMs,
    })
    : undefined;

  let webRouter: ActivityWebRouter | undefined;
  if (config.ui.enabled && activityStore) {
    webRouter = createActivityWebRouter({
      ownerToken: config.oauth.ownerToken,
      activity: activityStore,
      sqlite: sharedDb.sqlite,
      extraAllowedHosts: config.cfTunnel?.enabled && config.cfTunnel.relayBaseUrl
        ? [config.cfTunnel.relayBaseUrl]
        : undefined,
      hitl: hitlGate,
      snapshotStore,
      checkpointStore,
      planStore: bridge.getPlanStore(),
      choiceStore: bridge.getChoiceStore(),
      previewMediaStore: bridge.getPreviewMediaStore() ?? previewMediaStore,
      workspace: config.agy.workspace,
      getWorkspaceState: () => bridge.getWorkspaceState(),
      setWorkspaceLock: (ws, locked) => bridge.setActiveWorkspaceLock(ws, locked),
      getCfTunnelStatus: () => cfTunnel?.getStatus() ?? {
        enabled: false,
        connected: false,
        relayBaseUrl: config.cfTunnel?.relayBaseUrl ?? "",
        reconnects: 0,
        requestsProxied: 0,
      },
      pathGuardPolicy: bridge.getWebPathGuardPolicy(),
      withPathWriteLock: (p, fn) => bridge.withPathWriteLock(p, fn),
      listRunningTasks: () => bridge.listRunningTasks(),
      killRunningTask: (sid, tid) => bridge.killRunningTask(sid, tid),
      holdMs: config.agy.holdMs,
      publicBaseUrl: config.publicBaseUrl,
      activeMcpSessions: () => bridge.activeSessionCount(),
      createPairingCode: (ttlSec) => oauthProvider.createPairingCode(ttlSec),
      isWritesPaused: () => bridge.isWritesPaused(),
      setWritesPaused: (paused) => bridge.setWritesPaused(paused),
      getSecurityProfile: () => bridge.getSecurityProfile(),
      setSecurityProfile: (profile) => {
        bridge.setSecurityProfile(profile);
        notifyToolListChanged();
      },
      revokeAllSessions: () => oauthProvider.revokeAllSessions(),
      getMcpHubStatus: () => mcpHub.getStatusSnapshot(),
      toggleMcpHubServer: async (id, enabled) => {
        const ok = await mcpHub.setServerEnabled(id, enabled);
        if (ok) notifyToolListChanged();
        return ok;
      },
      getToolPolicies: () => bridge.getToolPolicies(),
      setToolPolicy: (tool, policy) => {
        bridge.setToolPolicy(tool, policy);
        notifyToolListChanged();
      },
      listKnownTools: () => bridge.listConfiguredToolNames(),
    });
    app.use(WORKSPACE_WEB_PATH, webRouter);
  }

  app.get("/favicon.ico", (_req, res) => {
    res.status(204).end();
  });

  app.get("/healthz", (_req, res) => {
    res.json({
      ok: true,
      name: "devspace-agy-bridge",
      version: DEVSPACE_VERSION,
      activeSessions: bridge.activeSessionCount(),
      skillsCount: skillRegistry.getSkills().length,
      codeMode: Boolean(codeMode),
      webUi: config.ui.enabled,
      writesPaused: bridge.isWritesPaused(),
      securityProfile: bridge.getSecurityProfile(),
      workspaceState: bridge.getWorkspaceState(),
      mcpHub: mcpHub.getHealthSnapshot(),
      cfTunnel: cfTunnel?.getStatus() ?? {
        enabled: false,
        connected: false,
        relayBaseUrl: config.cfTunnel?.relayBaseUrl ?? "",
        reconnects: 0,
        requestsProxied: 0,
      },
    });
  });

  app.all("/mcp", async (req, res) => {
    try {
      await new Promise<void>((resolveAuth, rejectAuth) => {
        const finished = () => resolveAuth();
        res.once("finish", finished);
        bearerAuth(req, res, (err?: unknown) => {
          res.off("finish", finished);
          if (err) rejectAuth(err);
          else resolveAuth();
        });
      });
      if (res.headersSent) return;

      if (!req.auth?.resource || !oauthProvider.isResourceAllowed(req.auth.resource)) {
        sendJsonRpcError(res, 401, -32001, "Unauthorized");
        return;
      }

      if (req.method === "GET") {
        sendJsonRpcError(res, 405, -32000, "Method not allowed.");
        return;
      }

      const incomingSessionId = req.header("mcp-session-id")?.trim() || undefined;

      if (req.method === "DELETE") {
        bridge.dropMcpSession(incomingSessionId);
        res.status(200).end();
        return;
      }

      if (req.method !== "POST") {
        sendJsonRpcError(res, 405, -32000, "Method not allowed.");
        return;
      }

      const isInit = isInitializePayload(req.body);
      const transport = new StreamableHTTPServerTransport({
        sessionIdGenerator: isInit && !incomingSessionId ? () => randomUUID() : undefined,
      });

      const mcpServer = new Server(
        { name: "devspace", version: DEVSPACE_VERSION },
        {
          capabilities: { tools: {} },
          instructions: buildDynamicInstructions(),
        },
      );

      mcpServer.setRequestHandler(ListToolsRequestSchema, async () => {
        const agyTools = await bridge.listTools();
        const hubTools = mcpHub.isEnabled() ? await mcpHub.listExposedTools() : [];
        return { tools: [...agyTools, ...cachedCodeModeTools, ...hubTools] };
      });

      mcpServer.setRequestHandler(CallToolRequestSchema, async (callReq) => {
        const { name, arguments: rawToolArgs } = callReq.params;
        const toolArgs = rawToolArgs as Record<string, unknown> | undefined;
        const t0 = Date.now();
        let result: BridgeToolCallResult;
        try {
          if (codeMode?.isCodeModeTool(name)) {
            result = await codeMode.callTool(incomingSessionId, name, toolArgs);
          } else if (mcpHub.isHubTool(name)) {
            result = await mcpHub.callTool(name, toolArgs);
          } else {
            result = await bridge.callTool(incomingSessionId, name, toolArgs);
          }
        } catch (error) {
          result = {
            content: [
              {
                type: "text" as const,
                text: redactSecrets(error instanceof Error ? error.message : String(error), "output"),
              },
            ],
            isError: true,
          };
        }

        if (config.activity.enabled && activityStore) {
          try {
            const outputText = result.content
              .map((c) => (c.type === "text" ? c.text : `[${c.type}]`))
              .join("\n");
            activityStore.recordCall({
              mcpSessionId: incomingSessionId,
              tool: name,
              args: toolArgs,
              outputText,
              durationMs: Date.now() - t0,
              isError: Boolean(result.isError),
            });
          } catch {
            // Activity journaling must never fail a primary tool call.
          }
        }

        return result;
      });

      const authFamilyId =
        typeof req.auth?.extra?.familyId === "string" ? req.auth.extra.familyId : undefined;
      const activeConn: ActiveMcpConnection = {
        familyId: authFamilyId,
        mcpServer,
        transport,
        res,
      };
      activeMcpConnections.add(activeConn);

      res.on("close", () => {
        activeMcpConnections.delete(activeConn);
        void transport.close();
        void mcpServer.close();
      });

      await mcpServer.connect(transport);
      await transport.handleRequest(req, res, req.body);
    } catch (error) {
      logEvent(config.logging, "error", "mcp_request_error", {
        error: error instanceof Error ? error.message : String(error),
      });
      if (!res.headersSent) {
        sendJsonRpcError(res, 500, -32603, "Internal server error");
      } else if (!res.writableEnded && !res.destroyed) {
        res.destroy();
      }
    }
  });

  app.use((error: unknown, req: Request, res: Response, next: NextFunction) => {
    if (requestPath(req) !== "/mcp") return next(error);
    const status = (error as { status?: number })?.status === 413 ? 413 : 400;
    if (!res.headersSent) {
      sendJsonRpcError(res, status, -32700, "Invalid MCP request");
    } else {
      res.destroy();
    }
  });

  let closePromise: Promise<void> | undefined;
  return {
    app,
    config,
    bridge,
    ...(cfTunnel
      ? {
        onListening: (actualPort: number) => {
          cfTunnel.setLocalBaseUrl(`http://127.0.0.1:${actualPort}`);
          cfTunnel.start();
        },
      }
      : {}),
    close: () => {
      closePromise ??= (async () => {
        webRouter?.close();
        await cfTunnel?.stop();
        await codeMode?.close();
        await mcpHub.closeAll();
        if (ownsBridge) {
          await bridge.close();
        }
        checkpointStore.close();
        snapshotStore.close();
        activityStore?.close();
        hitlGate?.close();
        skillRegistry.close();
        oauthProvider.close();
        sharedDb.close();
      })();
      return closePromise;
    },
  };
}

function isInitializePayload(body: unknown): boolean {
  if (Array.isArray(body)) {
    return body.some((item) => isInitializeMessage(item));
  }
  return isInitializeMessage(body);
}

function isInitializeMessage(msg: unknown): boolean {
  return Boolean(
    msg
      && typeof msg === "object"
      && (msg as { method?: unknown }).method === "initialize",
  );
}

function sendJsonRpcError(res: Response, status: number, code: number, message: string): void {
  res.status(status).json({
    jsonrpc: "2.0",
    error: { code, message },
    id: null,
  });
}

async function isMainModule(): Promise<boolean> {
  if (!process.argv[1]) return false;
  const modulePath = await realpath(fileURLToPath(import.meta.url));
  const entrypointPath = await realpath(process.argv[1]);
  return modulePath === entrypointPath;
}

if (await isMainModule()) {
  const { app, config, bridge, onListening, close } = await createServer();
  const httpServer = app.listen(config.listenPort, config.host, () => {
    const addr = httpServer.address();
    const actualPort = typeof addr === "object" && addr ? addr.port : config.listenPort;
    bridge.setServerPort(actualPort);
    onListening?.(actualPort);
    console.log(`devspace agy-bridge listening on http://${config.host}:${actualPort}/mcp`);
    console.log(`public base url: ${config.publicBaseUrl}`);
    if (config.ui.enabled) {
      console.log(`activity web ui: ${config.publicBaseUrl}${WORKSPACE_WEB_PATH}/`);
    }
    console.log(`agy binary: ${config.agy.bin}`);
    console.log(`agy workspace: ${config.agy.workspace}`);
    console.log(`code mode: ${config.codeMode.enabled ? "enabled" : "disabled"}`);
    console.log(`exposed agy tools: ${config.agy.exposedTools.join(", ")}`);
  });

  let shuttingDown = false;
  const handleShutdown = () => {
    if (shuttingDown) return;
    shuttingDown = true;
    void shutdownHttpServer(httpServer, close)
      .then(() => process.exit(0))
      .catch((error) => {
        console.error("devspace shutdown failed", error);
        process.exit(1);
      });
  };
  process.once("SIGINT", handleShutdown);
  process.once("SIGTERM", handleShutdown);
}
