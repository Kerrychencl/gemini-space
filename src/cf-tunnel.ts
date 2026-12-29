import { redactSecrets } from "./security.js";

const DEFAULT_PING_INTERVAL_MS = 15_000;
const DEFAULT_PONG_TIMEOUT_MS = 8_000;
const DEFAULT_MAX_CHUNK_BYTES = 256 * 1024;
const INITIAL_BACKOFF_MS = 1_000;
const MAX_BACKOFF_MS = 15_000;
const RELAY_TOKEN_PLACEHOLDER = `${"["}REDACTED:RELAY_TOKEN]`;

const HOP_BY_HOP_HEADERS = new Set([
  "host",
  "connection",
  "content-length",
  "transfer-encoding",
  "keep-alive",
]);

export interface CfTunnelConfig {
  enabled: boolean;
  relayBaseUrl: string;
  relayToken: string;
  localBaseUrl: string;
  pingIntervalMs?: number;
  pongTimeoutMs?: number;
  maxChunkBytes?: number;
}

export interface CfTunnelStatus {
  enabled: boolean;
  connected: boolean;
  relayBaseUrl: string;
  connectedSince?: string;
  reconnects: number;
  requestsProxied: number;
  lastError?: string;
}

export interface TunnelWebSocketLike {
  readonly readyState: number;
  send(data: string): void;
  close(code?: number, reason?: string): void;
  addEventListener(type: "open", listener: () => void): void;
  addEventListener(type: "message", listener: (event: { data: unknown }) => void): void;
  addEventListener(type: "close", listener: (event: { code?: number; reason?: string }) => void): void;
  addEventListener(type: "error", listener: (event: unknown) => void): void;
}

export type TunnelWebSocketFactory = (
  url: string,
  headers: Record<string, string>,
) => TunnelWebSocketLike;

export interface CfTunnelClientOptions {
  webSocketFactory?: TunnelWebSocketFactory;
  fetchImpl?: typeof fetch;
}

interface InboundReqMessage {
  type: "req";
  id: string;
  method?: string;
  path?: string;
  headers?: Record<string, string> | Array<[string, string]>;
  bodyBase64?: string;
}

interface InboundAbortMessage {
  type: "abort";
  id: string;
}

type NodeWebSocketCtor = new (
  url: string,
  options?: { headers?: Record<string, string> } | string[],
) => TunnelWebSocketLike;

function defaultWebSocketFactory(url: string, headers: Record<string, string>): TunnelWebSocketLike {
  const WsCtor = globalThis.WebSocket as unknown as NodeWebSocketCtor;
  return new WsCtor(url, { headers });
}

function buildTunnelWsUrl(relayBaseUrl: string): string {
  const trimmed = relayBaseUrl.trim().replace(/\/+$/, "");
  if (trimmed.startsWith("https://")) {
    return `wss://${trimmed.slice("https://".length)}/__tunnel`;
  }
  if (trimmed.startsWith("http://")) {
    return `ws://${trimmed.slice("http://".length)}/__tunnel`;
  }
  if (trimmed.startsWith("wss://") || trimmed.startsWith("ws://")) {
    return `${trimmed}/__tunnel`;
  }
  return `wss://${trimmed}/__tunnel`;
}

export class CfTunnelClient {
  private readonly config: CfTunnelConfig;
  private readonly webSocketFactory: TunnelWebSocketFactory;
  private readonly fetchImpl: typeof fetch;
  private readonly pingIntervalMs: number;
  private readonly pongTimeoutMs: number;
  private readonly maxChunkBytes: number;
  private readonly inFlight = new Map<string, AbortController>();

  private ws: TunnelWebSocketLike | null = null;
  private pingTimer: ReturnType<typeof setInterval> | null = null;
  private pongTimer: ReturnType<typeof setTimeout> | null = null;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;

  private stopped = true;
  private connected = false;
  private connectedSince?: string;
  private reconnects = 0;
  private requestsProxied = 0;
  private lastError?: string;
  private backoffMs = INITIAL_BACKOFF_MS;

  constructor(config: CfTunnelConfig, options: CfTunnelClientOptions = {}) {
    this.config = { ...config };
    this.webSocketFactory = options.webSocketFactory ?? defaultWebSocketFactory;
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch;
    this.pingIntervalMs =
      config.pingIntervalMs !== undefined && Number.isFinite(config.pingIntervalMs) && config.pingIntervalMs > 0
        ? Math.floor(config.pingIntervalMs)
        : DEFAULT_PING_INTERVAL_MS;
    this.pongTimeoutMs =
      config.pongTimeoutMs !== undefined && Number.isFinite(config.pongTimeoutMs) && config.pongTimeoutMs > 0
        ? Math.floor(config.pongTimeoutMs)
        : DEFAULT_PONG_TIMEOUT_MS;
    this.maxChunkBytes =
      config.maxChunkBytes !== undefined && Number.isFinite(config.maxChunkBytes) && config.maxChunkBytes > 0
        ? Math.floor(config.maxChunkBytes)
        : DEFAULT_MAX_CHUNK_BYTES;
  }

  private maskError(raw: unknown): string {
    const text = raw instanceof Error ? raw.message : String(raw ?? "Unknown error");
    const withoutToken = this.config.relayToken
      ? text.split(this.config.relayToken).join(RELAY_TOKEN_PLACEHOLDER)
      : text;
    return redactSecrets(withoutToken, "output");
  }

  private clearHeartbeatTimers(): void {
    if (this.pingTimer !== null) {
      clearInterval(this.pingTimer);
      this.pingTimer = null;
    }
    if (this.pongTimer !== null) {
      clearTimeout(this.pongTimer);
      this.pongTimer = null;
    }
  }

  private clearReconnectTimer(): void {
    if (this.reconnectTimer !== null) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
  }

  private abortAllInFlight(): void {
    for (const controller of this.inFlight.values()) {
      try {
        controller.abort();
      } catch {
        // Ignore abort errors.
      }
    }
    this.inFlight.clear();
  }

  private safeSend(socket: TunnelWebSocketLike, payload: string): boolean {
    if (this.ws !== socket || socket.readyState !== 1) return false;
    try {
      socket.send(payload);
      return true;
    } catch (err) {
      this.lastError = this.maskError(err);
      return false;
    }
  }

  private startHeartbeat(socket: TunnelWebSocketLike): void {
    this.clearHeartbeatTimers();
    this.pingTimer = setInterval(() => {
      if (this.stopped || this.ws !== socket || socket.readyState !== 1) return;
      this.safeSend(socket, "ping");
      if (this.pongTimer === null) {
        this.pongTimer = setTimeout(() => {
          this.pongTimer = null;
          if (this.stopped || this.ws !== socket) return;
          this.lastError = "Tunnel heartbeat pong timeout";
          try {
            socket.close(4000, "pong timeout");
          } catch {
            // Ignore close errors.
          }
          this.handleDisconnect(socket);
        }, this.pongTimeoutMs);
      }
    }, this.pingIntervalMs);
  }

  private scheduleReconnect(): void {
    if (this.stopped || !this.config.enabled || this.reconnectTimer !== null) return;
    const delay = this.backoffMs;
    this.backoffMs = Math.min(MAX_BACKOFF_MS, this.backoffMs * 2);
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      if (this.stopped || !this.config.enabled) return;
      this.reconnects++;
      this.connect();
    }, delay);
  }

  private handleDisconnect(socket: TunnelWebSocketLike): void {
    if (this.ws !== socket) return;
    this.ws = null;
    this.connected = false;
    this.connectedSince = undefined;
    this.clearHeartbeatTimers();
    this.abortAllInFlight();
    if (!this.stopped && this.config.enabled) {
      this.scheduleReconnect();
    }
  }

  private connect(): void {
    if (this.stopped || !this.config.enabled) return;
    this.clearReconnectTimer();

    const wsUrl = buildTunnelWsUrl(this.config.relayBaseUrl);
    const headers: Record<string, string> = {};
    if (this.config.relayToken) {
      headers.Authorization = `Bearer ${this.config.relayToken}`;
    }

    let socket: TunnelWebSocketLike;
    try {
      socket = this.webSocketFactory(wsUrl, headers);
    } catch (err) {
      this.lastError = this.maskError(err);
      this.scheduleReconnect();
      return;
    }

    this.ws = socket;

    socket.addEventListener("open", () => {
      if (this.stopped || this.ws !== socket) {
        try {
          socket.close(1000, "stopped");
        } catch {
          // Ignore close errors.
        }
        return;
      }
      this.connected = true;
      this.connectedSince = new Date().toISOString();
      this.backoffMs = INITIAL_BACKOFF_MS;
      this.lastError = undefined;
      this.startHeartbeat(socket);
    });

    socket.addEventListener("message", (event) => {
      if (this.stopped || this.ws !== socket) return;
      this.handleMessage(socket, event.data);
    });

    socket.addEventListener("error", (event) => {
      if (this.ws !== socket) return;
      const errObj =
        event && typeof event === "object" && "error" in event
          ? (event as { error?: unknown }).error
          : event && typeof event === "object" && "message" in event
            ? (event as { message?: unknown }).message
            : "WebSocket error";
      this.lastError = this.maskError(errObj);
    });

    socket.addEventListener("close", () => {
      this.handleDisconnect(socket);
    });
  }

  private handleMessage(socket: TunnelWebSocketLike, rawData: unknown): void {
    const text =
      typeof rawData === "string"
        ? rawData
        : Buffer.isBuffer(rawData)
          ? rawData.toString("utf8")
          : rawData instanceof ArrayBuffer
            ? Buffer.from(rawData).toString("utf8")
            : ArrayBuffer.isView(rawData)
              ? Buffer.from(rawData.buffer, rawData.byteOffset, rawData.byteLength).toString("utf8")
              : "";

    if (!text) return;

    if (text === "pong") {
      if (this.pongTimer !== null) {
        clearTimeout(this.pongTimer);
        this.pongTimer = null;
      }
      return;
    }

    if (text === "ping") {
      this.safeSend(socket, "pong");
      return;
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch {
      return;
    }

    if (!parsed || typeof parsed !== "object" || !("type" in parsed)) return;
    const msg = parsed as InboundReqMessage | InboundAbortMessage;

    if (msg.type === "abort" && typeof msg.id === "string") {
      const controller = this.inFlight.get(msg.id);
      if (controller) {
        this.inFlight.delete(msg.id);
        controller.abort();
      }
      return;
    }

    if (msg.type === "req" && typeof msg.id === "string") {
      void this.handleProxyRequest(socket, msg);
    }
  }

  private async handleProxyRequest(socket: TunnelWebSocketLike, req: InboundReqMessage): Promise<void> {
    const controller = new AbortController();
    this.inFlight.set(req.id, controller);
    this.requestsProxied++;

    try {
      const base = this.config.localBaseUrl.replace(/\/+$/, "");
      const reqPath = typeof req.path === "string" && req.path.length > 0
        ? (req.path.startsWith("/") ? req.path : `/${req.path}`)
        : "/";
      const targetUrl = `${base}${reqPath}`;
      const method = (req.method ?? "GET").toUpperCase();

      const forwardHeaders = new Headers();
      if (Array.isArray(req.headers)) {
        for (const entry of req.headers) {
          if (!Array.isArray(entry) || entry.length < 2) continue;
          const [name, value] = entry;
          if (HOP_BY_HOP_HEADERS.has(name.toLowerCase())) continue;
          forwardHeaders.append(name, value);
        }
      } else if (req.headers && typeof req.headers === "object") {
        for (const [name, value] of Object.entries(req.headers)) {
          if (HOP_BY_HOP_HEADERS.has(name.toLowerCase())) continue;
          if (typeof value === "string") {
            forwardHeaders.set(name, value);
          }
        }
      }

      const init: RequestInit = {
        method,
        headers: forwardHeaders,
        signal: controller.signal,
        redirect: "manual",
      };

      if (req.bodyBase64 && method !== "GET" && method !== "HEAD") {
        init.body = Buffer.from(req.bodyBase64, "base64");
      }

      const res = await this.fetchImpl(targetUrl, init);
      if (controller.signal.aborted || this.stopped || this.ws !== socket) {
        try {
          await res.body?.cancel();
        } catch {
          // Ignore cancel errors.
        }
        return;
      }

      const resHeaders: Array<[string, string]> = [];
      res.headers.forEach((value, key) => {
        const lower = key.toLowerCase();
        if (HOP_BY_HOP_HEADERS.has(lower) || lower === "content-encoding") return;
        resHeaders.push([key, value]);
      });

      const sentHead = this.safeSend(
        socket,
        JSON.stringify({
          type: "res_head",
          id: req.id,
          status: res.status,
          headers: resHeaders,
        }),
      );
      if (!sentHead) {
        await res.body?.cancel().catch(() => undefined);
        return;
      }

      if (res.body) {
        const reader = res.body.getReader();
        try {
          while (true) {
            if (controller.signal.aborted || this.stopped || this.ws !== socket) {
              await reader.cancel().catch(() => undefined);
              return;
            }
            const { done, value } = await reader.read();
            if (done) break;
            if (!value || value.byteLength === 0) continue;

            for (let offset = 0; offset < value.byteLength; offset += this.maxChunkBytes) {
              const slice = value.subarray(offset, Math.min(offset + this.maxChunkBytes, value.byteLength));
              const sentChunk = this.safeSend(
                socket,
                JSON.stringify({
                  type: "res_chunk",
                  id: req.id,
                  dataBase64: Buffer.from(slice.buffer, slice.byteOffset, slice.byteLength).toString("base64"),
                }),
              );
              if (!sentChunk) {
                await reader.cancel().catch(() => undefined);
                return;
              }
            }
          }
        } finally {
          reader.releaseLock();
        }
      }

      this.safeSend(socket, JSON.stringify({ type: "res_end", id: req.id }));
    } catch (err) {
      if (controller.signal.aborted || this.stopped || this.ws !== socket) {
        return;
      }
      const safeError = this.maskError(err);
      this.lastError = safeError;
      this.safeSend(
        socket,
        JSON.stringify({
          type: "res_err",
          id: req.id,
          error: safeError,
        }),
      );
    } finally {
      this.inFlight.delete(req.id);
    }
  }

  setLocalBaseUrl(url: string): void {
    this.config.localBaseUrl = url;
  }

  start(): void {
    if (!this.config.enabled) return;
    if (!this.stopped) return;
    this.stopped = false;
    this.backoffMs = INITIAL_BACKOFF_MS;
    this.connect();
  }

  async stop(): Promise<void> {
    this.stopped = true;
    this.clearReconnectTimer();
    this.clearHeartbeatTimers();
    this.abortAllInFlight();
    const prev = this.ws;
    this.ws = null;
    this.connected = false;
    this.connectedSince = undefined;
    if (prev) {
      try {
        prev.close(1000, "shutdown");
      } catch {
        // Ignore close errors.
      }
    }
  }

  getStatus(): CfTunnelStatus {
    const status: CfTunnelStatus = {
      enabled: this.config.enabled,
      connected: this.connected,
      relayBaseUrl: this.config.relayBaseUrl,
      reconnects: this.reconnects,
      requestsProxied: this.requestsProxied,
    };
    if (this.connectedSince !== undefined) {
      status.connectedSince = this.connectedSince;
    }
    if (this.lastError !== undefined) {
      status.lastError = this.lastError;
    }
    return status;
  }
}
