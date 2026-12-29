import { DurableObject } from "cloudflare:workers";

const MAX_BODY_BYTES = 10 * 1024 * 1024;
const HEAD_TIMEOUT_MS = 180_000;

const STRIPPED_HEADERS = new Set([
  "host",
  "connection",
  "content-length",
  "transfer-encoding",
  "keep-alive",
  "upgrade",
]);

function bytesToBase64(bytes) {
  if (!bytes || bytes.byteLength === 0) return "";
  const chunkSize = 0x8000;
  let binary = "";
  for (let i = 0; i < bytes.byteLength; i += chunkSize) {
    const slice = bytes.subarray(i, Math.min(i + chunkSize, bytes.byteLength));
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary);
}

function base64ToBytes(b64) {
  if (!b64) return new Uint8Array(0);
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

async function isAuthorizedBearer(authHeader, expectedToken) {
  if (typeof expectedToken !== "string" || expectedToken.length === 0) return false;
  if (typeof authHeader !== "string" || !authHeader.startsWith("Bearer ")) return false;
  const provided = authHeader.slice("Bearer ".length).trim();
  if (!provided) return false;

  const encoder = new TextEncoder();
  const [aHash, bHash] = await Promise.all([
    crypto.subtle.digest("SHA-256", encoder.encode(provided)),
    crypto.subtle.digest("SHA-256", encoder.encode(expectedToken)),
  ]);
  return crypto.subtle.timingSafeEqual(aHash, bHash);
}

async function readBoundedBody(request) {
  if (request.method === "GET" || request.method === "HEAD" || !request.body) {
    return { ok: true, bytes: new Uint8Array(0) };
  }

  const contentLengthHeader = request.headers.get("content-length");
  if (contentLengthHeader) {
    const declared = Number(contentLengthHeader);
    if (Number.isFinite(declared) && declared > MAX_BODY_BYTES) {
      return { ok: false, status: 413 };
    }
  }

  const reader = request.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      total += value.byteLength;
      if (total > MAX_BODY_BYTES) {
        await reader.cancel();
        return { ok: false, status: 413 };
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { ok: true, bytes: merged };
}

export class TunnelHub extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.pending = new Map();
    this.ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
  }

  getActiveTunnelSocket() {
    const sockets = this.ctx.getWebSockets("tunnel");
    if (sockets.length === 0) return null;
    return sockets[sockets.length - 1];
  }

  failAllPending(reason) {
    for (const [id, entry] of [...this.pending.entries()]) {
      this.pending.delete(id);
      if (entry.headTimer !== null) {
        clearTimeout(entry.headTimer);
        entry.headTimer = null;
      }
      if (!entry.headResolved) {
        entry.headResolved = true;
        entry.resolveHead(
          new Response(JSON.stringify({ ok: false, error: reason }), {
            status: 502,
            headers: { "content-type": "application/json" },
          }),
        );
      } else if (entry.streamController) {
        try {
          entry.streamController.error(new Error(reason));
        } catch {
          // Stream may already be closed.
        }
      }
    }
  }

  async fetch(request) {
    const url = new URL(request.url);
    const adminToken = typeof this.env.RELAY_ADMIN_TOKEN === "string" ? this.env.RELAY_ADMIN_TOKEN : "";

    // 1. Local client tunnel WebSocket upgrade
    if (url.pathname === "/__tunnel") {
      const authed = await isAuthorizedBearer(request.headers.get("authorization"), adminToken);
      if (!authed) {
        return new Response(JSON.stringify({ ok: false, error: "Unauthorized" }), {
          status: 401,
          headers: { "content-type": "application/json" },
        });
      }

      if ((request.headers.get("upgrade") || "").toLowerCase() !== "websocket") {
        return new Response("Expected WebSocket upgrade", { status: 426 });
      }

      // Close older tunnel sockets cleanly
      for (const oldSocket of this.ctx.getWebSockets("tunnel")) {
        try {
          oldSocket.close(1000, "replaced by new tunnel");
        } catch {
          // Ignore close errors.
        }
      }
      this.failAllPending("Tunnel replaced by new connection");

      const pair = new WebSocketPair();
      const [client, server] = Object.values(pair);
      this.ctx.acceptWebSocket(server, ["tunnel"]);

      return new Response(null, { status: 101, webSocket: client });
    }

    // 2. Authenticated relay status endpoint
    if (url.pathname === "/__relay/status") {
      const authed = await isAuthorizedBearer(request.headers.get("authorization"), adminToken);
      if (!authed) {
        return new Response(JSON.stringify({ ok: false, error: "Unauthorized" }), {
          status: 401,
          headers: { "content-type": "application/json" },
        });
      }

      const tunnels = this.ctx.getWebSockets("tunnel");
      return new Response(
        JSON.stringify({
          ok: true,
          connected: tunnels.length > 0,
          tunnels: tunnels.length,
        }),
        {
          status: 200,
          headers: { "content-type": "application/json", "cache-control": "no-store" },
        },
      );
    }

    // 3. Proxy all other paths to the connected local tunnel client
    const tunnel = this.getActiveTunnelSocket();
    if (!tunnel) {
      return new Response(JSON.stringify({ ok: false, error: "Local tunnel client is not connected" }), {
        status: 502,
        headers: { "content-type": "application/json" },
      });
    }

    const bodyRead = await readBoundedBody(request);
    if (!bodyRead.ok) {
      return new Response("Payload Too Large", { status: 413 });
    }

    const forwardedHeaders = [];
    for (const [name, value] of request.headers.entries()) {
      const lower = name.toLowerCase();
      if (STRIPPED_HEADERS.has(lower) || lower.startsWith("cf-")) continue;
      forwardedHeaders.push([name, value]);
    }
    forwardedHeaders.push(["x-forwarded-host", url.host]);
    forwardedHeaders.push(["x-forwarded-proto", "https"]);

    const id = crypto.randomUUID();
    const bodyBase64 = bodyRead.bytes.byteLength > 0 ? bytesToBase64(bodyRead.bytes) : undefined;

    return await new Promise((resolveHead) => {
      const entry = {
        id,
        tunnel,
        headResolved: false,
        resolveHead,
        streamController: null,
        queuedChunks: [],
        endedBeforeStream: false,
        errorBeforeStream: null,
        headTimer: null,
      };

      entry.headTimer = setTimeout(() => {
        entry.headTimer = null;
        if (entry.headResolved) return;
        this.pending.delete(id);
        entry.headResolved = true;
        try {
          tunnel.send(JSON.stringify({ type: "abort", id }));
        } catch {
          // Ignore send errors.
        }
        resolveHead(
          new Response(JSON.stringify({ ok: false, error: "Upstream response head timeout" }), {
            status: 504,
            headers: { "content-type": "application/json" },
          }),
        );
      }, HEAD_TIMEOUT_MS);

      this.pending.set(id, entry);

      try {
        tunnel.send(
          JSON.stringify({
            type: "req",
            id,
            method: request.method,
            path: `${url.pathname}${url.search}`,
            headers: forwardedHeaders,
            ...(bodyBase64 ? { bodyBase64 } : {}),
          }),
        );
      } catch (err) {
        if (entry.headTimer !== null) {
          clearTimeout(entry.headTimer);
          entry.headTimer = null;
        }
        this.pending.delete(id);
        entry.headResolved = true;
        resolveHead(
          new Response(
            JSON.stringify({
              ok: false,
              error: err instanceof Error ? err.message : "Failed to send request to tunnel",
            }),
            { status: 502, headers: { "content-type": "application/json" } },
          ),
        );
      }
    });
  }

  async webSocketMessage(_ws, message) {
    if (typeof message !== "string") return;
    if (message === "ping" || message === "pong") return;

    let frame;
    try {
      frame = JSON.parse(message);
    } catch {
      return;
    }

    if (!frame || typeof frame !== "object" || typeof frame.id !== "string") return;
    const entry = this.pending.get(frame.id);
    if (!entry) return;

    if (frame.type === "res_head") {
      if (entry.headResolved) return;
      entry.headResolved = true;
      if (entry.headTimer !== null) {
        clearTimeout(entry.headTimer);
        entry.headTimer = null;
      }

      const status = typeof frame.status === "number" ? frame.status : 200;
      const resHeaders = new Headers();
      if (Array.isArray(frame.headers)) {
        for (const pair of frame.headers) {
          if (Array.isArray(pair) && pair.length >= 2) {
            resHeaders.append(String(pair[0]), String(pair[1]));
          }
        }
      }

      const stream = new ReadableStream({
        start: (controller) => {
          entry.streamController = controller;
          for (const chunk of entry.queuedChunks) {
            controller.enqueue(chunk);
          }
          entry.queuedChunks.length = 0;
          if (entry.errorBeforeStream) {
            controller.error(new Error(entry.errorBeforeStream));
            this.pending.delete(entry.id);
          } else if (entry.endedBeforeStream) {
            controller.close();
            this.pending.delete(entry.id);
          }
        },
        cancel: () => {
          this.pending.delete(entry.id);
          try {
            entry.tunnel.send(JSON.stringify({ type: "abort", id: entry.id }));
          } catch {
            // Ignore send errors on cancel.
          }
        },
      });

      const bodyless = status === 101 || status === 204 || status === 205 || status === 304;
      if (bodyless) {
        this.pending.delete(entry.id);
        entry.resolveHead(new Response(null, { status, headers: resHeaders }));
      } else {
        entry.resolveHead(new Response(stream, { status, headers: resHeaders }));
      }
      return;
    }

    if (frame.type === "res_chunk") {
      const bytes = base64ToBytes(typeof frame.dataBase64 === "string" ? frame.dataBase64 : "");
      if (bytes.byteLength === 0) return;
      if (entry.streamController) {
        try {
          entry.streamController.enqueue(bytes);
        } catch {
          // Stream may be cancelled.
        }
      } else {
        entry.queuedChunks.push(bytes);
      }
      return;
    }

    if (frame.type === "res_end") {
      if (entry.streamController) {
        try {
          entry.streamController.close();
        } catch {
          // Stream may already be closed.
        }
        this.pending.delete(entry.id);
      } else {
        entry.endedBeforeStream = true;
      }
      return;
    }

    if (frame.type === "res_err") {
      const errMsg = typeof frame.error === "string" ? frame.error : "Upstream tunnel error";
      if (entry.headTimer !== null) {
        clearTimeout(entry.headTimer);
        entry.headTimer = null;
      }
      if (!entry.headResolved) {
        entry.headResolved = true;
        this.pending.delete(entry.id);
        entry.resolveHead(
          new Response(JSON.stringify({ ok: false, error: errMsg }), {
            status: 502,
            headers: { "content-type": "application/json" },
          }),
        );
      } else if (entry.streamController) {
        try {
          entry.streamController.error(new Error(errMsg));
        } catch {
          // Ignore stream error.
        }
        this.pending.delete(entry.id);
      } else {
        entry.errorBeforeStream = errMsg;
      }
    }
  }

  async webSocketClose(ws) {
    const active = this.ctx.getWebSockets("tunnel");
    if (active.length === 0 || (active.length === 1 && active[0] === ws)) {
      this.failAllPending("Local tunnel WebSocket closed");
    }
  }

  async webSocketError(ws) {
    const active = this.ctx.getWebSockets("tunnel");
    if (active.length === 0 || (active.length === 1 && active[0] === ws)) {
      this.failAllPending("Local tunnel WebSocket error");
    }
  }
}

export default {
  async fetch(request, env) {
    const id = env.TUNNEL_HUB.idFromName("primary");
    const stub = env.TUNNEL_HUB.get(id);
    return await stub.fetch(request);
  },
};
