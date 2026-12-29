import assert from "node:assert/strict";
import { timingSafeEqual as nodeTimingSafeEqual } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

interface MockWorkerSocket {
  sent: string[];
  closed: boolean;
  closeCode?: number;
  closeReason?: string;
  send(data: string): void;
  close(code?: number, reason?: string): void;
}

interface TunnelHubInstance {
  fetch(request: Request): Promise<Response>;
  webSocketMessage(ws: MockWorkerSocket, message: string): Promise<void>;
  webSocketClose(ws: MockWorkerSocket): Promise<void>;
  webSocketError(ws: MockWorkerSocket): Promise<void>;
}

interface TunnelHubCtor {
  new (ctx: MockDurableObjectCtx, env: { RELAY_ADMIN_TOKEN?: string }): TunnelHubInstance;
}

function createMockSocket(): MockWorkerSocket {
  return {
    sent: [],
    closed: false,
    send(data: string) {
      this.sent.push(data);
    },
    close(code?: number, reason?: string) {
      this.closed = true;
      this.closeCode = code;
      this.closeReason = reason;
    },
  };
}

class MockDurableObjectCtx {
  readonly socketsByTag = new Map<string, MockWorkerSocket[]>();
  autoResponsePair: unknown = null;

  setWebSocketAutoResponse(pair: unknown): void {
    this.autoResponsePair = pair;
  }

  acceptWebSocket(ws: MockWorkerSocket, tags: string[] = []): void {
    for (const tag of tags) {
      const list = this.socketsByTag.get(tag) ?? [];
      list.push(ws);
      this.socketsByTag.set(tag, list);
    }
  }

  removeWebSocket(ws: MockWorkerSocket, tag = "tunnel"): void {
    const list = this.socketsByTag.get(tag);
    if (!list) return;
    const idx = list.indexOf(ws);
    if (idx >= 0) list.splice(idx, 1);
  }

  getWebSockets(tag?: string): MockWorkerSocket[] {
    if (!tag) {
      const all: MockWorkerSocket[] = [];
      for (const list of this.socketsByTag.values()) all.push(...list);
      return all;
    }
    return [...(this.socketsByTag.get(tag) ?? [])];
  }
}

let cachedTunnelHub: TunnelHubCtor | null = null;

async function loadTunnelHub(): Promise<TunnelHubCtor> {
  if (cachedTunnelHub) return cachedTunnelHub;
  const workerPath = resolve(dirname(fileURLToPath(import.meta.url)), "../cf-worker/worker.js");
  const raw = readFileSync(workerPath, "utf8");
  const patched = raw.replace(
    'import { DurableObject } from "cloudflare:workers";',
    "class DurableObject { constructor(ctx, env) { this.ctx = ctx; this.env = env; } }",
  );
  assert.notEqual(patched, raw, "worker.js must import DurableObject from cloudflare:workers");
  const mod = (await import(
    `data:text/javascript;base64,${Buffer.from(patched, "utf8").toString("base64")}`
  )) as { TunnelHub: TunnelHubCtor };
  cachedTunnelHub = mod.TunnelHub;
  return cachedTunnelHub;
}

function installWorkerGlobals(t: test.TestContext): void {
  const g = globalThis as Record<string, unknown>;
  const origWsPair = g.WebSocketPair;
  const origAutoResp = g.WebSocketRequestResponsePair;
  const origResponse = globalThis.Response;
  const subtle = crypto.subtle as SubtleCrypto & {
    timingSafeEqual?: (a: ArrayBuffer | ArrayBufferView, b: ArrayBuffer | ArrayBufferView) => boolean;
  };
  const origTimingSafeEqual = subtle.timingSafeEqual;

  if (typeof subtle.timingSafeEqual !== "function") {
    subtle.timingSafeEqual = (a: ArrayBuffer | ArrayBufferView, b: ArrayBuffer | ArrayBufferView): boolean => {
      const left = ArrayBuffer.isView(a)
        ? Buffer.from(a.buffer, a.byteOffset, a.byteLength)
        : Buffer.from(a);
      const right = ArrayBuffer.isView(b)
        ? Buffer.from(b.buffer, b.byteOffset, b.byteLength)
        : Buffer.from(b);
      if (left.byteLength !== right.byteLength) return false;
      return nodeTimingSafeEqual(left, right);
    };
  }

  g.WebSocketPair = class MockWebSocketPair {
    0: MockWorkerSocket;
    1: MockWorkerSocket;
    constructor() {
      this[0] = createMockSocket();
      this[1] = createMockSocket();
    }
  };

  g.WebSocketRequestResponsePair = class MockWebSocketRequestResponsePair {
    request: string;
    response: string;
    constructor(request: string, response: string) {
      this.request = request;
      this.response = response;
    }
  };

  // Node's WHATWG Response rejects status 101; shim only status 101 for CF Worker upgrade tests.
  const ShimmedResponse = function (
    this: unknown,
    body?: BodyInit | null,
    init?: ResponseInit & { webSocket?: unknown },
  ) {
    if (init && init.status === 101) {
      return {
        status: 101,
        ok: false,
        headers: new Headers(init.headers),
        webSocket: init.webSocket,
      } as unknown as Response;
    }
    return new origResponse(body, init);
  } as unknown as typeof Response;
  Object.setPrototypeOf(ShimmedResponse, origResponse);
  ShimmedResponse.prototype = origResponse.prototype;
  globalThis.Response = ShimmedResponse;

  t.after(() => {
    if (origWsPair === undefined) delete g.WebSocketPair;
    else g.WebSocketPair = origWsPair;

    if (origAutoResp === undefined) delete g.WebSocketRequestResponsePair;
    else g.WebSocketRequestResponsePair = origAutoResp;

    globalThis.Response = origResponse;

    if (origTimingSafeEqual === undefined) delete subtle.timingSafeEqual;
    else subtle.timingSafeEqual = origTimingSafeEqual;
  });
}

test("cf-worker TunnelHub: auth on /__tunnel and /__relay/status", async (t) => {
  installWorkerGlobals(t);
  const TunnelHub = await loadTunnelHub();
  const ctx = new MockDurableObjectCtx();
  const hub = new TunnelHub(ctx, { RELAY_ADMIN_TOKEN: "worker-admin-pass-123" });

  // Missing bearer -> 401
  const noAuthStatus = await hub.fetch(new Request("https://relay.example.workers.dev/__relay/status"));
  assert.equal(noAuthStatus.status, 401);

  const noAuthTunnel = await hub.fetch(
    new Request("https://relay.example.workers.dev/__tunnel", {
      headers: { Upgrade: "websocket" },
    }),
  );
  assert.equal(noAuthTunnel.status, 401);

  // Wrong bearer -> 401
  const badAuthStatus = await hub.fetch(
    new Request("https://relay.example.workers.dev/__relay/status", {
      headers: { Authorization: "Bearer wrong-pass" },
    }),
  );
  assert.equal(badAuthStatus.status, 401);

  const badAuthTunnel = await hub.fetch(
    new Request("https://relay.example.workers.dev/__tunnel", {
      headers: { Authorization: "Bearer wrong-pass", Upgrade: "websocket" },
    }),
  );
  assert.equal(badAuthTunnel.status, 401);

  // Valid bearer on /__relay/status -> 200 (not connected yet)
  const okStatusBefore = await hub.fetch(
    new Request("https://relay.example.workers.dev/__relay/status", {
      headers: { Authorization: "Bearer worker-admin-pass-123" },
    }),
  );
  assert.equal(okStatusBefore.status, 200);
  const statusJsonBefore = (await okStatusBefore.json()) as { ok: boolean; connected: boolean; tunnels: number };
  assert.deepEqual(statusJsonBefore, { ok: true, connected: false, tunnels: 0 });

  // Valid bearer on /__tunnel with Upgrade: websocket -> 101 and accepted
  const okTunnel = await hub.fetch(
    new Request("https://relay.example.workers.dev/__tunnel", {
      headers: { Authorization: "Bearer worker-admin-pass-123", Upgrade: "websocket" },
    }),
  );
  assert.equal(okTunnel.status, 101);

  const okStatusAfter = await hub.fetch(
    new Request("https://relay.example.workers.dev/__relay/status", {
      headers: { Authorization: "Bearer worker-admin-pass-123" },
    }),
  );
  assert.equal(okStatusAfter.status, 200);
  const statusJsonAfter = (await okStatusAfter.json()) as { ok: boolean; connected: boolean; tunnels: number };
  assert.deepEqual(statusJsonAfter, { ok: true, connected: true, tunnels: 1 });
});

test("cf-worker TunnelHub: rejects bodies over 10 MiB with 413 (Content-Length and streaming)", async (t) => {
  installWorkerGlobals(t);
  const TunnelHub = await loadTunnelHub();
  const ctx = new MockDurableObjectCtx();
  const hub = new TunnelHub(ctx, { RELAY_ADMIN_TOKEN: "worker-admin-pass-123" });

  const sock = createMockSocket();
  ctx.acceptWebSocket(sock, ["tunnel"]);

  // 1. Declared Content-Length > 10 MiB
  const overHeaderReq = new Request("https://relay.example.workers.dev/upload", {
    method: "POST",
    headers: { "content-length": String(10 * 1024 * 1024 + 1) },
    body: "tiny",
  });
  const resHeader = await hub.fetch(overHeaderReq);
  assert.equal(resHeader.status, 413);
  assert.equal(sock.sent.length, 0);

  // 2. Streaming body without Content-Length exceeding 10 MiB
  const chunkSize = 1024 * 1024; // 1 MiB
  let emitted = 0;
  const stream = new ReadableStream<Uint8Array>({
    pull(controller) {
      if (emitted < 11) {
        emitted++;
        controller.enqueue(new Uint8Array(chunkSize));
      } else {
        controller.close();
      }
    },
  });
  const streamReq = new Request("https://relay.example.workers.dev/upload-stream", {
    method: "POST",
    body: stream,
    // @ts-expect-error Node fetch requires duplex: "half" for ReadableStream request bodies.
    duplex: "half",
  });
  const resStream = await hub.fetch(streamReq);
  assert.equal(resStream.status, 413);
  assert.equal(sock.sent.length, 0);
});

test("cf-worker TunnelHub: reassembles res_head + multi res_chunk + res_end into full Response", async (t) => {
  installWorkerGlobals(t);
  const TunnelHub = await loadTunnelHub();
  const ctx = new MockDurableObjectCtx();
  const hub = new TunnelHub(ctx, { RELAY_ADMIN_TOKEN: "worker-admin-pass-123" });

  const sock = createMockSocket();
  ctx.acceptWebSocket(sock, ["tunnel"]);

  const proxyPromise = hub.fetch(
    new Request("https://relay.example.workers.dev/api/data?q=1", {
      method: "POST",
      headers: { "content-type": "text/plain", "x-client": "unit-test" },
      body: "req-body",
    }),
  );

  await new Promise((r) => setTimeout(r, 10));
  assert.equal(sock.sent.length, 1);
  const reqFrame = JSON.parse(sock.sent[0]!) as {
    type: string;
    id: string;
    method: string;
    path: string;
    bodyBase64?: string;
  };
  assert.equal(reqFrame.type, "req");
  assert.equal(reqFrame.method, "POST");
  assert.equal(reqFrame.path, "/api/data?q=1");
  assert.equal(Buffer.from(reqFrame.bodyBase64 ?? "", "base64").toString("utf8"), "req-body");

  await hub.webSocketMessage(
    sock,
    JSON.stringify({
      type: "res_head",
      id: reqFrame.id,
      status: 201,
      headers: [
        ["content-type", "text/plain; charset=utf-8"],
        ["x-upstream", "local-server"],
      ],
    }),
  );
  await hub.webSocketMessage(
    sock,
    JSON.stringify({
      type: "res_chunk",
      id: reqFrame.id,
      dataBase64: Buffer.from("Hello, ").toString("base64"),
    }),
  );
  await hub.webSocketMessage(
    sock,
    JSON.stringify({
      type: "res_chunk",
      id: reqFrame.id,
      dataBase64: Buffer.from("Cloudflare Tunnel!").toString("base64"),
    }),
  );
  await hub.webSocketMessage(
    sock,
    JSON.stringify({
      type: "res_end",
      id: reqFrame.id,
    }),
  );

  const response = await proxyPromise;
  assert.equal(response.status, 201);
  assert.equal(response.headers.get("content-type"), "text/plain; charset=utf-8");
  assert.equal(response.headers.get("x-upstream"), "local-server");
  assert.equal(await response.text(), "Hello, Cloudflare Tunnel!");
});

test("cf-worker TunnelHub: closing old socket keeps new socket requests alive; closing last active socket fails with 502", async (t) => {
  installWorkerGlobals(t);
  const TunnelHub = await loadTunnelHub();
  const ctx = new MockDurableObjectCtx();
  const hub = new TunnelHub(ctx, { RELAY_ADMIN_TOKEN: "worker-admin-pass-123" });

  const oldSocket = createMockSocket();
  const newSocket = createMockSocket();
  ctx.acceptWebSocket(oldSocket, ["tunnel"]);
  ctx.acceptWebSocket(newSocket, ["tunnel"]);

  // Active tunnel socket is the newest one (newSocket)
  const req1Promise = hub.fetch(new Request("https://relay.example.workers.dev/first"));
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(newSocket.sent.length, 1);
  const req1Frame = JSON.parse(newSocket.sent[0]!) as { id: string };

  // Closing oldSocket while newSocket is still active must NOT fail req1
  ctx.removeWebSocket(oldSocket, "tunnel");
  await hub.webSocketClose(oldSocket);

  // Complete req1 on newSocket -> succeeds with 200
  await hub.webSocketMessage(
    newSocket,
    JSON.stringify({
      type: "res_head",
      id: req1Frame.id,
      status: 200,
      headers: [["content-type", "text/plain"]],
    }),
  );
  await hub.webSocketMessage(
    newSocket,
    JSON.stringify({
      type: "res_chunk",
      id: req1Frame.id,
      dataBase64: Buffer.from("still-alive").toString("base64"),
    }),
  );
  await hub.webSocketMessage(newSocket, JSON.stringify({ type: "res_end", id: req1Frame.id }));

  const res1 = await req1Promise;
  assert.equal(res1.status, 200);
  assert.equal(await res1.text(), "still-alive");

  // Now start req2 on newSocket, then close the last active socket -> fails with 502
  const req2Promise = hub.fetch(new Request("https://relay.example.workers.dev/second"));
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(newSocket.sent.length, 2);

  await hub.webSocketClose(newSocket);
  const res2 = await req2Promise;
  assert.equal(res2.status, 502);
  const errBody = (await res2.json()) as { ok: boolean; error: string };
  assert.equal(errBody.ok, false);
  assert.match(errBody.error, /closed/i);
});
