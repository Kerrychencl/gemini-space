import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { deflateSync } from "node:zlib";

import { AgyToolExecutionError } from "./agy-tool-schemas.js";
import {
  ChoiceStore,
  formatChoicePromptText,
  MAX_CHOICE_PROMPTS,
} from "./choice-store.js";
import {
  CfTunnelClient,
  type TunnelWebSocketLike,
} from "./cf-tunnel.js";
import {
  analyzePngLuminance,
  auditPreviewVisual,
  PreviewMediaStore,
} from "./preview-media-store.js";
import {
  MAX_MEMORY_FILE_BYTES,
  MAX_MEMORY_READ_CHARS,
  MAX_MEMORY_TOPIC_LEN,
  ProjectMemoryStore,
  sanitizeMemoryTopic,
} from "./project-memory.js";

const REDACTED_PREFIX = `${"["}REDACTED:`;

// ---------------------------------------------------------------------------
// Minimal pure-Node PNG generator for visual audit tests
// ---------------------------------------------------------------------------
const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) !== 0 ? (0xedb88320 ^ (c >>> 1)) >>> 0 : (c >>> 1) >>> 0;
    }
    table[n] = c;
  }
  return table;
})();

function crc32(buf: Buffer): number {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = CRC_TABLE[(c ^ buf[i]!) & 0xff]! ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function makePngChunk(type: string, data: Buffer): Buffer {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const typeBuf = Buffer.from(type, "ascii");
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0);
  return Buffer.concat([len, typeBuf, data, crcBuf]);
}

function createSolidRgbPng(width: number, height: number, r: number, g: number, b: number): Buffer {
  const sig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 2; // RGB
  ihdr[10] = 0; // compression
  ihdr[11] = 0; // filter
  ihdr[12] = 0; // interlace

  const stride = width * 3;
  const raw = Buffer.alloc(height * (1 + stride));
  for (let y = 0; y < height; y++) {
    const rowStart = y * (1 + stride);
    raw[rowStart] = 0; // filter None
    for (let x = 0; x < width; x++) {
      const px = rowStart + 1 + x * 3;
      raw[px] = r;
      raw[px + 1] = g;
      raw[px + 2] = b;
    }
  }
  const compressed = deflateSync(raw);

  return Buffer.concat([
    sig,
    makePngChunk("IHDR", ihdr),
    makePngChunk("IDAT", compressed),
    makePngChunk("IEND", Buffer.alloc(0)),
  ]);
}

// ---------------------------------------------------------------------------
// In-memory Mock WebSocket for CfTunnelClient tests
// ---------------------------------------------------------------------------
class MockWebSocket implements TunnelWebSocketLike {
  readyState = 0; // CONNECTING
  readonly sent: string[] = [];
  closedWith?: { code?: number; reason?: string };

  private readonly openListeners = new Set<() => void>();
  private readonly messageListeners = new Set<(event: { data: unknown }) => void>();
  private readonly closeListeners = new Set<(event: { code?: number; reason?: string }) => void>();
  private readonly errorListeners = new Set<(event: unknown) => void>();
  private readonly sendHooks: Array<(data: string) => void> = [];

  send(data: string): void {
    this.sent.push(data);
    for (const hook of [...this.sendHooks]) {
      hook(data);
    }
  }

  onSend(hook: (data: string) => void): void {
    this.sendHooks.push(hook);
  }

  close(code?: number, reason?: string): void {
    if (this.readyState === 3) return;
    this.readyState = 3;
    this.closedWith = { code, reason };
    for (const listener of [...this.closeListeners]) {
      listener({ code, reason });
    }
  }

  addEventListener(type: "open", listener: () => void): void;
  addEventListener(type: "message", listener: (event: { data: unknown }) => void): void;
  addEventListener(type: "close", listener: (event: { code?: number; reason?: string }) => void): void;
  addEventListener(type: "error", listener: (event: unknown) => void): void;
  addEventListener(type: string, listener: (...args: any[]) => void): void {
    if (type === "open") this.openListeners.add(listener);
    else if (type === "message") this.messageListeners.add(listener);
    else if (type === "close") this.closeListeners.add(listener);
    else if (type === "error") this.errorListeners.add(listener);
  }

  emitOpen(): void {
    this.readyState = 1;
    for (const listener of [...this.openListeners]) {
      listener();
    }
  }

  emitMessage(data: unknown): void {
    for (const listener of [...this.messageListeners]) {
      listener({ data });
    }
  }

  emitError(err: unknown): void {
    for (const listener of [...this.errorListeners]) {
      listener(err);
    }
  }
}

// ===========================================================================
// 1. ChoiceStore tests
// ===========================================================================
test("ChoiceStore: create, redact secrets, concurrent wait + answer, cancel, timeout, pruning", async (t) => {
  const store = new ChoiceStore();
  t.after(() => store.close());

  const events: string[] = [];
  const unsub = store.subscribe((ev) => {
    events.push(`${ev.action}:${ev.prompt.id}`);
  });
  t.after(() => unsub());

  // Reject empty questions / empty options
  assert.throws(
    () => store.createPrompt({ sessionId: "s1", questions: [] }),
    AgyToolExecutionError,
  );
  assert.throws(
    () =>
      store.createPrompt({
        sessionId: "s1",
        questions: [{ question: "Pick one", options: ["   "] }],
      }),
    AgyToolExecutionError,
  );

  // Create prompt with embedded secret to verify redaction
  const fakeSecret = "ghp_1234567890abcdef1234567890abcdef1234";
  const created = store.createPrompt({
    sessionId: "sess-1",
    title: `Deploy with ${fakeSecret}`,
    questions: [
      {
        question: `Use token ${fakeSecret}?`,
        options: ["Yes", "No"],
        multiSelect: false,
      },
    ],
  });

  assert.match(created.id, /^ask_[0-9a-f]{8}$/);
  assert.equal(created.status, "pending");
  assert.equal(created.title.includes(fakeSecret), false);
  assert.equal(created.title.includes(REDACTED_PREFIX), true);
  assert.equal(created.questions[0]!.question.includes(fakeSecret), false);

  // Concurrent waitForPrompt + answerPrompt
  const waiter1 = store.waitForPrompt(created.id, 5_000);
  const waiter2 = store.waitForPrompt(created.id, 5_000);

  const ansResult = store.answerPrompt(created.id, {
    answers: [
      {
        question: created.questions[0]!.question,
        selected: ["Yes"],
        customText: `API_KEY=super_secret_token_999999`,
      },
    ],
    note: `Approved with ${fakeSecret}`,
  });

  assert.equal(ansResult.ok, true);
  assert.equal(ansResult.status, "answered");

  const [resolved1, resolved2] = await Promise.all([waiter1, waiter2]);
  assert.equal(resolved1.status, "answered");
  assert.equal(resolved2.status, "answered");
  assert.deepEqual(resolved1.answers?.[0]?.selected, ["Yes"]);
  assert.equal(resolved1.answers?.[0]?.customText?.includes("super_secret_token_999999"), false);
  assert.equal(resolved1.note?.includes(fakeSecret), false);

  const formatted = formatChoicePromptText(resolved1);
  assert.match(formatted, /Choice Prompt:/);
  assert.match(formatted, /\[answered\]/);

  // Cancel flow
  const pCancel = store.createPrompt({
    sessionId: "sess-1",
    questions: [{ question: "Proceed?", options: ["Continue", "Abort"] }],
  });
  const cancelWaiter = store.waitForPrompt(pCancel.id, 5_000);
  const cancelRes = store.answerPrompt(pCancel.id, { cancelled: true, note: "User dismissed" });
  assert.equal(cancelRes.ok, true);
  assert.equal(cancelRes.status, "cancelled");
  const cancelledPrompt = await cancelWaiter;
  assert.equal(cancelledPrompt.status, "cancelled");

  // Timeout returning pending
  const pTimeout = store.createPrompt({
    sessionId: "sess-1",
    questions: [{ question: "Wait?", options: ["A", "B"] }],
  });
  const timedOut = await store.waitForPrompt(pTimeout.id, 100);
  assert.equal(timedOut.status, "pending");

  // Unknown prompt rejects with AgyToolExecutionError
  await assert.rejects(() => store.waitForPrompt("ask_deadbeef", 100), AgyToolExecutionError);

  // Pruning beyond MAX_CHOICE_PROMPTS evicts oldest non-pending prompts
  let lastCreatedId = "";
  for (let i = 0; i < MAX_CHOICE_PROMPTS + 5; i++) {
    const p = store.createPrompt({
      sessionId: "sess-prune",
      title: `Prompt ${i}`,
      questions: [{ question: `Q${i}`, options: ["Opt1"] }],
    });
    lastCreatedId = p.id;
    if (i < MAX_CHOICE_PROMPTS) {
      store.answerPrompt(p.id, { answers: [{ question: `Q${i}`, selected: ["Opt1"] }] });
    }
  }
  assert.equal(store.getPrompt(created.id), null);
  assert.ok(store.getPrompt(lastCreatedId) !== null);
  assert.ok(store.listPending().length <= MAX_CHOICE_PROMPTS);
  assert.ok(events.some((e) => e.startsWith("created:")));
  assert.ok(events.some((e) => e.startsWith("answered:")));
  assert.ok(events.some((e) => e.startsWith("cancelled:")));
});

test("ChoiceStore: TTL expiration cancels pending prompts & wakes waiters; excess pending prompts are evicted", async (t) => {
  const ttlStore = new ChoiceStore({ ttlMs: 40 });
  t.after(() => ttlStore.close());

  const expiring = ttlStore.createPrompt({
    sessionId: "sess-ttl",
    title: "Expiring choice",
    questions: [{ question: "Proceed?", options: ["Yes", "No"] }],
  });
  const waiter = ttlStore.waitForPrompt(expiring.id, 5_000);

  await new Promise((r) => setTimeout(r, 60));
  assert.deepEqual(ttlStore.listPending(), []);

  const afterExpire = ttlStore.getPrompt(expiring.id);
  assert.ok(afterExpire);
  assert.equal(afterExpire.status, "cancelled");
  assert.equal(afterExpire.note, "Expired");

  const resolvedWaiter = await waiter;
  assert.equal(resolvedWaiter.status, "cancelled");
  assert.equal(resolvedWaiter.note, "Expired");

  // Creating MAX_CHOICE_PROMPTS + 5 unanswered pending prompts evicts the oldest pending ones
  const capStore = new ChoiceStore();
  t.after(() => capStore.close());

  const createdIds: string[] = [];
  let oldestWaiter: Promise<ReturnType<ChoiceStore["createPrompt"]>> | undefined;
  for (let i = 0; i < MAX_CHOICE_PROMPTS + 5; i++) {
    const p = capStore.createPrompt({
      sessionId: "sess-cap",
      title: `Pending ${i}`,
      questions: [{ question: `Q${i}`, options: ["A"] }],
    });
    createdIds.push(p.id);
    if (i === 0) {
      oldestWaiter = capStore.waitForPrompt(p.id, 5_000);
    }
  }

  assert.equal(capStore.listPending().length, MAX_CHOICE_PROMPTS);
  for (let i = 0; i < 5; i++) {
    assert.equal(capStore.getPrompt(createdIds[i]!), null);
  }
  assert.ok(capStore.getPrompt(createdIds[createdIds.length - 1]!) !== null);

  const evictedResult = await oldestWaiter!;
  assert.equal(evictedResult.status, "cancelled");
  assert.equal(evictedResult.note, "Evicted");
});

// ===========================================================================
// 2. PreviewMediaStore + analyzePngLuminance + auditPreviewVisual tests
// ===========================================================================
test("PreviewMediaStore: PNG luminance, visual & privacy audit, HMAC token lifecycle", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "preview-media-test-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  const blackPng = createSolidRgbPng(32, 24, 0, 0, 0);
  const whitePng = createSolidRgbPng(32, 24, 255, 255, 255);
  const grayPng = createSolidRgbPng(32, 24, 128, 128, 128);

  const blackLum = analyzePngLuminance(blackPng);
  assert.ok(blackLum);
  assert.equal(blackLum.width, 32);
  assert.equal(blackLum.height, 24);
  assert.equal(blackLum.avgLuminance, 0);
  assert.equal(blackLum.darkPixelRatio, 1);
  assert.equal(blackLum.lightPixelRatio, 0);

  const whiteLum = analyzePngLuminance(whitePng);
  assert.ok(whiteLum);
  assert.ok(Math.abs(whiteLum.avgLuminance - 255) < 0.01);
  assert.equal(whiteLum.darkPixelRatio, 0);
  assert.equal(whiteLum.lightPixelRatio, 1);

  const grayLum = analyzePngLuminance(grayPng);
  assert.ok(grayLum);
  assert.ok(Math.abs(grayLum.avgLuminance - 128) < 0.01);
  assert.equal(grayLum.darkPixelRatio, 0);
  assert.equal(grayLum.lightPixelRatio, 0);

  // Corrupt PNG returns null safely without throwing
  assert.equal(analyzePngLuminance(Buffer.from("not-a-png")), null);

  // Dark screen + DOM issues + privacy leaks
  const darkAudit = auditPreviewVisual({
    pngBuffer: blackPng,
    username: "alice_dev",
    visibleText:
      "Logged in as alice_dev | C:\\Users\\alice_dev\\app | /home/alice_dev/repo | token=ghp_1234567890abcdef1234567890abcdef1234",
    domAudit: {
      scrollWidth: 1400,
      clientWidth: 1200,
      scrollHeight: 900,
      clientHeight: 800,
      horizontalOverflowPx: 200,
      brokenImages: 2,
      clippedInteractiveCount: 1,
      warnings: [],
    },
  });

  assert.ok(darkAudit.layoutWarnings.some((w) => w.includes("mostly_dark_screen")));
  assert.ok(darkAudit.layoutWarnings.some((w) => w.includes("horizontal_overflow")));
  assert.ok(darkAudit.layoutWarnings.some((w) => w.includes("broken_images")));
  assert.ok(darkAudit.layoutWarnings.some((w) => w.includes("clipped_interactive_elements")));
  assert.ok(darkAudit.privacyWarnings.some((w) => w.includes("local_username")));
  assert.ok(darkAudit.privacyWarnings.some((w) => w.includes("windows_user_path")));
  assert.ok(darkAudit.privacyWarnings.some((w) => w.includes("unix_home_path")));
  assert.ok(darkAudit.privacyWarnings.some((w) => w.includes("secret_or_redacted")));
  for (const w of [...darkAudit.layoutWarnings, ...darkAudit.privacyWarnings]) {
    assert.equal(w.includes("ghp_1234567890abcdef1234567890abcdef1234"), false);
  }

  // White screen flagged
  const whiteAudit = auditPreviewVisual({ pngBuffer: whitePng });
  assert.ok(whiteAudit.layoutWarnings.some((w) => w.includes("mostly_blank_white_screen")));

  // Mid-gray screen clean
  const grayAudit = auditPreviewVisual({ pngBuffer: grayPng, visibleText: "Clean Dashboard" });
  assert.deepEqual(grayAudit.layoutWarnings, []);
  assert.deepEqual(grayAudit.privacyWarnings, []);

  // Store registration + HMAC verification + tampering + expiration
  const imgPath = join(dir, "shot.png");
  writeFileSync(imgPath, grayPng);

  const store = new PreviewMediaStore({
    signingSecret: "test-hmac-secret-key",
    ttlSeconds: 60,
    maxItems: 2,
  });

  const { item, signedToken } = store.register({
    filePath: imgPath,
    title: "Dashboard Preview",
    width: 32,
    height: 24,
    visualAudit: grayAudit,
  });

  assert.equal(item.mimeType, "image/png");
  assert.equal(item.bytes, grayPng.length);

  const verified = store.verifyAndResolve(signedToken);
  assert.ok(verified);
  assert.equal(verified.id, item.id);

  // Tampered token rejected
  const tampered = `${signedToken.slice(0, -1)}${signedToken.endsWith("0") ? "1" : "0"}`;
  assert.equal(store.verifyAndResolve(tampered), null);
  assert.equal(store.verifyAndResolve("bad-format"), null);

  // Expired token rejected
  const shortStore = new PreviewMediaStore({
    signingSecret: "test-hmac-secret-key",
    ttlSeconds: 0.02,
  });
  const expiredEntry = shortStore.register({ filePath: imgPath });
  await new Promise((r) => setTimeout(r, 40));
  assert.equal(shortStore.verifyAndResolve(expiredEntry.signedToken), null);

  // Deletion & clear
  assert.equal(store.listActive().length, 1);
  assert.equal(store.delete(item.id), true);
  assert.equal(store.verifyAndResolve(signedToken), null);
  store.clear();
});

// ===========================================================================
// 3. ProjectMemoryStore tests
// ===========================================================================
test("ProjectMemoryStore: topic sanitization, CRUD, redaction, size cap, path traversal immunity", async (t) => {
  const stateDir = mkdtempSync(join(tmpdir(), "project-memory-test-"));
  t.after(() => rmSync(stateDir, { recursive: true, force: true }));

  // Sanitization
  assert.equal(sanitizeMemoryTopic(undefined), "global");
  assert.equal(sanitizeMemoryTopic("   "), "global");
  assert.equal(sanitizeMemoryTopic("My Project / Notes!"), "my_project_notes");
  assert.equal(sanitizeMemoryTopic("../../../etc/passwd"), "etc_passwd");
  assert.equal(sanitizeMemoryTopic("a".repeat(100)).length, MAX_MEMORY_TOPIC_LEN);

  const store = new ProjectMemoryStore(stateDir);
  assert.deepEqual(store.listTopics(), []);
  assert.equal(store.read("arch").exists, false);

  // Empty append rejected
  assert.throws(() => store.append("arch", "   \n  "), AgyToolExecutionError);

  // Append + secret redaction on write & read
  const fakeSecret = "ghp_abcdef1234567890abcdef1234567890abcd";
  const a1 = store.append("Arch Notes", `Use Node 22 with token ${fakeSecret}`);
  assert.equal(a1.topic, "arch_notes");
  assert.equal(dirname(a1.path), resolve(stateDir, "memory"));

  const rawOnDisk = readFileSync(a1.path, "utf8");
  assert.equal(rawOnDisk.includes(fakeSecret), false);
  assert.equal(rawOnDisk.includes(REDACTED_PREFIX), true);

  store.append("arch_notes", "Second note");
  const r1 = store.read("arch_notes");
  assert.equal(r1.exists, true);
  assert.equal(r1.truncated, false);
  assert.match(r1.content, /Use Node 22/);
  assert.match(r1.content, /Second note/);

  // Replace + tail truncation when exceeding MAX_MEMORY_READ_CHARS
  const longText = `${"x".repeat(MAX_MEMORY_READ_CHARS + 500)}TAIL_MARKER`;
  store.replace("big_topic", longText);
  const rBig = store.read("big_topic");
  assert.equal(rBig.exists, true);
  assert.equal(rBig.truncated, true);
  assert.equal(rBig.content.length, MAX_MEMORY_READ_CHARS);
  assert.ok(rBig.content.endsWith("TAIL_MARKER"));

  // Size cap rejection
  const oversized = "z".repeat(MAX_MEMORY_FILE_BYTES + 10);
  assert.throws(() => store.replace("too_big", oversized), AgyToolExecutionError);

  // Path traversal immunity
  const trav = store.append("../../outside", "Safe content");
  assert.equal(dirname(trav.path), resolve(stateDir, "memory"));

  // listTopics & remove
  assert.deepEqual(store.listTopics(), ["arch_notes", "big_topic", "outside"]);
  assert.deepEqual(store.remove("big_topic"), { topic: "big_topic", deleted: true });
  assert.deepEqual(store.remove("big_topic"), { topic: "big_topic", deleted: false });
  assert.deepEqual(store.listTopics(), ["arch_notes", "outside"]);
});

// ===========================================================================
// 4. CfTunnelClient tests
// ===========================================================================
test("CfTunnelClient: HTTP streaming proxy, abort handling, ping/pong keepalive, clean stop", async (t) => {
  let slowAborted = false;
  let slowTimer: ReturnType<typeof setTimeout> | null = null;

  const server = createServer((req, res) => {
    if (req.url === "/echo" && req.method === "POST") {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        const body = Buffer.concat(chunks).toString("utf8");
        res.writeHead(200, {
          "content-type": "text/plain",
          "x-got-custom": String(req.headers["x-custom"] ?? ""),
          "x-got-connection": String(req.headers["connection"] ?? ""),
        });
        res.end(`ECHO:${body}:${"A".repeat(40)}`);
      });
      return;
    }

    if (req.url === "/slow") {
      req.on("close", () => {
        slowAborted = true;
        if (slowTimer) {
          clearTimeout(slowTimer);
          slowTimer = null;
        }
      });
      res.writeHead(200, { "content-type": "text/plain" });
      res.write("start");
      slowTimer = setTimeout(() => {
        slowTimer = null;
        res.end("done");
      }, 5_000);
      return;
    }

    res.writeHead(404);
    res.end("not found");
  });

  await new Promise<void>((resolveListen) => {
    server.listen(0, "127.0.0.1", () => resolveListen());
  });
  t.after(async () => {
    if (slowTimer) clearTimeout(slowTimer);
    await new Promise<void>((resolveClose) => server.close(() => resolveClose()));
  });

  const port = (server.address() as AddressInfo).port;
  const localBaseUrl = `http://127.0.0.1:${port}`;
  const relayToken = "super_secret_cf_relay_token_abc123";

  const sockets: MockWebSocket[] = [];
  let capturedUrl = "";
  let capturedHeaders: Record<string, string> = {};

  const client = new CfTunnelClient(
    {
      enabled: true,
      relayBaseUrl: "https://relay.example.workers.dev/",
      relayToken,
      localBaseUrl,
      pingIntervalMs: 60,
      pongTimeoutMs: 250,
      maxChunkBytes: 16,
    },
    {
      webSocketFactory: (url, headers) => {
        capturedUrl = url;
        capturedHeaders = headers;
        const ws = new MockWebSocket();
        sockets.push(ws);
        return ws;
      },
    },
  );
  t.after(async () => {
    await client.stop();
  });

  client.start();
  assert.equal(sockets.length, 1);
  assert.equal(capturedUrl, "wss://relay.example.workers.dev/__tunnel");
  assert.equal(capturedHeaders.Authorization, `Bearer ${relayToken}`);

  const ws = sockets[0]!;
  let pingSeen = false;
  ws.onSend((data) => {
    if (data === "ping") {
      pingSeen = true;
      ws.emitMessage("pong");
    }
  });
  ws.emitOpen();

  assert.equal(client.getStatus().connected, true);

  // Full req -> res_head + res_chunk (multi-chunk) + res_end
  const resEndPromise = new Promise<void>((resolveEnd) => {
    ws.onSend((raw) => {
      if (raw === "ping" || raw === "pong") return;
      const frame = JSON.parse(raw) as { type: string; id: string };
      if (frame.type === "res_end" && frame.id === "req-1") {
        resolveEnd();
      }
    });
  });

  ws.emitMessage(
    JSON.stringify({
      type: "req",
      id: "req-1",
      method: "POST",
      path: "/echo",
      headers: {
        "x-custom": "hello-world",
        host: "relay.example.workers.dev",
        connection: "Upgrade",
      },
      bodyBase64: Buffer.from("payload-123").toString("base64"),
    }),
  );

  await resEndPromise;

  const frames = ws.sent
    .filter((s) => s !== "ping" && s !== "pong")
    .map((s) => JSON.parse(s) as { type: string; id: string; status?: number; headers?: Array<[string, string]>; dataBase64?: string });

  const head = frames.find((f) => f.type === "res_head" && f.id === "req-1");
  assert.ok(head);
  assert.equal(head.status, 200);
  const headerMap = new Map(head.headers ?? []);
  assert.equal(headerMap.get("x-got-custom"), "hello-world");
  assert.notEqual(headerMap.get("x-got-connection"), "Upgrade");

  const chunkFrames = frames.filter((f) => f.type === "res_chunk" && f.id === "req-1");
  assert.ok(chunkFrames.length >= 2, "expected response body to be split into multiple chunks");
  const reassembled = Buffer.concat(
    chunkFrames.map((f) => Buffer.from(f.dataBase64 ?? "", "base64")),
  ).toString("utf8");
  assert.equal(reassembled, `ECHO:payload-123:${"A".repeat(40)}`);

  // Abort handling for in-flight request
  const slowHeadPromise = new Promise<void>((resolveHead) => {
    ws.onSend((raw) => {
      if (raw === "ping" || raw === "pong") return;
      const frame = JSON.parse(raw) as { type: string; id: string };
      if (frame.type === "res_head" && frame.id === "req-slow") {
        resolveHead();
      }
    });
  });

  ws.emitMessage(
    JSON.stringify({
      type: "req",
      id: "req-slow",
      method: "GET",
      path: "/slow",
    }),
  );

  await slowHeadPromise;
  ws.emitMessage(JSON.stringify({ type: "abort", id: "req-slow" }));

  // Wait briefly for ping/pong keepalive and abort propagation
  await new Promise((r) => setTimeout(r, 120));
  assert.equal(pingSeen, true);
  assert.equal(slowAborted, true);
  assert.equal(client.getStatus().connected, true);
  assert.equal(client.getStatus().requestsProxied, 2);

  // Error masking must never leak relayToken
  ws.emitError(new Error(`Socket failed using ${relayToken}`));
  const statusAfterErr = client.getStatus();
  assert.ok(statusAfterErr.lastError);
  assert.equal(statusAfterErr.lastError.includes(relayToken), false);

  // Clean stop
  await client.stop();
  assert.equal(client.getStatus().connected, false);
});

test("CfTunnelClient: strips hop-by-hop & content-encoding headers and stops streaming on send failure", async (t) => {
  let upstreamCancelled = false;
  let chunksPulled = 0;
  let callIndex = 0;

  const mockFetch: typeof fetch = async () => {
    callIndex++;
    if (callIndex === 1) {
      return new Response("hello-body", {
        status: 200,
        headers: {
          "content-type": "text/plain",
          "x-keep": "yes",
          connection: "keep-alive",
          "transfer-encoding": "chunked",
          "content-encoding": "gzip",
        },
      });
    }

    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        chunksPulled++;
        if (chunksPulled <= 3) {
          controller.enqueue(Buffer.from(`chunk-${chunksPulled}-padding-12345`));
        } else {
          controller.close();
        }
      },
      cancel() {
        upstreamCancelled = true;
      },
    });
    return new Response(stream, {
      status: 200,
      headers: { "content-type": "text/plain" },
    });
  };

  let failOnChunkSend = false;
  class FlakyMockWebSocket extends MockWebSocket {
    override send(data: string): void {
      if (failOnChunkSend && data !== "ping" && data !== "pong") {
        const parsed = JSON.parse(data) as { type?: string };
        if (parsed.type === "res_chunk") {
          throw new Error("socket send failed mid-stream");
        }
      }
      super.send(data);
    }
  }

  const sockets: FlakyMockWebSocket[] = [];
  const client = new CfTunnelClient(
    {
      enabled: true,
      relayBaseUrl: "https://relay.example.workers.dev",
      relayToken: "test-relay-token-xyz",
      localBaseUrl: "http://127.0.0.1:19999",
      maxChunkBytes: 12,
    },
    {
      webSocketFactory: () => {
        const ws = new FlakyMockWebSocket();
        sockets.push(ws);
        return ws;
      },
      fetchImpl: mockFetch,
    },
  );
  t.after(async () => {
    await client.stop();
  });

  client.start();
  const ws = sockets[0]!;
  ws.emitOpen();

  // Request 1: verify response headers strip transfer-encoding, connection, content-encoding
  const req1Done = new Promise<void>((resolveDone) => {
    ws.onSend((raw) => {
      if (raw === "ping" || raw === "pong") return;
      const frame = JSON.parse(raw) as { type: string; id: string };
      if (frame.type === "res_end" && frame.id === "hdr-req") resolveDone();
    });
  });

  ws.emitMessage(JSON.stringify({ type: "req", id: "hdr-req", method: "GET", path: "/headers" }));
  await req1Done;

  const hdrFrames = ws.sent
    .filter((s) => s !== "ping" && s !== "pong")
    .map((s) => JSON.parse(s) as { type: string; id: string; headers?: Array<[string, string]> });
  const headFrame = hdrFrames.find((f) => f.type === "res_head" && f.id === "hdr-req");
  assert.ok(headFrame);
  const resHeaderKeys = new Set((headFrame.headers ?? []).map(([k]) => k.toLowerCase()));
  assert.equal(resHeaderKeys.has("content-type"), true);
  assert.equal(resHeaderKeys.has("x-keep"), true);
  assert.equal(resHeaderKeys.has("connection"), false);
  assert.equal(resHeaderKeys.has("transfer-encoding"), false);
  assert.equal(resHeaderKeys.has("content-encoding"), false);

  // Request 2: send fails on first res_chunk -> must cancel upstream reader and NOT emit res_end
  failOnChunkSend = true;
  ws.emitMessage(JSON.stringify({ type: "req", id: "fail-stream", method: "GET", path: "/stream" }));
  await new Promise((r) => setTimeout(r, 80));

  const failFrames = ws.sent
    .filter((s) => s !== "ping" && s !== "pong")
    .map((s) => JSON.parse(s) as { type: string; id: string })
    .filter((f) => f.id === "fail-stream");
  assert.equal(upstreamCancelled, true, "upstream body reader must be cancelled on chunk send failure");
  assert.equal(
    failFrames.some((f) => f.type === "res_end"),
    false,
    "must not emit res_end after chunk send failure",
  );
  assert.ok(chunksPulled < 3, "must stop pulling additional upstream chunks after send failure");
});
