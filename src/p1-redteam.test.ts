import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { deflateRawSync } from "node:zlib";
import express from "express";
import { ActivityStore } from "./activity-store.js";
import { createActivityWebRouter } from "./activity-web.js";
import { AgyBridge } from "./agy-bridge.js";
import { CodeModeManager } from "./code-mode.js";
import { executeCodeModeGlob, executeCodeModeGrep, executeCodeModeTree } from "./code-mode-search.js";
import type { LoggingConfig } from "./logger.js";
import {
  extractDocxText,
  extractXlsxText,
  extractZipEntries,
  ImagePreviewStore,
  parseImageHeader,
} from "./multimodal.js";
import { SkillRegistry } from "./skills.js";

const SILENT_LOG: LoggingConfig = {
  level: "silent",
  format: "json",
  requests: false,
  assets: false,
  toolCalls: false,
  shellCommands: false,
  trustProxy: false,
};

function buildSyntheticZip(entries: Array<{ name: string; data: Buffer }>): Buffer {
  const localParts: Buffer[] = [];
  const cdParts: Buffer[] = [];
  let offset = 0;

  for (const entry of entries) {
    const nameBuf = Buffer.from(entry.name, "utf8");
    const compressed = deflateRawSync(entry.data);

    const local = Buffer.alloc(30 + nameBuf.length);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(8, 8);
    local.writeUInt32LE(compressed.length, 18);
    local.writeUInt32LE(entry.data.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    nameBuf.copy(local, 30);

    localParts.push(local, compressed);

    const cd = Buffer.alloc(46 + nameBuf.length);
    cd.writeUInt32LE(0x02014b50, 0);
    cd.writeUInt16LE(20, 4);
    cd.writeUInt16LE(20, 6);
    cd.writeUInt16LE(8, 10);
    cd.writeUInt32LE(compressed.length, 20);
    cd.writeUInt32LE(entry.data.length, 24);
    cd.writeUInt16LE(nameBuf.length, 28);
    cd.writeUInt32LE(offset, 42);
    nameBuf.copy(cd, 46);

    cdParts.push(cd);
    offset += local.length + compressed.length;
  }

  const cdBuf = Buffer.concat(cdParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);

  return Buffer.concat([...localParts, cdBuf, eocd]);
}

test("P1-1: code-mode search prunes .git/node_modules/.gitignore/.env, ignores symlinks, and guards ReDoS", async () => {
  const base = mkdtempSync(join(tmpdir(), "devspace-p1-search-"));
  try {
    const ws = join(base, "ws");
    const outside = join(base, "outside");
    mkdirSync(join(ws, "src"), { recursive: true });
    mkdirSync(join(ws, "node_modules", "pkg"), { recursive: true });
    mkdirSync(join(ws, ".git"), { recursive: true });
    mkdirSync(join(ws, "ignored-dir"), { recursive: true });
    mkdirSync(outside, { recursive: true });

    writeFileSync(join(ws, ".gitignore"), "ignored-dir/\n*.log\n");
    writeFileSync(join(ws, "src", "app.ts"), "const secret = 'Bearer abcdefghijklmnopqrstuvwxyz123456';\nconst ok = 1;\n");
    writeFileSync(join(ws, ".env"), "SECRET=topsecret\n");
    writeFileSync(join(ws, "debug.log"), "noise\n");
    writeFileSync(join(ws, "ignored-dir", "hidden.ts"), "const hidden = true;\n");
    writeFileSync(join(ws, "node_modules", "pkg", "index.js"), "module.exports = 1;\n");
    writeFileSync(join(ws, ".git", "HEAD"), "ref: refs/heads/main\n");
    writeFileSync(join(outside, "escape.ts"), "const escaped = true;\n");

    try {
      symlinkSync(outside, join(ws, "sym-escape"), "dir");
    } catch {
      // Ignore if symlink creation privilege is missing on Windows
    }

    const policy = { workspace: ws, allowedRoots: [ws], deniedPaths: ["**/.env"] };

    const globRes = executeCodeModeGlob({ pattern: "**/*" }, policy);
    assert.ok(globRes.files.some((f) => f.endsWith("app.ts")));
    assert.equal(globRes.files.some((f) => f.includes("node_modules")), false);
    assert.equal(globRes.files.some((f) => /[\\/]\.git(?:[\\/]|$)/.test(f)), false);
    assert.equal(globRes.files.some((f) => f.endsWith(".env")), false);
    assert.equal(globRes.files.some((f) => f.endsWith("debug.log")), false);
    assert.equal(globRes.files.some((f) => f.includes("ignored-dir")), false);
    assert.equal(globRes.files.some((f) => f.includes("escape.ts")), false);

    const grepRes = executeCodeModeGrep({ pattern: "Bearer|escaped" }, policy);
    assert.equal(grepRes.matches.length, 1);
    assert.ok(grepRes.matches[0]!.text.includes("[REDACTED:BEARER_TOKEN]"));

    assert.throws(() => executeCodeModeGrep({ pattern: "(a+)+" }, policy), /ReDoS guard/);

    const treeRes = executeCodeModeTree({ maxEntries: 2 }, policy);
    assert.equal(treeRes.truncated, true);
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
});

test("P1-1 & P1-2: Code Mode exposes glob/grep/tree only in worker tools, and edit_file enforces ExpectedHash atomically", async () => {
  const ws = mkdtempSync(join(tmpdir(), "devspace-p1-lock-"));
  const bridge = new AgyBridge(
    {
      bin: join(ws, "none"),
      workspace: ws,
      agyHome: join(ws, ".agy"),
      modelId: "gemini-3.1-pro-preview",
      wireProtocol: "genai",
      holdMs: 5_000,
      callTimeoutMs: 10_000,
      maxTurnsPerSession: 20,
      sessionIdleTtlMs: 60_000,
      exposedTools: ["read_file", "write_file", "edit_file", "run_command", "manage_task"],
      multimodalMode: "text_fallback",
    },
    SILENT_LOG,
    {
      security: {
        allowedRoots: [ws],
        deniedPaths: ["**/.env"],
        hitl: {
          enabled: false,
          approvalTtlSeconds: 300,
          protectedBranches: ["main"],
          dangerousCommandPatterns: [],
          protectedWritePaths: [],
        },
      },
    },
  );
  await bridge.start();
  const cm = new CodeModeManager(bridge, 5_000, { allowFetch: false, memoryLimitMb: 128, timeoutMs: 10_000 });

  try {
    const topTools = (await bridge.listTools()).map((t) => t.name);
    assert.equal(topTools.includes("glob"), false);
    assert.equal(topTools.includes("grep"), false);
    assert.equal(topTools.includes("tree"), false);

    const target = join(ws, "lock.txt");
    writeFileSync(target, "line1\nline2\n", "utf8");

    const readRes = await bridge.callTool("s1", "read_file", { Path: target, StartLine: 1, EndLine: 1 });
    const readTxt = (readRes.content[0] as { text: string }).text;
    const hashMatch = readTxt.match(/ContentHash:\s*([0-9a-f]{12})/);
    assert.ok(hashMatch, `Expected ContentHash in: ${readTxt}`);
    const hash1 = hashMatch[1]!;

    // Edit with matching ExpectedHash (with whitespace + uppercase to verify normalization)
    const okEdit = await bridge.callTool("s1", "edit_file", {
      Path: target,
      Target: "line2",
      Replacement: "line2-updated",
      ExpectedHash: `  ${hash1.toUpperCase()}  `,
    });
    assert.equal(okEdit.isError, undefined);

    // Edit with stale ExpectedHash must fail
    const staleEdit = await bridge.callTool("s1", "edit_file", {
      Path: target,
      Target: "line1",
      Replacement: "line1-updated",
      ExpectedHash: hash1,
    });
    assert.equal(staleEdit.isError, true);
    assert.match((staleEdit.content[0] as { text: string }).text, /edit_file conflict/);

    // Code Mode worker can call tools.glob / tools.grep / tools.tree
    const cmSnap = await cm.start(
      "s1",
      `
      const g = await tools.glob({ pattern: "*.txt" });
      const r = await tools.grep({ pattern: "line2-updated" });
      const t = await tools.tree({});
      return { files: g.files.length, matches: r.matches.length, hasTree: t.tree.includes("lock.txt") };
      `,
      5_000,
    );
    assert.equal(cmSnap.status, "completed");
    assert.deepEqual(cmSnap.result, { files: 1, matches: 1, hasTree: true });
  } finally {
    await cm.close();
    await bridge.close();
    rmSync(ws, { recursive: true, force: true });
  }
});

test("P1-3: anti-ZIP-bomb guard, DOCX/XLSX extraction, PNG header, and /web/preview/:token security", async () => {
  // 1. ZIP bomb (> 10 MB single entry) rejected
  const bombBuf = buildSyntheticZip([
    { name: "word/document.xml", data: Buffer.alloc(10 * 1024 * 1024 + 512, 0x41) },
  ]);
  assert.throws(() => extractZipEntries(bombBuf), /ZIP bomb guard/);

  // 2. DOCX & XLSX pure Node extraction
  const docxBuf = buildSyntheticZip([
    {
      name: "word/document.xml",
      data: Buffer.from("<w:document><w:body><w:p><w:r><w:t>Hello DOCX &amp; World</w:t></w:r></w:p></w:body></w:document>"),
    },
  ]);
  assert.equal(extractDocxText(docxBuf), "Hello DOCX & World");

  const xlsxBuf = buildSyntheticZip([
    {
      name: "xl/sharedStrings.xml",
      data: Buffer.from("<sst><si><t>ItemA</t></si></sst>"),
    },
    {
      name: "xl/worksheets/sheet1.xml",
      data: Buffer.from('<worksheet><sheetData><row><c t="s"><v>0</v></c><c><v>42</v></c></row></sheetData></worksheet>'),
    },
  ]);
  assert.match(extractXlsxText(xlsxBuf), /ItemA\t42/);

  // 3. Image header + Preview store SVG rejection + /web/preview/:token auth/headers
  const tinyPng = Buffer.from(
    "iVBORw0KGgoAAAANSUhEUgAAAAIAAAADCAYAAAC56t6BAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==",
    "base64",
  );
  const meta = parseImageHeader(tinyPng, "image/png");
  assert.equal(meta.format, "PNG");
  assert.equal(meta.width, 2);
  assert.equal(meta.height, 3);

  const ws = mkdtempSync(join(tmpdir(), "devspace-p1-prev-"));
  const stateDir = join(ws, "state");
  mkdirSync(stateDir, { recursive: true });
  const pngPath = join(ws, "sample.png");
  writeFileSync(pngPath, tinyPng);

  const store = new ImagePreviewStore();
  assert.equal(store.register(pngPath, "image/svg+xml", 300), null);
  const token = store.register(pngPath, "image/png", 300)!;
  assert.ok(token);

  const activity = new ActivityStore(stateDir, 50);
  const ownerToken = "owner-secret-password-at-least-16";
  const app = express();
  app.use(
    "/web",
    createActivityWebRouter({
      ownerToken,
      activity,
      previewStore: store,
      pathGuardPolicy: { workspace: ws, allowedRoots: [ws], deniedPaths: [] },
      activeMcpSessions: () => 0,
    }),
  );

  const server = app.listen(0, "127.0.0.1");
  await new Promise<void>((r) => server.once("listening", r));
  const port = (server.address() as AddressInfo).port;
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    // Unauthenticated preview must return 401
    const unauth = await fetch(`${baseUrl}/web/preview/${token}`);
    assert.equal(unauth.status, 401);

    // Log in to get session cookie
    const loginResp = await fetch(`${baseUrl}/web/login`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: `owner_token=${encodeURIComponent(ownerToken)}`,
      redirect: "manual",
    });
    const setCookie = loginResp.headers.get("set-cookie") ?? "";
    const cookie = setCookie.split(";")[0]!;
    assert.ok(cookie.startsWith("devspace_web_session="));

    const authed = await fetch(`${baseUrl}/web/preview/${token}`, {
      headers: { Cookie: cookie },
    });
    assert.equal(authed.status, 200);
    assert.equal(authed.headers.get("x-content-type-options"), "nosniff");
    assert.equal(authed.headers.get("cache-control"), "no-store");
    assert.match(authed.headers.get("content-type") ?? "", /^image\/png/);
  } finally {
    server.closeAllConnections?.();
    await new Promise<void>((r) => server.close(() => r()));
    activity.close();
    rmSync(ws, { recursive: true, force: true, maxRetries: 5 });
  }
});

test("P1-4: SkillRegistry detects in-place edits to existing SKILL.md without restart", async () => {
  const root = mkdtempSync(join(tmpdir(), "devspace-p1-skill-"));
  const skillDir = join(root, "alpha-skill");
  mkdirSync(skillDir, { recursive: true });
  const skillFile = join(skillDir, "SKILL.md");
  writeFileSync(skillFile, "---\nname: alpha-skill\ndescription: Version One\n---\n# Alpha\n", "utf8");

  const registry = new SkillRegistry({ enabled: true, paths: [root] });
  try {
    assert.match(registry.getInstructionsSection(), /Version One/);

    // Wait slightly so mtimeMs advances even on coarse filesystems, and also change size
    await new Promise((r) => setTimeout(r, 30));
    writeFileSync(
      skillFile,
      "---\nname: alpha-skill\ndescription: Version Two Updated Skill Description\n---\n# Alpha v2\n",
      "utf8",
    );

    const updated = registry.getInstructionsSection();
    assert.match(updated, /Version Two Updated Skill Description/);
  } finally {
    registry.close();
    rmSync(root, { recursive: true, force: true });
  }
});
