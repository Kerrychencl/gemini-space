import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import vm from "node:vm";
import { deflateRawSync } from "node:zlib";
import express from "express";
import { ActivityStore } from "./activity-store.js";
import { createActivityWebRouter } from "./activity-web.js";
import { AgyBridge } from "./agy-bridge.js";
import { CheckpointStore } from "./checkpoint-store.js";
import { CodeModeManager } from "./code-mode.js";
import type { AgyBridgeConfig, SecurityConfig } from "./config.js";
import type { LoggingConfig } from "./logger.js";
import { SnapshotStore } from "./snapshot-store.js";

const SILENT_LOG: LoggingConfig = {
  level: "silent",
  format: "json",
  requests: false,
  assets: false,
  toolCalls: false,
  shellCommands: false,
  trustProxy: false,
};

function makeBridgeConfig(workspace: string, agyHome: string, extra?: Partial<AgyBridgeConfig>): AgyBridgeConfig {
  return {
    bin: join(workspace, "nonexistent-agy"),
    workspace,
    agyHome,
    modelId: "gemini-3.1-pro-preview",
    wireProtocol: "genai",
    holdMs: 5_000,
    callTimeoutMs: 20_000,
    maxTurnsPerSession: 20,
    sessionIdleTtlMs: 60_000,
    exposedTools: ["read_file", "edit_file"],
    ...extra,
  };
}

function makeSecurityConfig(workspace: string): SecurityConfig {
  return {
    allowedRoots: [workspace],
    deniedPaths: [],
    hitl: {
      enabled: false,
      approvalTtlSeconds: 300,
      protectedBranches: ["main"],
      dangerousCommandPatterns: [],
      protectedWritePaths: [],
    },
  };
}

function buildSyntheticZip(entries: Array<{ name: string; data: Buffer }>): Buffer {
  const localParts: Buffer[] = [];
  const centralParts: Buffer[] = [];
  let offset = 0;

  for (const entry of entries) {
    const nameBuf = Buffer.from(entry.name, "utf8");
    const compressed = deflateRawSync(entry.data);

    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0, 6);
    local.writeUInt16LE(8, 8);
    local.writeUInt16LE(0, 10);
    local.writeUInt16LE(0, 12);
    local.writeUInt32LE(0, 14);
    local.writeUInt32LE(compressed.length, 18);
    local.writeUInt32LE(entry.data.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    local.writeUInt16LE(0, 28);
    localParts.push(local, nameBuf, compressed);

    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0, 8);
    central.writeUInt16LE(8, 10);
    central.writeUInt16LE(0, 12);
    central.writeUInt16LE(0, 14);
    central.writeUInt32LE(0, 16);
    central.writeUInt32LE(compressed.length, 20);
    central.writeUInt32LE(entry.data.length, 24);
    central.writeUInt16LE(nameBuf.length, 28);
    central.writeUInt16LE(0, 30);
    central.writeUInt16LE(0, 32);
    central.writeUInt16LE(0, 34);
    central.writeUInt16LE(0, 36);
    central.writeUInt32LE(0, 38);
    central.writeUInt32LE(offset, 42);
    centralParts.push(central, nameBuf);

    offset += local.length + nameBuf.length + compressed.length;
  }

  const centralBuf = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, centralBuf, eocd]);
}

function buildMinimalPdf(text: string): Buffer {
  const escaped = text.replace(/\\/g, "\\\\").replace(/\(/g, "\\(").replace(/\)/g, "\\)");
  const stream = `BT\n/F1 12 Tf\n72 720 Td\n(${escaped}) Tj\nET\n`;
  const objects = [
    "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
    "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
    "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n",
    `4 0 obj\n<< /Length ${Buffer.byteLength(stream, "ascii")} >>\nstream\n${stream}endstream\nendobj\n`,
    "5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
  ];
  let body = "%PDF-1.4\n";
  const offsets: number[] = [0];
  for (const obj of objects) {
    offsets.push(Buffer.byteLength(body, "ascii"));
    body += obj;
  }
  const xrefOffset = Buffer.byteLength(body, "ascii");
  body += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
  for (let i = 1; i <= objects.length; i += 1) {
    body += `${String(offsets[i]!).padStart(10, "0")} 00000 n \n`;
  }
  body += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`;
  return Buffer.from(body, "ascii");
}

function hasPdftotext(): boolean {
  try {
    execFileSync("pdftotext", ["-v"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

function firstText(res: { content: Array<{ type: string; text?: string }> }): string {
  return res.content.map((c) => c.text ?? "").join("\n");
}

test("E2E: read_file extracts text from .docx, .xlsx, and .pdf via public MCP bridge", async () => {
  const root = mkdtempSync(join(tmpdir(), "devspace-e2e-mm-"));
  const ws = join(root, "ws");
  const agyHome = join(root, "agy");
  mkdirSync(ws, { recursive: true });
  mkdirSync(agyHome, { recursive: true });

  const docxBuf = buildSyntheticZip([
    {
      name: "word/document.xml",
      data: Buffer.from("<w:document><w:body><w:p><w:r><w:t>DocxE2EContent</w:t></w:r></w:p></w:body></w:document>", "utf8"),
    },
  ]);
  const xlsxBuf = buildSyntheticZip([
    { name: "xl/sharedStrings.xml", data: Buffer.from("<sst><si><t>XlsxE2ECell</t></si></sst>", "utf8") },
    { name: "xl/worksheets/sheet1.xml", data: Buffer.from('<worksheet><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c></row></sheetData></worksheet>', "utf8") },
  ]);
  const pdfBuf = buildMinimalPdf("PdfE2EText");

  writeFileSync(join(ws, "sample.docx"), docxBuf);
  writeFileSync(join(ws, "sample.xlsx"), xlsxBuf);
  writeFileSync(join(ws, "sample.pdf"), pdfBuf);

  const bridge = new AgyBridge(
    makeBridgeConfig(ws, agyHome, { multimodalMode: "text_fallback" }),
    SILENT_LOG,
    { security: makeSecurityConfig(ws) },
  );
  await bridge.start();

  try {
    const docxRes = await bridge.callTool("e2e-mm", "read_file", { Path: join(ws, "sample.docx") });
    assert.equal(docxRes.isError, undefined, firstText(docxRes));
    assert.match(firstText(docxRes), /DocxE2EContent/);

    const xlsxRes = await bridge.callTool("e2e-mm", "read_file", { Path: join(ws, "sample.xlsx") });
    assert.equal(xlsxRes.isError, undefined, firstText(xlsxRes));
    assert.match(firstText(xlsxRes), /XlsxE2ECell/);

    const pdfRes = await bridge.callTool("e2e-mm", "read_file", { Path: join(ws, "sample.pdf") });
    assert.equal(pdfRes.isError, undefined, firstText(pdfRes));
    if (hasPdftotext()) {
      assert.match(firstText(pdfRes), /PdfE2EText/);
    } else {
      assert.match(firstText(pdfRes), /pdftotext/);
    }
  } finally {
    await bridge.close();
    rmSync(root, { recursive: true, force: true, maxRetries: 5 });
  }
});

test("E2E: Code Mode tools.tree accepts PascalCase Path and MaxDepth without scanning outside target", async () => {
  const root = mkdtempSync(join(tmpdir(), "devspace-e2e-tree-"));
  const ws = join(root, "ws");
  const agyHome = join(root, "agy");
  mkdirSync(join(ws, "target", "nested"), { recursive: true });
  mkdirSync(join(ws, "sibling"), { recursive: true });
  mkdirSync(agyHome, { recursive: true });
  writeFileSync(join(ws, "target", "top.txt"), "top\n");
  writeFileSync(join(ws, "target", "nested", "deep.txt"), "deep\n");
  writeFileSync(join(ws, "sibling", "outside.txt"), "outside\n");

  const bridge = new AgyBridge(
    makeBridgeConfig(ws, agyHome),
    SILENT_LOG,
    { security: makeSecurityConfig(ws) },
  );
  await bridge.start();
  const codeMode = new CodeModeManager(bridge, 5_000, { allowFetch: false, memoryLimitMb: 32, timeoutMs: 5_000 });

  try {
    const snap = await codeMode.start(
      "e2e-tree",
      'return await tools.tree({ Path: "target", MaxDepth: 1 });',
      5_000,
    );
    assert.equal(snap.status, "completed");
    const result = snap.result as { root: string; tree: string };
    assert.ok(result.root.endsWith("target"));
    assert.match(result.tree, /top\.txt/);
    assert.doesNotMatch(result.tree, /deep\.txt/);
    assert.doesNotMatch(result.tree, /outside\.txt/);
  } finally {
    await codeMode.close();
    await bridge.close();
    rmSync(root, { recursive: true, force: true, maxRetries: 5 });
  }
});

test("E2E: /web/ HTML <script> parses cleanly without SyntaxError and supports non-default workspace Diff/Undo", async () => {
  const root = mkdtempSync(join(tmpdir(), "devspace-e2e-web-"));
  const wsDefault = join(root, "ws-default");
  const wsOther = join(root, "ws-other");
  const stateDir = join(root, "state");
  const agyHome = join(root, "agy");
  mkdirSync(wsDefault, { recursive: true });
  mkdirSync(wsOther, { recursive: true });
  mkdirSync(stateDir, { recursive: true });
  mkdirSync(agyHome, { recursive: true });

  const targetFile = join(wsOther, "note.txt");
  writeFileSync(targetFile, "line1\nline2\n");

  const snapshotStore = new SnapshotStore(stateDir);
  const checkpointStore = new CheckpointStore(stateDir, snapshotStore);
  const activity = new ActivityStore(stateDir, 50);

  const bridge = new AgyBridge(
    makeBridgeConfig(wsDefault, agyHome),
    SILENT_LOG,
    {
      security: makeSecurityConfig(wsDefault),
      workspaces: {
        other: { path: wsOther, allowedRoots: [wsOther] },
      },
      snapshotStore,
      checkpointStore,
    },
  );
  await bridge.start();
  bridge.setSessionWorkspace("e2e-web-sess", "other");

  const editRes = await bridge.callTool("e2e-web-sess", "edit_file", {
    Path: targetFile,
    Target: "line2",
    Replacement: "line2-edited",
  });
  assert.equal(editRes.isError, undefined, firstText(editRes));

  const ownerToken = "owner-secret-password-at-least-16";
  const app = express();
  app.use(
    "/web",
    createActivityWebRouter({
      ownerToken,
      activity,
      snapshotStore,
      checkpointStore,
      workspace: wsDefault,
      pathGuardPolicy: bridge.getWebPathGuardPolicy(),
      withPathWriteLock: (p, fn) => bridge.withPathWriteLock(p, fn),
      activeMcpSessions: () => bridge.activeSessionCount(),
    }),
  );

  const server = app.listen(0, "127.0.0.1");
  await new Promise<void>((r) => server.once("listening", r));
  const port = (server.address() as AddressInfo).port;
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    const loginResp = await fetch(`${baseUrl}/web/login`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: `owner_token=${encodeURIComponent(ownerToken)}`,
      redirect: "manual",
    });
    const cookie = (loginResp.headers.get("set-cookie") ?? "").split(";")[0]!;
    assert.ok(cookie.startsWith("devspace_web_session="));

    // 1. Validate /web/ HTML <script> parses cleanly with real V8 parser
    const htmlResp = await fetch(`${baseUrl}/web/`, { headers: { Cookie: cookie } });
    assert.equal(htmlResp.status, 200);
    const html = await htmlResp.text();
    const scriptMatch = html.match(/<script>([\s\S]*?)<\/script>/);
    assert.ok(scriptMatch?.[1], "Expected inline <script> in /web/ HTML");
    assert.doesNotThrow(() => new vm.Script(scriptMatch[1]!));

    // 2. Validate non-default workspace snapshot Diff & Undo do NOT return HTTP 400
    const snapsResp = await fetch(`${baseUrl}/web/api/snapshots`, { headers: { Cookie: cookie } });
    assert.equal(snapsResp.status, 200);
    const snapsJson = (await snapsResp.json()) as { snapshots: Array<{ id: number }> };
    assert.ok(snapsJson.snapshots.length >= 1);
    const snapId = snapsJson.snapshots[0]!.id;

    const snapDiffResp = await fetch(`${baseUrl}/web/api/snapshots/${snapId}/diff`, {
      headers: { Cookie: cookie },
    });
    assert.equal(snapDiffResp.status, 200);
    const snapDiffJson = (await snapDiffResp.json()) as { diffText: string };
    assert.match(snapDiffJson.diffText, /\+line2-edited/);

    const undoResp = await fetch(`${baseUrl}/web/api/snapshots/${snapId}/undo`, {
      method: "POST",
      headers: { Cookie: cookie, Origin: baseUrl, Accept: "application/json" },
    });
    assert.equal(undoResp.status, 200);
    assert.equal(readFileSync(targetFile, "utf8"), "line1\nline2\n");
  } finally {
    server.closeAllConnections?.();
    await new Promise<void>((r) => server.close(() => r()));
    await bridge.close();
    checkpointStore.close();
    snapshotStore.close();
    activity.close();
    rmSync(root, { recursive: true, force: true, maxRetries: 5 });
  }
});
