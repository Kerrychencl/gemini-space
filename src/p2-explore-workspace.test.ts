import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { AgyBridge } from "./agy-bridge.js";
import { validateAgyToolArgs } from "./agy-tool-schemas.js";
import { CodeModeManager } from "./code-mode.js";
import { DEFAULT_AGY_EXPOSED_TOOLS } from "./config-schema.js";
import { extractFileOutline } from "./explore-workspace.js";

test("P2 extractFileOutline extracts TS, Python, and Markdown symbols with line numbers", () => {
  const dir = mkdtempSync(join(tmpdir(), "p2-outline-"));
  try {
    const tsFile = join(dir, "mod.ts");
    writeFileSync(
      tsFile,
      [
        "export interface FooConfig {",
        "  enabled: boolean;",
        "}",
        "export class FooRunner {",
        "  run() {}",
        "}",
        "export async function startFoo(x: number) {",
        "  return x + 1;",
        "}",
        "const helper = (a: string) => a.trim();",
      ].join("\n"),
    );

    const tsSymbols = extractFileOutline(tsFile);
    assert.deepEqual(
      tsSymbols.map((s) => [s.kind, s.name, s.line]),
      [
        ["interface", "FooConfig", 1],
        ["class", "FooRunner", 4],
        ["function", "startFoo", 7],
        ["const_fn", "helper", 10],
      ],
    );

    const pyFile = join(dir, "app.py");
    writeFileSync(pyFile, "class Worker:\n    async def process(self):\n        pass\n\ndef main():\n    pass\n");
    const pySymbols = extractFileOutline(pyFile);
    assert.deepEqual(
      pySymbols.map((s) => [s.kind, s.name, s.line]),
      [
        ["class", "Worker", 1],
        ["function", "process", 2],
        ["function", "main", 5],
      ],
    );

    const mdFile = join(dir, "doc.md");
    writeFileSync(mdFile, "# Title\nBody\n## Section A\n### Sub B\n");
    const mdSymbols = extractFileOutline(mdFile);
    assert.deepEqual(
      mdSymbols.map((s) => [s.kind, s.name, s.line]),
      [
        ["h1", "Title", 1],
        ["h2", "Section A", 3],
        ["h3", "Sub B", 4],
      ],
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("P2 explore_workspace composite tool and session-scoped multi-workspace prevent cross-session pollution", async () => {
  const root = mkdtempSync(join(tmpdir(), "p2-multiws-"));
  const wsDefault = join(root, "default-ws");
  const wsAlpha = join(root, "alpha-ws");
  const wsBeta = join(root, "beta-ws");
  const agyHome = join(root, "agy-home");
  mkdirSync(wsDefault, { recursive: true });
  mkdirSync(join(wsAlpha, "sub"), { recursive: true });
  mkdirSync(wsBeta, { recursive: true });

  writeFileSync(join(wsAlpha, "alpha.ts"), "export function alphaOnly() { return 'ALPHA_TOKEN'; }\n");
  writeFileSync(join(wsAlpha, "sub", "esm.mjs"), "export function subMjsHelper() { return 'SUB_MJS_TOKEN'; }\n");
  writeFileSync(join(wsBeta, "beta.ts"), "export function betaOnly() { return 'BETA_TOKEN'; }\n");

  const bridge = new AgyBridge(
    {
      bin: "agy",
      workspace: wsDefault,
      agyHome,
      modelId: "gemini",
      wireProtocol: "genai",
      holdMs: 10_000,
      callTimeoutMs: 15_000,
      maxTurnsPerSession: 50,
      sessionIdleTtlMs: 60_000,
      exposedTools: [...DEFAULT_AGY_EXPOSED_TOOLS],
    },
    { level: "silent", format: "json", requests: false, assets: false, toolCalls: false, shellCommands: false, trustProxy: false },
    {
      security: {
        allowedRoots: [wsDefault],
        deniedPaths: [],
        hitl: { enabled: false, approvalTtlSeconds: 60, protectedBranches: [], dangerousCommandPatterns: [], protectedWritePaths: [] },
      },
      workspaces: {
        alpha: { path: wsAlpha, allowedRoots: [] },
        beta: { path: wsBeta, allowedRoots: [] },
      },
    },
  );
  await bridge.start();
  const codeMode = new CodeModeManager(bridge, 10_000, { allowFetch: false });

  try {
    // Bind Session A -> alpha, Session B -> beta (isolated per Mcp-Session-Id)
    bridge.setSessionWorkspace("sess-A", "alpha");
    bridge.setSessionWorkspace("sess-B", "beta");

    const [resA, resB] = await Promise.all([
      bridge.callTool("sess-A", "explore_workspace", { Mode: "outline" }),
      bridge.callTool("sess-B", "explore_workspace", { Mode: "outline" }),
    ]);

    assert.ok(!resA.isError);
    assert.ok(!resB.isError);
    const textA = resA.content[0]?.type === "text" ? resA.content[0].text : "";
    const textB = resB.content[0]?.type === "text" ? resB.content[0].text : "";
    assert.ok(textA.includes("alphaOnly") && !textA.includes("betaOnly"));
    assert.ok(textB.includes("betaOnly") && !textB.includes("alphaOnly"));

    // Regression #3: relative Path across glob/grep/tree/outline AND .mjs included in default outline scan
    assert.ok(textA.includes("subMjsHelper"), "Directory outline should include .mjs files by default");
    const relGlob = await bridge.callTool("sess-A", "explore_workspace", { Mode: "glob", Path: "sub", Pattern: "*.mjs" });
    const relGrep = await bridge.callTool("sess-A", "explore_workspace", { Mode: "grep", Path: "sub", Pattern: "SUB_MJS_TOKEN" });
    const relTree = await bridge.callTool("sess-A", "explore_workspace", { Mode: "tree", Path: "sub" });
    const relOutline = await bridge.callTool("sess-A", "explore_workspace", { Mode: "outline", Path: "sub" });
    for (const r of [relGlob, relGrep, relTree, relOutline]) {
      assert.ok(!r.isError, `Relative explore_workspace failed: ${r.content[0]?.type === "text" ? r.content[0].text : ""}`);
    }
    assert.ok((relGlob.content[0]?.type === "text" ? relGlob.content[0].text : "").includes("esm.mjs"));
    assert.ok((relGrep.content[0]?.type === "text" ? relGrep.content[0].text : "").includes("SUB_MJS_TOKEN"));
    assert.ok((relTree.content[0]?.type === "text" ? relTree.content[0].text : "").includes("esm.mjs"));
    assert.ok((relOutline.content[0]?.type === "text" ? relOutline.content[0].text : "").includes("subMjsHelper"));

    // Session A cannot read beta.ts via read_file without Workspace override
    const blockedRead = await bridge.callTool("sess-A", "read_file", { Path: join(wsBeta, "beta.ts") });
    assert.equal(blockedRead.isError, true);

    // Regression #1: read_file, write_file, edit_file, multi_edit accept optional Workspace in schema & execution
    assert.doesNotThrow(() => validateAgyToolArgs("write_file", { Path: join(wsBeta, "w.txt"), Content: "hi", Workspace: "beta" }));
    assert.doesNotThrow(() => validateAgyToolArgs("multi_edit", { Path: join(wsBeta, "beta.ts"), Edits: [{ Target: "a", Replacement: "b" }], Workspace: "beta" }));

    const readBetaOverride = await bridge.callTool("sess-A", "read_file", {
      Path: join(wsBeta, "beta.ts"),
      Workspace: "beta",
    });
    assert.ok(!readBetaOverride.isError);
    assert.ok((readBetaOverride.content[0]?.type === "text" ? readBetaOverride.content[0].text : "").includes("BETA_TOKEN"));

    const editBetaOverride = await bridge.callTool("sess-A", "edit_file", {
      Path: join(wsBeta, "beta.ts"),
      Target: "BETA_TOKEN",
      Replacement: "BETA_EDITED",
      Workspace: "beta",
    });
    assert.ok(!editBetaOverride.isError);
    assert.ok(readFileSync(join(wsBeta, "beta.ts"), "utf8").includes("BETA_EDITED"));

    // Verify Session A is still bound to alpha after explicit Workspace overrides
    const wsListA = await bridge.callTool("sess-A", "explore_workspace", { Mode: "workspaces" });
    assert.ok((wsListA.content[0]?.type === "text" ? wsListA.content[0].text : "").includes('"activeWorkspace": "alpha"'));

    // Regression #2: Code Mode tools.glob / tools.grep resolve the session-bound workspace (alpha), not default-ws
    const cmRes = await codeMode.callTool("sess-A", "execute", {
      code: `
        const g = await tools.glob({ pattern: "**/*.ts" });
        const m = await tools.grep({ pattern: "ALPHA_TOKEN" });
        return { files: g.files, matches: m.matches.length };
      `,
    });
    assert.ok(!cmRes.isError);
    const cmText = cmRes.content[0]?.type === "text" ? cmRes.content[0].text : "";
    assert.ok(cmText.includes("alpha.ts"), `Code Mode glob should scan sess-A's alpha workspace: ${cmText}`);
    assert.ok(cmText.includes('"matches": 1'), `Code Mode grep should find ALPHA_TOKEN in sess-A's alpha workspace: ${cmText}`);

    // Verify run_command honors explicit Workspace override without mutating session
    const pwdRes = await bridge.callTool("sess-A", "run_command", {
      CommandLine: process.platform === "win32" ? "[Console]::WriteLine((Get-Location).Path)" : "pwd",
      toolSummary: "Print beta cwd",
      WaitMsBeforeAsync: 5000,
      Workspace: "beta",
    });
    assert.ok(!pwdRes.isError);
    assert.ok((pwdRes.content[0]?.type === "text" ? pwdRes.content[0].text : "").includes("beta-ws"));
  } finally {
    await codeMode.close();
    await bridge.close();
    rmSync(root, { recursive: true, force: true });
  }
});
