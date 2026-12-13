import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { AgyBridge } from "./agy-bridge.js";
import { runBatchSearch } from "./agy-fast/tools/batch-search.js";
import { computeContentHash, executeEditFile, executeMultiEditFile } from "./agy-file-tools.js";
import { executeCodeModeGrep } from "./code-mode-search.js";
import { executeFastTool } from "./fast-tools.js";
import { checkRegexSafety } from "./regex-guard.js";

test("batch2: edit_file trailing-whitespace fallback preserves UTF-8 BOM and CRLF without relaxing leading indent", async () => {
  const dir = mkdtempSync(join(tmpdir(), "devspace-b2-tws-"));
  const file = join(dir, "sample.ts");
  try {
    // UTF-8 BOM + CRLF + trailing spaces/tabs
    const bom = Buffer.from([0xef, 0xbb, 0xbf]);
    const body = "  const a = 1;   \r\n  const b = 2;\t\r\n  const c = 3;\r\n";
    writeFileSync(file, Buffer.concat([bom, Buffer.from(body, "utf8")]));

    // 1. Trailing-whitespace fallback succeeds for multi-line block and preserves BOM + CRLF
    await executeEditFile(
      {
        Path: file,
        Target: "  const a = 1;\n  const b = 2;",
        Replacement: "  const a = 10;\n  const b = 20;",
      },
      { policy: { workspace: dir, allowedRoots: [dir] } },
    );

    const updatedBytes = readFileSync(file);
    assert.equal(updatedBytes[0], 0xef);
    assert.equal(updatedBytes[1], 0xbb);
    assert.equal(updatedBytes[2], 0xbf);
    assert.equal(
      updatedBytes.subarray(3).toString("utf8"),
      "  const a = 10;\r\n  const b = 20;\r\n  const c = 3;\r\n",
    );

    // 2. Leading indentation mismatch MUST NOT match (4 spaces vs 2 spaces, or tab vs spaces)
    let beforeWriteCalls = 0;
    await assert.rejects(
      async () =>
        await executeEditFile(
          {
            Path: file,
            Target: "    const a = 10;\n    const b = 20;",
            Replacement: "    const a = 99;",
          },
          {
            policy: { workspace: dir, allowedRoots: [dir] },
            onBeforeWrite: () => {
              beforeWriteCalls += 1;
            },
          },
        ),
      /target content not found/,
    );
    assert.equal(beforeWriteCalls, 0);

    await assert.rejects(
      async () =>
        await executeEditFile(
          {
            Path: file,
            Target: "\tconst a = 10;\n\tconst b = 20;",
            Replacement: "\tconst a = 99;",
          },
          { policy: { workspace: dir, allowedRoots: [dir] } },
        ),
      /tabs vs spaces/,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("batch2: edit_file not-found diagnostics return closest lines, empty-file hint, tab/space hint, and redact secrets", async () => {
  const dir = mkdtempSync(join(tmpdir(), "devspace-b2-diag-"));
  const secretFile = join(dir, "config.ts");
  const emptyFile = join(dir, "empty.ts");
  const rawSecret = "sk-proj-abcdefghijklmnopqrstuvwxyz1234567890";
  try {
    writeFileSync(
      secretFile,
      [
        "export const config = {",
        `\tapiKey: "${rawSecret}",`,
        "\tendpoint: 'https://example.test/v1',",
        "};",
        "",
      ].join("\n"),
      "utf8",
    );
    writeFileSync(emptyFile, "", "utf8");

    // 1. Closest line preview must redact secret and report tab/space mismatch
    let errMsg = "";
    try {
      await executeEditFile(
        {
          Path: secretFile,
          Target: `  apiKey: "${rawSecret}",`,
          Replacement: '  apiKey: "replaced",',
        },
        { policy: { workspace: dir, allowedRoots: [dir] } },
      );
      assert.fail("Expected executeEditFile to reject");
    } catch (err) {
      errMsg = err instanceof Error ? err.message : String(err);
    }
    assert.match(errMsg, /closest lines:/);
    assert.match(errMsg, /L2:/);
    assert.match(errMsg, /tabs vs spaces/);
    assert.match(errMsg, /\[REDACTED:API_KEY\]/);
    assert.equal(errMsg.includes(rawSecret), false, "Raw secret must never leak in error message");

    // 2. Empty file hint
    await assert.rejects(
      async () =>
        await executeEditFile(
          { Path: emptyFile, Target: "const x = 1;", Replacement: "const x = 2;" },
          { policy: { workspace: dir, allowedRoots: [dir] } },
        ),
      /file is empty/,
    );

    // 3. [REDACTED:...] placeholder blocked on both strict and trailing-ws paths (and in multi_edit)
    const redactedFile = join(dir, "redacted.txt");
    writeFileSync(redactedFile, "API_KEY=[REDACTED:API_KEY]   \n", "utf8");
    await assert.rejects(
      async () =>
        await executeEditFile(
          {
            Path: redactedFile,
            Target: "API_KEY=[REDACTED:API_KEY]",
            Replacement: "API_KEY=plain",
          },
          { policy: { workspace: dir, allowedRoots: [dir] } },
        ),
      /secret redaction placeholder/,
    );
    await assert.rejects(
      async () =>
        await executeMultiEditFile(
          {
            Path: redactedFile,
            Edits: [{ Target: "API_KEY=[REDACTED:API_KEY]", Replacement: "API_KEY=plain" }],
          },
          { policy: { workspace: dir, allowedRoots: [dir] } },
        ),
      /secret redaction placeholder/,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("batch2: shared regex-guard protects batch_search and code-mode grep without blocking valid sibling queries", async () => {
  // Unit checks on checkRegexSafety
  assert.equal(checkRegexSafety("(a+)+$").ok, false);
  assert.equal(checkRegexSafety("(.*a){5}").ok, false);
  assert.equal(checkRegexSafety("(a|aa)+").ok, false);
  assert.equal(checkRegexSafety("(\\w|\\d)+").ok, false);
  assert.equal(checkRegexSafety("[unclosed").ok, false);
  assert.equal(checkRegexSafety("a".repeat(501)).ok, false);

  assert.equal(checkRegexSafety("Bearer|escaped").ok, true);
  assert.equal(checkRegexSafety("(foo|bar)+").ok, true);
  assert.equal(checkRegexSafety("(\\r\\n|\\n)+").ok, true);
  assert.equal(checkRegexSafety("function\\s+\\w+\\(").ok, true);

  const dir = mkdtempSync(join(tmpdir(), "devspace-b2-redos-"));
  try {
    writeFileSync(join(dir, "sample.ts"), "export function greetUser() { return 'hello'; }\n", "utf8");

    // batch_search rejects ReDoS regex while sibling text & valid regex queries succeed
    const res = await runBatchSearch({
      cwd: dir,
      queries: [
        { type: "regex", pattern: "(a+)+$" },
        { type: "text", pattern: "greetUser" },
        { type: "regex", pattern: "function\\s+greet\\w+" },
      ],
    });
    assert.match(res.text, /ERROR:.*ReDoS guard/);
    assert.match(res.text, /greetUser/);
    assert.match(res.text, /sample\.ts/);

    // code-mode grep rejects both nested quantifiers and overlapping quantified alternation
    const policy = { workspace: dir, allowedRoots: [dir] };
    assert.throws(() => executeCodeModeGrep({ pattern: "(a+)+$" }, policy), /ReDoS guard/);
    assert.throws(() => executeCodeModeGrep({ pattern: "(a|aa)+" }, policy), /ReDoS guard/);
    const okGrep = executeCodeModeGrep({ pattern: "function\\s+greet\\w+" }, policy);
    assert.equal(okGrep.matches.length, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("batch2: edit_file and multi_edit consistency (ExpectedHash, zero phantom snapshots) and apply_edits error redaction", async () => {
  const dir = mkdtempSync(join(tmpdir(), "devspace-b2-consist-"));
  const file = join(dir, "app.ts");
  const rawSecret = "sk-proj-zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz9999";
  try {
    writeFileSync(file, `const token = "${rawSecret}";\nconst count = 1;\n`, "utf8");
    const validHash = computeContentHash(readFileSync(file));

    let editBeforeWrites = 0;
    let multiBeforeWrites = 0;

    // ExpectedHash mismatch triggers zero onBeforeWrite calls in both tools
    await assert.rejects(
      async () =>
        await executeEditFile(
          { Path: file, ExpectedHash: "000000000000", Target: "const count = 1;", Replacement: "const count = 2;" },
          { policy: { workspace: dir, allowedRoots: [dir] }, onBeforeWrite: () => { editBeforeWrites += 1; } },
        ),
      /ExpectedHash/,
    );
    await assert.rejects(
      async () =>
        await executeMultiEditFile(
          { Path: file, ExpectedHash: "000000000000", Edits: [{ Target: "const count = 1;", Replacement: "const count = 2;" }] },
          { policy: { workspace: dir, allowedRoots: [dir] }, onBeforeWrite: () => { multiBeforeWrites += 1; } },
        ),
      /ExpectedHash/,
    );
    assert.equal(editBeforeWrites, 0);
    assert.equal(multiBeforeWrites, 0);

    // Overlapping Edits trigger zero onBeforeWrite calls in both tools
    await assert.rejects(
      async () =>
        await executeEditFile(
          {
            Path: file,
            ExpectedHash: validHash,
            Edits: [
              { Target: "const count", Replacement: "let count" },
              { Target: "count = 1;", Replacement: "count = 2;" },
            ],
          },
          { policy: { workspace: dir, allowedRoots: [dir] }, onBeforeWrite: () => { editBeforeWrites += 1; } },
        ),
      /overlap/,
    );
    await assert.rejects(
      async () =>
        await executeMultiEditFile(
          {
            Path: file,
            ExpectedHash: validHash,
            Edits: [
              { Target: "const count", Replacement: "let count" },
              { Target: "count = 1;", Replacement: "count = 2;" },
            ],
          },
          { policy: { workspace: dir, allowedRoots: [dir] }, onBeforeWrite: () => { multiBeforeWrites += 1; } },
        ),
      /overlapping edits detected/,
    );
    assert.equal(editBeforeWrites, 0);
    assert.equal(multiBeforeWrites, 0);

    // apply_edits via executeFastTool redacts secrets in closest-line mismatch hints
    const applyRes = await executeFastTool(
      "apply_edits",
      {
        cwd: dir,
        edits: [
          {
            path: "app.ts",
            hunks: [{ target: `const token = "${rawSecret}_MISMATCH";`, replacement: 'const token = "x";' }],
          },
        ],
      },
      {
        mcpSessionId: "test-session",
        workspace: dir,
        holdMs: 1_000,
        policy: { workspace: dir, allowedRoots: [dir] },
        withFileWriteLock: async (_p, fn) => fn(),
      },
    );
    assert.equal(applyRes.isError, true);
    const outText = (applyRes.content[0] as { text: string }).text;
    assert.equal(outText.includes(rawSecret), false, "apply_edits error output must redact secrets");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("batch2 review fixes: trailing-newline fallback, apply_edits REDACTED guard & maxVerifyChars, and bridge catch redaction", async () => {
  const dir = mkdtempSync(join(tmpdir(), "devspace-b2-fixes-"));
  const wsFile = join(dir, "trailing-nl.ts");
  const redactedFile = join(dir, "redacted.ts");
  const verifyFile = join(dir, "verify.ts");
  try {
    // 1. Trailing-whitespace fallback with Target ending in \n must NOT swallow whitespace on the following blank line
    writeFileSync(wsFile, "  const a = 1;   \n   \n  const b = 2;\n", "utf8");
    await executeEditFile(
      {
        Path: wsFile,
        Target: "  const a = 1;\n",
        Replacement: "  const a = 42;\n",
      },
      { policy: { workspace: dir, allowedRoots: [dir] } },
    );
    assert.equal(readFileSync(wsFile, "utf8"), "  const a = 42;\n   \n  const b = 2;\n");

    // 2. apply_edits blocks [REDACTED:...] in hunk target without firing onBeforeWrite
    writeFileSync(redactedFile, "API_KEY=[REDACTED:API_KEY]\n", "utf8");
    let beforeWriteCalls = 0;
    const blockedRes = await executeFastTool(
      "apply_edits",
      {
        cwd: dir,
        edits: [
          {
            path: "redacted.ts",
            hunks: [{ target: "API_KEY=[REDACTED:API_KEY]", replacement: "API_KEY=plain" }],
          },
        ],
      },
      {
        mcpSessionId: "test-session",
        workspace: dir,
        holdMs: 1_000,
        policy: { workspace: dir, allowedRoots: [dir] },
        onBeforeWrite: () => {
          beforeWriteCalls += 1;
        },
        withFileWriteLock: async (_p, fn) => fn(),
      },
    );
    assert.equal(blockedRes.isError, true);
    assert.match((blockedRes.content[0] as { text: string }).text, /secret redaction placeholder/);
    assert.equal(beforeWriteCalls, 0);

    // 3. apply_edits honors maxVerifyChars up to 24000 (not clamped to 7500)
    writeFileSync(verifyFile, "export const v = 1;\n", "utf8");
    const verifyRes = await executeFastTool(
      "apply_edits",
      {
        cwd: dir,
        edits: [
          {
            path: "verify.ts",
            hunks: [{ target: "v = 1", replacement: "v = 2" }],
          },
        ],
        verify: `node -e "for (let i = 0; i < 140; i++) console.error('ERR_' + i + ': ' + 'X'.repeat(65)); process.exit(1)"`,
        maxVerifyChars: 12_000,
      },
      {
        mcpSessionId: "test-session",
        workspace: dir,
        holdMs: 10_000,
        policy: { workspace: dir, allowedRoots: [dir] },
        withFileWriteLock: async (_p, fn) => fn(),
      },
    );
    const verifyText = (verifyRes.content[0] as { text: string }).text;
    assert.match(verifyText, /Verify \[FAIL/);
    assert.ok(verifyText.length > 8_500, `Expected verify output > 8500 chars, got ${verifyText.length}`);

    // 4. AgyBridge.callTool redacts secrets in caught error messages
    const rawSecret = "sk-proj-secretvalue1234567890abcdefghijklmnop";
    const bridge = new AgyBridge(
      {
        bin: join(dir, "nonexistent-agy"),
        workspace: dir,
        agyHome: join(dir, ".agy-home"),
        modelId: "unused",
        wireProtocol: "genai",
        holdMs: 2_000,
        callTimeoutMs: 5_000,
        maxTurnsPerSession: 10,
        sessionIdleTtlMs: 60_000,
        exposedTools: ["read_file"],
      },
      {
        level: "error",
        format: "json",
        requests: false,
        assets: false,
        toolCalls: false,
        shellCommands: false,
        trustProxy: false,
      },
      {
        security: {
          profile: "power",
          allowedRoots: [dir],
          deniedPaths: [],
          hitl: {
            enabled: false,
            approvalTtlSeconds: 300,
            protectedBranches: [],
            dangerousCommandPatterns: [],
            protectedWritePaths: [],
          },
        },
      },
    );
    await bridge.start();
    try {
      const errRes = await bridge.callTool("s-redact", "read_file", {
        Path: join(dir, "..", rawSecret),
      });
      assert.equal(errRes.isError, true);
      const errText = (errRes.content[0] as { text: string }).text;
      assert.equal(errText.includes(rawSecret), false, "Bridge error must redact secrets");
      assert.match(errText, /\[REDACTED:API_KEY\]/);
    } finally {
      await bridge.close();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
