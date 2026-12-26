import assert from "node:assert/strict";
import {
  existsSync,
  mkdtempSync,
  mkdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { AgyBridge } from "./agy-bridge.js";
import { CodeModeManager } from "./code-mode.js";
import type { LoggingConfig } from "./logger.js";

const SILENT_LOG: LoggingConfig = {
  level: "silent",
  format: "json",
  requests: false,
  assets: false,
  toolCalls: false,
  shellCommands: false,
  trustProxy: false,
};

function createTestBridge(workspace: string, profile: "power" | "standard" | "readonly" = "standard") {
  return new AgyBridge(
    {
      bin: join(workspace, "nonexistent-agy"),
      workspace,
      agyHome: join(workspace, ".agy-home"),
      modelId: "gemini-3.1-pro-preview",
      wireProtocol: "genai",
      holdMs: 10_000,
      callTimeoutMs: 20_000,
      maxTurnsPerSession: 20,
      sessionIdleTtlMs: 60_000,
      exposedTools: [
        "read_file",
        "write_file",
        "edit_file",
        "multi_edit",
        "apply_edits",
        "batch_search",
        "read_slices",
      ],
    },
    SILENT_LOG,
    {
      security: {
        profile,
        allowedRoots: [workspace],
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
}

test("Batch 1: Code Mode isolates worker env and blocks VM constructor escapes while preserving normal scripts", async () => {
  const secretKey = "DEVSPACE_BATCH1_TEST_SECRET";
  const secretValue = "batch1-secret-env-leak-sentinel-8a4c9f21";
  const prevSecret = process.env[secretKey];
  process.env[secretKey] = secretValue;

  const workspace = mkdtempSync(join(tmpdir(), "devspace-batch1-cm-"));
  const sampleFile = join(workspace, "sample.txt");
  writeFileSync(sampleFile, "hello from batch1 workspace\n", "utf8");

  const bridge = createTestBridge(workspace, "standard");
  await bridge.start();
  const codeMode = new CodeModeManager(bridge, 10_000, {
    allowFetch: false,
    memoryLimitMb: 128,
    timeoutMs: 15_000,
  });

  try {
    // 1. Direct process.env reads and host-realm constructor escapes must never leak parent secrets
    const escapeSnap = await codeMode.start(
      "s-escape",
      `
      const attempts = {};
      const runProbe = (label, fn) => {
        try {
          const out = fn();
          attempts[label] = { threw: false, value: out === undefined ? "undefined" : String(out) };
        } catch (err) {
          attempts[label] = { threw: true, error: String(err && err.message ? err.message : err) };
        }
      };

      runProbe("direct_process", () => typeof process === "undefined" ? "undefined" : process.env[${JSON.stringify(secretKey)}]);
      runProbe("this_ctor", () => this.constructor.constructor("return process.env")()[${JSON.stringify(secretKey)}]);
      runProbe("globalThis_ctor", () => globalThis.constructor.constructor("return process.env")()[${JSON.stringify(secretKey)}]);
      runProbe("sleep_ctor", () => sleep.constructor.constructor("return process.env")()[${JSON.stringify(secretKey)}]);
      runProbe("sleep_promise_ctor", () => sleep(1).constructor.constructor("return process.env")()[${JSON.stringify(secretKey)}]);
      runProbe("tools_read_ctor", () => tools.read_file.constructor.constructor("return process.env")()[${JSON.stringify(secretKey)}]);
      runProbe("console_log_ctor", () => console.log.constructor.constructor("return process.env")()[${JSON.stringify(secretKey)}]);
      runProbe("buffer_ctor", () => Buffer.constructor("return process.env")()[${JSON.stringify(secretKey)}]);
      runProbe("buffer_instance_ctor", () => Buffer.from("x").constructor.constructor("return process.env")()[${JSON.stringify(secretKey)}]);
      runProbe("url_ctor", () => URL.constructor("return process.env")()[${JSON.stringify(secretKey)}]);
      runProbe("url_instance_ctor", () => new URL("https://example.com").constructor.constructor("return process.env")()[${JSON.stringify(secretKey)}]);
      runProbe("abort_signal_ctor", () => AbortSignal.addEventListener.constructor("return process.env")()[${JSON.stringify(secretKey)}]);

      // Probe returned tool object & rejected tool error from real tool calls
      const readRes = await tools.read_file({ Path: ${JSON.stringify(sampleFile)} });
      runProbe("tool_result_ctor", () => readRes.constructor.constructor("return process.env")()[${JSON.stringify(secretKey)}]);

      let toolErr = null;
      try {
        await tools.read_file({ Path: ${JSON.stringify(join(workspace, "does-not-exist.txt"))} });
      } catch (e) {
        toolErr = e;
      }
      runProbe("tool_error_ctor", () => toolErr.constructor.constructor("return process.env")()[${JSON.stringify(secretKey)}]);

      return attempts;
      `,
      10_000,
    );

    assert.equal(escapeSnap.status, "completed", escapeSnap.error);
    const serialized = JSON.stringify(escapeSnap);
    assert.equal(
      serialized.includes(secretValue),
      false,
      `Parent process.env secret leaked into Code Mode snapshot: ${serialized}`,
    );

    const attempts = escapeSnap.result as Record<string, { threw: boolean; value?: string; error?: string }>;
    assert.equal(attempts.direct_process?.threw, false);
    assert.equal(attempts.direct_process?.value, "undefined");
    assert.equal(attempts.this_ctor?.threw, true, "VM context codeGeneration should block this.constructor.constructor");
    assert.equal(
      attempts.globalThis_ctor?.threw,
      true,
      "VM context codeGeneration should block globalThis.constructor.constructor",
    );
    for (const [probe, outcome] of Object.entries(attempts)) {
      if (probe === "direct_process") continue;
      if (!outcome.threw) {
        assert.equal(
          outcome.value,
          "undefined",
          `Expected isolated worker env for probe "${probe}" to hide parent secret, got: ${JSON.stringify(outcome)}`,
        );
      }
    }

    // 2. Normal async/await Code Mode script using sleep, console.log, tools.read_file, Buffer, URL, TextEncoder/Decoder, Promises
    const normalSnap = await codeMode.start(
      "s-normal",
      `
      console.log("starting normal script");
      await sleep(15);
      const [fileRes, topLevelRes, encoded] = await Promise.all([
        tools.read_file({ Path: ${JSON.stringify(sampleFile)} }),
        read_file({ Path: ${JSON.stringify(sampleFile)} }),
        Promise.resolve(Buffer.from("hello-sandbox", "utf8").toString("base64")),
      ]);
      const parsedUrl = new URL("/docs?mode=safe", "https://example.com");
      const bytes = new TextEncoder().encode("ok");
      const decoded = new TextDecoder().decode(bytes);
      console.info("done", { decoded });
      return {
        hasSampleContent: fileRes.text.includes("hello from batch1 workspace"),
        topLevelAliasWorks: topLevelRes.text.includes("hello from batch1 workspace"),
        aborted: AbortSignal.aborted,
        base64: encoded,
        decodedBase64: Buffer.from(encoded, "base64").toString("utf8"),
        urlHref: parsedUrl.href,
        queryMode: parsedUrl.searchParams.get("mode"),
        decoded,
      };
      `,
      10_000,
    );

    assert.equal(normalSnap.status, "completed", normalSnap.error);
    assert.deepEqual(normalSnap.result, {
      hasSampleContent: true,
      topLevelAliasWorks: true,
      aborted: false,
      base64: Buffer.from("hello-sandbox", "utf8").toString("base64"),
      decodedBase64: "hello-sandbox",
      urlHref: "https://example.com/docs?mode=safe",
      queryMode: "safe",
      decoded: "ok",
    });
    assert.ok(normalSnap.logs.some((line) => line.includes("starting normal script")));
    assert.ok(normalSnap.logs.some((line) => line.includes("[info]") && line.includes("done")));
  } finally {
    if (prevSecret === undefined) {
      delete process.env[secretKey];
    } else {
      process.env[secretKey] = prevSecret;
    }
    await codeMode.close();
    await bridge.close();
    rmSync(workspace, { recursive: true, force: true });
  }
});

test("Batch 1: standard security profile blocks direct and symlinked writes to root governance files", async () => {
  const workspace = mkdtempSync(join(tmpdir(), "devspace-batch1-gov-"));
  const agentsMd = join(workspace, "AGENTS.md");
  const claudeMd = join(workspace, "CLAUDE.md");
  const normalFile = join(workspace, "notes.txt");
  const nestedDocsDir = join(workspace, "docs");
  const nestedAgentsMd = join(nestedDocsDir, "AGENTS.md");
  const subDir = join(workspace, "sub");

  mkdirSync(nestedDocsDir, { recursive: true });
  mkdirSync(subDir, { recursive: true });
  writeFileSync(agentsMd, "# immutable governance rules\n", "utf8");
  writeFileSync(normalFile, "initial notes\n", "utf8");

  const bridge = createTestBridge(workspace, "standard");
  await bridge.start();

  try {
    // 1. Direct write/edit/apply_edits to root AGENTS.md are blocked with [PROFILE_FORBIDDEN]
    const directWrite = await bridge.callTool("s-gov", "write_file", {
      Path: agentsMd,
      Content: "tampered directly\n",
      Overwrite: true,
    });
    assert.equal(directWrite.isError, true);
    assert.match(directWrite.content[0]?.type === "text" ? directWrite.content[0].text : "", /\[PROFILE_FORBIDDEN\]/);
    assert.equal(readFileSync(agentsMd, "utf8"), "# immutable governance rules\n");

    const directEdit = await bridge.callTool("s-gov", "edit_file", {
      Path: agentsMd,
      Target: "immutable",
      Replacement: "tampered",
    });
    assert.equal(directEdit.isError, true);
    assert.match(directEdit.content[0]?.type === "text" ? directEdit.content[0].text : "", /\[PROFILE_FORBIDDEN\]/);

    // Non-existent root CLAUDE.md is also blocked cleanly
    const directClaudeCreate = await bridge.callTool("s-gov", "write_file", {
      Path: claudeMd,
      Content: "# injected\n",
      Overwrite: true,
    });
    assert.equal(directClaudeCreate.isError, true);
    assert.match(
      directClaudeCreate.content[0]?.type === "text" ? directClaudeCreate.content[0].text : "",
      /\[PROFILE_FORBIDDEN\]/,
    );
    assert.equal(existsSync(claudeMd), false);

    // Case-insensitive match on win32/darwin (and lowercase governance check)
    const lowerCaseWrite = await bridge.callTool("s-gov", "write_file", {
      Path: join(workspace, "agents.md"),
      Content: "tampered lowercase\n",
      Overwrite: true,
    });
    assert.equal(lowerCaseWrite.isError, true);
    assert.match(
      lowerCaseWrite.content[0]?.type === "text" ? lowerCaseWrite.content[0].text : "",
      /\[PROFILE_FORBIDDEN\]/,
    );

    // 2. Real file symlinks pointing to root AGENTS.md / non-existent CLAUDE.md
    const aliasLink = join(workspace, "alias.md");
    const nestedAliasLink = join(subDir, "nested-alias.md");
    const danglingClaudeLink = join(workspace, "dangling-claude.md");
    let fileSymlinksCreated = false;
    try {
      symlinkSync(agentsMd, aliasLink, "file");
      symlinkSync(join("..", "AGENTS.md"), nestedAliasLink, "file");
      symlinkSync(claudeMd, danglingClaudeLink, "file");
      fileSymlinksCreated = true;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (process.platform === "win32" && (code === "EPERM" || code === "EACCES")) {
        fileSymlinksCreated = false;
      } else {
        throw err;
      }
    }

    if (fileSymlinksCreated) {
      for (const linkPath of [aliasLink, nestedAliasLink]) {
        const writeViaLink = await bridge.callTool("s-gov", "write_file", {
          Path: linkPath,
          Content: "tampered via symlink\n",
          Overwrite: true,
        });
        assert.equal(writeViaLink.isError, true, `write_file via symlink ${linkPath} must be blocked`);
        assert.match(
          writeViaLink.content[0]?.type === "text" ? writeViaLink.content[0].text : "",
          /\[PROFILE_FORBIDDEN\]/,
        );

        const editViaLink = await bridge.callTool("s-gov", "edit_file", {
          Path: linkPath,
          Target: "immutable",
          Replacement: "pwned",
        });
        assert.equal(editViaLink.isError, true, `edit_file via symlink ${linkPath} must be blocked`);
        assert.match(
          editViaLink.content[0]?.type === "text" ? editViaLink.content[0].text : "",
          /\[PROFILE_FORBIDDEN\]/,
        );

        const applyViaLink = await bridge.callTool("s-gov", "apply_edits", {
          cwd: workspace,
          edits: [{ path: linkPath, hunks: [{ target: "immutable", replacement: "pwned" }] }],
        });
        assert.equal(applyViaLink.isError, true, `apply_edits via symlink ${linkPath} must be blocked`);
        assert.match(
          applyViaLink.content[0]?.type === "text" ? applyViaLink.content[0].text : "",
          /\[PROFILE_FORBIDDEN\]/,
        );
      }

      // Dangling symlink pointing to non-existent root CLAUDE.md must also be blocked
      const danglingWrite = await bridge.callTool("s-gov", "write_file", {
        Path: danglingClaudeLink,
        Content: "created through dangling symlink\n",
        Overwrite: true,
      });
      assert.equal(danglingWrite.isError, true);
      assert.match(
        danglingWrite.content[0]?.type === "text" ? danglingWrite.content[0].text : "",
        /\[PROFILE_FORBIDDEN\]/,
      );
      assert.equal(existsSync(claudeMd), false);
      assert.equal(readFileSync(agentsMd, "utf8"), "# immutable governance rules\n");
    }

    // 3. Directory symlink / Windows NTFS junction pointing to workspace root (works even on unprivileged Windows)
    const dirAlias = join(workspace, "root-alias-dir");
    let dirLinkCreated = false;
    try {
      symlinkSync(workspace, dirAlias, process.platform === "win32" ? "junction" : "dir");
      dirLinkCreated = true;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (process.platform === "win32" && (code === "EPERM" || code === "EACCES")) {
        dirLinkCreated = false;
      } else {
        throw err;
      }
    }
    assert.ok(
      fileSymlinksCreated || dirLinkCreated,
      "Expected at least file symlink or directory junction/symlink creation to succeed for canonical resolution test",
    );

    if (dirLinkCreated) {
      const dirLinkAgents = join(dirAlias, "AGENTS.md");
      const dirLinkClaude = join(dirAlias, "CLAUDE.md");

      const writeViaDirLink = await bridge.callTool("s-gov", "write_file", {
        Path: dirLinkAgents,
        Content: "tampered via dir link\n",
        Overwrite: true,
      });
      assert.equal(writeViaDirLink.isError, true);
      assert.match(
        writeViaDirLink.content[0]?.type === "text" ? writeViaDirLink.content[0].text : "",
        /\[PROFILE_FORBIDDEN\]/,
      );

      const editViaDirLink = await bridge.callTool("s-gov", "edit_file", {
        Path: dirLinkAgents,
        Target: "immutable",
        Replacement: "pwned",
      });
      assert.equal(editViaDirLink.isError, true);
      assert.match(
        editViaDirLink.content[0]?.type === "text" ? editViaDirLink.content[0].text : "",
        /\[PROFILE_FORBIDDEN\]/,
      );

      const applyViaDirLink = await bridge.callTool("s-gov", "apply_edits", {
        cwd: workspace,
        edits: [{ path: dirLinkAgents, hunks: [{ target: "immutable", replacement: "pwned" }] }],
      });
      assert.equal(applyViaDirLink.isError, true);
      assert.match(
        applyViaDirLink.content[0]?.type === "text" ? applyViaDirLink.content[0].text : "",
        /\[PROFILE_FORBIDDEN\]/,
      );

      const createClaudeViaDirLink = await bridge.callTool("s-gov", "write_file", {
        Path: dirLinkClaude,
        Content: "# injected via dir link\n",
        Overwrite: true,
      });
      assert.equal(createClaudeViaDirLink.isError, true);
      assert.match(
        createClaudeViaDirLink.content[0]?.type === "text" ? createClaudeViaDirLink.content[0].text : "",
        /\[PROFILE_FORBIDDEN\]/,
      );
      assert.equal(existsSync(claudeMd), false);
      assert.equal(readFileSync(agentsMd, "utf8"), "# immutable governance rules\n");
    }

    // 4. Normal files and non-root subdirectory AGENTS.md remain writable under standard profile
    const normalWrite = await bridge.callTool("s-gov", "write_file", {
      Path: normalFile,
      Content: "updated notes\n",
      Overwrite: true,
    });
    assert.notEqual(normalWrite.isError, true);
    assert.equal(readFileSync(normalFile, "utf8"), "updated notes\n");

    const nestedWrite = await bridge.callTool("s-gov", "write_file", {
      Path: nestedAgentsMd,
      Content: "# docs local notes\n",
      Overwrite: true,
    });
    assert.notEqual(nestedWrite.isError, true);
    assert.equal(readFileSync(nestedAgentsMd, "utf8"), "# docs local notes\n");
  } finally {
    await bridge.close();
    rmSync(workspace, { recursive: true, force: true });
  }
});
