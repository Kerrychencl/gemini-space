import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { computeContentHash, executeMultiEditFile } from "./agy-file-tools.js";
import { validateAgyToolArgs } from "./agy-tool-schemas.js";

test("P1 multi_edit applies non-overlapping edits atomically, preserves CRLF, and chains ContentHash", () => {
  const dir = mkdtempSync(join(tmpdir(), "p3-multiedit-"));
  const file = join(dir, "sample.ts");
  try {
    const initial = "const a = 1;\r\nconst b = 2;\r\nconst c = 3;\r\n";
    writeFileSync(file, initial, "utf8");
    const hash1 = computeContentHash(readFileSync(file));

    let beforeWriteCalls = 0;
    const res1 = executeMultiEditFile(
      {
        Path: file,
        ExpectedHash: hash1,
        Edits: [
          { Target: "const a = 1;", Replacement: "const a = 10;" },
          { Target: "const c = 3;", Replacement: "const c = 30;" },
        ],
      },
      {
        policy: { workspace: dir, allowedRoots: [dir] },
        onBeforeWrite: () => {
          beforeWriteCalls += 1;
        },
      },
    );

    assert.equal(beforeWriteCalls, 1);
    assert.equal(readFileSync(file, "utf8"), "const a = 10;\r\nconst b = 2;\r\nconst c = 30;\r\n");
    const m = /ContentHash: ([a-f0-9]{12})/.exec(res1.text);
    assert.ok(m, `Expected ContentHash in output: ${res1.text}`);

    // Chain second edit using returned ContentHash
    executeMultiEditFile(
      {
        Path: file,
        ExpectedHash: m[1],
        Edits: [{ Target: "const b = 2;", Replacement: "const b = 20;" }],
      },
      { policy: { workspace: dir, allowedRoots: [dir] } },
    );
    assert.equal(readFileSync(file, "utf8"), "const a = 10;\r\nconst b = 20;\r\nconst c = 30;\r\n");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("P1 multi_edit aborts atomically on overlap, missing target, ambiguity, or hash conflict", () => {
  const dir = mkdtempSync(join(tmpdir(), "p3-multiedit-fail-"));
  const file = join(dir, "sample.txt");
  try {
    const original = "alpha beta gamma\nalpha delta\n";
    writeFileSync(file, original, "utf8");
    let beforeWriteCalls = 0;
    const opts = {
      policy: { workspace: dir, allowedRoots: [dir] },
      onBeforeWrite: () => {
        beforeWriteCalls += 1;
      },
    };

    // 1. Overlap
    assert.throws(
      () =>
        executeMultiEditFile(
          {
            Path: file,
            Edits: [
              { Target: "alpha beta", Replacement: "X" },
              { Target: "beta gamma", Replacement: "Y" },
            ],
          },
          opts,
        ),
      /overlapping edits detected/,
    );

    // 2. Missing second target
    assert.throws(
      () =>
        executeMultiEditFile(
          {
            Path: file,
            Edits: [
              { Target: "beta", Replacement: "BETA" },
              { Target: "nonexistent", Replacement: "NOPE" },
            ],
          },
          opts,
        ),
      /Edits\[1\] target not found/,
    );

    // 3. Ambiguous match without AllowMultiple
    assert.throws(
      () =>
        executeMultiEditFile(
          {
            Path: file,
            Edits: [{ Target: "alpha", Replacement: "ALPHA" }],
          },
          opts,
        ),
      /matched 2 times/,
    );

    // 4. ExpectedHash mismatch
    assert.throws(
      () =>
        executeMultiEditFile(
          {
            Path: file,
            ExpectedHash: "000000000000",
            Edits: [{ Target: "beta", Replacement: "BETA" }],
          },
          opts,
        ),
      /ExpectedHash/,
    );

    // 5. DryRun does not modify disk or trigger snapshot
    const dryRes = executeMultiEditFile(
      {
        Path: file,
        DryRun: true,
        Edits: [{ Target: "beta", Replacement: "BETA" }],
      },
      opts,
    );
    assert.ok(dryRes.text.includes("DryRun succeeded"));

    assert.equal(beforeWriteCalls, 0);
    assert.equal(readFileSync(file, "utf8"), original);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("P1 validateAgyToolArgs validates array schema for multi_edit", () => {
  assert.throws(
    () => validateAgyToolArgs("multi_edit", { Path: "/workspace/a.ts", Edits: [] }),
    /minItems/,
  );
  assert.throws(
    () => validateAgyToolArgs("multi_edit", { Path: "/workspace/a.ts", Edits: [{ Target: "a" }] }),
    /missing property 'Replacement'/,
  );
  assert.doesNotThrow(() =>
    validateAgyToolArgs("multi_edit", {
      Path: "/workspace/a.ts",
      Edits: [{ Target: "a", Replacement: "b" }],
    }),
  );
});
