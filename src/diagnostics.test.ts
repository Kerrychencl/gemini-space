import assert from "node:assert/strict";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { isAbsolute, join } from "node:path";
import { test } from "node:test";
import {
  executeRunDiagnostics,
  parseDiagnosticOutput,
  sanitizeDiagnosticPaths,
} from "./diagnostics.js";

test("P1 parseDiagnosticOutput parses tsc, ruff, pytest, eslint, and generic outputs", () => {
  const tsc = parseDiagnosticOutput(
    "tsc",
    "src/a.ts(10,3): error TS2322: Type 'number' is not assignable to type 'string'.\nsrc/b.ts(2,1): warning TS6133: unused",
  );
  assert.equal(tsc.length, 2);
  assert.equal(tsc[0]?.code, "TS2322");
  assert.equal(tsc[0]?.line, 10);
  assert.equal(tsc[1]?.severity, "warning");

  const ruff = parseDiagnosticOutput("ruff", "app.py:5:1: F401 unused import\napp.py:9:1: W291 trailing whitespace");
  assert.equal(ruff.length, 2);
  assert.equal(ruff[0]?.severity, "error");
  assert.equal(ruff[1]?.severity, "warning");

  const pytest = parseDiagnosticOutput("pytest", "FAILED tests/test_x.py::test_add - AssertionError: 1 != 2");
  assert.equal(pytest.length, 1);
  assert.equal(pytest[0]?.code, "FAILED");

  const eslint = parseDiagnosticOutput("eslint", "/w/a.js:3:7: Unexpected console [Warning/no-console]");
  assert.equal(eslint.length, 1);
  assert.equal(eslint[0]?.code, "no-console");
  assert.equal(eslint[0]?.severity, "warning");
});

test("P1 sanitizeDiagnosticPaths blocks argument injection and enforces absolute PathGuard paths", () => {
  const dir = mkdtempSync(join(tmpdir(), "p3-diag-paths-"));
  try {
    writeFileSync(join(dir, "ok.ts"), "export const x = 1;\n");
    const policy = { workspace: dir, allowedRoots: [dir] };

    assert.throws(
      () => sanitizeDiagnosticPaths(["--exec=evil"], dir, policy),
      /argument injection/,
    );
    assert.throws(
      () => sanitizeDiagnosticPaths(["-rf"], dir, policy),
      /argument injection/,
    );
    assert.throws(
      () => sanitizeDiagnosticPaths(["../outside.ts"], dir, policy),
      /outside allowedRoots/,
    );

    const safe = sanitizeDiagnosticPaths(["ok.ts"], dir, policy);
    assert.equal(safe.length, 1);
    assert.ok(isAbsolute(safe[0]!));
    assert.ok(!safe[0]!.startsWith("-"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("P1 executeRunDiagnostics truncates issues, saves raw output, and supports parserFallback", async () => {
  const dir = mkdtempSync(join(tmpdir(), "p3-diag-run-"));
  const stateDir = join(dir, ".state");
  try {
    const res = await executeRunDiagnostics(
      { Profile: "mock-tsc", MaxIssues: 2 },
      {
        workspace: dir,
        stateRoot: stateDir,
        sessionUuid: "sess-1",
        holdMs: 10_000,
        policy: { workspace: dir, allowedRoots: [dir] },
        config: {
          enabled: true,
          timeoutMs: 5_000,
          maxIssues: 50,
          profiles: {
            "mock-tsc": {
              command: [
                process.execPath,
                "-e",
                "console.log('a.ts(1,1): warning TS1000: w1'); console.log('b.ts(2,1): error TS2000: e1'); console.log('c.ts(3,1): error TS2001: e2'); process.exit(1);",
              ],
              parser: "tsc",
            },
          },
        },
      },
    );

    assert.equal(res.data.exitCode, 1);
    assert.equal(res.data.totalIssues, 3);
    assert.equal(res.data.truncated, true);
    assert.equal(res.data.issues.length, 2);
    // Errors sorted before warnings
    assert.equal(res.data.issues[0]?.severity, "error");
    assert.equal(res.data.issues[1]?.severity, "error");
    assert.ok(res.data.rawOutputPath && existsSync(res.data.rawOutputPath));

    // Parser fallback when non-zero exit with unparseable output
    const fb = await executeRunDiagnostics(
      { Profile: "mock-crash" },
      {
        workspace: dir,
        stateRoot: stateDir,
        sessionUuid: "sess-1",
        holdMs: 10_000,
        policy: { workspace: dir, allowedRoots: [dir] },
        config: {
          enabled: true,
          timeoutMs: 5_000,
          maxIssues: 50,
          profiles: {
            "mock-crash": {
              command: [process.execPath, "-e", "console.error('Fatal config error'); process.exit(2);"],
              parser: "tsc",
            },
          },
        },
      },
    );
    assert.equal(fb.data.parserFallback, true);
    assert.ok(fb.data.fallbackTail?.includes("Fatal config error"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
