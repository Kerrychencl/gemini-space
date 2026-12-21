import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { executeEditFile } from "./agy-file-tools.js";
import {
  containsRedactedMarker,
  isCaseInsensitivePlatform,
  normalizeLockKey,
  redactSecrets,
  resolveSafePath,
  type PathGuardPolicy,
} from "./security.js";

test("resolveSafePath allows new files inside allowedRoots and blocks traversal/sibling prefix", () => {
  const base = mkdtempSync(join(tmpdir(), "devspace-sec-"));
  try {
    const workspace = join(base, "workspace");
    const sibling = join(base, "workspace-evil");
    mkdirSync(workspace, { recursive: true });
    mkdirSync(sibling, { recursive: true });

    const policy: PathGuardPolicy = {
      workspace,
      allowedRoots: [workspace],
      deniedPaths: ["**/.env", "**/.env.*"],
    };

    const newFile = join(workspace, "nested", "dir", "hello.txt");
    const resolved = resolveSafePath(newFile, policy);
    assert.ok(resolved.endsWith(join("nested", "dir", "hello.txt")));

    assert.throws(() => resolveSafePath(join(sibling, "secret.txt"), policy), /outside allowedRoots/);
    assert.throws(() => resolveSafePath(join(workspace, "..", "workspace-evil", "x.txt"), policy), /outside allowedRoots/);
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
});

test("resolveSafePath blocks .env but allows .env.example/.env.sample/.env.template", () => {
  const base = mkdtempSync(join(tmpdir(), "devspace-env-"));
  try {
    const policy: PathGuardPolicy = {
      workspace: base,
      allowedRoots: [base],
      deniedPaths: ["**/.env", "**/.env.*"],
    };

    assert.throws(() => resolveSafePath(join(base, ".env"), policy), /denied/);
    assert.throws(() => resolveSafePath(join(base, ".env.local"), policy), /denied/);
    assert.doesNotThrow(() => resolveSafePath(join(base, ".env.example"), policy));
    assert.doesNotThrow(() => resolveSafePath(join(base, ".env.sample"), policy));
    assert.doesNotThrow(() => resolveSafePath(join(base, ".env.template"), policy));
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
});

test("resolveSafePath blocks dangling symlinks pointing outside allowedRoots", () => {
  const base = mkdtempSync(join(tmpdir(), "devspace-sym-"));
  try {
    const workspace = join(base, "workspace");
    const outside = join(base, "outside");
    mkdirSync(workspace, { recursive: true });
    mkdirSync(outside, { recursive: true });

    const danglingLink = join(workspace, "dangling-escape");
    try {
      symlinkSync(join(outside, "nonexistent-target.txt"), danglingLink);
    } catch {
      // Skip symlink test on Windows if SeCreateSymbolicLinkPrivilege is unavailable
      return;
    }

    const policy: PathGuardPolicy = {
      workspace,
      allowedRoots: [workspace],
      deniedPaths: [],
    };
    assert.throws(() => resolveSafePath(danglingLink, policy), /outside allowedRoots/);
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
});

test("redactSecrets masks high-confidence credentials and edit_file blocks [REDACTED:...] Target", async () => {
  const base = mkdtempSync(join(tmpdir(), "devspace-redact-"));
  try {
    const raw = [
      "Authorization: Bearer abcdefghijklmnopqrstuvwxyz123456",
      "OPENAI_KEY=sk-proj-1234567890abcdefghijklmnop",
      "-----BEGIN RSA PRIVATE KEY-----",
      "MIIEowIBAAKCAQEA",
      "-----END RSA PRIVATE KEY-----",
    ].join("\n");

    const redacted = redactSecrets(raw);
    assert.ok(redacted.includes("[REDACTED:BEARER_TOKEN]"));
    assert.ok(redacted.includes("[REDACTED:API_KEY]"));
    assert.ok(redacted.includes("[REDACTED:PRIVATE_KEY]"));
    assert.ok(!redacted.includes("abcdefghijklmnopqrstuvwxyz123456"));
    assert.ok(!redacted.includes("MIIEowIBAAKCAQEA"));
    assert.equal(containsRedactedMarker(redacted), true);

    const filePath = join(base, "secret.txt");
    writeFileSync(filePath, raw, "utf8");
    await assert.rejects(
      async () =>
        await executeEditFile({
          Path: filePath,
          Target: "OPENAI_KEY=[REDACTED:API_KEY]",
          Replacement: "OPENAI_KEY=new",
        }),
      /secret redaction placeholder/,
    );
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
});

test("normalizeLockKey normalizes case on case-insensitive platforms (Windows and macOS)", () => {
  const base = mkdtempSync(join(tmpdir(), "devspace-lock-"));
  try {
    const a = normalizeLockKey(join(base, "File.txt"), base);
    const b = normalizeLockKey(join(base, "file.txt"), base);
    if (isCaseInsensitivePlatform()) {
      assert.equal(a, b);
    } else {
      assert.notEqual(a, b);
    }
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
});
