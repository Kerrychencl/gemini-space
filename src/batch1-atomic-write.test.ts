import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  chmodSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import {
  executeEditFile,
  executeMultiEditFile,
  executeWriteFile,
} from "./agy-file-tools.js";

function sha256(buf: Buffer): string {
  return createHash("sha256").update(buf).digest("hex");
}

function listTempFiles(dir: string): string[] {
  return readdirSync(dir).filter((name) => name.startsWith(".devspace-tmp-"));
}

test("batch1-atomic-write: write_file, edit_file, and multi_edit preserve BOM, CRLF, and POSIX mode with zero leftover temp files", async () => {
  const dir = mkdtempSync(join(tmpdir(), "devspace-atomic-bom-"));
  const utf8File = join(dir, "script.sh");
  const utf16File = join(dir, "wide.txt");
  const policy = { workspace: dir, allowedRoots: [dir] };

  try {
    const utf8Bom = Buffer.from([0xef, 0xbb, 0xbf]);
    const initialUtf8 = "line1=alpha\r\nline2=beta\r\nline3=gamma\r\n";
    writeFileSync(utf8File, Buffer.concat([utf8Bom, Buffer.from(initialUtf8, "utf8")]));
    if (process.platform !== "win32") {
      chmodSync(utf8File, 0o751);
    }

    // 1. edit_file preserves UTF-8 BOM, CRLF, and POSIX mode
    await executeEditFile(
      {
        Path: utf8File,
        Target: "line2=beta",
        Replacement: "line2=BETA\nline2b=DELTA",
      },
      { policy },
    );

    const afterEdit = readFileSync(utf8File);
    assert.deepEqual(afterEdit.subarray(0, 3), utf8Bom);
    assert.equal(
      afterEdit.subarray(3).toString("utf8"),
      "line1=alpha\r\nline2=BETA\r\nline2b=DELTA\r\nline3=gamma\r\n",
    );
    if (process.platform !== "win32") {
      assert.equal(statSync(utf8File).mode & 0o777, 0o751);
    }
    assert.deepEqual(listTempFiles(dir), []);

    // 2. multi_edit preserves UTF-8 BOM, CRLF, and POSIX mode
    await executeMultiEditFile(
      {
        Path: utf8File,
        Edits: [
          { Target: "line1=alpha", Replacement: "line1=ALPHA" },
          { Target: "line3=gamma", Replacement: "line3=GAMMA" },
        ],
      },
      { policy },
    );

    const afterMulti = readFileSync(utf8File);
    assert.deepEqual(afterMulti.subarray(0, 3), utf8Bom);
    assert.equal(
      afterMulti.subarray(3).toString("utf8"),
      "line1=ALPHA\r\nline2=BETA\r\nline2b=DELTA\r\nline3=GAMMA\r\n",
    );
    if (process.platform !== "win32") {
      assert.equal(statSync(utf8File).mode & 0o777, 0o751);
    }
    assert.deepEqual(listTempFiles(dir), []);

    // 3. write_file Append preserves existing UTF-8 BOM, CRLF, and POSIX mode
    await executeWriteFile(
      {
        Path: utf8File,
        Content: "line4=OMEGA\r\n",
        Append: true,
      },
      { policy },
    );

    const afterAppend = readFileSync(utf8File);
    assert.deepEqual(afterAppend.subarray(0, 3), utf8Bom);
    assert.equal(
      afterAppend.subarray(3).toString("utf8"),
      "line1=ALPHA\r\nline2=BETA\r\nline2b=DELTA\r\nline3=GAMMA\r\nline4=OMEGA\r\n",
    );
    if (process.platform !== "win32") {
      assert.equal(statSync(utf8File).mode & 0o777, 0o751);
    }
    assert.deepEqual(listTempFiles(dir), []);

    // 4. write_file Overwrite preserves explicit BOM/CRLF content and POSIX mode
    const overwriteContent = "\uFEFFfresh1\r\nfresh2\r\n";
    await executeWriteFile(
      {
        Path: utf8File,
        Content: overwriteContent,
        Overwrite: true,
      },
      { policy },
    );

    const afterOverwrite = readFileSync(utf8File);
    assert.deepEqual(afterOverwrite.subarray(0, 3), utf8Bom);
    assert.equal(afterOverwrite.subarray(3).toString("utf8"), "fresh1\r\nfresh2\r\n");
    if (process.platform !== "win32") {
      assert.equal(statSync(utf8File).mode & 0o777, 0o751);
    }
    assert.deepEqual(listTempFiles(dir), []);

    // 5. edit_file preserves UTF-16LE BOM and CRLF
    const utf16LeBom = Buffer.from([0xff, 0xfe]);
    writeFileSync(
      utf16File,
      Buffer.concat([utf16LeBom, Buffer.from("hello\r\nworld\r\n", "utf16le")]),
    );
    await executeEditFile(
      {
        Path: utf16File,
        Target: "world",
        Replacement: "atomic\nworld",
      },
      { policy },
    );
    const afterUtf16 = readFileSync(utf16File);
    assert.deepEqual(afterUtf16.subarray(0, 2), utf16LeBom);
    assert.equal(afterUtf16.subarray(2).toString("utf16le"), "hello\r\natomic\r\nworld\r\n");
    assert.deepEqual(listTempFiles(dir), []);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("batch1-atomic-write: large writes (>256 KiB) persist 100% of bytes with exact length and SHA-256 match", async () => {
  const dir = mkdtempSync(join(tmpdir(), "devspace-atomic-large-"));
  const largeFile = join(dir, "large-payload.txt");
  const policy = { workspace: dir, allowedRoots: [dir] };

  try {
    // Build >320 KiB deterministic UTF-8 payload (ASCII + multibyte Unicode)
    const linesA: string[] = [];
    for (let i = 0; i < 4500; i += 1) {
      linesA.push(`row-${String(i).padStart(5, "0")}: payload-alpha-漢字-${"x".repeat(52)}`);
    }
    const payloadA = `${linesA.join("\n")}\n`;
    const expectedA = Buffer.from(payloadA, "utf8");
    assert.ok(expectedA.length > 256 * 1024, `expected payload > 256 KiB, got ${expectedA.length}`);

    // Create new large file atomically
    await executeWriteFile({ Path: largeFile, Content: payloadA }, { policy });
    const persistedA = readFileSync(largeFile);
    assert.equal(persistedA.length, expectedA.length);
    assert.equal(sha256(persistedA), sha256(expectedA));
    assert.deepEqual(listTempFiles(dir), []);

    // Overwrite existing file with a different >380 KiB payload
    const linesB: string[] = [];
    for (let i = 0; i < 5200; i += 1) {
      linesB.push(`entry-${String(i).padStart(5, "0")}: beta-verify-🚀-${"y".repeat(56)}`);
    }
    const payloadB = `${linesB.join("\n")}\n`;
    const expectedB = Buffer.from(payloadB, "utf8");
    assert.ok(expectedB.length > 256 * 1024, `expected overwrite payload > 256 KiB, got ${expectedB.length}`);

    await executeWriteFile(
      { Path: largeFile, Content: payloadB, Overwrite: true },
      { policy },
    );
    const persistedB = readFileSync(largeFile);
    assert.equal(persistedB.length, expectedB.length);
    assert.equal(sha256(persistedB), sha256(expectedB));
    assert.deepEqual(listTempFiles(dir), []);

    // Edit middle of large file via edit_file and verify full SHA-256
    const targetLine = `entry-02500: beta-verify-🚀-${"y".repeat(56)}`;
    const replacementLine = `entry-02500: UPDATED-ATOMIC-🚀-${"z".repeat(56)}`;
    await executeEditFile(
      { Path: largeFile, Target: targetLine, Replacement: replacementLine },
      { policy },
    );
    const expectedC = Buffer.from(payloadB.replace(targetLine, replacementLine), "utf8");
    const persistedC = readFileSync(largeFile);
    assert.equal(persistedC.length, expectedC.length);
    assert.equal(sha256(persistedC), sha256(expectedC));
    assert.deepEqual(listTempFiles(dir), []);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("batch1-atomic-write: failed writes return errors, keep siblings and existing files intact, and leave zero stray temp files", async () => {
  const dir = mkdtempSync(join(tmpdir(), "devspace-atomic-fail-"));
  const subDir = join(dir, "existing-dir");
  const siblingFile = join(dir, "sibling.txt");
  const protectedFile = join(dir, "readonly.txt");
  const policy = { workspace: dir, allowedRoots: [dir] };

  try {
    mkdirSync(subDir);
    const siblingContent = "important sibling data\n";
    writeFileSync(siblingFile, siblingContent, "utf8");
    const siblingHash = sha256(readFileSync(siblingFile));

    // 1. Target path is an existing directory
    await assert.rejects(
      async () =>
        await executeWriteFile(
          { Path: subDir, Content: "should fail", Overwrite: true },
          { policy },
        ),
      /is a directory/,
    );
    await assert.rejects(
      async () =>
        await executeEditFile(
          { Path: subDir, Target: "a", Replacement: "b" },
          { policy },
        ),
      /is a directory/,
    );
    await assert.rejects(
      async () =>
        await executeMultiEditFile(
          { Path: subDir, Edits: [{ Target: "a", Replacement: "b" }] },
          { policy },
        ),
      /is a directory/,
    );

    assert.equal(sha256(readFileSync(siblingFile)), siblingHash);
    assert.deepEqual(listTempFiles(dir), []);
    assert.deepEqual(listTempFiles(subDir), []);

    // 2. Rename failure against a read-only target on Windows (or non-writable parent dir on non-root POSIX)
    //    must preserve original file content intact and clean up the temporary file.
    const originalProtected = "must-not-be-wiped-on-failure\n";
    writeFileSync(protectedFile, originalProtected, "utf8");
    const protectedHash = sha256(readFileSync(protectedFile));

    if (process.platform === "win32") {
      chmodSync(protectedFile, 0o444);
      try {
        await assert.rejects(
          async () =>
            await executeWriteFile(
              { Path: protectedFile, Content: "new content", Overwrite: true },
              { policy },
            ),
          /permission denied|EPERM|EACCES/i,
        );
        assert.equal(readFileSync(protectedFile, "utf8"), originalProtected);
        assert.equal(sha256(readFileSync(protectedFile)), protectedHash);
        assert.deepEqual(listTempFiles(dir), []);
      } finally {
        chmodSync(protectedFile, 0o666);
      }
    } else if (typeof process.getuid === "function" && process.getuid() !== 0) {
      const lockedDir = join(dir, "locked");
      const lockedFile = join(lockedDir, "target.txt");
      mkdirSync(lockedDir);
      writeFileSync(lockedFile, originalProtected, "utf8");
      chmodSync(lockedDir, 0o555);
      try {
        await assert.rejects(
          async () =>
            await executeWriteFile(
              { Path: lockedFile, Content: "new content", Overwrite: true },
              { policy },
            ),
          /permission denied|EACCES|EPERM/i,
        );
        assert.equal(readFileSync(lockedFile, "utf8"), originalProtected);
        assert.deepEqual(listTempFiles(lockedDir), []);
      } finally {
        chmodSync(lockedDir, 0o755);
      }
    }

    assert.equal(sha256(readFileSync(siblingFile)), siblingHash);
    assert.deepEqual(listTempFiles(dir), []);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("batch1-atomic-write: writing through a symlink updates the target file while keeping the symlink intact", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "devspace-atomic-symlink-"));
  const realDir = join(dir, "real");
  const linkDir = join(dir, "links");
  const realTarget = join(realDir, "target.txt");
  const linkPath = join(linkDir, "alias.txt");

  try {
    mkdirSync(realDir);
    mkdirSync(linkDir);
    writeFileSync(realTarget, "initial-line-1\ninitial-line-2\n", "utf8");

    try {
      symlinkSync(realTarget, linkPath, "file");
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === "EPERM" || code === "EACCES" || code === "ENOTSUP") {
        t.skip(`OS does not permit creating file symlinks without elevated privileges (${code})`);
        return;
      }
      throw err;
    }

    assert.equal(lstatSync(linkPath).isSymbolicLink(), true);

    // 1. Overwrite through symlink WITHOUT policy (exercises symlink resolution directly inside writeAtomicPreservingMode)
    await executeWriteFile({
      Path: linkPath,
      Content: "updated-via-symlink-1\nupdated-via-symlink-2\n",
      Overwrite: true,
    });

    assert.equal(lstatSync(linkPath).isSymbolicLink(), true, "symlink must remain a symlink after write_file");
    assert.equal(readFileSync(realTarget, "utf8"), "updated-via-symlink-1\nupdated-via-symlink-2\n");
    assert.equal(readFileSync(linkPath, "utf8"), "updated-via-symlink-1\nupdated-via-symlink-2\n");
    assert.deepEqual(listTempFiles(realDir), []);
    assert.deepEqual(listTempFiles(linkDir), []);

    // 2. Edit through symlink WITHOUT policy
    await executeEditFile({
      Path: linkPath,
      Target: "updated-via-symlink-2",
      Replacement: "edited-via-symlink-2",
    });

    assert.equal(lstatSync(linkPath).isSymbolicLink(), true, "symlink must remain a symlink after edit_file");
    assert.equal(readFileSync(realTarget, "utf8"), "updated-via-symlink-1\nedited-via-symlink-2\n");
    assert.equal(readFileSync(linkPath, "utf8"), "updated-via-symlink-1\nedited-via-symlink-2\n");
    assert.deepEqual(listTempFiles(realDir), []);
    assert.deepEqual(listTempFiles(linkDir), []);

    // 3. Edit through symlink WITH PathGuardPolicy
    const policy = { workspace: dir, allowedRoots: [dir] };
    await executeEditFile(
      {
        Path: linkPath,
        Target: "updated-via-symlink-1",
        Replacement: "policy-edited-via-symlink-1",
      },
      { policy },
    );

    assert.equal(lstatSync(linkPath).isSymbolicLink(), true, "symlink must remain a symlink after policy edit_file");
    assert.equal(readFileSync(realTarget, "utf8"), "policy-edited-via-symlink-1\nedited-via-symlink-2\n");
    assert.deepEqual(listTempFiles(realDir), []);
    assert.deepEqual(listTempFiles(linkDir), []);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
