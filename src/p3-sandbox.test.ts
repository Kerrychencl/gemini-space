import assert from "node:assert/strict";
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { buildCommandEnv } from "./agy-command-runner.js";
import {
  buildPosixSpawnSpec,
  parseWindowsAllowlistedCommand,
  spawnDirectCommand,
} from "./pty-provider.js";

test("P0 buildCommandEnv strips sensitive env vars and rewrites sandbox HOME/cache", () => {
  const env = buildCommandEnv(
    "/workspace",
    { uid: 1001, gid: 1001, homeDir: "/home/sandbox", windowsAllowedExecutables: [] },
    {
      PATH: "/usr/local/bin:/usr/bin",
      DEVSPACE_OAUTH_OWNER_TOKEN: "super-secret",
      DEVSPACE_CONFIG_DIR: "/root/.devspace",
      SYNREX_CORE_LISTEN_PORT: "7676",
      OPENAI_API_KEY: "sk-123",
      CUSTOM_PASSWORD: "pw",
      NORMAL_VAR: "keep-me",
    },
  );
  assert.equal(env.DEVSPACE_OAUTH_OWNER_TOKEN, undefined);
  assert.equal(env.DEVSPACE_CONFIG_DIR, undefined);
  assert.equal(env.SYNREX_CORE_LISTEN_PORT, undefined);
  assert.equal(env.OPENAI_API_KEY, undefined);
  assert.equal(env.CUSTOM_PASSWORD, undefined);
  assert.equal(env.NORMAL_VAR, "keep-me");
  assert.equal(env.HOME, "/home/sandbox");
  assert.equal(env.USER, "sandbox");
  assert.equal(env.XDG_CACHE_HOME, join("/home/sandbox", ".cache"));
  assert.equal(env.npm_config_cache, join("/home/sandbox", ".npm"));
});

test("P0 parseWindowsAllowlistedCommand allows safe executables and blocks metacharacters", () => {
  const allowed = ["git", "node", "python", "pytest"];
  const ok = parseWindowsAllowlistedCommand('git status --short "my file.ts"', allowed);
  assert.equal(ok.executable, "git");
  assert.deepEqual(ok.args, ["status", "--short", "my file.ts"]);

  const okExe = parseWindowsAllowlistedCommand("python.exe -m pytest -q", allowed);
  assert.equal(okExe.executable, "python.exe");

  assert.throws(
    () => parseWindowsAllowlistedCommand("powershell -c whoami", allowed),
    /not in windowsAllowedExecutables/,
  );
  for (const bad of [
    "git status && whoami",
    "git status; whoami",
    "git status | cat",
    "git log > out.txt",
    "node -e $(whoami)",
  ]) {
    assert.throws(
      () => parseWindowsAllowlistedCommand(bad, allowed),
      /shell metacharacters/,
    );
  }
});

test("P0 POSIX privilege drop blocks root-only 0600 file and clears supplementary root group", async (t) => {
  if (process.platform === "win32" || typeof process.getuid !== "function" || process.getuid() !== 0) {
    t.skip("Requires Linux root environment to verify real UID drop");
    return;
  }

  const spec = buildPosixSpawnSpec("/bin/sh", ["-c", "id"], 1001, 1001);
  assert.ok(spec.bin.includes("setpriv") || spec.spawnUid === 1001);

  const dir = mkdtempSync(join(tmpdir(), "p3-sandbox-"));
  const secretFile = join(dir, "secret.txt");
  try {
    chmodSync(dir, 0o755);
    writeFileSync(secretFile, "TOP_SECRET_VALUE", { mode: 0o600 });
    chmodSync(secretFile, 0o600);

    const run = async (cmd: string): Promise<{ code: number | null; out: string }> => {
      const chunks: Buffer[] = [];
      return new Promise((resolveRun, rejectRun) => {
        const handle = spawnDirectCommand(
          "/bin/sh",
          ["-c", cmd],
          tmpdir(),
          buildCommandEnv(tmpdir(), { uid: 1001, gid: 1001, homeDir: tmpdir(), windowsAllowedExecutables: [] }),
          { uid: 1001, gid: 1001 },
        );
        handle.onData((c) => chunks.push(c));
        handle.onError(rejectRun);
        handle.onExit((code) => resolveRun({ code, out: Buffer.concat(chunks).toString("utf8").trim() }));
      });
    };

    const idRes = await run("id -u && id -G");
    assert.equal(idRes.code, 0);
    const [uidLine, groupsLine] = idRes.out.split(/\r?\n/);
    assert.equal(uidLine?.trim(), "1001");
    assert.ok(!groupsLine?.split(/\s+/).includes("0"), `root group 0 leaked: ${groupsLine}`);

    const readRes = await run(`cat "${secretFile}"`);
    assert.notEqual(readRes.code, 0);
    assert.ok(!readRes.out.includes("TOP_SECRET_VALUE"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
