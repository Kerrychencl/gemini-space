#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import { existsSync, readdirSync, statSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, "..");

const REQUIRED_DIST_FILES = [
  "dist/cli.js",
  "dist/server.js",
  "dist/stdio.js",
  "dist/agy-bridge.js",
  "dist/browser-preview.js",
  "dist/browser-egress-proxy.js",
  "dist/doctor.js",
  "dist/plan-store.js",
  "dist/regex-guard.js",
];

const TEMP_FILE_PATTERNS = [
  /\.bak$/i,
  /\.tmp$/i,
  /\.orig$/i,
  /~$/,
];

function runGate(label, cmd, args, extraEnv) {
  console.log(`\n[release:check] === ${label} ===`);
  const t0 = Date.now();
  const result = spawnSync(cmd, args, {
    cwd: repoRoot,
    stdio: "inherit",
    shell: process.platform === "win32",
    env: extraEnv ? { ...process.env, ...extraEnv } : process.env,
  });
  const elapsedMs = Date.now() - t0;
  if (result.error) {
    console.error(`[release:check] FAIL ${label} (${elapsedMs}ms): ${result.error.message}`);
    process.exit(1);
  }
  if (result.status !== 0) {
    console.error(`[release:check] FAIL ${label} (${elapsedMs}ms): exited with code ${result.status}`);
    process.exit(result.status ?? 1);
  }
  console.log(`[release:check] PASS ${label} (${elapsedMs}ms)`);
}

function verifyDistArtifacts() {
  console.log("\n[release:check] === Verify dist/ entrypoints ===");
  const missing = [];
  const empty = [];
  for (const relPath of REQUIRED_DIST_FILES) {
    const absPath = join(repoRoot, relPath);
    if (!existsSync(absPath)) {
      missing.push(relPath);
      continue;
    }
    const st = statSync(absPath);
    if (!st.isFile() || st.size === 0) {
      empty.push(relPath);
    }
  }
  if (missing.length > 0 || empty.length > 0) {
    if (missing.length > 0) {
      console.error(`[release:check] FAIL missing dist files: ${missing.join(", ")}`);
    }
    if (empty.length > 0) {
      console.error(`[release:check] FAIL empty dist files: ${empty.join(", ")}`);
    }
    process.exit(1);
  }
  console.log(`[release:check] PASS dist/ verified (${REQUIRED_DIST_FILES.length} core entrypoints non-empty)`);
}

function warnLingeringTempFiles() {
  try {
    const rootEntries = readdirSync(repoRoot);
    const flagged = rootEntries.filter((name) => TEMP_FILE_PATTERNS.some((re) => re.test(name)));
    if (flagged.length > 0) {
      console.warn(
        `[release:check] WARN lingering backup/temp file(s) in repo root (not deleted automatically): ${flagged.join(", ")}`,
      );
    }
  } catch {
    // non-fatal
  }
}

const totalStart = Date.now();
const winTestEnv =
  process.platform === "win32" && !process.env.DEVSPACE_DISABLE_NODE_PTY
    ? { DEVSPACE_DISABLE_NODE_PTY: "1" }
    : undefined;
runGate("pnpm typecheck", "pnpm", ["typecheck"]);
runGate("pnpm test", "pnpm", ["test"], winTestEnv);
runGate("pnpm build", "pnpm", ["build"]);
verifyDistArtifacts();
warnLingeringTempFiles();
console.log(`\n[release:check] ALL GATES PASSED in ${((Date.now() - totalStart) / 1000).toFixed(1)}s`);
