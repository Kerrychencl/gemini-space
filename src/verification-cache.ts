import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, readFileSync, statSync } from "node:fs";
import { join, resolve } from "node:path";

const DEFAULT_MAX_ENTRIES = 128;
const DEFAULT_TTL_MS = 5 * 60_000;
const GIT_TIMEOUT_MS = 1_500;
const MAX_DIFF_BYTES = 4 * 1024 * 1024;
const MAX_UNTRACKED_HASH_BYTES = 256 * 1024;
const MAX_UNTRACKED_FILES_TO_HASH = 200;

const LOCKFILE_NAMES = [
  "pnpm-lock.yaml",
  "package-lock.json",
  "yarn.lock",
  "bun.lockb",
  "bun.lock",
  "Cargo.lock",
  "poetry.lock",
  "uv.lock",
  "go.sum",
];

// Reject shell chaining, redirection, subshells, or env-assignment prefixes.
const SHELL_CONTROL_RE = /[|&;<>`\r\n]|\$\(/;

// Strictly read-only static verification commands safe to cache against workspace fingerprint.
const CACHEABLE_COMMAND_PATTERNS: readonly RegExp[] = [
  /^(?:npx(?:\s+--no-install)?\s+)?tsc(?:\s+.*)?$/i,
  /^(?:pnpm|npm|yarn|bun)\s+(?:run\s+)?(?:typecheck|type-check|check-types|lint|lint:check)(?:\s+.*)?$/i,
  /^(?:npx(?:\s+--no-install)?\s+)?eslint(?:\s+.*)?$/i,
  /^(?:npx(?:\s+--no-install)?\s+)?biome\s+check(?:\s+.*)?$/i,
  /^ruff\s+check(?:\s+.*)?$/i,
  /^(?:mypy|pyright|basedpyright)(?:\s+.*)?$/i,
  /^cargo\s+(?:check|clippy)(?:\s+.*)?$/i,
  /^go\s+vet(?:\s+.*)?$/i,
];

// Flags that mutate files or run watch/fix modes must NEVER be cached.
const MUTATING_OR_WATCH_FLAG_RE = /(?:^|\s)(?:--fix|--write|--watch|-w|--emit|--build|-b)(?=\s|$)/i;

export function isCacheableReadOnlyCheckCommand(rawCommand: string): boolean {
  const cmd = rawCommand.trim();
  if (!cmd || SHELL_CONTROL_RE.test(cmd)) return false;
  if (MUTATING_OR_WATCH_FLAG_RE.test(cmd)) return false;
  // For tsc, require --noEmit so emitting build artifacts is never cached as read-only
  if (/^(?:npx(?:\s+--no-install)?\s+)?tsc(?:\s|$)/i.test(cmd) && !/(?:^|\s)--noEmit(?=\s|$)/i.test(cmd)) {
    return false;
  }
  return CACHEABLE_COMMAND_PATTERNS.some((re) => re.test(cmd));
}

function runGitFingerprintCmd(repoRoot: string, args: string[]): Buffer | null {
  try {
    return execFileSync(
      "git",
      ["-c", `safe.directory=${repoRoot}`, "-c", "core.quotepath=false", "-C", repoRoot, ...args],
      {
        maxBuffer: MAX_DIFF_BYTES,
        timeout: GIT_TIMEOUT_MS,
        stdio: ["ignore", "pipe", "ignore"],
      },
    );
  } catch {
    return null;
  }
}

function detectGitRootFast(cwd: string): string | null {
  const abs = resolve(cwd);
  if (!existsSync(abs)) return null;
  try {
    const out = execFileSync(
      "git",
      ["-c", "safe.directory=*", "-C", abs, "rev-parse", "--show-toplevel"],
      {
        encoding: "utf8",
        timeout: GIT_TIMEOUT_MS,
        stdio: ["ignore", "pipe", "ignore"],
      },
    ).trim();
    return out ? resolve(out) : null;
  } catch {
    return null;
  }
}

/**
 * Computes a deterministic SHA-256 fingerprint of a Git workspace's exact state:
 * HEAD commit + staged/unstaged diff + git status + untracked file metadata/contents + lockfiles.
 * Returns null outside Git repos or if git exceeds time/size budgets (fail-closed -> skip cache).
 */
export function computeWorkspaceFingerprint(cwd: string): string | null {
  const repoRoot = detectGitRootFast(cwd);
  if (!repoRoot) return null;

  const statusBuf = runGitFingerprintCmd(repoRoot, ["status", "--porcelain=v1", "-z", "--untracked-files=all"]);
  if (statusBuf === null) return null;

  const headBuf = runGitFingerprintCmd(repoRoot, ["rev-parse", "--verify", "HEAD"]);
  const hasHead = headBuf !== null && headBuf.length > 0;

  const hash = createHash("sha256");
  hash.update("v1\0");
  hash.update(hasHead ? headBuf : Buffer.from("UNBORN"));
  hash.update("\0STATUS\0");
  hash.update(statusBuf);

  if (hasHead) {
    const diffBuf = runGitFingerprintCmd(repoRoot, ["diff", "--no-ext-diff", "--binary", "HEAD"]);
    if (diffBuf === null) return null;
    hash.update("\0DIFF\0");
    hash.update(diffBuf);
  } else {
    const stagedDiff = runGitFingerprintCmd(repoRoot, ["diff", "--cached", "--no-ext-diff", "--binary"]);
    if (stagedDiff === null) return null;
    hash.update("\0CACHED\0");
    hash.update(stagedDiff);
  }

  // Hash untracked files so editing an untracked file invalidates cache immediately
  const entries = statusBuf.toString("utf8").split("\0");
  let untrackedCount = 0;
  hash.update("\0UNTRACKED\0");
  for (let i = 0; i < entries.length; i++) {
    const rec = entries[i]!;
    if (!rec) continue;
    // Rename/copy entries consume an extra NUL-terminated path
    if (rec[0] === "R" || rec[0] === "C" || rec[1] === "R" || rec[1] === "C") {
      i += 1;
      continue;
    }
    if (!rec.startsWith("?? ")) continue;
    untrackedCount += 1;
    if (untrackedCount > MAX_UNTRACKED_FILES_TO_HASH) {
      return null;
    }
    const relPath = rec.slice(3);
    const absPath = join(repoRoot, relPath);
    try {
      const st = statSync(absPath);
      hash.update(`${relPath}\0${st.size}\0${Math.trunc(st.mtimeMs)}\0`);
      if (st.isFile() && st.size <= MAX_UNTRACKED_HASH_BYTES) {
        hash.update(readFileSync(absPath));
      }
    } catch {
      return null;
    }
  }

  // Include lockfile stat metadata (even if gitignored in custom setups)
  hash.update("\0LOCKFILES\0");
  for (const name of LOCKFILE_NAMES) {
    const lp = join(repoRoot, name);
    try {
      const st = statSync(lp);
      hash.update(`${name}:${st.size}:${Math.trunc(st.mtimeMs)}\0`);
    } catch {
      // absent lockfile
    }
  }

  return hash.digest("hex");
}

export interface VerificationCacheHit<T> {
  value: T;
  ageMs: number;
  originalDurationMs: number;
}

interface CacheEntry<T> {
  value: T;
  createdAt: number;
  originalDurationMs: number;
}

export class VerificationCache<T = unknown> {
  private readonly entries = new Map<string, CacheEntry<T>>();
  private hits = 0;
  private misses = 0;

  constructor(
    private readonly maxEntries = DEFAULT_MAX_ENTRIES,
    private readonly ttlMs = DEFAULT_TTL_MS,
  ) {}

  get(key: string, now = Date.now()): VerificationCacheHit<T> | null {
    const entry = this.entries.get(key);
    if (!entry) {
      this.misses += 1;
      return null;
    }
    const ageMs = Math.max(0, now - entry.createdAt);
    if (ageMs > this.ttlMs) {
      this.entries.delete(key);
      this.misses += 1;
      return null;
    }
    // Refresh LRU order
    this.entries.delete(key);
    this.entries.set(key, entry);
    this.hits += 1;
    return {
      value: entry.value,
      ageMs,
      originalDurationMs: entry.originalDurationMs,
    };
  }

  set(key: string, value: T, originalDurationMs: number, now = Date.now()): void {
    if (this.entries.has(key)) {
      this.entries.delete(key);
    } else if (this.entries.size >= this.maxEntries) {
      const oldestKey = this.entries.keys().next().value;
      if (oldestKey !== undefined) {
        this.entries.delete(oldestKey);
      }
    }
    this.entries.set(key, {
      value,
      createdAt: now,
      originalDurationMs: Math.max(0, Math.round(originalDurationMs)),
    });
  }

  clear(): void {
    this.entries.clear();
    this.hits = 0;
    this.misses = 0;
  }

  stats(): { size: number; hits: number; misses: number } {
    return { size: this.entries.size, hits: this.hits, misses: this.misses };
  }
}

export function formatCachedVerificationBanner(
  ageMs: number,
  originalDurationMs: number,
  bypassHint: string,
): string {
  const ageSec = (ageMs / 1000).toFixed(1);
  const origSec = (originalDurationMs / 1000).toFixed(2);
  return `[cached verification: workspace unchanged (${ageSec}s ago, original ${origSec}s); pass ${bypassHint} to re-run]`;
}

export const sharedVerificationCache = new VerificationCache<unknown>();
