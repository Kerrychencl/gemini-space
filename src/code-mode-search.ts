import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { join, relative, resolve } from "node:path";
import { assertSafeRegex, DEFAULT_MAX_REGEX_LENGTH } from "./regex-guard.js";
import {
  isPathDenied,
  redactSecrets,
  resolveSafePath,
  type PathGuardPolicy,
} from "./security.js";

const ALWAYS_PRUNED_DIRS = new Set([".git", "node_modules"]);
const DEFAULT_TIME_BUDGET_MS = 5_000;
const MAX_GREP_PATTERN_LEN = DEFAULT_MAX_REGEX_LENGTH;
const MAX_GREP_FILE_BYTES = 1024 * 1024; // 1 MB
const MAX_GREP_OUTPUT_BYTES = 48_000;

interface GitignoreRule {
  negated: boolean;
  dirOnly: boolean;
  regex: RegExp;
}

function compileGlobRegex(pattern: string): RegExp {
  let out = "^";
  let i = 0;
  while (i < pattern.length) {
    const ch = pattern[i]!;
    if (ch === "*") {
      if (pattern[i + 1] === "*") {
        if (pattern[i + 2] === "/") {
          out += "(?:.*/)?";
          i += 3;
          continue;
        }
        out += ".*";
        i += 2;
        continue;
      }
      out += "[^/]*";
      i += 1;
      continue;
    }
    if (ch === "?") {
      out += "[^/]";
      i += 1;
      continue;
    }
    if (ch === "{") {
      const close = pattern.indexOf("}", i);
      if (close > i) {
        const alts = pattern
          .slice(i + 1, close)
          .split(",")
          .map((s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
        out += `(?:${alts.join("|")})`;
        i = close + 1;
        continue;
      }
    }
    out += ch.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    i += 1;
  }
  out += "$";
  return new RegExp(out, process.platform === "win32" ? "i" : "");
}

function parseGitignoreFile(dirPath: string): GitignoreRule[] {
  const giPath = join(dirPath, ".gitignore");
  if (!existsSync(giPath)) return [];
  let raw: string;
  try {
    raw = readFileSync(giPath, "utf8");
  } catch {
    return [];
  }

  const rules: GitignoreRule[] = [];
  for (const rawLine of raw.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;

    let pat = trimmed;
    let negated = false;
    if (pat.startsWith("!")) {
      negated = true;
      pat = pat.slice(1).trim();
      if (!pat) continue;
    }
    const dirOnly = pat.endsWith("/");
    if (dirOnly) pat = pat.slice(0, -1);

    const anchored = pat.startsWith("/");
    if (anchored) pat = pat.slice(1);

    const hasSlash = pat.includes("/");
    const globPattern = anchored || hasSlash ? pat : `**/${pat}`;
    rules.push({
      negated,
      dirOnly,
      regex: compileGlobRegex(globPattern),
    });
  }
  return rules;
}

function isIgnoredByGitignore(
  relPosixPath: string,
  isDir: boolean,
  rules: readonly GitignoreRule[],
): boolean {
  let ignored = false;
  for (const rule of rules) {
    if (rule.dirOnly && !isDir) continue;
    if (rule.regex.test(relPosixPath)) {
      ignored = !rule.negated;
    }
  }
  return ignored;
}

function toPosix(p: string): string {
  return p.split("\\").join("/");
}

function resolveSearchRoot(rawPath: unknown, policy: PathGuardPolicy): string {
  const target = typeof rawPath === "string" && rawPath.trim() ? rawPath.trim() : policy.workspace;
  return resolveSafePath(target, policy, { allowRelative: true });
}

interface WalkOptions {
  root: string;
  policy: PathGuardPolicy;
  maxDepth?: number;
  respectGitignore?: boolean;
  deadlineMs: number;
  onEntry: (entry: { fullPath: string; relPosix: string; isDir: boolean; depth: number }) => boolean | void;
}

function walkPrunedTree(opts: WalkOptions): { truncated: boolean; timedOut: boolean } {
  const denied = opts.policy.deniedPaths ?? [];
  const respectGi = opts.respectGitignore !== false;
  let truncated = false;
  let timedOut = false;

  const visitDir = (dirPath: string, depth: number, inheritedRules: readonly GitignoreRule[]) => {
    if (truncated || timedOut) return;
    if (Date.now() > opts.deadlineMs) {
      timedOut = true;
      truncated = true;
      return;
    }
    if (opts.maxDepth !== undefined && depth > opts.maxDepth) return;

    const localRules = respectGi ? [...inheritedRules, ...parseGitignoreFile(dirPath)] : [];

    let dirents;
    try {
      dirents = readdirSync(dirPath, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    } catch {
      return;
    }

    for (const dirent of dirents) {
      if (Date.now() > opts.deadlineMs) {
        timedOut = true;
        truncated = true;
        return;
      }
      // Never follow symlinks (zero escape, zero infinite loop)
      if (dirent.isSymbolicLink()) continue;

      const isDir = dirent.isDirectory();
      const isFile = dirent.isFile();
      if (!isDir && !isFile) continue;

      if (isDir && ALWAYS_PRUNED_DIRS.has(dirent.name)) continue;

      const fullPath = join(dirPath, dirent.name);
      if (isPathDenied(fullPath, denied)) continue;

      const relPosix = toPosix(relative(opts.root, fullPath));
      if (respectGi && isIgnoredByGitignore(relPosix, isDir, localRules)) continue;

      const keepGoing = opts.onEntry({ fullPath, relPosix, isDir, depth });
      if (keepGoing === false) {
        truncated = true;
        return;
      }

      if (isDir) {
        visitDir(fullPath, depth + 1, localRules);
        if (truncated || timedOut) return;
      }
    }
  };

  visitDir(opts.root, 1, []);
  return { truncated, timedOut };
}

export function executeCodeModeGlob(
  args: Record<string, unknown>,
  policy: PathGuardPolicy,
): { files: string[]; truncated: boolean; timedOut: boolean } {
  const rawPattern = args.Pattern ?? args.pattern;
  const pattern = typeof rawPattern === "string" && rawPattern.trim() ? rawPattern.trim() : "**/*";
  if (pattern.length > MAX_GREP_PATTERN_LEN) {
    throw new Error(`glob pattern exceeds max length (${MAX_GREP_PATTERN_LEN})`);
  }
  const root = resolveSearchRoot(args.Path ?? args.path, policy);
  const maxResults = Math.max(1, Math.min(1_000, Number(args.MaxResults ?? args.maxResults) || 200));
  const matcher = compileGlobRegex(pattern);
  const files: string[] = [];

  const { truncated, timedOut } = walkPrunedTree({
    root,
    policy,
    respectGitignore: (args.RespectGitignore ?? args.respectGitignore) !== false,
    deadlineMs: Date.now() + DEFAULT_TIME_BUDGET_MS,
    onEntry: ({ fullPath, relPosix, isDir }) => {
      if (isDir) return true;
      if (matcher.test(relPosix) || matcher.test(fullPath)) {
        files.push(fullPath);
        if (files.length >= maxResults) return false;
      }
      return true;
    },
  });

  return { files, truncated, timedOut };
}

export interface GrepMatch {
  file: string;
  line: number;
  text: string;
}

function buildSafeSearchRegex(pattern: string, isRegex: boolean, caseSensitive: boolean): RegExp {
  const flags = caseSensitive ? "" : "i";
  if (isRegex) {
    assertSafeRegex(pattern, { maxLength: MAX_GREP_PATTERN_LEN, flags, context: "grep" });
    return new RegExp(pattern, flags);
  }
  if (pattern.length > MAX_GREP_PATTERN_LEN) {
    throw new Error(`grep pattern exceeds max length (${MAX_GREP_PATTERN_LEN})`);
  }
  const source = pattern.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return new RegExp(source, flags);
}

export function executeCodeModeGrep(
  args: Record<string, unknown>,
  policy: PathGuardPolicy,
): { matches: GrepMatch[]; truncated: boolean; timedOut: boolean } {
  const rawPatternArg = args.Pattern ?? args.pattern;
  const rawPattern = typeof rawPatternArg === "string" ? rawPatternArg : "";
  if (!rawPattern) {
    throw new Error("grep requires a non-empty `pattern` string");
  }
  const isRegex = (args.Regex ?? args.regex) !== false;
  const caseSensitive = (args.CaseSensitive ?? args.caseSensitive) === true;
  const searchRe = buildSafeSearchRegex(rawPattern, isRegex, caseSensitive);

  const root = resolveSearchRoot(args.Path ?? args.path, policy);
  const rawGlob = args.Glob ?? args.glob;
  const globFilter = typeof rawGlob === "string" && rawGlob.trim()
    ? compileGlobRegex(rawGlob.trim())
    : null;
  const maxResults = Math.max(1, Math.min(500, Number(args.MaxResults ?? args.maxResults) || 100));
  const deadlineMs = Date.now() + DEFAULT_TIME_BUDGET_MS;

  const matches: GrepMatch[] = [];
  let totalBytes = 0;
  let truncated = false;
  let timedOut = false;

  const scanFile = (filePath: string): boolean => {
    if (Date.now() > deadlineMs) {
      timedOut = true;
      truncated = true;
      return false;
    }
    let st;
    try {
      st = statSync(filePath);
    } catch {
      return true;
    }
    if (!st.isFile() || st.size > MAX_GREP_FILE_BYTES) return true;

    let buf: Buffer;
    try {
      buf = readFileSync(filePath);
    } catch {
      return true;
    }
    if (buf.subarray(0, 8192).includes(0x00)) return true;

    const lines = buf.toString("utf8").split(/\r?\n/);
    for (let idx = 0; idx < lines.length; idx += 1) {
      if ((idx & 255) === 0 && Date.now() > deadlineMs) {
        timedOut = true;
        truncated = true;
        return false;
      }
      const line = lines[idx]!;
      if (searchRe.test(line)) {
        const safeText = redactSecrets(line.length > 400 ? `${line.slice(0, 400)}…` : line);
        const match: GrepMatch = {
          file: filePath,
          line: idx + 1,
          text: safeText,
        };
        totalBytes += Buffer.byteLength(safeText, "utf8") + filePath.length + 16;
        if (totalBytes > MAX_GREP_OUTPUT_BYTES) {
          truncated = true;
          return false;
        }
        matches.push(match);
        if (matches.length >= maxResults) {
          truncated = true;
          return false;
        }
      }
    }
    return true;
  };

  let rootStat;
  try {
    rootStat = statSync(root);
  } catch {
    throw new Error(`grep target does not exist: ${root}`);
  }

  if (rootStat.isFile()) {
    scanFile(root);
    return { matches, truncated, timedOut };
  }

  const walkRes = walkPrunedTree({
    root,
    policy,
    respectGitignore: args.respectGitignore !== false,
    deadlineMs,
    onEntry: ({ fullPath, relPosix, isDir }) => {
      if (isDir) return true;
      if (globFilter && !globFilter.test(relPosix) && !globFilter.test(fullPath)) return true;
      return scanFile(fullPath);
    },
  });

  return {
    matches,
    truncated: truncated || walkRes.truncated,
    timedOut: timedOut || walkRes.timedOut,
  };
}

export function executeCodeModeTree(
  args: Record<string, unknown>,
  policy: PathGuardPolicy,
): { root: string; tree: string; entries: number; truncated: boolean; timedOut: boolean } {
  const root = resolveSearchRoot(args.Path ?? args.path, policy);
  const maxDepth = Math.max(1, Math.min(10, Number(args.MaxDepth ?? args.maxDepth) || 4));
  const maxEntries = Math.max(1, Math.min(1_000, Number(args.MaxEntries ?? args.maxEntries) || 300));
  const lines: string[] = [resolve(root)];
  let entries = 0;

  const { truncated, timedOut } = walkPrunedTree({
    root,
    policy,
    maxDepth,
    respectGitignore: (args.RespectGitignore ?? args.respectGitignore) !== false,
    deadlineMs: Date.now() + DEFAULT_TIME_BUDGET_MS,
    onEntry: ({ relPosix, isDir, depth }) => {
      entries += 1;
      const indent = "  ".repeat(Math.max(0, depth - 1));
      const name = relPosix.split("/").pop() ?? relPosix;
      lines.push(`${indent}${name}${isDir ? "/" : ""}`);
      if (entries >= maxEntries) return false;
      return true;
    },
  });

  return {
    root,
    tree: lines.join("\n"),
    entries,
    truncated,
    timedOut,
  };
}
