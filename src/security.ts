import { lstatSync, readlinkSync, realpathSync } from "node:fs";
import { basename, dirname, isAbsolute, join, normalize, relative, resolve, sep, win32 as win32Path } from "node:path";
import { fileURLToPath } from "node:url";
import { AgyToolExecutionError } from "./agy-tool-schemas.js";
import { expandHomePath } from "./path-utils.js";

export interface WindowsReparseInspectResult {
  isReparsePoint: boolean;
  targetPath?: string | null;
  broken?: boolean;
}

export type WindowsReparseInspector = (prefixPath: string) => WindowsReparseInspectResult | null;

export interface PathGuardPolicy {
  workspace: string;
  allowedRoots?: readonly string[];
  readOnlyAllowedRoots?: readonly string[];
  deniedPaths?: readonly string[];
  windowsReparseInspector?: WindowsReparseInspector;
}

export interface ResolveSafePathOptions {
  allowRelative?: boolean;
  readOnly?: boolean;
  platform?: NodeJS.Platform;
  windowsReparseInspector?: WindowsReparseInspector;
}

const ALLOWED_ENV_BASENAMES = new Set([
  ".env.example",
  ".env.sample",
  ".env.template",
]);

/**
 * Strips Windows extended-length path prefixes (`\\?\` or `\\?\UNC\`).
 */
export function stripExtendedPathPrefix(inputPath: string): string {
  if (process.platform !== "win32") return inputPath;
  if (inputPath.startsWith("\\\\?\\UNC\\")) {
    return `\\\\${inputPath.slice(8)}`;
  }
  if (inputPath.startsWith("\\\\?\\")) {
    return inputPath.slice(4);
  }
  return inputPath;
}

function normalizeForComparison(inputPath: string): string {
  const cleaned = normalize(stripExtendedPathPrefix(inputPath));
  return process.platform === "win32" ? cleaned.toLowerCase() : cleaned;
}

export function isPathInsideRoot(canonicalRoot: string, canonicalTarget: string): boolean {
  const rootCmp = normalizeForComparison(canonicalRoot);
  const targetCmp = normalizeForComparison(canonicalTarget);
  const rel = relative(rootCmp, targetCmp);
  return rel === "" || (rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel));
}

function realpathBestEffort(targetPath: string): string {
  try {
    return stripExtendedPathPrefix(realpathSync.native(targetPath));
  } catch {
    return stripExtendedPathPrefix(resolve(targetPath));
  }
}

/**
 * Resolves a path to its canonical form even when the leaf (or intermediate
 * directories) do not exist yet, while resolving symlinks and dangling symlinks
 * to prevent symlink-based escapes.
 */
export function resolveCanonicalPath(inputPath: string, depth = 0): string {
  if (depth > 32) {
    throw new AgyToolExecutionError(`security: too many symbolic link levels for path: ${inputPath}`);
  }

  const abs = resolve(stripExtendedPathPrefix(inputPath));

  try {
    const lst = lstatSync(abs);
    if (lst.isSymbolicLink()) {
      try {
        return stripExtendedPathPrefix(realpathSync.native(abs));
      } catch {
        // Dangling symlink: resolve its link target recursively so security checks validate the destination
        const linkTarget = readlinkSync(abs);
        const resolvedTarget = resolve(dirname(abs), linkTarget);
        return resolveCanonicalPath(resolvedTarget, depth + 1);
      }
    }
    return stripExtendedPathPrefix(realpathSync.native(abs));
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code !== "ENOENT" && code !== "ENOTDIR") {
      return abs;
    }
  }

  // Walk upward to find nearest existing ancestor (checking for dangling symlinks along the way)
  const parent = dirname(abs);
  if (parent === abs) {
    return abs;
  }
  const canonicalParent = resolveCanonicalPath(parent, depth + 1);
  return join(canonicalParent, basename(abs));
}

function parseInputPath(rawPath: string, workspace: string, allowRelative: boolean): string {
  if (rawPath.startsWith("file://")) {
    try {
      return fileURLToPath(rawPath);
    } catch {
      // fall through to absolute check
    }
  }
  if (!isAbsolute(rawPath)) {
    if (allowRelative) {
      return resolve(workspace, rawPath);
    }
    throw new AgyToolExecutionError(
      `declaring permissions: failed to parse path: ${rawPath} must be an absolute path: path is not absolute`,
    );
  }
  return rawPath;
}

function matchesDeniedPattern(canonicalTarget: string, deniedPatterns: readonly string[]): string | null {
  const base = basename(canonicalTarget);
  const baseCmp = process.platform === "win32" ? base.toLowerCase() : base;

  for (const rawPattern of deniedPatterns) {
    const pattern = rawPattern.trim();
    if (!pattern) continue;

    if (pattern === "**/.env" || pattern === ".env") {
      if (baseCmp === ".env") return pattern;
      continue;
    }

    if (pattern === "**/.env.*" || pattern === ".env.*") {
      if (baseCmp.startsWith(".env.") && !ALLOWED_ENV_BASENAMES.has(baseCmp)) {
        return pattern;
      }
      continue;
    }

    const expanded = expandHomePath(pattern);
    const canonicalDenied = resolveCanonicalPath(expanded);
    if (isPathInsideRoot(canonicalDenied, canonicalTarget)) {
      return pattern;
    }
  }

  return null;
}

export function isPathDenied(canonicalTarget: string, deniedPatterns: readonly string[]): boolean {
  return matchesDeniedPattern(canonicalTarget, deniedPatterns) !== null;
}

function stripWinExtendedPrefix(inputPath: string): string {
  if (inputPath.startsWith("\\\\?\\UNC\\")) {
    return `\\\\${inputPath.slice(8)}`;
  }
  if (inputPath.startsWith("\\\\?\\")) {
    return inputPath.slice(4);
  }
  return inputPath;
}

function isWin32StylePath(inputPath: string): boolean {
  const cleaned = stripWinExtendedPrefix(inputPath);
  return /^[A-Za-z]:[\\/]/.test(cleaned) || cleaned.startsWith("\\\\");
}

function isPathInsideRootCrossPlatform(
  canonicalRoot: string,
  canonicalTarget: string,
  platform: NodeJS.Platform,
): boolean {
  if (platform === "win32" && (isWin32StylePath(canonicalRoot) || isWin32StylePath(canonicalTarget))) {
    const rootCmp = win32Path.normalize(stripWinExtendedPrefix(canonicalRoot)).toLowerCase();
    const targetCmp = win32Path.normalize(stripWinExtendedPrefix(canonicalTarget)).toLowerCase();
    const rel = win32Path.relative(rootCmp, targetCmp);
    return rel === "" || (rel !== ".." && !rel.startsWith("..\\") && !win32Path.isAbsolute(rel));
  }
  if (platform === "win32") {
    const rootCmp = normalize(stripWinExtendedPrefix(canonicalRoot)).toLowerCase();
    const targetCmp = normalize(stripWinExtendedPrefix(canonicalTarget)).toLowerCase();
    const rel = relative(rootCmp, targetCmp);
    return rel === "" || (rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel));
  }
  return isPathInsideRoot(canonicalRoot, canonicalTarget);
}

/**
 * Lists every non-root ancestor prefix from shallowest to deepest (including targetPath).
 */
export function collectPathPrefixes(targetPath: string, platform: NodeJS.Platform = process.platform): string[] {
  const cleaned = stripWinExtendedPrefix(targetPath);
  const useWin32 = platform === "win32" && isWin32StylePath(cleaned);
  const normalized = useWin32 ? win32Path.normalize(cleaned) : normalize(cleaned);
  const prefixes: string[] = [];
  let current = normalized;
  for (let i = 0; i < 256; i++) {
    const parent = useWin32 ? win32Path.dirname(current) : dirname(current);
    if (parent === current) break;
    prefixes.push(current);
    current = parent;
  }
  prefixes.reverse();
  return prefixes;
}

/**
 * Default native Windows NTFS Junction / Mount Point / Reparse Point inspector.
 * Uses both `lstatSync` and `realpathSync.native` comparison because `lstatSync`
 * alone may report `isDirectory() === true && isSymbolicLink() === false` for
 * NTFS directory junctions or volume mount points on Windows.
 */
export function defaultWindowsReparseInspector(prefixPath: string): WindowsReparseInspectResult | null {
  let lst;
  try {
    lst = lstatSync(prefixPath);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ENOENT" || code === "ENOTDIR") {
      return null;
    }
    // Fail-closed on unexpected stat failures (e.g. ELOOP, EACCES on broken reparse point)
    return { isReparsePoint: true, broken: true, targetPath: null };
  }

  const normalizedPrefix = win32Path.normalize(stripWinExtendedPrefix(prefixPath)).toLowerCase();

  try {
    const real = stripWinExtendedPrefix(realpathSync.native(prefixPath));
    const normalizedReal = win32Path.normalize(real).toLowerCase();
    if (lst.isSymbolicLink() || normalizedReal !== normalizedPrefix) {
      return { isReparsePoint: true, targetPath: real, broken: false };
    }
    return { isReparsePoint: false };
  } catch {
    // If lstat succeeded as a symlink or directory, yet realpathSync.native failed,
    // treat as a broken / dangling junction or reparse point (fail-closed).
    if (lst.isSymbolicLink()) {
      let target: string | null = null;
      try {
        target = readlinkSync(prefixPath);
      } catch {
        target = null;
      }
      return { isReparsePoint: true, targetPath: target, broken: true };
    }
    return { isReparsePoint: true, targetPath: null, broken: true };
  }
}

/**
 * Walks every path prefix on Windows (`win32`) and fails closed if any prefix is an
 * NTFS junction / mount point / reparse point that is broken or resolves outside `canonicalRoots`.
 */
export function assertNoWindowsReparseEscape(
  targetPath: string,
  canonicalRoots: readonly string[],
  options: {
    platform?: NodeJS.Platform;
    inspector?: WindowsReparseInspector;
    rawPath?: string;
    deniedPaths?: readonly string[];
  } = {},
): void {
  const effectivePlatform = options.platform ?? process.platform;
  if (effectivePlatform !== "win32") return;

  const inspector = options.inspector ?? defaultWindowsReparseInspector;
  const displayPath = options.rawPath ?? targetPath;
  const prefixes = collectPathPrefixes(targetPath, effectivePlatform);

  for (const prefix of prefixes) {
    let inspected: WindowsReparseInspectResult | null;
    try {
      inspected = inspector(prefix);
    } catch {
      throw new AgyToolExecutionError(
        `security: access denied for path "${displayPath}" (failed to inspect Windows reparse point at "${prefix}")`,
      );
    }
    if (!inspected || !inspected.isReparsePoint) continue;

    if (inspected.broken || !inspected.targetPath || !inspected.targetPath.trim()) {
      throw new AgyToolExecutionError(
        `security: access denied for path "${displayPath}" (broken Windows NTFS junction or reparse point at "${prefix}")`,
      );
    }

    const resolvedTarget = stripWinExtendedPrefix(inspected.targetPath);
    const insideAllowed = canonicalRoots.some((root) =>
      isPathInsideRootCrossPlatform(root, resolvedTarget, effectivePlatform),
    );
    if (!insideAllowed) {
      throw new AgyToolExecutionError(
        `security: path "${displayPath}" traverses Windows NTFS junction/reparse point "${prefix}" outside allowedRoots`,
      );
    }

    if (options.deniedPaths && options.deniedPaths.length > 0) {
      const deniedMatch = matchesDeniedPattern(resolvedTarget, options.deniedPaths);
      if (deniedMatch !== null) {
        throw new AgyToolExecutionError(
          `security: access denied for path "${displayPath}" (Windows reparse target matched denied rule "${deniedMatch}")`,
        );
      }
    }
  }
}

/**
 * Resolves a tool path and enforces Path Guard (`allowedRoots` and `deniedPaths`).
 */
export function resolveSafePath(
  rawPath: string,
  policy: PathGuardPolicy,
  options: ResolveSafePathOptions = {},
): string {
  const effectivePlatform = options.platform ?? process.platform;
  const parsed = parseInputPath(rawPath, policy.workspace, Boolean(options.allowRelative));
  const canonicalTarget = resolveCanonicalPath(parsed);

  const deniedMatch = matchesDeniedPattern(canonicalTarget, policy.deniedPaths ?? []);
  if (deniedMatch !== null) {
    throw new AgyToolExecutionError(
      `security: access denied for path "${rawPath}" (matched denied rule "${deniedMatch}")`,
    );
  }

  const baseRoots = policy.allowedRoots && policy.allowedRoots.length > 0
    ? policy.allowedRoots
    : [policy.workspace];
  const rawRoots = options.readOnly && policy.readOnlyAllowedRoots && policy.readOnlyAllowedRoots.length > 0
    ? [...baseRoots, ...policy.readOnlyAllowedRoots]
    : baseRoots;
  const canonicalRoots = rawRoots.map((r) => realpathBestEffort(expandHomePath(r)));

  const allowed = canonicalRoots.some((root) =>
    isPathInsideRootCrossPlatform(root, canonicalTarget, effectivePlatform),
  );
  if (!allowed) {
    throw new AgyToolExecutionError(
      `security: path "${rawPath}" resolves outside allowedRoots`,
    );
  }

  assertNoWindowsReparseEscape(parsed, canonicalRoots, {
    platform: effectivePlatform,
    inspector: options.windowsReparseInspector ?? policy.windowsReparseInspector,
    rawPath,
    deniedPaths: policy.deniedPaths,
  });

  return canonicalTarget;
}

/**
 * Computes a case-normalized canonical lock key for per-file write locking (safe on NTFS).
 */
export function normalizeLockKey(rawPath: string, workspace: string): string {
  const resolved = isAbsolute(rawPath) ? rawPath : resolve(workspace, rawPath);
  try {
    const canonical = resolveCanonicalPath(resolved);
    return normalizeForComparison(canonical);
  } catch {
    return normalizeForComparison(resolved);
  }
}

const SECRET_PATTERNS: ReadonlyArray<{ type: string; regex: RegExp; replace: (match: string, ...groups: string[]) => string }> = [
  {
    type: "PRIVATE_KEY",
    regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    replace: () => "[REDACTED:PRIVATE_KEY]",
  },
  {
    type: "BEARER_TOKEN",
    regex: /\b(Bearer\s+)[A-Za-z0-9._~+/=-]{16,}\b/gi,
    replace: (_m, prefix: string) => `${prefix}[REDACTED:BEARER_TOKEN]`,
  },
  {
    type: "API_KEY",
    regex: /\b(?:sk-proj-[A-Za-z0-9_-]{20,}|sk-ant-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AIza[0-9A-Za-z_-]{30,}|AKIA[0-9A-Z]{16}|xox[baprs]-[0-9A-Za-z-]{10,})\b/g,
    replace: () => "[REDACTED:API_KEY]",
  },
];

/**
 * Redacts high-confidence secrets from tool outputs, logs, and SQLite records.
 */
export function redactSecrets(text: string): string {
  if (!text) return text;
  let result = text;
  for (const rule of SECRET_PATTERNS) {
    result = result.replace(rule.regex, rule.replace as (...args: string[]) => string);
  }
  return result;
}

const REDACTED_MARKER_RE = /\[REDACTED:[A-Z0-9_]+\]/;

/**
 * Returns true if the string contains a secret redaction placeholder.
 */
export function containsRedactedMarker(text: string): boolean {
  return REDACTED_MARKER_RE.test(text);
}
