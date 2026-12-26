import { lstatSync, readlinkSync, realpathSync } from "node:fs";
import { basename, dirname, extname, isAbsolute, join, normalize, relative, resolve, sep, win32 as win32Path } from "node:path";
import { fileURLToPath } from "node:url";
import { AgyToolExecutionError } from "./agy-tool-schemas.js";
import { expandHomePath } from "./path-utils.js";

export type RedactContext = "source" | "config" | "output";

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
  allowedWriteGlobs?: readonly string[];
  writeFenceLayers?: readonly (readonly string[])[];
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

export function isCaseInsensitivePlatform(platform: NodeJS.Platform = process.platform): boolean {
  return platform === "win32" || platform === "darwin";
}

function normalizeForComparison(inputPath: string, platform: NodeJS.Platform = process.platform): string {
  const cleaned = normalize(stripExtendedPathPrefix(inputPath));
  return isCaseInsensitivePlatform(platform) ? cleaned.toLowerCase() : cleaned;
}

export function isPathInsideRoot(
  canonicalRoot: string,
  canonicalTarget: string,
  platform: NodeJS.Platform = process.platform,
): boolean {
  const rootCmp = normalizeForComparison(canonicalRoot, platform);
  const targetCmp = normalizeForComparison(canonicalTarget, platform);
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

export function isGlobPattern(pattern: string): boolean {
  return /[*?]/.test(pattern);
}

function toPosixNormalized(p: string): string {
  return p.replace(/\\/g, "/");
}

/**
 * Compiles a path glob to a linear-time RegExp where `*` never crosses `/`
 * and `**` crosses directory boundaries.
 */
export function globPatternToRegExp(rawGlob: string, caseInsensitive: boolean): RegExp {
  let glob = toPosixNormalized(rawGlob.trim()).replace(/^\.\//, "");
  while (glob.endsWith("/") && glob.length > 1) {
    glob = glob.slice(0, -1);
  }
  let out = "^";
  for (let i = 0; i < glob.length; i++) {
    const ch = glob[i]!;
    if (ch === "*") {
      if (glob[i + 1] === "*") {
        // Consume any extra consecutive stars
        while (glob[i + 1] === "*") i++;
        if (glob[i + 1] === "/") {
          out += "(?:.*/)?";
          i++;
        } else {
          out += ".*";
        }
      } else {
        out += "[^/]*";
      }
    } else if (ch === "?") {
      out += "[^/]";
    } else if (/[.+^${}()|[\]\\]/.test(ch)) {
      out += `\\${ch}`;
    } else {
      out += ch;
    }
  }
  out += "$";
  return new RegExp(out, caseInsensitive ? "i" : "");
}

export function matchesPathGlob(
  canonicalTarget: string,
  rawPattern: string,
  options: { workspace?: string; roots?: readonly string[]; platform?: NodeJS.Platform } = {},
): boolean {
  const pattern = rawPattern.trim();
  if (!pattern) return false;
  const platform = options.platform ?? process.platform;
  const caseInsensitive = isCaseInsensitivePlatform(platform);
  const normPattern = toPosixNormalized(pattern).replace(/^\.\//, "");
  const re = globPatternToRegExp(normPattern, caseInsensitive);

  // Basename-only glob (e.g. "*.pem", "*.lock") matches file basename anywhere
  if (!normPattern.includes("/")) {
    const targetBase = platform === "win32" && isWin32StylePath(canonicalTarget)
      ? win32Path.basename(stripWinExtendedPrefix(canonicalTarget))
      : basename(canonicalTarget);
    if (re.test(targetBase)) return true;
  }

  // Test relative to workspace (both canonical and raw, e.g. macOS /var vs /private/var) and configured roots
  const candidateRoots: string[] = [];
  if (options.workspace) {
    if (platform === "win32" && isWin32StylePath(options.workspace)) {
      const rawWs = win32Path.resolve(stripWinExtendedPrefix(options.workspace));
      if (process.platform === "win32") {
        const realWs = realpathBestEffort(rawWs);
        candidateRoots.push(realWs);
        if (rawWs !== realWs) candidateRoots.push(rawWs);
      } else {
        candidateRoots.push(rawWs);
      }
    } else {
      const rawWs = resolve(expandHomePath(options.workspace));
      const realWs = realpathBestEffort(rawWs);
      candidateRoots.push(realWs);
      if (rawWs !== realWs) candidateRoots.push(rawWs);
    }
  }
  if (options.roots) {
    for (const r of options.roots) candidateRoots.push(r);
  }
  for (const root of candidateRoots) {
    if (isPathInsideRootCrossPlatform(root, canonicalTarget, platform)) {
      const rel = platform === "win32" && (isWin32StylePath(root) || isWin32StylePath(canonicalTarget))
        ? win32Path.relative(stripWinExtendedPrefix(root), stripWinExtendedPrefix(canonicalTarget))
        : relative(root, canonicalTarget);
      const relPosix = toPosixNormalized(rel);
      if (relPosix && !relPosix.startsWith("..") && re.test(relPosix)) {
        return true;
      }
    }
  }

  // Also test full canonical POSIX path (supports absolute globs and "**/" patterns)
  const targetPosix = toPosixNormalized(stripWinExtendedPrefix(canonicalTarget));
  if (re.test(targetPosix)) return true;
  // For patterns without leading slash (like ".github/**"), match against normalized relative-style suffix only when no workspace was given
  if (candidateRoots.length === 0 && normPattern.startsWith("**/")) {
    return re.test(targetPosix);
  }
  return false;
}

function matchesDeniedPattern(
  canonicalTarget: string,
  deniedPatterns: readonly string[],
  options: { workspace?: string; platform?: NodeJS.Platform } = {},
): string | null {
  const platform = options.platform ?? process.platform;
  const caseInsensitive = isCaseInsensitivePlatform(platform);
  const base = basename(canonicalTarget);
  const baseCmp = caseInsensitive ? base.toLowerCase() : base;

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

    if (isGlobPattern(pattern)) {
      if (matchesPathGlob(canonicalTarget, pattern, { workspace: options.workspace, platform })) {
        return pattern;
      }
      continue;
    }

    const expanded = expandHomePath(pattern);
    const resolvedPattern = !isAbsolute(expanded) && options.workspace
      ? resolve(options.workspace, expanded)
      : expanded;
    const canonicalDenied = resolveCanonicalPath(resolvedPattern);
    if (isPathInsideRootCrossPlatform(canonicalDenied, canonicalTarget, platform)) {
      return pattern;
    }
  }

  return null;
}

export function isPathDenied(
  canonicalTarget: string,
  deniedPatterns: readonly string[],
  options: { workspace?: string; platform?: NodeJS.Platform } = {},
): boolean {
  return matchesDeniedPattern(canonicalTarget, deniedPatterns, options) !== null;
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
  return isPathInsideRoot(canonicalRoot, canonicalTarget, platform);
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
    workspace?: string;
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
      const deniedMatch = matchesDeniedPattern(resolvedTarget, options.deniedPaths, {
        workspace: options.workspace ?? canonicalRoots[0],
        platform: effectivePlatform,
      });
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

  const deniedMatch = matchesDeniedPattern(canonicalTarget, policy.deniedPaths ?? [], {
    workspace: policy.workspace,
    platform: effectivePlatform,
  });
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
    workspace: policy.workspace,
  });

  if (!options.readOnly) {
    const layers: Array<readonly string[]> = [];
    if (policy.allowedWriteGlobs && policy.allowedWriteGlobs.length > 0) {
      layers.push(policy.allowedWriteGlobs);
    }
    if (policy.writeFenceLayers) {
      for (const layer of policy.writeFenceLayers) {
        if (layer.length > 0) layers.push(layer);
      }
    }
    for (const layer of layers) {
      const matched = layer.some((glob) =>
        matchesPathGlob(canonicalTarget, glob, {
          workspace: policy.workspace,
          roots: canonicalRoots,
          platform: effectivePlatform,
        }),
      );
      if (!matched) {
        throw new AgyToolExecutionError(
          `security: write denied for path "${rawPath}" (outside allowedWriteGlobs: ${layer.join(", ")})`,
        );
      }
    }
  }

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

const MAX_RUNTIME_SECRETS = 64;
const MIN_RUNTIME_SECRET_LENGTH = 12;
const runtimeSecrets = new Set<string>();
let runtimeSecretVersion = 0;

/**
 * Registers an exact runtime secret (e.g. ownerToken, API key) for deterministic scrubbing.
 */
export function registerRuntimeSecret(secret: string | undefined | null): void {
  const value = typeof secret === "string" ? secret.trim() : "";
  if (value.length < MIN_RUNTIME_SECRET_LENGTH) return;
  if (runtimeSecrets.has(value)) return;
  if (runtimeSecrets.size >= MAX_RUNTIME_SECRETS) {
    const oldest = runtimeSecrets.values().next().value;
    if (oldest !== undefined) runtimeSecrets.delete(oldest);
  }
  runtimeSecrets.add(value);
  runtimeSecretVersion += 1;
}

export function unregisterRuntimeSecret(secret: string): void {
  if (runtimeSecrets.delete(secret.trim())) {
    runtimeSecretVersion += 1;
  }
}

export function clearRuntimeSecrets(): void {
  if (runtimeSecrets.size > 0) {
    runtimeSecrets.clear();
    runtimeSecretVersion += 1;
  }
}

export function getRuntimeSecretVersion(): number {
  return runtimeSecretVersion;
}

const CONFIG_FILE_EXTENSIONS = new Set([
  ".env",
  ".yaml",
  ".yml",
  ".toml",
  ".ini",
  ".conf",
  ".cfg",
  ".properties",
  ".json",
  ".jsonc",
  ".dotenv",
]);

export function detectRedactContextForPath(filePath: string): RedactContext {
  const base = basename(filePath).toLowerCase();
  if (base === ".env" || base.startsWith(".env.")) return "config";
  const ext = extname(base);
  return CONFIG_FILE_EXTENSIONS.has(ext) ? "config" : "source";
}

/**
 * Replaces a matched secret while strictly preserving newline count (and any
 * leading `123: ` line-number prefixes on subsequent lines) so line numbers
 * never drift after redaction.
 */
function preserveLineCountReplacement(match: string, placeholder: string): string {
  if (!match.includes("\n")) return placeholder;
  return match
    .split("\n")
    .map((line, idx) => {
      const hasCr = line.endsWith("\r");
      const clean = hasCr ? line.slice(0, -1) : line;
      const cr = hasCr ? "\r" : "";
      if (idx === 0) return `${placeholder}${cr}`;
      const numPrefix = /^(\s*\d+:\s)/.exec(clean);
      return numPrefix ? `${numPrefix[1]}${placeholder}${cr}` : `${placeholder}${cr}`;
    })
    .join("\n");
}

const BASE_SECRET_PATTERNS: ReadonlyArray<{ type: string; regex: RegExp; replace: (match: string, ...groups: string[]) => string }> = [
  {
    type: "PRIVATE_KEY",
    regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    replace: (match: string) => preserveLineCountReplacement(match, "[REDACTED:PRIVATE_KEY]"),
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

// Applied only in "config" and "output" contexts (never "source") to catch
// KEY=value / "key": "value" secrets without false positives on source code.
const CONTEXTUAL_KV_SECRET_RE =
  /(?<![A-Za-z0-9_])(["']?[A-Za-z0-9_-]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|AUTH_?KEY)[A-Za-z0-9_-]*["']?)(\s*[:=]\s*["']?)([^\s"'`<>#;,\r\n]{16,})(["']?)/gi;

function isBenignKvValue(val: string): boolean {
  const trimmed = val.trim();
  if (!trimmed) return true;
  if (trimmed.startsWith("[REDACTED:")) return true;
  if (trimmed.startsWith("http://") || trimmed.startsWith("https://")) {
    const afterScheme = trimmed.slice(trimmed.indexOf("://") + 3);
    const authorityEnd = afterScheme.search(/[/?#]/);
    const authority = authorityEnd === -1 ? afterScheme : afterScheme.slice(0, authorityEnd);
    return !authority.includes("@");
  }
  if (trimmed.startsWith("/") || trimmed.startsWith("./") || trimmed.startsWith("../")) return true;
  if (trimmed.startsWith("$")) {
    return /^\$(?:[A-Z_][A-Z0-9_]*|\{[A-Z_][A-Z0-9_]*(?::[-+?][^}]*)?\})$/i.test(trimmed);
  }
  return false;
}

const CONTEXTUAL_URL_CREDENTIALS_RE =
  /\b((?:https?|wss?|ftp|postgres(?:ql)?|mysql|redis|mongodb(?:\+srv)?):\/\/)([^\s:@/?#"'`<>]+:[^\s@/?#"'`<>]+@)/gi;
const URL_CREDENTIALS_PLACEHOLDER = `${"["}REDACTED:URL_CREDENTIALS]`;

/**
 * Redacts high-confidence secrets from tool outputs, logs, and SQLite records
 * while guaranteeing exact newline preservation across all contexts.
 */
export function redactSecrets(text: string, context: RedactContext = "source"): string {
  if (!text) return text;
  let result = text;

  // 1. Exact runtime secrets first (e.g. ownerToken)
  if (runtimeSecrets.size > 0) {
    for (const secret of runtimeSecrets) {
      if (result.includes(secret)) {
        result = result.split(secret).join(preserveLineCountReplacement(secret, "[REDACTED:RUNTIME_SECRET]"));
      }
    }
  }

  // 2. High-confidence universal patterns (all contexts)
  for (const rule of BASE_SECRET_PATTERNS) {
    result = result.replace(rule.regex, rule.replace as (...args: string[]) => string);
  }

  // 3. Context-specific KEY=value / JSON/YAML secret scrubbing for config & output
  if (context === "config" || context === "output") {
    result = result.replace(
      CONTEXTUAL_KV_SECRET_RE,
      (full, key: string, sepPart: string, value: string, quoteClose: string) => {
        if (isBenignKvValue(value)) return full;
        return `${key}${sepPart}[REDACTED:SECRET_VALUE]${quoteClose}`;
      },
    );
    result = result.replace(
      CONTEXTUAL_URL_CREDENTIALS_RE,
      (_full, scheme: string) => `${scheme}${URL_CREDENTIALS_PLACEHOLDER}@`,
    );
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
