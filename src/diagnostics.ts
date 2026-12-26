import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { buildCommandEnv, stripAnsiAndDecode } from "./agy-command-runner.js";
import { AgyToolExecutionError, formatAgyTimestamp } from "./agy-tool-schemas.js";
import type { DiagnosticProfileConfig, DiagnosticsConfig, ShellSandboxConfig } from "./config.js";
import { spawnDirectCommand } from "./pty-provider.js";
import { redactSecrets, resolveSafePath, type PathGuardPolicy } from "./security.js";
import {
  computeWorkspaceFingerprint,
  formatCachedVerificationBanner,
  sharedVerificationCache,
} from "./verification-cache.js";

export type DiagnosticSeverity = "error" | "warning" | "info";

export interface DiagnosticIssue {
  file: string;
  line: number;
  col?: number;
  severity: DiagnosticSeverity;
  code?: string;
  message: string;
}

export interface DiagnosticRunResult {
  profile: string;
  parser: DiagnosticProfileConfig["parser"];
  exitCode: number;
  timedOut: boolean;
  durationMs: number;
  totalIssues: number;
  truncated: boolean;
  parserFallback: boolean;
  issues: DiagnosticIssue[];
  fallbackTail?: string;
  rawOutputPath?: string;
}

export const MAX_DIAGNOSTIC_OUTPUT_BYTES = 4 * 1024 * 1024; // 4 MiB hard cap
const MAX_MESSAGE_LEN = 200;
const SEVERITY_RANK: Record<DiagnosticSeverity, number> = {
  error: 0,
  warning: 1,
  info: 2,
};

function clampMessage(msg: string): string {
  const clean = redactSecrets(msg, "output").replace(/\s+/g, " ").trim();
  return clean.length > MAX_MESSAGE_LEN ? `${clean.slice(0, MAX_MESSAGE_LEN - 3)}...` : clean;
}

export function parseDiagnosticOutput(
  parser: DiagnosticProfileConfig["parser"],
  rawText: string,
): DiagnosticIssue[] {
  const lines = rawText.replace(/\r\n/g, "\n").split("\n");
  const issues: DiagnosticIssue[] = [];

  if (parser === "tsc") {
    const re = /^(.+?)\((\d+),(\d+)\):\s+(error|warning)\s+(TS\d+):\s+(.+)$/;
    for (const line of lines) {
      const m = re.exec(line.trim());
      if (!m) continue;
      issues.push({
        file: m[1]!,
        line: Number(m[2]),
        col: Number(m[3]),
        severity: m[4] === "warning" ? "warning" : "error",
        code: m[5],
        message: clampMessage(m[6]!),
      });
    }
    return issues;
  }

  if (parser === "ruff") {
    const re = /^(.+?):(\d+):(\d+):\s+([A-Z]+\d+)\s+(.+)$/;
    for (const line of lines) {
      const m = re.exec(line.trim());
      if (!m) continue;
      const code = m[4]!;
      issues.push({
        file: m[1]!,
        line: Number(m[2]),
        col: Number(m[3]),
        severity: code.startsWith("W") ? "warning" : "error",
        code,
        message: clampMessage(m[5]!),
      });
    }
    return issues;
  }

  if (parser === "eslint") {
    const unixRe = /^(.+?):(\d+):(\d+):\s+(.+?)\s+\[(Error|Warning)(?:\/([^\]]+))?\]$/i;
    for (const line of lines) {
      const m = unixRe.exec(line.trim());
      if (!m) continue;
      issues.push({
        file: m[1]!,
        line: Number(m[2]),
        col: Number(m[3]),
        severity: m[5]!.toLowerCase() === "warning" ? "warning" : "error",
        code: m[6] || undefined,
        message: clampMessage(m[4]!),
      });
    }
    return issues;
  }

  if (parser === "pytest") {
    const failedRe = /^FAILED\s+(.+?::[^\s]+)(?:\s+-\s+(.+))?$/;
    const lineRe = /^(.+?\.py):(\d+):\s+([A-Za-z_][A-Za-z0-9_]*(?:Error|Exception|Warning)?)(?::\s*(.*))?$/;
    for (const line of lines) {
      const trimmed = line.trim();
      const mf = failedRe.exec(trimmed);
      if (mf) {
        issues.push({
          file: mf[1]!,
          line: 1,
          severity: "error",
          code: "FAILED",
          message: clampMessage(mf[2] || "Test failed"),
        });
        continue;
      }
      const ml = lineRe.exec(trimmed);
      if (ml) {
        issues.push({
          file: ml[1]!,
          line: Number(ml[2]),
          severity: ml[3]!.endsWith("Warning") ? "warning" : "error",
          code: ml[3],
          message: clampMessage(ml[4] || ml[3]!),
        });
      }
    }
    return issues;
  }

  const genericRe = /^([^:\s][^:]*):(\d+)(?::(\d+))?:\s*(?:(error|warning|info)\s*[:\-]\s*)?(.+)$/i;
  for (const line of lines) {
    const m = genericRe.exec(line.trim());
    if (!m) continue;
    const sevRaw = (m[4] ?? "error").toLowerCase();
    const severity: DiagnosticSeverity =
      sevRaw === "warning" ? "warning" : sevRaw === "info" ? "info" : "error";
    issues.push({
      file: m[1]!,
      line: Number(m[2]),
      ...(m[3] ? { col: Number(m[3]) } : {}),
      severity,
      message: clampMessage(m[5]!),
    });
  }
  return issues;
}

function dedupeAndSortIssues(issues: DiagnosticIssue[]): DiagnosticIssue[] {
  const seen = new Set<string>();
  const unique: DiagnosticIssue[] = [];
  for (const issue of issues) {
    const key = `${issue.file}|${issue.line}|${issue.code ?? ""}|${issue.message}`;
    if (seen.has(key)) continue;
    seen.add(key);
    unique.push(issue);
  }
  unique.sort((a, b) => {
    const s = SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity];
    if (s !== 0) return s;
    const f = a.file.localeCompare(b.file);
    if (f !== 0) return f;
    return a.line - b.line;
  });
  return unique;
}

export function resolveDiagnosticProfile(
  workspace: string,
  config: DiagnosticsConfig,
  requestedProfile?: string,
): { name: string; profile: DiagnosticProfileConfig } {
  const profiles = config.profiles ?? {};

  if (requestedProfile) {
    if (profiles[requestedProfile]) {
      return { name: requestedProfile, profile: profiles[requestedProfile]! };
    }
    const builtins = builtInProfiles();
    if (builtins[requestedProfile]) {
      return { name: requestedProfile, profile: builtins[requestedProfile]! };
    }
    const available = [...new Set([...Object.keys(profiles), ...Object.keys(builtins)])];
    throw new AgyToolExecutionError(
      `run_diagnostics: unknown profile "${requestedProfile}". Available: ${available.join(", ")}`,
    );
  }

  const configuredNames = Object.keys(profiles);
  if (configuredNames.length > 0) {
    const first = configuredNames[0]!;
    return { name: first, profile: profiles[first]! };
  }

  const builtins = builtInProfiles();
  if (existsSync(join(workspace, "tsconfig.json"))) {
    return { name: "tsc", profile: builtins.tsc! };
  }
  if (existsSync(join(workspace, "ruff.toml")) || existsSync(join(workspace, "pyproject.toml"))) {
    return { name: "ruff", profile: builtins.ruff! };
  }
  if (existsSync(join(workspace, "pytest.ini"))) {
    return { name: "pytest", profile: builtins.pytest! };
  }

  throw new AgyToolExecutionError(
    `run_diagnostics: no diagnostic profile configured or auto-detected in ${workspace}; specify Profile or configure diagnostics.profiles in config.jsonc`,
  );
}

function builtInProfiles(): Record<string, DiagnosticProfileConfig> {
  return {
    tsc: { command: ["npx", "--no-install", "tsc", "--noEmit", "--pretty", "false"], parser: "tsc" },
    ruff: { command: ["ruff", "check", "--no-cache", "--output-format", "concise"], parser: "ruff" },
    pytest: { command: ["pytest", "-q", "--tb=short", "--no-header"], parser: "pytest" },
    eslint: { command: ["npx", "--no-install", "eslint", "--format", "unix"], parser: "eslint" },
  };
}

export function sanitizeDiagnosticPaths(
  rawPaths: unknown,
  workspace: string,
  policy?: PathGuardPolicy,
): string[] {
  if (rawPaths === undefined) return [];
  if (!Array.isArray(rawPaths)) {
    throw new AgyToolExecutionError("run_diagnostics: Paths must be an array of strings");
  }
  const safePaths: string[] = [];
  for (const item of rawPaths) {
    const raw = String(item ?? "").trim();
    if (!raw) continue;
    if (raw.startsWith("-")) {
      throw new AgyToolExecutionError(
        `run_diagnostics: invalid path "${raw}" (paths starting with '-' are rejected to prevent argument injection)`,
      );
    }
    const candidate = resolve(workspace, raw);
    const guarded = policy ? resolveSafePath(candidate, policy, { readOnly: true }) : candidate;
    const absPath = resolve(guarded);
    if (absPath.startsWith("-")) {
      throw new AgyToolExecutionError(`run_diagnostics: resolved path "${absPath}" starts with '-'`);
    }
    safePaths.push(absPath);
  }
  return safePaths;
}

export interface RunDiagnosticsOptions {
  workspace: string;
  stateRoot: string;
  sessionUuid: string;
  holdMs: number;
  config?: DiagnosticsConfig;
  policy?: PathGuardPolicy;
  sandbox?: ShellSandboxConfig;
}

export async function executeRunDiagnostics(
  args: Record<string, unknown>,
  options: RunDiagnosticsOptions,
): Promise<{ text: string; isError?: boolean; data: DiagnosticRunResult }> {
  const created = formatAgyTimestamp();
  const diagCfg: DiagnosticsConfig = options.config ?? {
    enabled: true,
    timeoutMs: 30_000,
    maxIssues: 50,
    profiles: {},
  };

  if (!diagCfg.enabled) {
    throw new AgyToolExecutionError("run_diagnostics is disabled in configuration");
  }

  const requestedProfile = typeof args.Profile === "string" && args.Profile.trim().length > 0
    ? args.Profile.trim()
    : undefined;
  const maxIssuesRaw = typeof args.MaxIssues === "number" && Number.isInteger(args.MaxIssues)
    ? args.MaxIssues
    : diagCfg.maxIssues;
  const maxIssues = Math.max(1, Math.min(200, maxIssuesRaw));
  const timeoutMs = Math.max(1_000, Math.min(diagCfg.timeoutMs, options.holdMs));

  const { name: profileName, profile } = resolveDiagnosticProfile(
    options.workspace,
    diagCfg,
    requestedProfile,
  );

  const cwdCandidate = profile.cwd ? resolve(options.workspace, profile.cwd) : options.workspace;
  const safeCwd = options.policy
    ? resolveSafePath(cwdCandidate, options.policy, { readOnly: true })
    : cwdCandidate;

  const safePaths = sanitizeDiagnosticPaths(args.Paths, safeCwd, options.policy);
  const executable = profile.command[0]!;
  const argv = [...profile.command.slice(1), ...safePaths];
  const env = buildCommandEnv(safeCwd, options.sandbox);

  const noCache = args.NoCache === true;
  const isStaticParser =
    profile.parser === "tsc" || profile.parser === "ruff" || profile.parser === "eslint";
  let cacheKey: string | null = null;
  if (!noCache && isStaticParser) {
    const fp = computeWorkspaceFingerprint(safeCwd);
    if (fp) {
      cacheKey = `diag\0${profileName}\0${safeCwd}\0${executable}\0${argv.join("\0")}\0${maxIssues}\0${fp}`;
      const hit = sharedVerificationCache.get(cacheKey);
      if (hit) {
        const cached = hit.value as { text: string; isError?: boolean; data: DiagnosticRunResult };
        const banner = formatCachedVerificationBanner(hit.ageMs, hit.originalDurationMs, "NoCache=true");
        return {
          text: `${banner}\n${cached.text}`,
          isError: cached.isError,
          data: cached.data,
        };
      }
    }
  }

  const startedAt = Date.now();
  let timedOut = false;
  let exitCode = 0;
  const chunks: Buffer[] = [];
  let collectedBytes = 0;
  let outputCapped = false;
  let spawnError: Error | null = null;

  await new Promise<void>((resolveRun) => {
    let settled = false;
    const done = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolveRun();
    };

    const handle = spawnDirectCommand(executable, argv, safeCwd, env, {
      uid: options.sandbox?.uid,
      gid: options.sandbox?.gid,
    });

    const timer = setTimeout(() => {
      timedOut = true;
      handle.killTree();
      setTimeout(done, 250).unref();
    }, timeoutMs);
    timer.unref();

    handle.onData((chunk) => {
      if (collectedBytes >= MAX_DIAGNOSTIC_OUTPUT_BYTES) {
        outputCapped = true;
        return;
      }
      const remaining = MAX_DIAGNOSTIC_OUTPUT_BYTES - collectedBytes;
      if (chunk.length > remaining) {
        chunks.push(chunk.subarray(0, remaining));
        collectedBytes += remaining;
        outputCapped = true;
      } else {
        chunks.push(chunk);
        collectedBytes += chunk.length;
      }
    });
    handle.onError((err) => {
      spawnError = err;
      done();
    });
    handle.onExit((code) => {
      exitCode = code ?? (timedOut ? 124 : 1);
      done();
    });
  });

  if (spawnError) {
    const code = (spawnError as NodeJS.ErrnoException).code;
    if (code === "ENOENT") {
      throw new AgyToolExecutionError(
        `run_diagnostics (${profileName}): executable "${executable}" not found in PATH`,
      );
    }
    throw new AgyToolExecutionError(
      `run_diagnostics (${profileName}): failed to execute "${executable}": ${(spawnError as Error).message}`,
    );
  }

  const durationMs = Date.now() - startedAt;
  const rawCleanOutput = redactSecrets(stripAnsiAndDecode(Buffer.concat(chunks)), "output");
  const cleanOutput = outputCapped
    ? `${rawCleanOutput}\n[output truncated at ${MAX_DIAGNOSTIC_OUTPUT_BYTES} bytes]`
    : rawCleanOutput;
  const allIssues = dedupeAndSortIssues(parseDiagnosticOutput(profile.parser, cleanOutput));
  const truncated = allIssues.length > maxIssues || outputCapped;
  const issues = truncated ? allIssues.slice(0, maxIssues) : allIssues;

  let rawOutputPath: string | undefined;
  if (truncated || (exitCode !== 0 && allIssues.length === 0 && cleanOutput.length > 0)) {
    const diagDir = join(options.stateRoot, "brain", options.sessionUuid, ".system_generated", "diagnostics");
    mkdirSync(diagDir, { recursive: true, mode: 0o700 });
    rawOutputPath = join(diagDir, `${profileName}-${Date.now()}.txt`);
    writeFileSync(rawOutputPath, cleanOutput, { mode: 0o600 });
  }

  const parserFallback = exitCode !== 0 && allIssues.length === 0;
  const fallbackTail = parserFallback
    ? cleanOutput.split("\n").filter((l) => l.trim().length > 0).slice(-30).join("\n")
    : undefined;

  const data: DiagnosticRunResult = {
    profile: profileName,
    parser: profile.parser,
    exitCode,
    timedOut,
    durationMs,
    totalIssues: allIssues.length,
    truncated,
    parserFallback,
    issues,
    ...(fallbackTail ? { fallbackTail } : {}),
    ...(rawOutputPath ? { rawOutputPath } : {}),
  };

  const completed = formatAgyTimestamp();
  const text = `Created At: ${created}\nCompleted At: ${completed}\n${JSON.stringify(data, null, 2)}`;
  const result = { text, isError: false, data };
  if (cacheKey && !timedOut) {
    sharedVerificationCache.set(cacheKey, result, durationMs);
  }
  return result;
}
