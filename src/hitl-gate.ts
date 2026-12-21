import { createHash, randomUUID } from "node:crypto";
import { basename, isAbsolute, resolve } from "node:path";
import { AgyToolExecutionError } from "./agy-tool-schemas.js";
import type { HitlConfig } from "./config.js";
import { openDatabase, type DatabaseHandle } from "./db/client.js";
import { expandHomePath } from "./path-utils.js";
import {
  isGlobPattern,
  isPathInsideRoot,
  matchesPathGlob,
  redactSecrets,
  resolveCanonicalPath,
} from "./security.js";

export type HitlToolName = "write_file" | "edit_file" | "run_command" | (string & {});
export type HitlApprovalStatus = "pending" | "approved" | "denied" | "expired";

export interface HitlApprovalRecord {
  id: string;
  fingerprint: string;
  tool: string;
  summary: string;
  status: HitlApprovalStatus;
  createdAt: number;
  expiresAt: number;
  decidedAt: number | null;
  consumedAt: number | null;
}

export interface HitlCheckRequest {
  tool: HitlToolName;
  targetOrCommand: string;
  cwd?: string;
  contentForFingerprint: string;
  summary: string;
  holdMs: number;
  forceApproval?: boolean;
  forceReason?: string;
}

interface ApprovalRow {
  id: string;
  fingerprint: string;
  tool: string;
  summary: string;
  status: string;
  created_at: number;
  expires_at: number;
  decided_at: number | null;
  consumed_at: number | null;
}

const MAX_HITL_HOLD_MS = 40_000;
const APPROVED_PASS_TTL_MS = 5 * 60_000;

const HIGH_RISK_DISK_EXECUTABLES = new Set(["mkfs", "dd", "format", "diskpart"]);
const ENV_ASSIGNMENT_RE = /^[A-Za-z_][A-Za-z0-9_]*=/;
const SUDO_ARG_FLAGS = new Set(["-u", "-g", "-p", "-C", "-h", "-r", "-t", "-U", "-T"]);
const ENV_ARG_FLAGS = new Set(["-u", "-C", "-S"]);

/**
 * Splits a shell command line into executable segments on shell control
 * operators (&&, ||, ;, |, newlines, subshell/command-substitution boundaries)
 * while respecting single/double quotes and backslash escapes.
 * For each segment, skips leading env assignments and wrapper commands
 * (sudo, env, command, nohup) and returns the normalized basename of the
 * primary executable (lowercased, trailing `.exe` stripped).
 */
export function extractCommandExecutables(command: string): string[] {
  const segments: string[][] = [];
  let currentTokens: string[] = [];
  let currentToken = "";
  let hasToken = false;
  let quote: "'" | '"' | null = null;

  const flushToken = () => {
    if (hasToken) {
      currentTokens.push(currentToken);
      currentToken = "";
      hasToken = false;
    }
  };

  const flushSegment = () => {
    flushToken();
    if (currentTokens.length > 0) {
      segments.push(currentTokens);
      currentTokens = [];
    }
  };

  for (let i = 0; i < command.length; i += 1) {
    const ch = command[i]!;
    const next = i + 1 < command.length ? command[i + 1] : "";

    if (quote === "'") {
      if (ch === "'") {
        quote = null;
      } else {
        currentToken += ch;
        hasToken = true;
      }
      continue;
    }

    if (quote === '"') {
      if (ch === "\\" && next) {
        currentToken += next;
        hasToken = true;
        i += 1;
        continue;
      }
      if (ch === '"') {
        quote = null;
        continue;
      }
      if (ch === "$" && next === "(") {
        flushSegment();
        i += 1;
        continue;
      }
      if (ch === "`") {
        flushSegment();
        continue;
      }
      currentToken += ch;
      hasToken = true;
      continue;
    }

    // Outside quotes
    if (ch === "\\" && next) {
      currentToken += next;
      hasToken = true;
      i += 1;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      hasToken = true;
      continue;
    }
    if ((ch === "&" && next === "&") || (ch === "|" && next === "|")) {
      flushSegment();
      i += 1;
      continue;
    }
    if (ch === "$" && next === "(") {
      flushSegment();
      i += 1;
      continue;
    }
    if (ch === ";" || ch === "|" || ch === "&" || ch === "\n" || ch === "\r" || ch === "(" || ch === ")" || ch === "`") {
      flushSegment();
      continue;
    }
    if (/\s/.test(ch)) {
      flushToken();
      continue;
    }
    currentToken += ch;
    hasToken = true;
  }
  flushSegment();

  const executables: string[] = [];
  for (const tokens of segments) {
    const exe = extractPrimaryExecutable(tokens);
    if (exe) executables.push(exe);
  }
  return executables;
}

function normalizeExecutableName(raw: string): string {
  const base = raw.split(/[\\/]/).pop() ?? raw;
  return base.toLowerCase().replace(/\.exe$/i, "");
}

function extractPrimaryExecutable(tokens: readonly string[]): string | null {
  let idx = 0;
  while (idx < tokens.length) {
    const tok = tokens[idx]!;
    if (ENV_ASSIGNMENT_RE.test(tok)) {
      idx += 1;
      continue;
    }
    const norm = normalizeExecutableName(tok);
    if (norm === "sudo") {
      idx += 1;
      while (idx < tokens.length) {
        const arg = tokens[idx]!;
        if (arg === "--") {
          idx += 1;
          break;
        }
        if (ENV_ASSIGNMENT_RE.test(arg)) {
          idx += 1;
          continue;
        }
        if (arg.startsWith("-")) {
          idx += SUDO_ARG_FLAGS.has(arg) ? 2 : 1;
          continue;
        }
        break;
      }
      continue;
    }
    if (norm === "env") {
      idx += 1;
      while (idx < tokens.length) {
        const arg = tokens[idx]!;
        if (arg === "--") {
          idx += 1;
          break;
        }
        if (ENV_ASSIGNMENT_RE.test(arg)) {
          idx += 1;
          continue;
        }
        if (arg.startsWith("-")) {
          idx += ENV_ARG_FLAGS.has(arg) ? 2 : 1;
          continue;
        }
        break;
      }
      continue;
    }
    if (norm === "command") {
      idx += 1;
      while (idx < tokens.length) {
        const arg = tokens[idx]!;
        if (arg === "--") {
          idx += 1;
          break;
        }
        if (arg.startsWith("-")) {
          idx += 1;
          continue;
        }
        break;
      }
      continue;
    }
    if (norm === "nohup") {
      idx += 1;
      continue;
    }
    return norm || null;
  }
  return null;
}

function isHighRiskDiskExecutable(exe: string): boolean {
  return HIGH_RISK_DISK_EXECUTABLES.has(exe) || exe.startsWith("mkfs.");
}

export class HitlGate {
  private readonly database: DatabaseHandle;
  private readonly compiledCommandPatterns: RegExp[];
  private readonly waiters = new Map<string, Set<(decision: "approved" | "denied") => void>>();
  private readonly activeTimers = new Set<NodeJS.Timeout>();

  constructor(
    stateDir: string,
    private readonly config: HitlConfig,
    private readonly options: { workspace?: string } = {},
  ) {
    this.database = openDatabase(stateDir);
    this.compiledCommandPatterns = config.dangerousCommandPatterns
      .map((pattern) => {
        try {
          return new RegExp(pattern, "i");
        } catch {
          return null;
        }
      })
      .filter((re): re is RegExp => re !== null);
  }

  close(): void {
    for (const timer of this.activeTimers) {
      clearTimeout(timer);
    }
    this.activeTimers.clear();
    for (const set of this.waiters.values()) {
      for (const resolve of set) {
        resolve("denied");
      }
    }
    this.waiters.clear();
    this.database.close();
  }

  isHighRisk(req: Pick<HitlCheckRequest, "tool" | "targetOrCommand">): string | null {
    if (!this.config.enabled) return null;

    if (req.tool === "run_command") {
      const cmd = req.targetOrCommand;
      for (const exe of extractCommandExecutables(cmd)) {
        if (isHighRiskDiskExecutable(exe)) {
          return `matched high-risk executable "${exe}"`;
        }
      }
      for (const re of this.compiledCommandPatterns) {
        if (re.test(cmd)) {
          return `matched dangerous command pattern ${re.source}`;
        }
      }
      const branchHit = this.matchProtectedGitBranch(cmd);
      if (branchHit) {
        return branchHit;
      }
      return null;
    }

    // write_file / edit_file
    const targetCanonical = resolveCanonicalPath(req.targetOrCommand);
    const targetBase = basename(targetCanonical).toLowerCase();
    for (const rawRule of this.config.protectedWritePaths) {
      const rule = rawRule.trim();
      if (!rule) continue;
      if (isGlobPattern(rule)) {
        if (matchesPathGlob(targetCanonical, rule, { workspace: this.options.workspace ?? process.cwd() })) {
          return `matched protected write path "${rawRule}"`;
        }
        continue;
      }
      const isPathRule =
        rule.includes("/")
        || rule.includes("\\")
        || rule.startsWith("~")
        || rule === "."
        || rule === ".."
        || rule.startsWith("./")
        || rule.startsWith(".\\");
      if (!isPathRule) {
        if (rule.toLowerCase() === targetBase) {
          return `matched protected write path "${rawRule}"`;
        }
        continue;
      }
      const expanded = expandHomePath(rule);
      const absRule = isAbsolute(expanded)
        ? expanded
        : resolve(this.options.workspace ?? process.cwd(), expanded);
      const ruleCanonical = resolveCanonicalPath(absRule);
      if (isPathInsideRoot(ruleCanonical, targetCanonical)) {
        return `matched protected write path "${rawRule}"`;
      }
    }

    return null;
  }

  private matchProtectedGitBranch(cmd: string): string | null {
    if (this.config.protectedBranches.length === 0) return null;
    if (!/\bgit\b/i.test(cmd)) return null;

    const isDestructiveGit =
      /\bgit\s+push\b.*(--force|-f|\+)/i.test(cmd)
      || /\bgit\s+reset\s+--hard\b/i.test(cmd)
      || /\bgit\s+branch\s+-D\b/i.test(cmd)
      || /\bgit\s+checkout\s+(-f|--force)\b/i.test(cmd);

    if (!isDestructiveGit) return null;

    for (const branch of this.config.protectedBranches) {
      const escaped = branch.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      const branchRe = new RegExp(`(?:^|[\\s/:])${escaped}(?:$|[\\s])`, "i");
      if (branchRe.test(cmd)) {
        return `destructive git operation targeting protected branch "${branch}"`;
      }
    }
    return null;
  }

  computeFingerprint(req: Pick<HitlCheckRequest, "tool" | "targetOrCommand" | "cwd" | "contentForFingerprint">): string {
    const hash = createHash("sha256");
    hash.update(req.tool);
    hash.update("\0");
    if (req.tool === "run_command") {
      const normCwd = req.cwd ? resolveCanonicalPath(req.cwd) : "";
      hash.update(process.platform === "win32" ? normCwd.toLowerCase() : normCwd);
      hash.update("\0");
    }
    hash.update(req.targetOrCommand);
    hash.update("\0");
    hash.update(req.contentForFingerprint);
    return hash.digest("hex");
  }

  private tryConsumeApproved(fingerprint: string, now: number): boolean {
    const res = this.database.sqlite
      .prepare(
        `update hitl_approvals
         set consumed_at = ?
         where id = (
           select id from hitl_approvals
           where fingerprint = ?
             and status = 'approved'
             and consumed_at is null
             and expires_at > ?
           order by decided_at desc, created_at desc
           limit 1
         )
         and consumed_at is null`,
      )
      .run(now, fingerprint, now);
    return res.changes === 1;
  }

  private tryConsumeById(id: string, now: number): boolean {
    const res = this.database.sqlite
      .prepare(
        `update hitl_approvals
         set consumed_at = ?
         where id = ?
           and status = 'approved'
           and consumed_at is null
           and expires_at > ?`,
      )
      .run(now, id, now);
    return res.changes === 1;
  }

  async checkOrAwaitApproval(req: HitlCheckRequest): Promise<void> {
    const riskReason = this.isHighRisk(req)
      ?? (req.forceApproval ? (req.forceReason ?? `tool policy "${req.tool}" requires approval (ask)`) : null);
    if (!riskReason) return;

    const fingerprint = this.computeFingerprint(req);
    const now = Date.now();

    if (this.tryConsumeApproved(fingerprint, now)) {
      return;
    }

    const approvalId = randomUUID();
    const ttlMs = Math.max(30, this.config.approvalTtlSeconds) * 1000;
    const expiresAt = now + ttlMs;
    const redactedSummary = redactSecrets(`[${riskReason}] ${req.summary}`).slice(0, 2_000);

    this.database.sqlite
      .prepare(
        `insert into hitl_approvals
          (id, fingerprint, tool, summary, status, created_at, expires_at)
         values (?, ?, ?, ?, 'pending', ?, ?)`,
      )
      .run(approvalId, fingerprint, req.tool, redactedSummary, now, expiresAt);

    const waitMs = Math.min(Math.max(1_000, req.holdMs), MAX_HITL_HOLD_MS);
    const decision = await this.waitForDecision(approvalId, waitMs);

    if (decision === "approved") {
      if (this.tryConsumeById(approvalId, Date.now())) {
        return;
      }
      throw new AgyToolExecutionError(
        `HITL approval "${approvalId}" could not be consumed (already consumed or expired).`,
      );
    }

    if (decision === "denied") {
      throw new AgyToolExecutionError(
        `HITL rejected: operation was denied by owner in /web/ (approvalId: ${approvalId}).`,
      );
    }

    throw new AgyToolExecutionError(
      `HITL approval required (pending): approvalId=${approvalId}, reason="${riskReason}". `
      + `The request has been queued at /web/ for owner approval. Approve it in /web/ and retry the exact same operation.`,
    );
  }

  private waitForDecision(approvalId: string, waitMs: number): Promise<"approved" | "denied" | "timeout"> {
    return new Promise((resolve) => {
      let settled = false;
      let timer: NodeJS.Timeout | undefined;

      const onDecision = (decision: "approved" | "denied") => {
        if (settled) return;
        settled = true;
        if (timer) {
          clearTimeout(timer);
          this.activeTimers.delete(timer);
        }
        const set = this.waiters.get(approvalId);
        set?.delete(onDecision);
        if (set && set.size === 0) this.waiters.delete(approvalId);
        resolve(decision);
      };

      let set = this.waiters.get(approvalId);
      if (!set) {
        set = new Set();
        this.waiters.set(approvalId, set);
      }
      set.add(onDecision);

      timer = setTimeout(() => {
        if (timer) this.activeTimers.delete(timer);
        if (settled) return;
        settled = true;
        const currentSet = this.waiters.get(approvalId);
        currentSet?.delete(onDecision);
        if (currentSet && currentSet.size === 0) this.waiters.delete(approvalId);
        resolve("timeout");
      }, waitMs);
      this.activeTimers.add(timer);
    });
  }

  decide(id: string, decision: "approved" | "denied"): boolean {
    const now = Date.now();
    const newExpiresAt = decision === "approved" ? now + APPROVED_PASS_TTL_MS : now;
    const res = this.database.sqlite
      .prepare(
        `update hitl_approvals
         set status = ?, decided_at = ?, expires_at = ?
         where id = ? and status = 'pending' and expires_at > ?`,
      )
      .run(decision, now, newExpiresAt, id, now);

    if (res.changes !== 1) {
      return false;
    }

    const set = this.waiters.get(id);
    if (set) {
      for (const listener of [...set]) {
        listener(decision);
      }
    }
    return true;
  }

  listApprovals(limit = 50): HitlApprovalRecord[] {
    const now = Date.now();
    this.database.sqlite
      .prepare(
        `update hitl_approvals
         set status = 'expired'
         where status = 'pending' and expires_at <= ?`,
      )
      .run(now);

    const rows = this.database.sqlite
      .prepare(
        `select id, fingerprint, tool, summary, status, created_at, expires_at, decided_at, consumed_at
         from hitl_approvals
         order by created_at desc
         limit ?`,
      )
      .all(limit) as unknown as ApprovalRow[];

    return rows.map((row) => ({
      id: row.id,
      fingerprint: row.fingerprint,
      tool: row.tool,
      summary: row.summary,
      status: row.status as HitlApprovalStatus,
      createdAt: row.created_at,
      expiresAt: row.expires_at,
      decidedAt: row.decided_at,
      consumedAt: row.consumed_at,
    }));
  }
}
