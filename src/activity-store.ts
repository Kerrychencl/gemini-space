import type { StatementSync } from "node:sqlite";
import { openDatabase, type DatabaseHandle } from "./db/client.js";
import { redactSecrets } from "./security.js";

export interface ActivityCallRecord {
  id: number;
  createdAt: string;
  mcpSessionId: string;
  tool: string;
  argsJson: string;
  outputPreview: string;
  durationMs: number;
  isError: boolean;
}

export interface ActivitySessionSummary {
  mcpSessionId: string;
  callCount: number;
  errorCount: number;
  lastCallAt: string;
}

export interface SlowCommandStat {
  id: number;
  createdAt: string;
  mcpSessionId: string;
  commandPreview: string;
  durationMs: number;
  isError: boolean;
}

export interface HeavySessionStat {
  mcpSessionId: string;
  callCount: number;
  errorCount: number;
  totalOutputBytes: number;
  avgDurationMs: number;
}

export interface ToolPerfStat {
  tool: string;
  callCount: number;
  errorCount: number;
  errorRate: number;
  avgDurationMs: number;
  totalOutputBytes: number;
}

export interface BottleneckStats {
  slowThresholdMs: number;
  slowCommands: SlowCommandStat[];
  heavySessions: HeavySessionStat[];
  toolStats: ToolPerfStat[];
}

const MAX_ARGS_CHARS = 8_000;
const MAX_OUTPUT_CHARS = 8_000;

export class ActivityStore {
  private readonly database: DatabaseHandle;
  private readonly ownsDatabase: boolean;
  private readonly insertStmt: StatementSync;
  private readonly pruneStmt: StatementSync;
  private readonly listSessionsStmt: StatementSync;
  private readonly listCallsBySessionStmt: StatementSync;
  private readonly listCallsAllStmt: StatementSync;
  private readonly listRecentMetaStmt: StatementSync;
  private insertCount = 0;

  constructor(
    stateDirOrDb: string | DatabaseHandle,
    private readonly maxCalls = 500,
  ) {
    if (typeof stateDirOrDb === "string") {
      this.database = openDatabase(stateDirOrDb);
      this.ownsDatabase = true;
    } else {
      this.database = stateDirOrDb;
      this.ownsDatabase = false;
    }
    this.insertStmt = this.database.sqlite.prepare(
      `insert into mcp_activity_calls
        (created_at, mcp_session_id, tool, args_json, output_preview, output_bytes, duration_ms, is_error)
       values (?, ?, ?, ?, ?, ?, ?, ?)`,
    );
    this.pruneStmt = this.database.sqlite.prepare(
      `delete from mcp_activity_calls
       where id < (
         select id from mcp_activity_calls order by id desc limit 1 offset ?
       )`,
    );
    this.listSessionsStmt = this.database.sqlite.prepare(
      `select
         mcp_session_id,
         count(*) as call_count,
         sum(is_error) as error_count,
         max(created_at) as last_call_at
       from mcp_activity_calls
       group by mcp_session_id
       order by last_call_at desc`,
    );
    this.listCallsBySessionStmt = this.database.sqlite.prepare(
      `select id, created_at, mcp_session_id, tool, args_json, output_preview, duration_ms, is_error
       from mcp_activity_calls
       where mcp_session_id = ?
       order by id desc
       limit ?`,
    );
    this.listCallsAllStmt = this.database.sqlite.prepare(
      `select id, created_at, mcp_session_id, tool, args_json, output_preview, duration_ms, is_error
       from mcp_activity_calls
       order by id desc
       limit ?`,
    );
    this.listRecentMetaStmt = this.database.sqlite.prepare(
      `select id, created_at, mcp_session_id, tool, args_json, substr(output_preview, 1, 360) as output_snippet, duration_ms, is_error
       from mcp_activity_calls
       order by id desc
       limit ?`,
    );
  }

  recordCall(entry: {
    mcpSessionId: string | undefined;
    tool: string;
    args: Record<string, unknown> | undefined;
    outputText: string;
    durationMs: number;
    isError: boolean;
  }): void {
    const sessionId = entry.mcpSessionId?.trim() || "stateless";
    const createdAt = new Date().toISOString();
    let argsJson = "{}";
    try {
      argsJson = redactSecrets(JSON.stringify(entry.args ?? {})).slice(0, MAX_ARGS_CHARS);
    } catch {
      argsJson = "{}";
    }
    const outputBytes = Buffer.byteLength(entry.outputText, "utf8");
    const outputPreview = redactSecrets(entry.outputText).slice(0, MAX_OUTPUT_CHARS);

    this.insertStmt.run(
      createdAt,
      sessionId,
      entry.tool,
      argsJson,
      outputPreview,
      outputBytes,
      Math.max(0, Math.round(entry.durationMs)),
      entry.isError ? 1 : 0,
    );

    // Keep table bounded to maxCalls rows without scanning on every single call
    this.insertCount += 1;
    const pruneEvery = Math.max(1, Math.min(50, Math.floor(this.maxCalls / 4)));
    if (this.insertCount % pruneEvery === 0) {
      this.pruneStmt.run(Math.max(0, this.maxCalls - 1));
    }
  }

  listSessions(): ActivitySessionSummary[] {
    const rows = this.listSessionsStmt.all() as Array<{
      mcp_session_id: string;
      call_count: number;
      error_count: number | null;
      last_call_at: string;
    }>;

    return rows.map((r) => ({
      mcpSessionId: r.mcp_session_id,
      callCount: Number(r.call_count),
      errorCount: Number(r.error_count ?? 0),
      lastCallAt: r.last_call_at,
    }));
  }

  listCalls(options: { mcpSessionId?: string; limit?: number } = {}): ActivityCallRecord[] {
    const limit = Math.max(1, Math.min(options.limit ?? 100, 500));
    const rows = options.mcpSessionId
      ? (this.listCallsBySessionStmt.all(options.mcpSessionId, limit) as Array<Record<string, unknown>>)
      : (this.listCallsAllStmt.all(limit) as Array<Record<string, unknown>>);

    return rows.map((r) => ({
      id: Number(r.id),
      createdAt: String(r.created_at),
      mcpSessionId: String(r.mcp_session_id),
      tool: String(r.tool),
      argsJson: String(r.args_json),
      outputPreview: String(r.output_preview),
      durationMs: Number(r.duration_ms),
      isError: Number(r.is_error) !== 0,
    }));
  }

  listRecentCallMeta(limit = 8): Array<Omit<ActivityCallRecord, "outputPreview"> & { outputSnippet: string }> {
    const safeLimit = Math.max(1, Math.min(limit, 500));
    const rows = this.listRecentMetaStmt.all(safeLimit) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: Number(r.id),
      createdAt: String(r.created_at),
      mcpSessionId: String(r.mcp_session_id),
      tool: String(r.tool),
      argsJson: String(r.args_json),
      outputSnippet: String(r.output_snippet ?? ""),
      durationMs: Number(r.duration_ms),
      isError: Number(r.is_error) !== 0,
    }));
  }

  getBottleneckStats(holdMs = 45_000): BottleneckStats {
    const slowThresholdMs = Math.max(1_000, holdMs - 500);

    const slowRows = this.database.sqlite
      .prepare(
        `select id, created_at, mcp_session_id, args_json, duration_ms, is_error
         from mcp_activity_calls
         where tool = 'run_command' and duration_ms >= ?
         order by duration_ms desc, id desc
         limit 10`,
      )
      .all(slowThresholdMs) as Array<Record<string, unknown>>;

    const slowCommands: SlowCommandStat[] = slowRows.map((r) => {
      let cmd = String(r.args_json ?? "{}");
      try {
        const parsed = JSON.parse(cmd) as { CommandLine?: unknown };
        if (typeof parsed.CommandLine === "string") {
          cmd = parsed.CommandLine;
        }
      } catch {
        // keep raw args_json
      }
      return {
        id: Number(r.id ?? 0),
        createdAt: String(r.created_at ?? ""),
        mcpSessionId: String(r.mcp_session_id ?? "stateless"),
        commandPreview: redactSecrets(cmd).slice(0, 200),
        durationMs: Number(r.duration_ms ?? 0),
        isError: Number(r.is_error ?? 0) !== 0,
      };
    });

    const sessionRows = this.database.sqlite
      .prepare(
        `select
           mcp_session_id,
           count(*) as call_count,
           coalesce(sum(is_error), 0) as error_count,
           coalesce(sum(output_bytes), 0) as total_output_bytes,
           coalesce(avg(duration_ms), 0) as avg_duration_ms
         from mcp_activity_calls
         group by mcp_session_id
         order by total_output_bytes desc, call_count desc
         limit 10`,
      )
      .all() as Array<Record<string, unknown>>;

    const heavySessions: HeavySessionStat[] = sessionRows.map((r) => ({
      mcpSessionId: String(r.mcp_session_id ?? "stateless"),
      callCount: Number(r.call_count ?? 0),
      errorCount: Number(r.error_count ?? 0),
      totalOutputBytes: Number(r.total_output_bytes ?? 0),
      avgDurationMs: Math.round(Number(r.avg_duration_ms ?? 0)),
    }));

    const toolRows = this.database.sqlite
      .prepare(
        `select
           tool,
           count(*) as call_count,
           coalesce(sum(is_error), 0) as error_count,
           coalesce(avg(duration_ms), 0) as avg_duration_ms,
           coalesce(sum(output_bytes), 0) as total_output_bytes
         from mcp_activity_calls
         group by tool
         order by call_count desc`,
      )
      .all() as Array<Record<string, unknown>>;

    const toolStats: ToolPerfStat[] = toolRows.map((r) => {
      const callCount = Number(r.call_count ?? 0);
      const errorCount = Number(r.error_count ?? 0);
      return {
        tool: String(r.tool ?? ""),
        callCount,
        errorCount,
        errorRate: callCount > 0 ? Math.round((errorCount / callCount) * 1000) / 10 : 0,
        avgDurationMs: Math.round(Number(r.avg_duration_ms ?? 0)),
        totalOutputBytes: Number(r.total_output_bytes ?? 0),
      };
    });

    return {
      slowThresholdMs,
      slowCommands,
      heavySessions,
      toolStats,
    };
  }

  close(): void {
    if (this.ownsDatabase) {
      this.database.close();
    }
  }
}
