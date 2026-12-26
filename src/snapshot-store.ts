import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { deflateSync, inflateSync } from "node:zlib";
import { openDatabase, type DatabaseHandle } from "./db/client.js";
import { transaction } from "./db/sqlite.js";
import { computeUnifiedDiff } from "./diff-utils.js";
import { redactSecrets, resolveSafePath, type PathGuardPolicy } from "./security.js";

export const MAX_SNAPSHOT_FILE_BYTES = 2 * 1024 * 1024; // 2 MB
export const DEFAULT_MAX_SNAPSHOTS = 100;
export const DEFAULT_MAX_SNAPSHOT_TOTAL_BYTES = 50 * 1024 * 1024; // 50 MB

export interface FileSnapshotMeta {
  id: number;
  createdAt: number;
  mcpSessionId: string;
  tool: string;
  filePath: string;
  existedBefore: boolean;
  compressedSize: number;
  originalSize: number;
  sha256Before: string | null;
}

interface SnapshotRow {
  id: number;
  created_at: number;
  mcp_session_id: string;
  tool: string;
  file_path: string;
  existed_before: number;
  compressed_bytes: Uint8Array | Buffer | null;
  compressed_size: number;
  original_size: number;
  sha256_before: string | null;
}

function isBinaryBuffer(buf: Buffer): boolean {
  const head = buf.subarray(0, 8192);
  if (head.includes(0x00)) return true;
  if (head.length >= 4) {
    // ELF, PDF, ZIP/DOCX/XLSX, PNG, GIF, JPEG, SQLite
    if (head[0] === 0x7f && head[1] === 0x45 && head[2] === 0x4c && head[3] === 0x46) return true;
    if (head.subarray(0, 5).toString("ascii") === "%PDF-") return true;
    if (head[0] === 0x50 && head[1] === 0x4b && (head[2] === 0x03 || head[2] === 0x05)) return true;
    if (head[0] === 0x89 && head[1] === 0x50 && head[2] === 0x4e && head[3] === 0x47) return true;
    if (head.subarray(0, 4).toString("ascii") === "GIF8") return true;
    if (head[0] === 0xff && head[1] === 0xd8 && head[2] === 0xff) return true;
    if (head.subarray(0, 15).toString("ascii") === "SQLite format 3") return true;
  }
  return false;
}

export class SnapshotStore {
  private readonly database: DatabaseHandle;
  private readonly ownsDatabase: boolean;

  constructor(
    stateDirOrDb: string | DatabaseHandle,
    private readonly maxCount = DEFAULT_MAX_SNAPSHOTS,
    private readonly maxTotalBytes = DEFAULT_MAX_SNAPSHOT_TOTAL_BYTES,
  ) {
    if (typeof stateDirOrDb === "string") {
      this.database = openDatabase(stateDirOrDb);
      this.ownsDatabase = true;
    } else {
      this.database = stateDirOrDb;
      this.ownsDatabase = false;
    }
  }

  close(): void {
    if (this.ownsDatabase) {
      this.database.close();
    }
  }

  /**
   * Captures a pre-write snapshot. Must be called inside the per-file write lock.
   * Returns snapshot ID, or null if skipped (file > 2 MB or binary).
   */
  captureBeforeWrite(entry: {
    mcpSessionId: string | undefined;
    tool: string;
    filePath: string;
    checkpointId?: number | null;
  }): number | null {
    const sessionId = entry.mcpSessionId?.trim() || "stateless";
    const now = Date.now();

    let existedBefore = false;
    let compressed: Buffer | null = null;
    let compressedSize = 0;
    let originalSize = 0;
    let sha256Before: string | null = null;

    if (existsSync(entry.filePath)) {
      let st;
      try {
        st = statSync(entry.filePath);
      } catch {
        return null;
      }
      if (!st.isFile() || st.size > MAX_SNAPSHOT_FILE_BYTES) {
        return null;
      }

      let raw: Buffer;
      try {
        raw = readFileSync(entry.filePath);
      } catch {
        return null;
      }
      if (raw.length > MAX_SNAPSHOT_FILE_BYTES || isBinaryBuffer(raw)) {
        return null;
      }

      existedBefore = true;
      originalSize = raw.length;
      sha256Before = createHash("sha256").update(raw).digest("hex").slice(0, 12);
      compressed = deflateSync(raw);
      compressedSize = compressed.length;
    }

    const sqlite = this.database.sqlite;
    return transaction(
      sqlite,
      () => {
        const ckptId = typeof entry.checkpointId === "number" ? entry.checkpointId : null;
        const res = sqlite
          .prepare(
            `insert into file_snapshots
              (created_at, mcp_session_id, tool, file_path, existed_before, compressed_bytes, compressed_size, original_size, sha256_before, checkpoint_id)
             values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          )
          .run(
            now,
            sessionId,
            entry.tool,
            entry.filePath,
            existedBefore ? 1 : 0,
            compressed,
            compressedSize,
            originalSize,
            sha256Before,
            ckptId,
          );
        if (ckptId !== null) {
          sqlite
            .prepare(
              `update checkpoints
               set file_count = (select count(distinct file_path) from file_snapshots where checkpoint_id = ?)
               where id = ?`,
            )
            .run(ckptId, ckptId);
        }

        // Enforce rolling count bound
        sqlite
          .prepare(
            `delete from file_snapshots
             where id not in (
               select id from file_snapshots order by id desc limit ?
             )`,
          )
          .run(this.maxCount);

        // Enforce rolling total compressed size bound (keep newest row even if close to cap)
        while (true) {
          const sumRow = sqlite
            .prepare("select coalesce(sum(compressed_size), 0) as total, count(*) as cnt from file_snapshots")
            .get() as { total: number; cnt: number };
          if (sumRow.total <= this.maxTotalBytes || sumRow.cnt <= 1) {
            break;
          }
          sqlite
            .prepare(
              `delete from file_snapshots
               where id = (select id from file_snapshots order by id asc limit 1)`,
            )
            .run();
        }

        return Number(res.lastInsertRowid);
      },
      "immediate",
    );
  }

  listSnapshots(limit = 50): FileSnapshotMeta[] {
    const safeLimit = Math.max(1, Math.min(limit, 200));
    const rows = this.database.sqlite
      .prepare(
        `select id, created_at, mcp_session_id, tool, file_path, existed_before, compressed_size, original_size, sha256_before
         from file_snapshots
         order by id desc
         limit ?`,
      )
      .all(safeLimit) as unknown as Array<Omit<SnapshotRow, "compressed_bytes">>;

    return rows.map((r) => ({
      id: Number(r.id),
      createdAt: Number(r.created_at),
      mcpSessionId: String(r.mcp_session_id),
      tool: String(r.tool),
      filePath: String(r.file_path),
      existedBefore: Number(r.existed_before) !== 0,
      compressedSize: Number(r.compressed_size),
      originalSize: Number(r.original_size),
      sha256Before: r.sha256_before ? String(r.sha256_before) : null,
    }));
  }

  totalCompressedBytes(): number {
    const row = this.database.sqlite
      .prepare("select coalesce(sum(compressed_size), 0) as total from file_snapshots")
      .get() as { total: number };
    return Number(row.total ?? 0);
  }

  getSnapshotDiff(
    id: number,
    options?: { policy?: PathGuardPolicy },
  ): { filePath: string; existedBefore: boolean; diffText: string } {
    const row = this.database.sqlite
      .prepare(
        `select id, file_path, existed_before, compressed_bytes
         from file_snapshots
         where id = ?`,
      )
      .get(id) as Pick<SnapshotRow, "id" | "file_path" | "existed_before" | "compressed_bytes"> | undefined;

    if (!row) {
      throw new Error(`Snapshot ${id} not found`);
    }

    const safePath = options?.policy
      ? resolveSafePath(row.file_path, options.policy, { readOnly: true })
      : row.file_path;

    let beforeText = "";
    if (Number(row.existed_before) !== 0 && row.compressed_bytes) {
      const inflated = inflateSync(Buffer.from(row.compressed_bytes), { maxOutputLength: MAX_SNAPSHOT_FILE_BYTES });
      beforeText = inflated.toString("utf8");
    }

    let afterText = "";
    if (existsSync(safePath)) {
      const st = statSync(safePath);
      if (st.isFile() && st.size <= MAX_SNAPSHOT_FILE_BYTES) {
        const raw = readFileSync(safePath);
        afterText = isBinaryBuffer(raw) ? "[binary file]" : raw.toString("utf8");
      } else {
        afterText = "[file too large or non-regular]";
      }
    }

    return {
      filePath: safePath,
      existedBefore: Number(row.existed_before) !== 0,
      diffText: redactSecrets(computeUnifiedDiff(safePath, beforeText, afterText)),
    };
  }

  async undoSnapshot(
    id: number,
    options: {
      policy?: PathGuardPolicy;
      withLock: <T>(filePath: string, fn: () => Promise<T>) => Promise<T>;
    },
  ): Promise<{ filePath: string; action: "restored" | "unlinked"; reverseSnapshotId: number | null }> {
    const row = this.database.sqlite
      .prepare(
        `select id, created_at, mcp_session_id, tool, file_path, existed_before, compressed_bytes, compressed_size, original_size, sha256_before
         from file_snapshots
         where id = ?`,
      )
      .get(id) as SnapshotRow | undefined;

    if (!row) {
      throw new Error(`Snapshot ${id} not found`);
    }

    const safePath = options.policy
      ? resolveSafePath(row.file_path, options.policy)
      : row.file_path;

    let result!: { filePath: string; action: "restored" | "unlinked"; reverseSnapshotId: number | null };

    await options.withLock(safePath, async () => {
      const reverseSnapshotId = this.captureBeforeWrite({
        mcpSessionId: "web-undo",
        tool: "undo",
        filePath: safePath,
      });

      if (Number(row.existed_before) === 0) {
        try {
          unlinkSync(safePath);
        } catch (err) {
          const code = (err as NodeJS.ErrnoException).code;
          if (code !== "ENOENT") {
            throw err;
          }
        }
        result = { filePath: safePath, action: "unlinked", reverseSnapshotId };
        return;
      }

      const blob = row.compressed_bytes ? Buffer.from(row.compressed_bytes) : Buffer.alloc(0);
      const restored = inflateSync(blob, { maxOutputLength: MAX_SNAPSHOT_FILE_BYTES });
      mkdirSync(dirname(safePath), { recursive: true });
      writeFileSync(safePath, restored);
      result = { filePath: safePath, action: "restored", reverseSnapshotId };
    });

    return result;
  }
}
