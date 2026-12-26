import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmdirSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { inflateSync } from "node:zlib";
import { openDatabase, type DatabaseHandle } from "./db/client.js";
import { transaction } from "./db/sqlite.js";
import { computeUnifiedDiff } from "./diff-utils.js";
import { isPathInsideRoot, redactSecrets, resolveSafePath, type PathGuardPolicy } from "./security.js";
import { MAX_SNAPSHOT_FILE_BYTES, type SnapshotStore } from "./snapshot-store.js";

export const DEFAULT_MAX_CHECKPOINTS = 50;
const GIT_MAX_BUFFER = 4 * 1024 * 1024;

export type CheckpointKind = "git" | "sqlite";
export type CheckpointStatus = "pending" | "committed" | "aborted";

export interface CheckpointMeta {
  id: number;
  createdAt: number;
  mcpSessionId: string;
  kind: CheckpointKind;
  workspaceRoot: string;
  gitTree: string | null;
  summary: string;
  fileCount: number;
  status: CheckpointStatus;
}

export interface CheckpointDiffFile {
  status: string;
  path: string;
}

export interface CheckpointDiffResult {
  id: number;
  kind: CheckpointKind;
  summary: string;
  workspaceRoot: string;
  files: CheckpointDiffFile[];
  diffText: string;
}

export interface CheckpointUndoResult {
  id: number;
  kind: CheckpointKind;
  restoredCount: number;
  removedCount: number;
  reverseCheckpointId: number | null;
}

interface CheckpointRow {
  id: number;
  created_at: number;
  mcp_session_id: string;
  kind: string;
  workspace_root: string;
  git_tree: string | null;
  summary: string;
  file_count: number;
  status?: string;
}

function normalizeCheckpointStatus(raw: string | undefined): CheckpointStatus {
  if (raw === "pending" || raw === "aborted") return raw;
  return "committed";
}

interface SnapshotRowForBatch {
  id: number;
  file_path: string;
  existed_before: number;
  compressed_bytes: Uint8Array | Buffer | null;
}

const GIT_ADD_EXCLUDES = [
  ":(exclude).pnpm-store",
  ":(exclude)node_modules",
  ":(exclude).venv",
  ":(exclude)__pycache__",
];

function runGit(repoRoot: string, args: string[], envOverrides?: NodeJS.ProcessEnv): string {
  return execFileSync("git", ["-c", `safe.directory=${repoRoot}`, "-c", "core.quotepath=false", "-C", repoRoot, ...args], {
    encoding: "utf8",
    maxBuffer: GIT_MAX_BUFFER,
    env: envOverrides ? { ...process.env, ...envOverrides } : process.env,
    stdio: ["ignore", "pipe", "pipe"],
  });
}

export function detectGitRoot(targetDir: string): string | null {
  try {
    const abs = resolve(targetDir);
    if (!existsSync(abs)) return null;
    const out = execFileSync("git", ["-c", "safe.directory=*", "-C", abs, "rev-parse", "--show-toplevel"], {
      encoding: "utf8",
      maxBuffer: 64 * 1024,
      stdio: ["ignore", "pipe", "pipe"],
    });
    const root = out.trim();
    return root.length > 0 ? resolve(root) : null;
  } catch {
    return null;
  }
}

function captureWorkingTreeHash(repoRoot: string): string {
  const tmpIndex = join(tmpdir(), `devspace-git-idx-${process.pid}-${randomUUID()}`);
  try {
    const gitEnv = { GIT_INDEX_FILE: tmpIndex };
    runGit(repoRoot, ["add", "-A", "--", ".", ...GIT_ADD_EXCLUDES], gitEnv);
    return runGit(repoRoot, ["write-tree"], gitEnv).trim();
  } finally {
    try {
      if (existsSync(tmpIndex)) unlinkSync(tmpIndex);
    } catch {
      // ignore cleanup errors
    }
  }
}

function parseNameStatusZ(raw: string): CheckpointDiffFile[] {
  if (!raw) return [];
  const parts = raw.split("\0");
  const files: CheckpointDiffFile[] = [];
  for (let i = 0; i + 1 < parts.length; i += 2) {
    const status = parts[i];
    const filePath = parts[i + 1];
    if (!status || !filePath) continue;
    files.push({ status, path: filePath });
  }
  return files;
}

function realpathOrResolve(targetPath: string): string {
  try {
    return realpathSync.native(targetPath);
  } catch {
    return resolve(targetPath);
  }
}

function pruneEmptyParents(startDir: string, stopRoot: string): void {
  let curr = realpathOrResolve(startDir);
  const root = realpathOrResolve(stopRoot);
  while (curr !== root && isPathInsideRoot(root, curr)) {
    try {
      const entries = readdirSync(curr);
      if (entries.length > 0) break;
      rmdirSync(curr);
      curr = dirname(curr);
    } catch {
      break;
    }
  }
}

export class CheckpointStore {
  private readonly database: DatabaseHandle;
  private readonly ownsDatabase: boolean;

  constructor(
    stateDirOrDb: string | DatabaseHandle,
    private readonly snapshotStore?: SnapshotStore,
    private readonly maxCheckpoints = DEFAULT_MAX_CHECKPOINTS,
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

  captureCheckpoint(entry: {
    mcpSessionId: string | undefined;
    workspaceRoot: string;
    summary: string;
    preferGit?: boolean;
    status?: CheckpointStatus;
  }): CheckpointMeta {
    const sessionId = entry.mcpSessionId?.trim() || "stateless";
    const now = Date.now();
    const preferGit = entry.preferGit !== false;
    const status: CheckpointStatus = entry.status ?? "committed";
    const gitRoot = preferGit ? detectGitRoot(entry.workspaceRoot) : null;

    let kind: CheckpointKind = "sqlite";
    let workspaceRoot = resolve(entry.workspaceRoot);
    let gitTree: string | null = null;
    let fileCount = 0;

    if (gitRoot) {
      try {
        gitTree = captureWorkingTreeHash(gitRoot);
        kind = "git";
        workspaceRoot = gitRoot;
        const lsOut = runGit(gitRoot, ["ls-tree", "-r", "--name-only", gitTree]).trim();
        fileCount = lsOut ? lsOut.split(/\r?\n/).length : 0;
      } catch {
        // Fallback cleanly to sqlite if git fails (e.g. corrupt index)
        kind = "sqlite";
        gitTree = null;
      }
    }

    const sqlite = this.database.sqlite;
    const id = transaction(
      sqlite,
      () => {
        const res = sqlite
          .prepare(
            `insert into checkpoints (created_at, mcp_session_id, kind, workspace_root, git_tree, summary, file_count, status)
             values (?, ?, ?, ?, ?, ?, ?, ?)`,
          )
          .run(now, sessionId, kind, workspaceRoot, gitTree, entry.summary, fileCount, status);

        sqlite
          .prepare(
            `delete from checkpoints
             where id not in (select id from checkpoints order by id desc limit ?)`,
          )
          .run(this.maxCheckpoints);

        return Number(res.lastInsertRowid);
      },
      "immediate",
    );

    return {
      id,
      createdAt: now,
      mcpSessionId: sessionId,
      kind,
      workspaceRoot,
      gitTree,
      summary: entry.summary,
      fileCount,
      status,
    };
  }

  markCheckpointStatus(id: number, status: CheckpointStatus): boolean {
    const res = this.database.sqlite
      .prepare("update checkpoints set status = ? where id = ?")
      .run(status, id);
    return Number(res.changes ?? 0) > 0;
  }

  listPendingCheckpoints(limit = 10): CheckpointMeta[] {
    const safeLimit = Math.max(1, Math.min(limit, 50));
    const rows = this.database.sqlite
      .prepare(
        `select id, created_at, mcp_session_id, kind, workspace_root, git_tree, summary, file_count, status
         from checkpoints
         where status = 'pending'
         order by id desc
         limit ?`,
      )
      .all(safeLimit) as unknown as CheckpointRow[];

    return rows.map((r) => ({
      id: Number(r.id),
      createdAt: Number(r.created_at),
      mcpSessionId: String(r.mcp_session_id),
      kind: (r.kind === "git" ? "git" : "sqlite") as CheckpointKind,
      workspaceRoot: String(r.workspace_root),
      gitTree: r.git_tree ? String(r.git_tree) : null,
      summary: String(r.summary),
      fileCount: Number(r.file_count ?? 0),
      status: normalizeCheckpointStatus(r.status),
    }));
  }

  listCheckpoints(limit = 30): CheckpointMeta[] {
    const safeLimit = Math.max(1, Math.min(limit, 100));
    const rows = this.database.sqlite
      .prepare(
        `select id, created_at, mcp_session_id, kind, workspace_root, git_tree, summary, file_count, status
         from checkpoints
         order by id desc
         limit ?`,
      )
      .all(safeLimit) as unknown as CheckpointRow[];

    return rows.map((r) => ({
      id: Number(r.id),
      createdAt: Number(r.created_at),
      mcpSessionId: String(r.mcp_session_id),
      kind: (r.kind === "git" ? "git" : "sqlite") as CheckpointKind,
      workspaceRoot: String(r.workspace_root),
      gitTree: r.git_tree ? String(r.git_tree) : null,
      summary: String(r.summary),
      fileCount: Number(r.file_count ?? 0),
      status: normalizeCheckpointStatus(r.status),
    }));
  }

  getCheckpointDiff(id: number, options?: { policy?: PathGuardPolicy }): CheckpointDiffResult {
    const row = this.database.sqlite
      .prepare(
        `select id, created_at, mcp_session_id, kind, workspace_root, git_tree, summary, file_count, status
         from checkpoints
         where id = ?`,
      )
      .get(id) as CheckpointRow | undefined;

    if (!row) {
      throw new Error(`Checkpoint ${id} not found`);
    }

    if (row.kind === "git" && row.git_tree) {
      const repoRoot = options?.policy
        ? resolveSafePath(row.workspace_root, options.policy, { readOnly: true })
        : row.workspace_root;
      const currTree = captureWorkingTreeHash(repoRoot);
      const nameStatusRaw = runGit(repoRoot, ["diff", "--name-status", "-z", "--no-renames", row.git_tree, currTree]);
      const files: CheckpointDiffFile[] = parseNameStatusZ(nameStatusRaw);
      const rawDiff = files.length === 0
        ? "(no working tree changes since this checkpoint)\n"
        : runGit(repoRoot, ["diff", "--no-color", "-U3", "--no-renames", row.git_tree, currTree]);
      const clamped = rawDiff.length > 200_000
        ? `${rawDiff.slice(0, 200_000)}\n... (diff truncated at 200 KB)`
        : rawDiff;

      return {
        id: Number(row.id),
        kind: "git",
        summary: String(row.summary),
        workspaceRoot: repoRoot,
        files,
        diffText: redactSecrets(clamped),
      };
    }

    // SQLite fallback: group snapshots attached to this checkpoint_id (earliest snapshot per file = true 'before' state)
    const snapRows = this.database.sqlite
      .prepare(
        `select id, file_path, existed_before, compressed_bytes
         from file_snapshots
         where checkpoint_id = ?
         order by id asc`,
      )
      .all(id) as unknown as SnapshotRowForBatch[];

    const earliestByPath = new Map<string, SnapshotRowForBatch>();
    for (const s of snapRows) {
      if (!earliestByPath.has(s.file_path)) {
        earliestByPath.set(s.file_path, s);
      }
    }

    const files: CheckpointDiffFile[] = [];
    const diffs: string[] = [];
    for (const [filePath, snap] of earliestByPath) {
      const safePath = options?.policy
        ? resolveSafePath(filePath, options.policy, { readOnly: true })
        : filePath;
      const beforeText = Number(snap.existed_before) !== 0 && snap.compressed_bytes
        ? inflateSync(Buffer.from(snap.compressed_bytes), { maxOutputLength: MAX_SNAPSHOT_FILE_BYTES }).toString("utf8")
        : "";
      const afterText = existsSync(safePath) && statSync(safePath).isFile()
        ? readFileSync(safePath, "utf8")
        : "";
      const status = Number(snap.existed_before) === 0
        ? (existsSync(safePath) ? "A" : "M")
        : (existsSync(safePath) ? "M" : "D");
      files.push({ status, path: safePath });
      diffs.push(computeUnifiedDiff(safePath, beforeText, afterText));
    }

    return {
      id: Number(row.id),
      kind: "sqlite",
      summary: String(row.summary),
      workspaceRoot: String(row.workspace_root),
      files,
      diffText: redactSecrets(diffs.length > 0 ? diffs.join("\n") : "(no file modifications recorded in this checkpoint)\n"),
    };
  }

  async undoCheckpoint(
    id: number,
    options: {
      policy?: PathGuardPolicy;
      withLock: <T>(filePath: string, fn: () => Promise<T>) => Promise<T>;
    },
  ): Promise<CheckpointUndoResult> {
    const row = this.database.sqlite
      .prepare(
        `select id, created_at, mcp_session_id, kind, workspace_root, git_tree, summary, file_count, status
         from checkpoints
         where id = ?`,
      )
      .get(id) as CheckpointRow | undefined;

    if (!row) {
      throw new Error(`Checkpoint ${id} not found`);
    }

    if (row.kind === "git" && row.git_tree) {
      const repoRoot = options.policy
        ? resolveSafePath(row.workspace_root, options.policy)
        : row.workspace_root;
      const gitTree = row.git_tree;

      let restoredCount = 0;
      let removedCount = 0;
      let reverseCheckpointId: number | null = null;

      await options.withLock(repoRoot, async () => {
        const rev = this.captureCheckpoint({
          mcpSessionId: "web-undo",
          workspaceRoot: repoRoot,
          summary: `Before batch undo of checkpoint #${id}`,
          preferGit: true,
        });
        reverseCheckpointId = rev.id;

        const currTree = captureWorkingTreeHash(repoRoot);
        const nameStatusRaw = runGit(repoRoot, ["diff", "--name-status", "-z", "--no-renames", gitTree, currTree]);
        const addedSinceCheckpoint: string[] = [];
        for (const item of parseNameStatusZ(nameStatusRaw)) {
          if (item.status === "A") {
            addedSinceCheckpoint.push(item.path);
          } else {
            restoredCount += 1;
          }
        }

        // Remove files added after the checkpoint
        for (const rel of addedSinceCheckpoint) {
          const abs = resolve(repoRoot, rel);
          if (!isPathInsideRoot(repoRoot, abs)) continue;
          if (existsSync(abs)) {
            unlinkSync(abs);
            pruneEmptyParents(dirname(abs), repoRoot);
            removedCount += 1;
          }
        }

        // Restore all tracked/untracked files from the checkpoint tree using an isolated temp index
        const tmpIndex = join(tmpdir(), `devspace-git-restore-${process.pid}-${randomUUID()}`);
        try {
          const gitEnv = { GIT_INDEX_FILE: tmpIndex };
          runGit(repoRoot, ["read-tree", gitTree], gitEnv);
          runGit(repoRoot, ["checkout-index", "-a", "-f"], gitEnv);
        } finally {
          try {
            if (existsSync(tmpIndex)) unlinkSync(tmpIndex);
          } catch {
            // ignore
          }
        }
      });

      if (row.status === "pending") {
        this.markCheckpointStatus(id, "aborted");
      }

      return {
        id,
        kind: "git",
        restoredCount,
        removedCount,
        reverseCheckpointId,
      };
    }

    // SQLite fallback batch undo
    const snapRows = this.database.sqlite
      .prepare(
        `select id, file_path, existed_before, compressed_bytes
         from file_snapshots
         where checkpoint_id = ?
         order by id asc`,
      )
      .all(id) as unknown as SnapshotRowForBatch[];

    if (snapRows.length === 0) {
      return {
        id,
        kind: "sqlite",
        restoredCount: 0,
        removedCount: 0,
        reverseCheckpointId: null,
      };
    }

    const earliestByPath = new Map<string, SnapshotRowForBatch>();
    for (const s of snapRows) {
      if (!earliestByPath.has(s.file_path)) {
        earliestByPath.set(s.file_path, s);
      }
    }

    const revMeta = this.captureCheckpoint({
      mcpSessionId: "web-undo",
      workspaceRoot: row.workspace_root,
      summary: `Before batch undo of checkpoint #${id}`,
      preferGit: false,
    });

    let restoredCount = 0;
    let removedCount = 0;
    for (const [filePath, snap] of earliestByPath) {
      const safePath = options.policy ? resolveSafePath(filePath, options.policy) : filePath;
      await options.withLock(safePath, async () => {
        this.snapshotStore?.captureBeforeWrite({
          mcpSessionId: "web-undo",
          tool: "batch_undo",
          filePath: safePath,
          checkpointId: revMeta.id,
        });

        if (Number(snap.existed_before) === 0) {
          try {
            unlinkSync(safePath);
            pruneEmptyParents(dirname(safePath), row.workspace_root);
            removedCount += 1;
          } catch (err) {
            if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
          }
          return;
        }

        const blob = snap.compressed_bytes ? Buffer.from(snap.compressed_bytes) : Buffer.alloc(0);
        const restored = inflateSync(blob, { maxOutputLength: MAX_SNAPSHOT_FILE_BYTES });
        mkdirSync(dirname(safePath), { recursive: true });
        writeFileSync(safePath, restored);
        restoredCount += 1;
      });
    }

    if (row.status === "pending") {
      this.markCheckpointStatus(id, "aborted");
    }

    return {
      id,
      kind: "sqlite",
      restoredCount,
      removedCount,
      reverseCheckpointId: revMeta.id,
    };
  }
}
