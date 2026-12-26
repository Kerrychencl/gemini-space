import { createWriteStream, mkdirSync, writeFileSync, type WriteStream } from "node:fs";
import { mkdir } from "node:fs/promises";
import { constants as osConstants } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import {
  AgyToolExecutionError,
  formatAgyUtcTimestamp,
} from "./agy-tool-schemas.js";
import type { ShellSandboxConfig } from "./config.js";
import {
  buildWindowsTaskkillArgs,
  killWindowsProcessTree,
  spawnShellCommand,
  type SpawnedCommandHandle,
  type WindowsKillTreeDeps,
} from "./pty-provider.js";

export { buildWindowsTaskkillArgs, killWindowsProcessTree, type WindowsKillTreeDeps };
import { compactCommandOutput } from "./output-compactor.js";
import { redactSecrets, resolveSafePath, type PathGuardPolicy } from "./security.js";

const MAX_TOOL_OUTPUT_BYTES = 10_240;
const TAIL_PREVIEW_BYTES = 1_000;

// 7-bit ANSI CSI, OSC, and 2-char ESC sequences (preserves \r, \n, \t, \b, \x07)
const ANSI_ESCAPE_RE =
  // eslint-disable-next-line no-control-regex
  /\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][\s\S]*?(?:\x07|\x1b\\)|\x1b[@-Z\\-_]/g;

export function stripAnsiAndDecode(raw: Buffer): string {
  const decoded = new TextDecoder("utf-8", { fatal: false }).decode(raw);
  return decoded.replace(ANSI_ESCAPE_RE, "");
}

function encodeFileUri(absPath: string): string {
  return pathToFileURL(absPath).href;
}

function trimHeadUtf8(buf: Buffer, maxBytes: number): string {
  if (buf.length <= maxBytes) return buf.toString("utf8");
  let end = maxBytes;
  while (end > 0 && (buf[end]! & 0xc0) === 0x80) {
    end -= 1;
  }
  return buf.subarray(0, end).toString("utf8");
}

function trimTailUtf8(buf: Buffer, maxBytes: number): string {
  if (buf.length <= maxBytes) return buf.toString("utf8");
  let start = buf.length - maxBytes;
  while (start < buf.length && (buf[start]! & 0xc0) === 0x80) {
    start += 1;
  }
  return buf.subarray(start).toString("utf8");
}

/**
 * Truncates formatted tool output exceeding 10,240 bytes using `agy 1.5.25`'s exact middle-cut formula
 * and saves the full output to `outputTxtPath`.
 */
export function truncateAndPersistOutput(fullText: string, outputTxtPath: string): string {
  const fullBuf = Buffer.from(fullText, "utf8");
  const totalBytes = fullBuf.length;
  if (totalBytes <= MAX_TOOL_OUTPUT_BYTES) {
    return fullText;
  }
  mkdirSync(join(outputTxtPath, ".."), { recursive: true });
  writeFileSync(outputTxtPath, fullBuf);

  const fileUri = encodeFileUri(outputTxtPath);
  const prefix =
    `The tool's output was truncated due to being too long. You can find the full output in a file at ${fileUri}.\n\n` +
    "Here is a preview with the middle of the output truncated:\n";
  const prefixBytes = Buffer.byteLength(prefix, "utf8");
  const digitsY = String(totalBytes).length;
  const half = Math.max(64, Math.floor((10_186 - prefixBytes - 2 * digitsY) / 2));

  const head = trimHeadUtf8(fullBuf, half);
  const tail = trimTailUtf8(fullBuf, half);
  const removed = totalBytes - Buffer.byteLength(head, "utf8") - Buffer.byteLength(tail, "utf8");

  return `${prefix}${head}\n<truncated ${removed} of ${totalBytes} bytes from the middle of the output>\n${tail}`;
}

/**
 * Builds the 1,000-byte UTF-8-safe tail preview with `<truncated N lines>` marker.
 */
export function buildTailLogPreview(cleanBytes: Buffer): string {
  if (cleanBytes.length === 0) return "";
  if (cleanBytes.length <= TAIL_PREVIEW_BYTES) {
    return cleanBytes.toString("utf8");
  }
  const tailStr = trimTailUtf8(cleanBytes, TAIL_PREVIEW_BYTES);
  const shownBytes = Buffer.byteLength(tailStr, "utf8");
  const dropped = cleanBytes.subarray(0, cleanBytes.length - shownBytes);
  let newlines = 0;
  for (let i = 0; i < dropped.length; i += 1) {
    if (dropped[i] === 0x0a) newlines += 1;
  }
  const droppedLines = newlines + (dropped.length > 0 && dropped[dropped.length - 1] !== 0x0a ? 1 : 0);
  return (droppedLines > 0 ? `<truncated ${droppedLines} lines>\n` : "") + tailStr;
}

function formatGoStyleDurationSeconds(ms: number): string {
  const totalSec = Math.max(0, Math.floor(ms / 1_000));
  if (totalSec < 60) return `${totalSec}s`;
  const hours = Math.floor(totalSec / 3_600);
  const mins = Math.floor((totalSec % 3_600) / 60);
  const secs = totalSec % 60;
  if (hours > 0) return `${hours}h${mins}m${secs}s`;
  return `${mins}m${secs}s`;
}



export type TaskStatusEnum = "RUNNING" | "DONE" | "CANCELED";

export interface SessionNoticeItem {
  ts: string;
  sender: string;
  text: string;
  delivered: boolean;
}

export interface ManagedTaskRecord {
  taskId: string;
  stepIndex: number;
  commandLine: string;
  toolSummary: string;
  isDaemon: boolean;
  startTimeIsoUtc: string;
  lastProgressMs: number;
  status: TaskStatusEnum;
  exitCode: number;
  terminatedBySignal: number | null;
  killedByUser: boolean;
  logPath: string;
  logUri: string;
  stepOutputPath: string;
  cleanChunks: Buffer[];
  cleanByteLength: number;
  proc: SpawnedCommandHandle;
  shellPid?: number;
  backgrounded: boolean;
  fullResultDeliveredViaStatus: boolean;
  waiters: Set<() => void>;
}

export interface SessionTaskContext {
  readonly sessionUuid: string;
  readonly stateRoot: string;
  readonly workspace: string;
  nextStepIndex(): number;
  currentStepCount(): number;
  readonly tasksByStep: Map<number, ManagedTaskRecord>;
  pushNotice(notice: SessionNoticeItem): void;
  markNoticeDelivered(sender: string): void;
}

const SENSITIVE_ENV_KEY_RE = /^(DEVSPACE_|SYNREX_|OAUTH_)|(_OWNER_TOKEN|_API_KEY|_SECRET_KEY|_ACCESS_TOKEN|_REFRESH_TOKEN|_PRIVATE_KEY|_PASSWORD)$/i;

export function buildCommandEnv(
  workspace: string,
  sandbox?: ShellSandboxConfig,
  baseEnv: NodeJS.ProcessEnv = process.env,
): NodeJS.ProcessEnv {
  const sanitized: NodeJS.ProcessEnv = {};
  for (const [key, value] of Object.entries(baseEnv)) {
    if (value === undefined) continue;
    if (SENSITIVE_ENV_KEY_RE.test(key)) continue;
    sanitized[key] = value;
  }

  const sandboxHome = sandbox?.homeDir ?? (sandbox?.uid !== undefined ? "/home/sandbox" : undefined);
  return {
    ...sanitized,
    ...(sandboxHome
      ? {
          HOME: sandboxHome,
          USER: "sandbox",
          LOGNAME: "sandbox",
          XDG_CONFIG_HOME: join(sandboxHome, ".config"),
          XDG_CACHE_HOME: join(sandboxHome, ".cache"),
          npm_config_cache: join(sandboxHome, ".npm"),
        }
      : {}),
    PWD: workspace,
    TERM: "dumb",
    COLUMNS: "80",
    LINES: "24",
    PAGER: "cat",
    GIT_PAGER: "cat",
    JJ_PAGER: "cat",
    GIT_EDITOR: "false",
    HGEDITOR: "false",
    JJ_EDITOR: "false",
  };
}

function formatCompletedCommandBody(exitCode: number, cleanOutput: string): string {
  const payload =
    cleanOutput.length > 0 ? `Command output:\n${cleanOutput}` : "No output from the command.";
  return `Command exited with code ${exitCode}.\n\n${payload}`;
}

function assertUint64(value: number, field: string): void {
  if (Number.isSafeInteger(value) && value >= 0) return;
  throw new AgyToolExecutionError(
    `run_command: invalid arguments: json: cannot unmarshal number ${value} into Go struct field asyncRunCommandWithSandboxArgs.${field} of type uint64`,
  );
}

const PURE_SLEEP_COMMAND_RE =
  /^\s*(?:sleep\s+[\d.]+[smhd]?|Start-Sleep(?:\s+(?:-Seconds|-Milliseconds|-s|-m))?\s+[\d.]+|timeout\s+\/t\s+\d+(?:\s+\/nobreak)?|ping\s+-n\s+\d+\s+127\.0\.0\.1\s*>\s*nul)\s*;?\s*$/i;

function formatCompactedOutput(
  cleanOut: string,
  commandLine: string,
  exitCode: number,
): string {
  const result = compactCommandOutput(cleanOut, "", {
    command: commandLine,
    exitCode,
  });
  const header = `[compacted: ${result.framework}, ${result.originalChars} -> ${result.compactedChars} chars, saved ${result.savedPct}%]`;
  return result.summary.length > 0 ? `${header}\n${result.summary}` : header;
}

export async function executeRunCommand(
  ctx: SessionTaskContext,
  args: Record<string, unknown>,
  holdMs: number,
  policy?: PathGuardPolicy,
  sandbox?: ShellSandboxConfig,
): Promise<{ text: string; isError?: boolean }> {
  const commandLine = String(args.CommandLine ?? "");
  if (commandLine === "") {
    throw new AgyToolExecutionError("run_command: CommandLine is required");
  }
  if (PURE_SLEEP_COMMAND_RE.test(commandLine)) {
    throw new AgyToolExecutionError(
      `run_command: pure sleep/wait command ("${commandLine.trim()}") is blocked. Use manage_task with Action "status" on your running task to wait without spawning an idle shell.`,
    );
  }
  const useCompact = args.Compact === true;
  const safeCwd = policy
    ? resolveSafePath(ctx.workspace, policy, { allowRelative: true })
    : ctx.workspace;
  const toolSummary = String(args.toolSummary ?? "");
  const isDaemon = args.IsDaemon === true;
  const waitMsRaw = typeof args.WaitMsBeforeAsync === "number" ? args.WaitMsBeforeAsync : 5_000;
  if (typeof args.NotificationTimeoutSeconds === "number") {
    assertUint64(args.NotificationTimeoutSeconds, "NotificationTimeoutSeconds");
  }
  assertUint64(waitMsRaw, "WaitMsBeforeAsync");
  const agyClampedWaitMs = Math.min(10_000, Math.max(500, waitMsRaw));
  const wantsServerHold = !isDaemon && waitMsRaw > 500;
  const effectiveWaitMs = wantsServerHold ? Math.max(agyClampedWaitMs, holdMs) : agyClampedWaitMs;

  const stepIndex = ctx.nextStepIndex();
  const taskId = `${ctx.sessionUuid}/task-${stepIndex}`;
  const tasksDir = join(ctx.stateRoot, "brain", ctx.sessionUuid, ".system_generated", "tasks");
  const stepOutputPath = join(
    ctx.stateRoot,
    "brain",
    ctx.sessionUuid,
    ".system_generated",
    "steps",
    String(stepIndex),
    "output.txt",
  );
  await mkdir(tasksDir, { recursive: true });
  const logPath = join(tasksDir, `task-${stepIndex}.log`);
  const logStream: WriteStream = createWriteStream(logPath, { flags: "w" });
  logStream.on("error", () => {
    // ignore disk errors after teardown
  });

  const startUtc = formatAgyUtcTimestamp();
  const env = buildCommandEnv(safeCwd, sandbox);
  const proc = await spawnShellCommand(commandLine, safeCwd, env, sandbox ? {
    uid: sandbox.uid,
    gid: sandbox.gid,
    windowsAllowedExecutables: sandbox.windowsAllowedExecutables,
  } : undefined);

  const record: ManagedTaskRecord = {
    taskId,
    stepIndex,
    commandLine,
    toolSummary,
    isDaemon,
    startTimeIsoUtc: startUtc,
    lastProgressMs: Date.now(),
    status: "RUNNING",
    exitCode: 0,
    terminatedBySignal: null,
    killedByUser: false,
    logPath,
    logUri: encodeFileUri(logPath),
    stepOutputPath,
    cleanChunks: [],
    cleanByteLength: 0,
    proc,
    shellPid: proc.usesPty ? undefined : proc.pid,
    backgrounded: false,
    fullResultDeliveredViaStatus: false,
    waiters: new Set(),
  };
  ctx.tasksByStep.set(stepIndex, record);

  const MAX_IN_MEMORY_OUTPUT_BYTES = 16 * 1024 * 1024; // 16 MiB cap to prevent OOM on runaway logs
  const MAX_COMPLETED_TASK_TAIL_BYTES = 16 * 1024; // 16 KiB tail retained after delivery
  const MAX_RETAINED_COMPLETED_TASKS = 8;
  const MAX_RETAINED_COMPLETED_BYTES = 256 * 1024; // 256 KiB total cap across completed tasks

  const trimRecordToTail = (rec: ManagedTaskRecord) => {
    if (rec.cleanByteLength <= MAX_COMPLETED_TASK_TAIL_BYTES) return;
    const combined = Buffer.concat(rec.cleanChunks);
    const tail = Buffer.from(combined.subarray(combined.length - MAX_COMPLETED_TASK_TAIL_BYTES));
    rec.cleanChunks = [tail];
    rec.cleanByteLength = tail.length;
  };

  const pruneCompletedBuffers = (preserveStepIndex?: number) => {
    const completed: ManagedTaskRecord[] = [];
    let totalBytes = 0;
    for (const rec of ctx.tasksByStep.values()) {
      if (rec.status === "RUNNING" || rec.cleanByteLength === 0) continue;
      if (rec.stepIndex === preserveStepIndex) continue;
      completed.push(rec);
      totalBytes += rec.cleanByteLength;
    }
    completed.sort((a, b) => a.stepIndex - b.stepIndex);
    let remainingCount = completed.length;
    for (const rec of completed) {
      if (remainingCount <= MAX_RETAINED_COMPLETED_TASKS && totalBytes <= MAX_RETAINED_COMPLETED_BYTES) {
        break;
      }
      totalBytes -= rec.cleanByteLength;
      rec.cleanChunks = [];
      rec.cleanByteLength = 0;
      remainingCount -= 1;
    }
  };
  const onChunk = (chunk: Buffer) => {
    const cleaned = stripAnsiAndDecode(chunk);
    if (cleaned.length === 0) return;
    const cleanBuf = Buffer.from(cleaned, "utf8");
    if (record.cleanByteLength < MAX_IN_MEMORY_OUTPUT_BYTES) {
      record.cleanChunks.push(cleanBuf);
      record.cleanByteLength += cleanBuf.length;
    }
    record.lastProgressMs = Date.now();
    if (!logStream.destroyed && !logStream.writableEnded) {
      logStream.write(cleanBuf);
    }
  };

  proc.onData(onChunk);
  proc.onControl((line) => {
    if (line.startsWith("PID:")) {
      const parsedPid = Number(line.slice(4));
      if (Number.isInteger(parsedPid) && parsedPid > 0) {
        record.shellPid = parsedPid;
      }
    } else if (line.startsWith("SIG:")) {
      const sigNum = Number(line.slice(4));
      if (Number.isInteger(sigNum) && sigNum > 0) {
        record.terminatedBySignal = sigNum;
      }
    }
  });

  const exitPromise = new Promise<void>((resolveExit) => {
    proc.onExit((code, signal) => {
      if (record.killedByUser) {
        record.status = "CANCELED";
      } else if (
        signal === "SIGINT"
        || signal === "SIGTERM"
        || record.terminatedBySignal === 2
        || record.terminatedBySignal === 15
      ) {
        record.status = "CANCELED";
      } else {
        record.status = "DONE";
      }

      if (typeof code === "number") {
        record.exitCode = code;
      } else if (signal) {
        record.exitCode = 128 + (osConstants.signals[signal] ?? 0);
      }

      if (record.backgrounded && !record.isDaemon) {
        const tsUtc = formatAgyUtcTimestamp();
        if (record.status === "CANCELED") {
          ctx.pushNotice({
            ts: tsUtc,
            sender: record.taskId,
            text: `Task id "${record.taskId}" was canceled with result:\nTool execution was canceled\nLog: ${record.logUri}`,
            delivered: false,
          });
        } else {
          const cleanOut = redactSecrets(Buffer.concat(record.cleanChunks).toString("utf8"), "output");
          const finalOut = useCompact
            ? formatCompactedOutput(cleanOut, commandLine, record.exitCode)
            : cleanOut;
          const rawBody = formatCompletedCommandBody(record.exitCode, finalOut);
          const truncatedBody = truncateAndPersistOutput(rawBody, record.stepOutputPath);
          ctx.pushNotice({
            ts: tsUtc,
            sender: record.taskId,
            text: `Task id "${record.taskId}" finished with result:\nDuration: ${formatGoStyleDurationSeconds(Date.now() - Date.parse(record.startTimeIsoUtc))}\n${truncatedBody}\nLog: ${record.logUri}`,
            delivered: false,
          });
        }
      }

      logStream.end();
      if (record.status === "CANCELED") {
        trimRecordToTail(record);
      }
      pruneCompletedBuffers(record.stepIndex);
      for (const w of [...record.waiters]) w();
      record.waiters.clear();
      resolveExit();
    });
  });

  // Wait up to effectiveWaitMs for synchronous completion
  const finishedInTime = await Promise.race([
    exitPromise.then(() => true),
    new Promise<boolean>((resolveTimer) => {
      const t = setTimeout(() => resolveTimer(false), effectiveWaitMs);
      void exitPromise.finally(() => clearTimeout(t));
    }),
  ]);

  if (finishedInTime) {
    record.fullResultDeliveredViaStatus = true;
    if (record.status === "CANCELED") {
      trimRecordToTail(record);
      pruneCompletedBuffers(record.stepIndex);
      return { text: "Tool execution was canceled", isError: true };
    }
    const cleanOut = redactSecrets(Buffer.concat(record.cleanChunks).toString("utf8"), "output");
    trimRecordToTail(record);
    pruneCompletedBuffers(record.stepIndex);
    const finalOut = useCompact
      ? formatCompactedOutput(cleanOut, commandLine, record.exitCode)
      : cleanOut;
    const fullFormatted = formatCompletedCommandBody(record.exitCode, finalOut);
    return {
      text: truncateAndPersistOutput(fullFormatted, record.stepOutputPath),
    };
  }

  // Transition to background task
  record.backgrounded = true;
  ctx.tasksByStep.set(stepIndex, record);

  const notificationSeconds =
    typeof args.NotificationTimeoutSeconds === "number" && Number.isFinite(args.NotificationTimeoutSeconds)
      ? Math.max(0, Math.floor(args.NotificationTimeoutSeconds))
      : 0;
  if (notificationSeconds > 0) {
    const timer = setTimeout(() => {
      if (record.status !== "RUNNING") return;
      ctx.pushNotice({
        ts: formatAgyUtcTimestamp(),
        sender: record.taskId,
        text: `Background command is still running after ${notificationSeconds}s: ${commandLine}`,
        delivered: false,
      });
    }, notificationSeconds * 1_000);
    timer.unref();
  }

  const currentCleanBytes = Buffer.concat(record.cleanChunks);
  const preview = redactSecrets(buildTailLogPreview(currentCleanBytes), "output");
  let out =
    `Tool is running as a background task with task id: ${record.taskId}\n` +
    `Task logs are available at: ${record.logUri}`;
  if (preview.length > 0) {
    out += `\nLog output:\n${preview}`;
  }
  if (wantsServerHold) {
    const holdSec = Math.round(holdMs / 1_000);
    out += `\n\n[Server held ${holdSec}s; task is still running. Call manage_task with Action "status" and TaskId "${record.taskId}" to wait up to another ${holdSec}s.]`;
  }

  return { text: out };
}

function parseTaskIdForSession(
  rawTaskId: string,
  ctx: SessionTaskContext,
): { resolvedId: string; stepIndex: number } {
  if (!rawTaskId) {
    throw new AgyToolExecutionError(
      'TaskId is required for this action; run the "list" action to get the ids of the running tasks',
    );
  }

  let localPart: string;
  if (rawTaskId.includes("/")) {
    const parts = rawTaskId.split("/");
    if (parts.length !== 2) {
      throw new AgyToolExecutionError(`invalid local task ID format: "${parts.slice(1).join("/")}"`);
    }
    const [sid, rest] = parts as [string, string];
    if (sid !== ctx.sessionUuid) {
      throw new AgyToolExecutionError(`task "${rawTaskId}" belongs to a different conversation`);
    }
    if (!rest) {
      throw new AgyToolExecutionError('invalid local task ID format: ""');
    }
    localPart = rest;
  } else {
    if (!rawTaskId.startsWith("task-")) {
      throw new AgyToolExecutionError(`invalid task ID format: "${rawTaskId}"`);
    }
    localPart = rawTaskId;
  }

  if (!localPart.startsWith("task-")) {
    throw new AgyToolExecutionError(`invalid local task ID format: "${localPart}"`);
  }

  const numStr = localPart.slice("task-".length);
  if (!/^[+-]?\d+$/.test(numStr)) {
    throw new AgyToolExecutionError(
      `invalid step index in local task ID "${localPart}": strconv.Atoi: parsing "${numStr}": invalid syntax`,
    );
  }
  const stepIndex = Number(numStr);
  if (!Number.isSafeInteger(stepIndex)) {
    throw new AgyToolExecutionError(
      `invalid step index in local task ID "${localPart}": strconv.Atoi: parsing "${numStr}": value out of range`,
    );
  }

  return {
    resolvedId: `${ctx.sessionUuid}/task-${stepIndex}`,
    stepIndex,
  };
}

function waitOnTaskRecord(record: ManagedTaskRecord, timeoutMs: number): Promise<void> {
  if (record.status !== "RUNNING") return Promise.resolve();
  return new Promise((resolveWait) => {
    let done = false;
    const finish = () => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      record.waiters.delete(finish);
      resolveWait();
    };
    const timer = setTimeout(finish, timeoutMs);
    record.waiters.add(finish);
  });
}

export async function executeManageTask(
  ctx: SessionTaskContext,
  args: Record<string, unknown>,
  holdMs: number,
): Promise<{ text: string; suppressNoticeTaskId?: string }> {
  const action = String(args.Action ?? "");

  if (action === "list") {
    const running = [...ctx.tasksByStep.values()]
      .filter((t) => t.status === "RUNNING")
      .sort((a, b) => a.stepIndex - b.stepIndex);
    if (running.length === 0) {
      return {
        text: "No background tasks are currently running.",
      };
    }
    const items = running.map((t) => ({
      taskId: t.taskId,
      toolName: "run_command",
      toolSummary: t.toolSummary,
      description: t.commandLine,
      startTime: t.startTimeIsoUtc,
      logUri: t.logUri,
      ...(t.isDaemon ? { isDaemon: true } : {}),
    }));
    return {
      text:
        `You have ${running.length} background task(s) currently running:\n` +
        JSON.stringify(items),
    };
  }

  const rawTaskId = typeof args.TaskId === "string" ? args.TaskId : "";
  const { resolvedId, stepIndex } = parseTaskIdForSession(rawTaskId, ctx);
  const totalSteps = ctx.currentStepCount();
  const record = ctx.tasksByStep.get(stepIndex);

  if (action === "status") {
    if (!record) {
      if (stepIndex < 0 || stepIndex > totalSteps) {
        throw new AgyToolExecutionError(
          `task "${resolvedId}" refers to a non-existent step index ${stepIndex} (total steps: ${totalSteps})`,
        );
      }
      return {
        text: `Task: ${resolvedId}\nStatus: DONE\n`,
      };
    }

    if (record.status === "RUNNING" && holdMs > 0) {
      await waitOnTaskRecord(record, holdMs);
    }

    // Deliver the full result (including exact exit code) the first time status observes completion
    if (record.status === "DONE" && !record.fullResultDeliveredViaStatus) {
      record.fullResultDeliveredViaStatus = true;
      ctx.markNoticeDelivered(record.taskId);
      const cleanOut = redactSecrets(Buffer.concat(record.cleanChunks).toString("utf8"), "output");
      if (record.cleanByteLength > 16 * 1024) {
        const combined = Buffer.concat(record.cleanChunks);
        const tail = Buffer.from(combined.subarray(combined.length - 16 * 1024));
        record.cleanChunks = [tail];
        record.cleanByteLength = tail.length;
      }
      const rawBody = formatCompletedCommandBody(record.exitCode, cleanOut);
      const truncatedBody = truncateAndPersistOutput(rawBody, record.stepOutputPath);
      return {
        text: `Task id "${record.taskId}" finished with result:\nDuration: ${formatGoStyleDurationSeconds(Date.now() - Date.parse(record.startTimeIsoUtc))}\n${truncatedBody}\nLog: ${record.logUri}`,
        suppressNoticeTaskId: record.taskId,
      };
    }

    const cleanBytes = Buffer.concat(record.cleanChunks);
    const preview = redactSecrets(buildTailLogPreview(cleanBytes), "output");
    let out =
      `Task: ${record.taskId}\n` +
      `Status: ${record.status}\n` +
      `Log: ${record.logUri}\n`;
    if (preview.length > 0) {
      const ago = formatGoStyleDurationSeconds(Date.now() - record.lastProgressMs);
      out += `Log output:\n${preview}\nLast progress: ${ago} ago\n`;
    }
    if (record.status === "RUNNING" && holdMs > 0) {
      const holdSec = Math.round(holdMs / 1_000);
      out += `\n[Server held ${holdSec}s; task is still running. Call manage_task with Action "status" and TaskId "${record.taskId}" to wait up to another ${holdSec}s.]`;
    }
    return { text: out, suppressNoticeTaskId: record.taskId };
  }

  if (action === "send_input") {
    const input = typeof args.Input === "string" ? args.Input : "";
    if (input === "") {
      throw new AgyToolExecutionError('Input is required for the "send_input" action');
    }
    if (!record) {
      throw new AgyToolExecutionError(
        `task "${resolvedId}" refers to a non-existent step index ${stepIndex} (total steps: ${totalSteps})`,
      );
    }
    if (record.status !== "RUNNING") {
      throw new AgyToolExecutionError(
        `cannot send_input task "${record.taskId}": task is not running (status: ${record.status})`,
      );
    }
    try {
      record.proc.writeStdin(input);
    } catch {
      throw new AgyToolExecutionError(`cannot send_input task "${record.taskId}": stdin is closed`);
    }
    return {
      text: `Input sent to task "${record.taskId}".`,
    };
  }

  if (action === "kill") {
    if (!record) {
      throw new AgyToolExecutionError(
        `task "${resolvedId}" refers to a non-existent step index ${stepIndex} (total steps: ${totalSteps})`,
      );
    }
    if (record.status !== "RUNNING") {
      throw new AgyToolExecutionError(
        `cannot kill task "${record.taskId}": task is not running (status: ${record.status})`,
      );
    }
    record.killedByUser = true;
    record.proc.killTree(record.shellPid);
    await waitOnTaskRecord(record, 1_500);
    record.status = "CANCELED";
    return {
      text: `Task "${record.taskId}" cancelled.`,
      suppressNoticeTaskId: record.taskId,
    };
  }

  throw new AgyToolExecutionError(`unsupported action: ${action}`);
}

export function killAllSessionTasks(tasksByStep: Map<number, ManagedTaskRecord>): void {
  for (const record of tasksByStep.values()) {
    if (record.status === "RUNNING") {
      record.killedByUser = true;
      record.proc.killTree(record.shellPid);
      record.status = "CANCELED";
      for (const w of [...record.waiters]) w();
      record.waiters.clear();
    }
  }
}
