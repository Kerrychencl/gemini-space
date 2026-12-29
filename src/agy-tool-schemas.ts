import { describeActiveShell } from "./pty-provider.js";

export interface AgyFunctionDeclaration {
  name: string;
  description?: string;
  parameters?: Record<string, unknown>;
  parametersJsonSchema?: Record<string, unknown>;
}

const ARTIFACT_METADATA_PROPERTIES = {
  RequestFeedback: {
    type: "BOOLEAN",
    description:
      "Whether to request user feedback on this artifact if its contents are executable (e.g., a plan). The user is given a 'Proceed' button to execute it.",
  },
  Summary: {
    type: "STRING",
    description: "Detailed multi-line summary of the artifact's contents and purpose.",
  },
  UserFacing: {
    type: "BOOLEAN",
    description: "Whether this artifact should be presented to the user.",
  },
} as const;

const ARTIFACT_METADATA_REQUIRED = ["Summary", "UserFacing", "RequestFeedback"] as const;

/**
 * Verbatim built-in tool declarations extracted from `agy 1.5.25`.
 */
export const AGY_BUILTIN_DECLARATIONS: readonly AgyFunctionDeclaration[] = [
  {
    name: "read_file",
    description:
      "Read the contents of a text, image, pdf, video, or audio file. Each read returns at most 800 lines or 46080 bytes.",
    parameters: {
      type: "OBJECT",
      properties: {
        ByteOffset: {
          type: "INTEGER",
          description:
            "Byte offset into the line range. Use to continue reading when content is truncated by the byte limit.",
        },
        EndLine: {
          type: "INTEGER",
          description:
            "End line to read (inclusive). Omit to read until the end of the file, within the per-read limits.",
        },
        Path: {
          type: "STRING",
          description: "The absolute path of the file to read.",
        },
        StartLine: {
          type: "INTEGER",
          description: "Start line to read (inclusive). Omit to read from the beginning of the file.",
        },
        Workspace: {
          type: "STRING",
          minLength: 1,
          description: "Optional named workspace key from config for this call (isolated from other sessions).",
        },
      },
      required: ["Path"],
    },
  },
  {
    name: "write_file",
    description:
      "Create a new file with the given contents, or append to an existing file when Append is true. Parent directories are created automatically. Fails if the file already exists unless Overwrite or Append is true. When creating an artifact, always provide ArtifactMetadata. When creating non-artifact files, do not provide it.",
    parameters: {
      type: "OBJECT",
      properties: {
        Append: {
          type: "BOOLEAN",
          description:
            "Whether to append Content to the end of the file (creating the file if it does not exist). Cannot be combined with Overwrite=true.",
        },
        ArtifactMetadata: {
          type: "OBJECT",
          description:
            "Metadata that defines artifact properties. ONLY provide when creating an artifact file in the artifact directory. Omit this field when creating non-artifact files.",
          properties: ARTIFACT_METADATA_PROPERTIES,
          required: [...ARTIFACT_METADATA_REQUIRED],
        },
        Content: {
          type: "STRING",
          description: "The full contents to write to the file.",
        },
        Overwrite: {
          type: "BOOLEAN",
          description: "Whether to overwrite an existing file, replacing its entire contents.",
        },
        Path: {
          type: "STRING",
          description: "The absolute path of the file to create.",
          minLength: "1",
        },
        Workspace: {
          type: "STRING",
          minLength: 1,
          description: "Optional named workspace key from config for this call (isolated from other sessions).",
        },
      },
      required: ["Path", "Content"],
    },
  },
  {
    name: "edit_file",
    description:
      "Use this tool to edit an existing file. Follow these rules:\n1. For one change, set Target and Replacement. To change several separate places in the same file, set Edits to a list of {Target, Replacement} pairs instead and make them all in one call.\n2. Target must exactly match existing file text, including whitespace. Replacement must be a complete drop-in replacement for the Target. No line numbers are needed.\n3. If a Target appears multiple times in the file, every occurrence is replaced. To change only one, include enough surrounding lines to make the Target unique.\n4. Every Target in Edits is located in the file as it is before the call, so edits must not overlap or build on each other; to change neighboring text, put it in one edit. If any edit fails, no edits are applied and every failing edit is reported.",
    parameters: {
      type: "OBJECT",
      properties: {
        ArtifactMetadata: {
          type: "OBJECT",
          description:
            "Metadata updates if updating an artifact file in the artifact directory. Omit this field when editing non-artifact files. Should be updated if the content is changing meaningfully.",
          properties: ARTIFACT_METADATA_PROPERTIES,
          required: [...ARTIFACT_METADATA_REQUIRED],
        },
        Edits: {
          type: "ARRAY",
          description:
            "Several edits to make in this file in one call, instead of Target and Replacement. Every Target is located in the file as it is before this call, so edits must not overlap. If any edit fails, none are applied and every failing edit is reported.",
          items: {
            type: "OBJECT",
            properties: {
              Replacement: {
                type: "STRING",
                description: "The content to replace this Target with. Use an empty string to delete it.",
              },
              Target: {
                type: "STRING",
                description:
                  "The exact string to be replaced, including whitespace. Every occurrence in the file is replaced.",
                minLength: "1",
              },
            },
            required: ["Target", "Replacement"],
          },
        },
        ExpectedHash: {
          type: "STRING",
          description:
            "Optional 12-char SHA-256 ContentHash from read_file. When provided, edit_file aborts if the file on disk has changed.",
        },
        Path: {
          type: "STRING",
          description: "The absolute path of the file to modify.",
          minLength: "1",
        },
        Replacement: {
          type: "STRING",
          description:
            "The content to replace the Target with. Use an empty string to delete the Target. Required unless Edits is set.",
        },
        Target: {
          type: "STRING",
          description:
            "The exact string to be replaced, including whitespace. If it appears multiple times in the file, every occurrence is replaced. Required unless Edits is set.",
        },
        Workspace: {
          type: "STRING",
          minLength: 1,
          description: "Optional named workspace key from config for this call (isolated from other sessions).",
        },
      },
      required: ["Path"],
    },
  },
  {
    name: "run_command",
    description: (() => {
      const { os, shell } = describeActiveShell();
      return `Execute a command in the workspace. Operating System: ${os}. Shell: ${shell}. Each command runs in a new session (working directory changes and environment variables do not persist across calls). Commands that do not finish within the specified wait time continue running in the background as tasks; the system will notify you when they finish, so do not poll their status or set timers to check on them. Note for Windows PowerShell: backtick (\`) inside double quotes is an escape character—use single quotes or write_file when passing content containing backticks.`;
    })(),
    parameters: {
      type: "OBJECT",
      properties: {
        CommandLine: {
          type: "STRING",
          description: "The exact command line string to execute.",
        },
        IsDaemon: {
          type: "BOOLEAN",
          description:
            "Set to true for long-running support processes that are meant to keep running in the background indefinitely and are not expected to finish on their own (e.g., dev servers, file watchers, tunnels). Leave false (the default) for normal commands that are expected to terminate.",
        },
        NotificationTimeoutSeconds: {
          type: "INTEGER",
          description:
            "Optional. If the command runs for longer than this duration (in seconds) after the wait time (WaitMsBeforeAsync), the system will notify you that it is still running. Use this instead of setting a manual timer for checking status of commands. Highly recommended if the command is expected to terminate at all. Do not set this for daemon commands, which are expected to run indefinitely.",
        },
        WaitMsBeforeAsync: {
          type: "INTEGER",
          description:
            "Milliseconds to wait for the command to finish before backgrounding it (500 to 10000). Set to a larger value (e.g. 5000-10000) for commands expected to finish synchronously; set to 500 for commands intended to run in the background.",
        },
        toolSummary: {
          type: "STRING",
          description:
            "Brief 2-5 word noun phrase describing the command task. Capitalize like a sentence. Some examples: 'Git status check', 'Unit test execution', 'Package build', 'Dev server startup'.",
        },
        Workspace: {
          type: "STRING",
          minLength: 1,
          description: "Optional named workspace key from config to run this command in (isolated to this call; does not mutate other sessions).",
        },
        Compact: {
          type: "BOOLEAN",
          description: "When true, applies deterministic framework-aware log compaction (node:test, tsc, pytest, vitest/jest, go test, cargo, generic) to reduce verbose output. Defaults to false.",
        },
      },
      required: ["CommandLine", "toolSummary", "WaitMsBeforeAsync"],
    },
  },
  {
    name: "manage_task",
    description:
      "Manage the background tasks of this conversation: 'list' the running tasks, check a task's 'status' and recent log output, 'send_input' to a running task, or 'kill' one. Refer to tasks by the TaskId that 'list' reports; keep task references human-readable when talking to the user.",
    parameters: {
      type: "OBJECT",
      properties: {
        Action: {
          type: "STRING",
          description:
            "'list' reports the running tasks; the other actions operate on the task named in TaskId.",
          enum: ["list", "kill", "status", "send_input"],
        },
        Input: {
          type: "STRING",
          description: "Input to deliver to the task. Required for 'send_input'.",
        },
        TaskId: {
          type: "STRING",
          description: "Task to manage, as reported by 'list'. Required for 'kill', 'status' and 'send_input'.",
        },
      },
      required: ["Action"],
    },
  },
  {
    name: "multi_edit",
    description:
      "Atomically apply multiple non-overlapping edits to a single file. All targets are dry-run matched and overlap-checked in memory before writing once. Returns the updated ContentHash.",
    parameters: {
      type: "OBJECT",
      properties: {
        Path: {
          type: "STRING",
          minLength: 1,
          description: "The absolute path of the file to modify.",
        },
        Edits: {
          type: "ARRAY",
          minItems: 1,
          maxItems: 50,
          description: "List of non-overlapping target/replacement edits to apply atomically.",
          items: {
            type: "OBJECT",
            properties: {
              Target: {
                type: "STRING",
                minLength: 1,
                description: "Exact string to replace, including whitespace.",
              },
              Replacement: {
                type: "STRING",
                description: "Replacement string. Leave empty to delete Target.",
              },
              AllowMultiple: {
                type: "BOOLEAN",
                description: "When true, replaces all occurrences of Target; otherwise fails if Target matches more than once.",
              },
            },
            required: ["Target", "Replacement"],
          },
        },
        ExpectedHash: {
          type: "STRING",
          description: "Optional 12-char SHA-256 ContentHash from read_file or previous edit. Aborts if the file on disk changed.",
        },
        DryRun: {
          type: "BOOLEAN",
          description: "When true, validates all matches and overlap rules and returns diff summary without writing to disk.",
        },
        Workspace: {
          type: "STRING",
          minLength: 1,
          description: "Optional named workspace key from config for this call (isolated from other sessions).",
        },
      },
      required: ["Path", "Edits"],
    },
  },
  {
    name: "run_diagnostics",
    description:
      "Run a configured or auto-detected project diagnostic check (tsc, ruff, pytest, eslint) and return compact structured issues (file, line, severity, code, message).",
    parameters: {
      type: "OBJECT",
      properties: {
        Profile: {
          type: "STRING",
          minLength: 1,
          description: "Optional diagnostic profile name from config (or built-in 'tsc', 'ruff', 'pytest', 'eslint'). Omit for auto-detection.",
        },
        Paths: {
          type: "ARRAY",
          maxItems: 50,
          description: "Optional list of target file or directory paths within allowedRoots.",
          items: {
            type: "STRING",
            minLength: 1,
          },
        },
        MaxIssues: {
          type: "INTEGER",
          minimum: 1,
          maximum: 200,
          description: "Optional maximum number of structured issues to return (default from config, max 200).",
        },
        NoCache: {
          type: "BOOLEAN",
          description: "When true, bypasses the read-only workspace fingerprint verification cache and forces a fresh run.",
        },
        Workspace: {
          type: "STRING",
          minLength: 1,
          description: "Optional named workspace key from config to run diagnostics in (isolated to this call).",
        },
      },
    },
  },
  {
    name: "explore_workspace",
    description:
      "Composite read-only workspace explorer. Supports Mode='glob' (find files), 'grep' (regex/text search), 'tree' (directory tree), 'outline' (symbol/line-number index without reading full files), and 'workspaces' (list configured named workspaces and active session workspace).",
    parameters: {
      type: "OBJECT",
      properties: {
        Mode: {
          type: "STRING",
          enum: ["glob", "grep", "tree", "outline", "workspaces"],
          description: "Exploration mode: 'glob', 'grep', 'tree', 'outline', or 'workspaces'.",
        },
        Workspace: {
          type: "STRING",
          minLength: 1,
          description: "Optional named workspace key from config for this call (isolated from other sessions).",
        },
        Path: {
          type: "STRING",
          minLength: 1,
          description: "Optional file or subdirectory path within the workspace.",
        },
        Pattern: {
          type: "STRING",
          minLength: 1,
          description: "Glob pattern (for Mode='glob') or search pattern (for Mode='grep').",
        },
        Glob: {
          type: "STRING",
          minLength: 1,
          description: "Optional file glob filter for Mode='grep' or Mode='outline'.",
        },
        Regex: {
          type: "BOOLEAN",
          description: "For Mode='grep': treat Pattern as regex (default true) or literal substring (false).",
        },
        CaseSensitive: {
          type: "BOOLEAN",
          description: "For Mode='grep': case-sensitive search (default false).",
        },
        MaxDepth: {
          type: "INTEGER",
          minimum: 1,
          maximum: 10,
          description: "For Mode='tree': maximum directory depth (default 3).",
        },
        MaxResults: {
          type: "INTEGER",
          minimum: 1,
          maximum: 500,
          description: "Maximum number of results/entries/symbols to return (default 100).",
        },
      },
      required: ["Mode"],
    },
  },
  {
    name: "manage_plan",
    description:
      "Track and update your execution plan, step progress, and key findings for this session. Visible in real time on the owner's /web/ dashboard. Safe in all security profiles (readonly/standard/power).",
    parameters: {
      type: "OBJECT",
      properties: {
        Action: {
          type: "STRING",
          enum: ["set", "get", "clear"],
          description: "'set' creates or updates the session plan, 'get' reads it, 'clear' removes it.",
        },
        Goal: {
          type: "STRING",
          description: "High-level goal of the current task (truncated to 300 chars).",
        },
        Steps: {
          type: "ARRAY",
          maxItems: 25,
          description: "Ordered list of plan steps (up to 25).",
          items: {
            type: "OBJECT",
            properties: {
              Title: {
                type: "STRING",
                minLength: "1",
                description: "Short step description (truncated to 300 chars).",
              },
              Status: {
                type: "STRING",
                enum: ["pending", "in_progress", "done", "skipped", "failed"],
                description: "Current step status.",
              },
              Note: {
                type: "STRING",
                description: "Optional brief note or outcome for this step (truncated to 300 chars).",
              },
            },
            required: ["Title", "Status"],
          },
        },
        Findings: {
          type: "ARRAY",
          maxItems: 25,
          description: "Key findings or verified facts collected so far (up to 25 items, each truncated to 300 chars).",
          items: {
            type: "STRING",
          },
        },
      },
      required: ["Action"],
    },
  },
  {
    name: "ask_user_choice",
    description:
      "Pop up an interactive clickable choice/confirmation card on the owner's /web/ dashboard and Gemini Web extension, holding up to 45s for the user's selection. Use this for architectural choices, clarifications, or confirmations instead of plain-text A/B/C lists.",
    parameters: {
      type: "OBJECT",
      properties: {
        Action: {
          type: "STRING",
          enum: ["ask", "wait", "cancel"],
          description: "'ask' creates a new choice card and waits (default); 'wait' continues waiting on PromptId; 'cancel' cancels a pending prompt.",
        },
        PromptId: {
          type: "STRING",
          description: "Existing choice prompt ID (required for Action='wait' or 'cancel').",
        },
        Title: {
          type: "STRING",
          description: "Card heading (e.g. 'Choose implementation strategy').",
        },
        Question: {
          type: "STRING",
          description: "Single question shorthand when asking 1 question.",
        },
        Options: {
          type: "ARRAY",
          maxItems: 12,
          description: "Selectable option labels for single-question shorthand.",
          items: { type: "STRING" },
        },
        MultiSelect: {
          type: "BOOLEAN",
          description: "Allow selecting multiple options for single-question shorthand (default false).",
        },
        Questions: {
          type: "ARRAY",
          maxItems: 8,
          description: "Multiple questions: [{ Question, Options, MultiSelect? }].",
          items: {
            type: "OBJECT",
            properties: {
              Question: { type: "STRING", minLength: "1" },
              Options: { type: "ARRAY", items: { type: "STRING" } },
              MultiSelect: { type: "BOOLEAN" },
            },
            required: ["Question", "Options"],
          },
        },
        AllowCustom: {
          type: "BOOLEAN",
          description: "Include an optional free-text note field (default true).",
        },
        WaitSec: {
          type: "INTEGER",
          minimum: 1,
          maximum: 55,
          description: "Seconds to hold waiting for the user's click before returning pending (default 45, max 55).",
        },
      },
    },
  },
  {
    name: "local_memory",
    description:
      "Read or persist cross-conversation markdown notes scoped by project/topic (stored safely under stateDir/memory/<topic>.md with secret redaction). Actions: read (default), append, replace, list, delete.",
    parameters: {
      type: "OBJECT",
      properties: {
        Action: {
          type: "STRING",
          enum: ["read", "append", "replace", "list", "delete"],
          description: "Memory action (default 'read').",
        },
        Topic: {
          type: "STRING",
          description: "Project or topic key (alphanumeric, '-', '_', max 48 chars; default 'global').",
        },
        Content: {
          type: "STRING",
          description: "Markdown note text (required for 'append' and 'replace').",
        },
      },
    },
  },
  {
    name: "preview_web",
    description:
      "Inspect a web page using headless Chromium routed through a local SSRF-safe egress proxy. Captures HTTP status, title, console errors/warnings, failed network requests, visible text summary, optional lightweight interactions (up to 10 steps), and optional PNG screenshot to ScreenshotPath.",
    parameters: {
      type: "OBJECT",
      properties: {
        Action: {
          type: "STRING",
          enum: ["inspect", "close"],
          description: "'inspect' loads and inspects Url (default); 'close' shuts down the headless browser and egress proxy.",
        },
        Url: {
          type: "STRING",
          minLength: "1",
          description: "Target http:// or https:// URL to inspect (required when Action='inspect').",
        },
        WaitUntil: {
          type: "STRING",
          enum: ["load", "domcontentloaded", "networkidle"],
          description: "Navigation wait condition (default 'load').",
        },
        WaitForSelector: {
          type: "STRING",
          minLength: "1",
          description: "Optional CSS selector to wait for after navigation.",
        },
        Viewport: {
          type: "OBJECT",
          description: "Optional browser viewport dimensions (default 1280x800).",
          properties: {
            Width: { type: "INTEGER", description: "Viewport width in pixels (320-3840)." },
            Height: { type: "INTEGER", description: "Viewport height in pixels (240-2160)." },
          },
        },
        Steps: {
          type: "ARRAY",
          maxItems: 10,
          description: "Optional lightweight interaction steps to run after page load (up to 10).",
          items: {
            type: "OBJECT",
            properties: {
              Type: {
                type: "STRING",
                enum: ["click", "fill", "press", "wait"],
                description: "Interaction type.",
              },
              Selector: { type: "STRING", description: "CSS selector (required for click/fill/press)." },
              Value: { type: "STRING", description: "Input text for fill, key name for press, or milliseconds for wait." },
              TimeoutMs: { type: "INTEGER", description: "Optional step timeout in milliseconds." },
            },
            required: ["Type"],
          },
        },
        ScreenshotPath: {
          type: "STRING",
          minLength: "1",
          description: "Optional absolute path inside allowedRoots to save a PNG screenshot (blocked in readonly/paused modes).",
        },
        FullPage: {
          type: "BOOLEAN",
          description: "Capture full scrollable page when ScreenshotPath is set (default false).",
        },
        MaxTextChars: {
          type: "INTEGER",
          description: "Maximum visible text characters to return (default 4000, max 16000).",
        },
        Workspace: {
          type: "STRING",
          minLength: "1",
          description: "Optional named workspace key from config for resolving ScreenshotPath.",
        },
      },
    },
  },
];

const DECL_BY_NAME = new Map<string, AgyFunctionDeclaration>(
  AGY_BUILTIN_DECLARATIONS.map((d) => [d.name, d]),
);

/**
 * Formats a Date as local RFC3339 with seconds precision (`Z` when UTC offset is 0),
 * matching `agy`'s `Created At` / `Completed At` header lines.
 */
export function formatAgyTimestamp(d: Date = new Date()): string {
  const pad = (n: number) => String(Math.abs(n)).padStart(2, "0");
  const offMinutes = -d.getTimezoneOffset();
  const body =
    `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}` +
    `T${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  if (offMinutes === 0) return `${body}Z`;
  const sign = offMinutes >= 0 ? "+" : "-";
  const abs = Math.abs(offMinutes);
  return `${body}${sign}${pad(Math.floor(abs / 60))}:${pad(abs % 60)}`;
}

/**
 * Formats a Date as UTC RFC3339 with seconds precision (`YYYY-MM-DDTHH:MM:SSZ`),
 * matching `agy`'s `startTime` and `<SYSTEM_MESSAGE>` timestamps.
 */
export function formatAgyUtcTimestamp(d: Date = new Date()): string {
  return d.toISOString().replace(/\.\d{3}Z$/, "Z");
}

export class AgyToolValidationError extends Error {
  constructor(bullets: string[]) {
    super(`Encountered error in tool validation: invalid arguments:\n${bullets.map((b) => `- ${b}`).join("\n")}`);
    this.name = "AgyToolValidationError";
  }
}

export class AgyToolExecutionError extends Error {
  constructor(detail: string) {
    super(`Encountered error in tool execution: ${detail}`);
    this.name = "AgyToolExecutionError";
  }
}

function jsonTypeLabel(val: unknown): string {
  if (val === null) return "null";
  if (Array.isArray(val)) return "array";
  return typeof val;
}

function validateValueAgainstSchema(
  val: unknown,
  propSchema: Record<string, unknown>,
  ptr: string,
  bullets: string[],
): void {
  const wantType = String(propSchema.type ?? "").toLowerCase();

  if (wantType === "string") {
    if (typeof val !== "string") {
      bullets.push(`at '${ptr}': got ${jsonTypeLabel(val)}, want string`);
      return;
    }
    const minLenRaw = propSchema.minLength;
    const minLen = typeof minLenRaw === "number" ? minLenRaw : typeof minLenRaw === "string" ? Number(minLenRaw) : 0;
    if (minLen > 0 && [...val].length < minLen) {
      bullets.push(`at '${ptr}': minLength: got ${[...val].length}, want ${minLen}`);
      return;
    }
    const allowedEnum = propSchema.enum as string[] | undefined;
    if (Array.isArray(allowedEnum) && !allowedEnum.includes(val)) {
      bullets.push(`at '${ptr}': value must be one of ${allowedEnum.map((e) => `'${e}'`).join(", ")}`);
    }
  } else if (wantType === "integer") {
    if (typeof val !== "number" || !Number.isInteger(val)) {
      bullets.push(`at '${ptr}': got ${jsonTypeLabel(val)}, want integer`);
    }
  } else if (wantType === "boolean") {
    if (typeof val !== "boolean") {
      bullets.push(`at '${ptr}': got ${jsonTypeLabel(val)}, want boolean`);
    }
  } else if (wantType === "array") {
    if (!Array.isArray(val)) {
      bullets.push(`at '${ptr}': got ${jsonTypeLabel(val)}, want array`);
      return;
    }
    const minItems = typeof propSchema.minItems === "number" ? propSchema.minItems : 0;
    const maxItems = typeof propSchema.maxItems === "number" ? propSchema.maxItems : undefined;
    if (minItems > 0 && val.length < minItems) {
      bullets.push(`at '${ptr}': minItems: got ${val.length}, want at least ${minItems}`);
      return;
    }
    if (maxItems !== undefined && val.length > maxItems) {
      bullets.push(`at '${ptr}': maxItems: got ${val.length}, want at most ${maxItems}`);
      return;
    }
    const items = propSchema.items as Record<string, unknown> | undefined;
    if (items) {
      val.forEach((item, index) => {
        validateValueAgainstSchema(item, items, `${ptr}/${index}`, bullets);
      });
    }
  } else if (wantType === "object") {
    if (!val || typeof val !== "object" || Array.isArray(val)) {
      bullets.push(`at '${ptr}': got ${jsonTypeLabel(val)}, want object`);
      return;
    }
    validateObjectAgainstSchema(val as Record<string, unknown>, propSchema, ptr, bullets);
  }
}

function validateObjectAgainstSchema(
  obj: Record<string, unknown>,
  schema: Record<string, unknown>,
  pathPrefix: string,
  bullets: string[],
): void {
  const properties = (schema.properties ?? {}) as Record<string, Record<string, unknown>>;
  const required = (schema.required ?? []) as string[];

  const missing = required.filter((key) => !(key in obj) || obj[key] === undefined);
  if (missing.length === 1) {
    const msg = `missing property '${missing[0]}'`;
    bullets.push(pathPrefix ? `at '${pathPrefix}': ${msg}` : msg);
  } else if (missing.length > 1) {
    const msg = `missing properties ${missing.map((k) => `'${k}'`).join(", ")}`;
    bullets.push(pathPrefix ? `at '${pathPrefix}': ${msg}` : msg);
  }

  for (const [propKey, propSchema] of Object.entries(properties).sort(([a], [b]) => a.localeCompare(b))) {
    if (!(propKey in obj) || obj[propKey] === undefined) continue;
    validateValueAgainstSchema(obj[propKey], propSchema, `${pathPrefix}/${propKey}`, bullets);
  }

  const extras = Object.keys(obj).filter((key) => obj[key] !== undefined && !(key in properties));
  if (extras.length > 0) {
    const msg = `additional properties ${extras.sort().map((k) => `'${k}'`).join(", ")} not allowed`;
    bullets.push(pathPrefix ? `at '${pathPrefix}': ${msg}` : msg);
  }
}

/**
 * Deterministically validates tool arguments against `agy 1.5.25`'s schema rules.
 */
export function validateAgyToolArgs(
  toolName: string,
  rawArgs: Record<string, unknown>,
  customDecl?: AgyFunctionDeclaration,
): void {
  const decl = customDecl ?? DECL_BY_NAME.get(toolName);
  const schema = (decl?.parameters ?? decl?.parametersJsonSchema) as Record<string, unknown> | undefined;
  if (!schema) return;

  const bullets: string[] = [];
  validateObjectAgainstSchema(rawArgs, schema, "", bullets);
  if (bullets.length > 0) {
    throw new AgyToolValidationError(bullets);
  }
}
