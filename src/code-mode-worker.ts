import vm from "node:vm";
import { parentPort, workerData } from "node:worker_threads";

interface WorkerInitData {
  code: string;
  allowFetch: boolean;
  executionId: string;
}

interface PendingRpc {
  resolve: (value: unknown) => void;
  reject: (err: Error) => void;
}

const port = parentPort;
if (!port) {
  throw new Error("code-mode-worker must run inside a worker_threads Worker.");
}

const init = workerData as WorkerInitData;
const controller = new AbortController();
const pendingCalls = new Map<number, PendingRpc>();
let nextCallId = 1;

if (!init.allowFetch) {
  try {
    Object.defineProperty(globalThis, "fetch", { value: undefined, configurable: false, writable: false });
  } catch {
    // ignore
  }
  try {
    Object.defineProperty(globalThis, "WebSocket", { value: undefined, configurable: false, writable: false });
  } catch {
    // ignore
  }
}

port.on("message", (msg: unknown) => {
  if (!msg || typeof msg !== "object") return;
  const payload = msg as Record<string, unknown>;
  if (payload.type === "abort") {
    const reason = typeof payload.reason === "string" ? payload.reason : "Execution cancelled.";
    controller.abort(new Error(reason));
    for (const [, pending] of pendingCalls) {
      pending.reject(new Error(reason));
    }
    pendingCalls.clear();
    return;
  }
  if (payload.type === "tool_result" && typeof payload.id === "number") {
    const pending = pendingCalls.get(payload.id);
    if (!pending) return;
    pendingCalls.delete(payload.id);
    if (payload.ok) {
      pending.resolve(payload.result);
    } else {
      pending.reject(new Error(typeof payload.error === "string" ? payload.error : "Tool call failed."));
    }
  }
});

function callParentTool(toolName: string, args: Record<string, unknown> = {}): Promise<unknown> {
  if (controller.signal.aborted) {
    const reason = controller.signal.reason instanceof Error
      ? controller.signal.reason.message
      : "Execution cancelled.";
    return Promise.reject(new Error(reason));
  }
  const id = nextCallId++;
  return new Promise((resolve, reject) => {
    pendingCalls.set(id, { resolve, reject });
    port!.postMessage({ type: "tool_call", id, tool: toolName, args });
  });
}

function makeLogger(prefix: string) {
  return (...items: unknown[]) => {
    const serialized = items.map((item) => {
      if (typeof item === "string") return item;
      try {
        return JSON.stringify(item);
      } catch {
        return String(item);
      }
    });
    port!.postMessage({ type: "log", prefix, items: serialized });
  };
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve, reject) => {
    if (controller.signal.aborted) {
      reject(new Error("Execution cancelled."));
      return;
    }
    const t = setTimeout(() => {
      controller.signal.removeEventListener("abort", onAbort);
      resolve();
    }, Math.max(0, Number(ms) || 0));
    const onAbort = () => {
      clearTimeout(t);
      reject(new Error("Execution cancelled."));
    };
    controller.signal.addEventListener("abort", onAbort, { once: true });
  });
}

const baseToolsObj = Object.freeze({
  read_file: (args: Record<string, unknown> = {}) => callParentTool("read_file", args),
  write_file: (args: Record<string, unknown> = {}) => callParentTool("write_file", args),
  edit_file: (args: Record<string, unknown> = {}) => callParentTool("edit_file", args),
  multi_edit: (args: Record<string, unknown> = {}) => callParentTool("multi_edit", args),
  explore_workspace: (args: Record<string, unknown> = {}) => callParentTool("explore_workspace", args),
  run_diagnostics: (args: Record<string, unknown> = {}) => callParentTool("run_diagnostics", args),
  run_command: (args: Record<string, unknown> = {}) => callParentTool("run_command", args),
  manage_task: (args: Record<string, unknown> = {}) => callParentTool("manage_task", args),
  batch_search: (args: Record<string, unknown> = {}) => callParentTool("batch_search", args),
  apply_edits: (args: Record<string, unknown> = {}) => callParentTool("apply_edits", args),
  read_slices: (args: Record<string, unknown> = {}) => callParentTool("read_slices", args),
  quick_outline: (args: Record<string, unknown> = {}) => callParentTool("quick_outline", args),
  run_checks: (args: Record<string, unknown> = {}) => callParentTool("run_checks", args),
  glob: (args: Record<string, unknown> = {}) => callParentTool("glob", args),
  grep: (args: Record<string, unknown> = {}) => callParentTool("grep", args),
  tree: (args: Record<string, unknown> = {}) => callParentTool("tree", args),
  hub_search: (args: Record<string, unknown> = {}) => callParentTool("hub_search", args),
  hub_call: (args: Record<string, unknown> = {}) => callParentTool("hub_call", args),
});

const toolsObj = new Proxy(baseToolsObj, {
  get(target, prop, receiver) {
    if (typeof prop === "string" && prop.startsWith("hub_") && !(prop in target)) {
      return (args: Record<string, unknown> = {}) => callParentTool(prop, args);
    }
    return Reflect.get(target, prop, receiver);
  },
});

async function main(): Promise<void> {
  try {
    const context: Record<string, unknown> = Object.assign(
      Object.create(null) as Record<string, unknown>,
      {
        tools: toolsObj,
        ...baseToolsObj,
        console: Object.freeze({
          log: makeLogger(""),
          info: makeLogger("info"),
          warn: makeLogger("warn"),
          error: makeLogger("error"),
        }),
        sleep,
        Buffer,
        URL,
        URLSearchParams,
        TextEncoder,
        TextDecoder,
        AbortSignal: controller.signal,
      },
    );
    if (init.allowFetch) {
      context.fetch = globalThis.fetch;
    } else {
      Object.defineProperty(context, "fetch", { value: undefined, configurable: false, writable: false });
      Object.defineProperty(context, "WebSocket", { value: undefined, configurable: false, writable: false });
    }
    const vmContext = vm.createContext(context, {
      codeGeneration: { strings: false, wasm: false },
    });

    const wrappedSource = `(async () => {\n${init.code}\n})()`;
    const script = new vm.Script(wrappedSource, {
      filename: `codemode-${init.executionId.slice(0, 8)}.js`,
    });
    const returned = await (script.runInContext(vmContext) as Promise<unknown>);

    if (controller.signal.aborted) {
      const reason = controller.signal.reason instanceof Error
        ? controller.signal.reason.message
        : "Execution cancelled.";
      port!.postMessage({ type: "error", cancelled: true, error: reason });
    } else {
      port!.postMessage({ type: "done", result: returned });
    }
  } catch (err) {
    const cancelled = controller.signal.aborted;
    const message = cancelled && controller.signal.reason instanceof Error
      ? controller.signal.reason.message
      : err instanceof Error
        ? err.message
        : String(err);
    port!.postMessage({ type: "error", cancelled, error: message });
  }
}

void main();
