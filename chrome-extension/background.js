const DEFAULT_SERVER_URL = "http://127.0.0.1:7676";
const DEFAULT_TIMEOUT_MS = 15000;

async function readStoredConfig() {
  const stored = await chrome.storage.local.get(["serverUrl", "extToken"]);
  const rawUrl = typeof stored.serverUrl === "string" ? stored.serverUrl.trim() : "";
  const serverUrl = (rawUrl || DEFAULT_SERVER_URL).replace(/\/+$/, "");
  const extToken = typeof stored.extToken === "string" ? stored.extToken.trim() : "";
  return { serverUrl, extToken };
}

async function handleDevspaceApi(message) {
  const path = typeof message.path === "string" ? message.path : "";
  if (!path.startsWith("/web/")) {
    return { ok: false, status: 400, data: null, error: "Invalid API path: must start with /web/" };
  }

  const { serverUrl, extToken } = await readStoredConfig();
  const method = typeof message.method === "string" ? message.method.toUpperCase() : "GET";
  const timeoutMs =
    typeof message.timeoutMs === "number" && Number.isFinite(message.timeoutMs) && message.timeoutMs > 0
      ? Math.min(60000, Math.floor(message.timeoutMs))
      : DEFAULT_TIMEOUT_MS;

  const headers = {};
  if (extToken) {
    headers.Authorization = `Bearer ${extToken}`;
  }

  const init = {
    method,
    headers,
    cache: "no-store",
  };

  if (message.body !== undefined && method !== "GET" && method !== "HEAD") {
    headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(message.body);
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  init.signal = controller.signal;

  try {
    const response = await fetch(`${serverUrl}${path}`, init);
    const contentType = response.headers.get("content-type") || "";
    let data = null;
    if (contentType.includes("application/json")) {
      try {
        data = await response.json();
      } catch {
        data = null;
      }
    } else {
      const text = await response.text();
      data = text || null;
    }

    if (!response.ok) {
      const errMsg =
        data && typeof data === "object" && typeof data.error === "string"
          ? data.error
          : `HTTP ${response.status}`;
      return { ok: false, status: response.status, data, error: errMsg };
    }

    return { ok: true, status: response.status, data, error: null };
  } catch (err) {
    const isAbort = err && typeof err === "object" && err.name === "AbortError";
    const errMsg = isAbort
      ? `連線逾時（${timeoutMs}ms）`
      : err instanceof Error
        ? err.message
        : String(err);
    return { ok: false, status: 0, data: null, error: errMsg };
  } finally {
    clearTimeout(timer);
  }
}

async function handleOpenSidepanel(sender) {
  try {
    let windowId = sender && sender.tab && typeof sender.tab.windowId === "number"
      ? sender.tab.windowId
      : undefined;
    if (windowId === undefined) {
      const win = await chrome.windows.getLastFocused();
      windowId = win && typeof win.id === "number" ? win.id : undefined;
    }
    if (windowId === undefined) {
      return { ok: false, error: "找不到可開啟側邊欄的視窗。" };
    }
    await chrome.sidePanel.open({ windowId });
    return { ok: true };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  }
}

async function dispatchMessage(message, sender, sendResponse) {
  try {
    if (!message || typeof message !== "object") {
      sendResponse({ ok: false, error: "Invalid message" });
      return;
    }

    if (message.type === "devspace_api") {
      const result = await handleDevspaceApi(message);
      sendResponse(result);
      return;
    }

    if (message.type === "open_sidepanel") {
      const result = await handleOpenSidepanel(sender);
      sendResponse(result);
      return;
    }

    if (message.type === "get_config") {
      const { serverUrl, extToken } = await readStoredConfig();
      sendResponse({ serverUrl, hasToken: Boolean(extToken) });
      return;
    }

    sendResponse({ ok: false, error: `Unknown message type: ${String(message.type)}` });
  } catch (err) {
    sendResponse({ ok: false, error: err instanceof Error ? err.message : String(err) });
  }
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  void dispatchMessage(message, sender, sendResponse);
  return true;
});

async function handleCommand(command) {
  if (command !== "toggle_devspace_drawer") return;
  try {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    const activeTab = tabs[0];
    if (!activeTab || typeof activeTab.id !== "number") return;
    await chrome.tabs.sendMessage(activeTab.id, { type: "toggle_drawer" });
  } catch {
    // Active tab may not be a Gemini Web page with the content script loaded.
  }
}

chrome.commands.onCommand.addListener((command) => {
  void handleCommand(command);
});
