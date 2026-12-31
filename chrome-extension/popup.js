const DEFAULT_SERVER_URL = "http://127.0.0.1:7676";

const serverUrlInput = document.getElementById("serverUrl");
const extTokenInput = document.getElementById("extToken");
const saveTestBtn = document.getElementById("saveTestBtn");
const openDashboardBtn = document.getElementById("openDashboardBtn");
const openSidepanelBtn = document.getElementById("openSidepanelBtn");
const clearTokenBtn = document.getElementById("clearTokenBtn");
const statusBox = document.getElementById("statusBox");

let cachedWindowId;

function setStatus(text, kind = "neutral") {
  statusBox.textContent = text;
  statusBox.className = "status";
  if (kind === "ok") statusBox.classList.add("ok");
  if (kind === "err") statusBox.classList.add("err");
}

function isLocalhostOrigin(origin) {
  return origin === "http://127.0.0.1:7676" || origin === "http://localhost:7676";
}

async function init() {
  const win = await chrome.windows.getCurrent();
  cachedWindowId = win.id;

  const stored = await chrome.storage.local.get(["serverUrl", "extToken"]);
  serverUrlInput.value =
    typeof stored.serverUrl === "string" && stored.serverUrl.trim()
      ? stored.serverUrl.trim()
      : DEFAULT_SERVER_URL;
  extTokenInput.value = typeof stored.extToken === "string" ? stored.extToken : "";
}

saveTestBtn.addEventListener("click", async () => {
  const rawUrl = serverUrlInput.value.trim() || DEFAULT_SERVER_URL;
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    setStatus("伺服器位址格式不正確，請輸入完整的 http:// 或 https:// 網址。", "err");
    return;
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    setStatus("僅支援 http:// 或 https:// 伺服器位址。", "err");
    return;
  }

  const normalizedUrl = rawUrl.replace(/\/+$/, "");
  const originPattern = `${parsed.origin}/*`;

  // Request optional host permission FIRST inside the click gesture for non-localhost origins.
  if (!isLocalhostOrigin(parsed.origin)) {
    const granted = await chrome.permissions.request({ origins: [originPattern] });
    if (!granted) {
      setStatus(`未取得 ${parsed.origin} 的主機權限，無法連線至遠端伺服器。`, "err");
      return;
    }
  }

  const extToken = extTokenInput.value.trim();
  saveTestBtn.disabled = true;
  setStatus("正在儲存設定並測試連線…");

  try {
    await chrome.storage.local.set({ serverUrl: normalizedUrl, extToken });
    const res = await chrome.runtime.sendMessage({
      type: "devspace_api",
      path: "/web/api/ext/state",
      method: "GET",
    });

    if (res && res.ok && res.data && res.data.ok) {
      const ws = res.data.workspaceState?.activeWorkspace || "預設工作區";
      const profile = res.data.securityProfile || "unknown";
      setStatus(`連線成功！\n工作區：${ws}｜權限檔位：${profile}`, "ok");
    } else {
      const reason = res?.error || "伺服器回傳異常";
      setStatus(`連線失敗：${reason}`, "err");
    }
  } catch (err) {
    setStatus(`測試連線時發生錯誤：${err instanceof Error ? err.message : String(err)}`, "err");
  } finally {
    saveTestBtn.disabled = false;
  }
});

openDashboardBtn.addEventListener("click", async () => {
  const rawUrl = serverUrlInput.value.trim() || DEFAULT_SERVER_URL;
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    setStatus("伺服器位址格式不正確，無法開啟控制台。", "err");
    return;
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    setStatus("僅支援 http:// 或 https:// 伺服器位址。", "err");
    return;
  }
  const normalizedUrl = rawUrl.replace(/\/+$/, "").replace(/\/web$/i, "");
  await chrome.tabs.create({ url: `${normalizedUrl}/web/` });
});

openSidepanelBtn.addEventListener("click", async () => {
  try {
    if (typeof cachedWindowId === "number") {
      await chrome.sidePanel.open({ windowId: cachedWindowId });
    } else {
      const win = await chrome.windows.getCurrent();
      if (typeof win.id === "number") {
        await chrome.sidePanel.open({ windowId: win.id });
      }
    }
  } catch (err) {
    setStatus(`無法開啟側邊監控欄：${err instanceof Error ? err.message : String(err)}`, "err");
  }
});

clearTokenBtn.addEventListener("click", async () => {
  await chrome.storage.local.remove("extToken");
  extTokenInput.value = "";
  setStatus("已清除本機儲存的 Extension 金鑰。", "ok");
});

void init();
