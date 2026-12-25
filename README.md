# Gemini Space

[![CI](https://github.com/Kerrychencl/gemini-workspace/actions/workflows/ci.yml/badge.svg)](https://github.com/Kerrychencl/gemini-workspace/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Node.js >= 22.19](https://img.shields.io/badge/node-%3E%3D22.19-339933.svg)](https://nodejs.org)

**將你的本機開發環境安全地交給 Google Gemini 網頁版（與 Gemini Task 多並行子代理）——提供 Gemini 最熟悉的 Antigravity（`agy`）工具介面、高速批次工具、無頭瀏覽器預覽與完整人類可視化治理面板。**

> 本專案衍伸自上游 **[gemini-workspace](https://github.com/cunninghamcard-bit/gemini-workspace)**（原名 `gemini-space`），並在保留既有 `~/.devspace` 設定與 Docker 資料卷相容性的前提下，大幅擴充跨平台安全防護（Windows / macOS / Linux）、`/web/` 即時治理中控台、無頭瀏覽器預覽、本機 MCP Hub 聚合與 `agy-fast` v0.4.0 高速批次工具。

---

## 為什麼需要 Gemini Space？

多數本機開發型 MCP 伺服器是為 ChatGPT / Codex 或 Claude Code 設計的，掛進 **Google Gemini 網頁版（`gemini.google.com` → Custom Connectors）** 時常會遇到三個硬門檻：

1. **工具分布不合**：Gemini 模型對 Antigravity（`agy`）風格的 PascalCase 工具（`read_file`、`write_file`、`edit_file`、`run_command`、`manage_task`）最為熟悉，直接以絕對路徑操作且不需額外切換工作區儀式。
2. **Gemini 網頁端協議限制**：
   - **極嚴格 JSON Schema 子集**：`inputSchema` 若含 `$schema`、`additionalProperties`、`$defs`、`const` 或超 32 位元整數上限，註冊 Connector 時會直接失敗。
   - **約 60 秒單次超時**：單次呼叫超過約 60 秒即被強制切斷，且不支援背景主動推播喚醒。
   - **Gemini Task 多子代理並行競爭**：多個雲端子代理會同時連線 `/mcp`，若無獨立會話隔離與 Refresh Token 輪換寬限期，容易互卡、通知串台或觸發 `401` 掉線。
3. **遠端寫入與失控風險**：讓雲端 AI 直接操作本機檔案與終端，必須具備路徑圍欄、敏感機密脫敏、人工審批（HITL）、緊急斷路器與一鍵還原能力。

**Gemini Space** 以純 Node.js（零閉源相依、內建 `node:sqlite`）從底層解掉上述所有限制。

---

## 核心能力總覽

### 1. 完整開發工具集（原生 `agy` + `agy-fast` v0.4.0 + 進階輔助）
- **核心檔案與終端工具**：
  - `read_file`：支援 800 行 / 46,080 位元組分頁讀取、完整行邊界截斷、JSON 續讀行號尾註與 `ByteOffset` 相容續讀、LRU 檔案快取，以及圖片／PDF／DOCX／XLSX 多模態解析。
  - `write_file` / `edit_file` / `multi_edit`：原子多區塊編輯、保留 UTF-8/UTF-16 BOM 與 LF/CRLF 換行、行尾空白容錯、未命中時脫敏相近行診斷與 `ExpectedHash` 樂觀鎖。
  - `run_command` / `manage_task`：真實 PTY 終端執行、**45 秒智慧等待（Smart Hold）**跨越網頁端 60 秒上限、跨平台程序樹徹底回收、框架感知日誌壓縮（`Compact`）。
- **內嵌 `agy-fast` v0.4.0 高速批次工具**（統一受路徑圍欄、沙盒與脫敏保護）：
  - `batch_search`：單遍 `rg --json` 串流搜尋，支援 `text`、`regex`（內建 ReDoS 靜態防護）、`symbol`（定義優先）、`related`（引用與測試關聯）、`enclosing`（自動展開所屬函式上下文）、`glob`、`fuzzy` 與唯讀 `git`，自動略過 lockfile 與壓縮檔並遵守 `.gitignore`。
  - `read_slices` / `quick_outline`：多語言大綱解析、純簽名骨架模式（`mode: "skeleton"`）、直接以 `path::symbol` 抓函式主體，並附完整行截斷與 JSON 續讀尾註。
  - `apply_edits`：原子多檔編輯、自動建立存檔點與快照、修改後回報異動函式／類別摘要（`touched`）。
  - `run_checks`：多指令並行檢查、首錯即停（`failFast`）、失敗優先壓縮與唯讀指紋快取。
- **高階工作流工具**：
  - **Code Mode（`execute` / `poll_execution` / `cancel_execution`）**：在隔離執行緒中批次呼叫檔案、終端與 5 項高速工具，支援 `dryRun` 與自動回滾。
  - **`explore_workspace` / `run_diagnostics` / `manage_plan`**：快速探索專案結構、結構化靜態診斷（`tsc`、`ruff`、`eslint`、`pytest`）、追蹤任務進度並即時顯示於 `/web/`。
  - **`preview_web`**：內建無頭 Chromium 預覽與互動測試，搭配出口代理（`BrowserEgressProxy`）防禦 SSRF、內網 IP 與惡意跳轉。
  - **Local MCP Hub（選用，預設關閉）**：聚合本機其他 `stdio` MCP 服務，支援 `direct` 直接展開與 `catalog`（`hub_search` / `hub_call`）目錄分流，嚴格隔離環境變數與輸出預算。

### 2. 多層安全防護與人類可視化治理（`/web/`）
- **OAuth 2.1 與一次性配對碼**：
  - 支援 **2 分鐘一次性配對碼（`XXXX-XXXX`）** 授權新裝置（資料庫僅存 SHA-256 雜湊，同時相容主密碼）。
  - 實作 Refresh Token **家族吊銷（RFC §4.3.1）** 與多分頁寬限期；偵測異常重放立即切斷該家族所有連線，亦支援 `/web/` 一鍵吊銷全部工作階段。
- **即時治理控制面板（`/web/`）**：
  - **一鍵緊急暫停寫入（Kill Switch）**：免重啟即時凍結所有遠端寫入與終端執行，保留唯讀查錯與終止任務能力。
  - **三檔權限熱切換**：`power`（完整權限）／`standard`（禁止自由終端與修改根治理檔）／`readonly`（純唯讀），外加 **逐工具策略（`allow` / `ask` / `deny`）**。
  - **HITL 人工審批**：高風險指令、受保護 Git 分支與受保護路徑寫入須在 `/web/` 按下核准。
  - **視覺化 Diff、批次復原與中斷偵測**：Git / SQLite 雙層存檔點與檔案快照；若多檔寫入中途當機，重啟後 `/web/` 自動跳出未完成寫入警示條與一鍵 `Batch Undo`。
- **底層確定性護欄**：
  - **三語境保行數脫敏**：區分 `source` / `config` / `output` 語境，多行私鑰遮蔽嚴格保留原本行數與行號，並自動精準遮蔽執行期主密碼。
  - **跨平台萬用字元路徑圍欄（WriteFence）**：支援 `deniedPaths` 與可疊加寫入白名單 `allowedWriteGlobs`（禁止優先於允許）、Windows / macOS 自動不分大小寫防繞過，以及 Windows NTFS Junction 防逃逸檢查。
  - **唯讀靜態檢查指紋快取（VerificationCache）**：對 Git 倉庫內的純唯讀靜態檢查（如 `tsc --noEmit`、`pnpm typecheck`、`eslint`、`ruff check`）依工作區狀態指紋快取結果，未改檔秒回並支援 `NoCache` / `noCache` 強制略過。

---

## 架構總覽

```mermaid
flowchart LR
  subgraph Gemini["Gemini Web / Gemini Task"]
    SA1["主代理 / 子代理 A"]
    SA2["子代理 B"]
  end

  Tunnel["HTTPS 隧道\n(Tailscale Funnel / Cloudflare)"]

  subgraph Server["Gemini Space (Docker / Windows / macOS / Linux)"]
    Auth["OAuth 2.1 + 配對碼\n+ 家族吊銷 + Schema 清洗"]
    Guard["安全護欄\n(Kill Switch · 三檔權限 · 逐工具策略 · WriteFence · 脫敏)"]
    Tools["原生 AGY + agy-fast v0.4.0\n+ Code Mode + 診斷快取 + preview_web + MCP Hub"]
    Store["SQLite (WAL)\nOAuth · 審計 · HITL · 存檔點/快照"]
    Web["/web/ 即時監控與治理面板"]
  end

  SA1 & SA2 -- "HTTPS POST /mcp" --> Tunnel --> Auth --> Guard --> Tools
  Tools <--> Store
  Web <--> Store
  Web -. "即時熱控" .-> Guard
```

---

## 快速上手

### 方式 A：Docker Compose 部署（推薦）

容器映像已預裝 `Node.js 22`、`git`、`ripgrep`、`python3`、`poppler-utils` 與 Playwright 無頭 Chromium，並自動以非特權沙盒使用者（UID 1001）執行終端指令：

```bash
git clone https://github.com/Kerrychencl/gemini-workspace.git
cd gemini-workspace
docker compose up -d --build
```

啟動後可驗證服務與環境健康狀態：

```bash
curl http://127.0.0.1:7676/healthz
docker exec gemini-space node /app/bin/devspace.js doctor
```

### 方式 B：原生執行（Windows / macOS / Linux）

前置需求：**Node.js `>= 22.19`**、`pnpm`，以及將本機 `7676` 埠暴露為 HTTPS 的隧道（如 Tailscale Funnel 或 Cloudflare Tunnel）。

```bash
git clone https://github.com/Kerrychencl/gemini-workspace.git
cd gemini-workspace
pnpm install
pnpm build

# 以 Tailscale Funnel 暴露本機 7676 埠：
tailscale funnel --bg 7676

# 初始化設定檔 (~/.devspace/config.jsonc) 與主密碼 (~/.devspace/auth.json)：
node bin/devspace.js init --public-url https://your-machine.your-tailnet.ts.net

# 唯讀環境健檢：
node bin/devspace.js doctor

# 啟動伺服器：
node bin/devspace.js serve
```

### 連接 Google Gemini 網頁版

1. 開啟 **[gemini.google.com/customize/connectors](https://gemini.google.com/customize/connectors)** → 點選 **+ Custom**。
2. MCP Server URL 填入 `https://<你的公開域名>/mcp`（Client ID 與 Secret 留空即可，支援 OAuth 動態註冊）。
3. 建議先登入 `https://<你的公開域名>/web/` 產生一組 **2 分鐘一次性配對碼（`XXXX-XXXX`）** 填入授權頁（亦可直接使用主密碼）。
4. 回到 Gemini 對話或 **Gemini Task** 即可開始操作本機工作區。

> **注意**：Google 會依 **Hostname** 綁定自訂 Connector 的 OAuth 連線。切勿在同一域名下註冊第二個測試 Connector（即使換不同埠號），以免覆蓋既有憑證導致 `401`。

---

## 常用設定範例（`~/.devspace/config.jsonc`）

```jsonc
{
  "configVersion": 1,
  "server": {
    "host": "127.0.0.1",
    "port": 7676,
    "publicBaseUrl": "https://your-machine.your-tailnet.ts.net"
  },
  "agy": {
    "workspace": "~",
    "holdMs": 45000
  },
  "security": {
    "profile": "power", // "power" | "standard" | "readonly"
    "allowedRoots": [],
    "allowedWriteGlobs": [], // 選填寫入白名單，例如 ["src/**", "tests/**"]
    "deniedPaths": ["~/.ssh", "~/.aws", "~/.devspace/auth.json", "**/.env", "**/.env.*"],
    "toolPolicies": {}, // 例如 { "run_command": "ask" }
    "hitl": {
      "enabled": true,
      "protectedBranches": ["main", "master", "production"],
      "protectedWritePaths": [".github/**"]
    }
  },
  "codeMode": { "enabled": true },
  "browser": { "enabled": true },
  "mcpHub": { "enabled": false, "servers": [] },
  "ui": { "enabled": true }
}
```

---

## 常用指令與發布驗證

```bash
node bin/devspace.js serve                 # 啟動 OAuth + MCP + /web/ 伺服器
node bin/devspace.js doctor                # 唯讀環境、SQLite WAL、工具與安全健檢
node bin/devspace.js doctor --bundle       # 匯出脫敏後的除錯診斷包
node bin/devspace.js init --public-url URL # 初始化設定檔與主密碼
pnpm typecheck                             # TypeScript 型別檢查
pnpm test                                  # 執行完整測試套件
pnpm build                                 # 編譯 dist/ 產物
pnpm release:check                         # 發布前全量品質閘門（型別 + 測試 + 建置 + 入口檔查核）
```

---

## 致謝與上游專案

- **[gemini-workspace](https://github.com/cunninghamcard-bit/gemini-workspace)**（原 `gemini-space`）：本專案的直接上游，奠定了專為 Google Gemini 網頁版與多子代理打造的純 Node.js Antigravity 工具引擎、45 秒 Smart Hold 與 Code Mode 核心架構。
- **[@waishnav/devspace](https://github.com/Waishnav/devspace)**：提供最初的 OAuth 2.1 與 SQLite 狀態持久化基礎。
- **[INK-Q/agy-fast](https://github.com/INK-Q/agy-fast)**：提供內嵌的高速批次搜尋、大綱解析、符號直取、原子多檔編輯與並行檢查引擎（已同步至 v0.4.0）。

本專案採用 [MIT License](./LICENSE) 授權。
