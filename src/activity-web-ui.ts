import type { ActivityStore, BottleneckStats } from "./activity-store.js";
import type { ActiveWorkspaceState } from "./agy-bridge.js";
import type { CfTunnelStatus } from "./cf-tunnel.js";
import type { CheckpointMeta } from "./checkpoint-store.js";
import type { ChoicePrompt } from "./choice-store.js";
import type { SecurityProfile, ToolPolicy } from "./config-schema.js";
import type { HitlApprovalRecord } from "./hitl-gate.js";
import type { McpHubStatusSnapshot } from "./mcp-hub.js";
import type { SessionPlan } from "./plan-store.js";
import type { PreviewMediaItem } from "./preview-media-store.js";
import type { FileSnapshotMeta } from "./snapshot-store.js";

export interface DashboardPreviewItem {
  id: string;
  title: string;
  fileName: string;
  width?: number;
  height?: number;
  bytes: number;
  createdAt: string;
  expiresAt: number;
  previewUrl: string;
  imageUrl: string;
  visualAudit?: PreviewMediaItem["visualAudit"];
  domAudit?: PreviewMediaItem["domAudit"];
}

export interface DashboardRenderData {
  webPath: string;
  activeSessions: number;
  writesPaused: boolean;
  securityProfile: SecurityProfile;
  mcpHub?: McpHubStatusSnapshot;
  workspaceState?: ActiveWorkspaceState;
  cfTunnel?: CfTunnelStatus;
  pendingChoices?: ChoicePrompt[];
  previews?: DashboardPreviewItem[];
  toolPolicies?: Record<string, ToolPolicy>;
  knownTools?: string[];
  selectedSession?: string;
  sessions: ReturnType<ActivityStore["listSessions"]>;
  calls: ReturnType<ActivityStore["listCalls"]>;
  approvals: HitlApprovalRecord[];
  checkpoints: CheckpointMeta[];
  pendingCheckpoints?: CheckpointMeta[];
  snapshots: FileSnapshotMeta[];
  plans: SessionPlan[];
  stats: BottleneckStats;
}

const COLOR_SCHEME_INIT_SCRIPT =
  `<script id="theme-init">try{var s=localStorage.getItem("devspace-color-scheme");if(s==="light"||s==="dark"){document.querySelector('meta[name="color-scheme"]').content=s;document.documentElement.dataset.theme=s;document.documentElement.style.colorScheme=s;}}catch(e){void e;}</script>`;

const BASE_TOKENS_CSS = `
    :root {
      color-scheme: light dark;
      --bg: #F7F7F5;
      --surface: #FFFFFF;
      --surface-subtle: #F1F2F0;
      --border: #E5E7E4;
      --border-strong: #CFD4CE;
      --ink: #16181A;
      --ink-muted: #5C636E;
      --accent: #0F766E;
      --accent-ink: #FFFFFF;
      --accent-soft: #E6F4F1;
      --ok: #15803D;
      --ok-bg: #DCFCE7;
      --warn: #B45309;
      --warn-bg: #FEF3C7;
      --danger: #B91C1C;
      --danger-bg: #FEE2E2;
      --fs-xs: 12px;
      --fs-sm: 13px;
      --fs-md: 15px;
      --fs-lg: 18px;
      --r-panel: 12px;
      --r-control: 6px;
      --font-sans: system-ui, -apple-system, "Segoe UI", "Noto Sans TC", "Microsoft JhengHei", sans-serif;
      --font-mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    }
    @media (prefers-color-scheme: dark) {
      :root:not([data-theme="light"]) {
        color-scheme: dark;
        --bg: #111315;
        --surface: #181B1F;
        --surface-subtle: #20242B;
        --border: #2A2F37;
        --border-strong: #3B424E;
        --ink: #F2F4F7;
        --ink-muted: #9BA3AF;
        --accent: #2DD4BF;
        --accent-ink: #062420;
        --accent-soft: #132C2A;
        --ok: #4ADE80;
        --ok-bg: #13281B;
        --warn: #F59E0B;
        --warn-bg: #2B2111;
        --danger: #F87171;
        --danger-bg: #2E1517;
      }
    }
    :root[data-theme="dark"] {
      color-scheme: dark;
      --bg: #111315;
      --surface: #181B1F;
      --surface-subtle: #20242B;
      --border: #2A2F37;
      --border-strong: #3B424E;
      --ink: #F2F4F7;
      --ink-muted: #9BA3AF;
      --accent: #2DD4BF;
      --accent-ink: #062420;
      --accent-soft: #132C2A;
      --ok: #4ADE80;
      --ok-bg: #13281B;
      --warn: #F59E0B;
      --warn-bg: #2B2111;
      --danger: #F87171;
      --danger-bg: #2E1517;
    }
    :root[data-theme="light"] {
      color-scheme: light;
    }
    *, *::before, *::after { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: var(--font-sans);
      font-size: var(--fs-md);
      line-height: 1.5;
      background: var(--bg);
      color: var(--ink);
      accent-color: var(--accent);
      -webkit-font-smoothing: antialiased;
    }
    code, pre { font-family: var(--font-mono); }
    button, input, select { font: inherit; color: inherit; }
    a { color: var(--accent); text-decoration: none; }
    a:hover { text-decoration: underline; }
    :focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
`;

export function escHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function renderLoginHtml(webPath: string, error?: string): string {
  return `<!doctype html>
<html lang="zh-Hant">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="color-scheme" content="light dark" />
  ${COLOR_SCHEME_INIT_SCRIPT}
  <title>DevSpace 登入</title>
  <style>${BASE_TOKENS_CSS}
    body { display: grid; place-items: center; min-height: 100dvh; padding: 20px; }
    .login-card {
      width: 100%;
      max-width: 360px;
      padding: 24px;
      border-radius: var(--r-panel);
      background: var(--surface);
      border: 1px solid var(--border);
    }
    h1 { margin: 0 0 6px; font-size: var(--fs-lg); font-weight: 700; }
    p { margin: 0 0 20px; font-size: var(--fs-sm); color: var(--ink-muted); }
    label { display: block; font-size: var(--fs-xs); font-weight: 600; color: var(--ink-muted); margin-bottom: 6px; }
    input {
      width: 100%;
      padding: 10px 12px;
      border-radius: var(--r-control);
      border: 1px solid var(--border-strong);
      background: var(--surface);
      font-size: var(--fs-sm);
    }
    button {
      margin-top: 14px;
      width: 100%;
      padding: 10px 14px;
      border: 0;
      border-radius: var(--r-control);
      background: var(--accent);
      color: var(--accent-ink);
      font-weight: 600;
      font-size: var(--fs-sm);
      cursor: pointer;
      transition: opacity 120ms ease;
    }
    button:hover { opacity: 0.92; }
    .err {
      margin-bottom: 14px;
      padding: 10px 12px;
      border-radius: var(--r-control);
      background: var(--danger-bg);
      color: var(--danger);
      font-size: var(--fs-sm);
    }
  </style>
</head>
<body>
  <form class="login-card" method="post" action="${webPath}/login">
    <h1>DevSpace</h1>
    <p>請輸入主密碼進入管理控制台。</p>
    ${error ? `<div class="err" role="alert">${escHtml(error)}</div>` : ""}
    <label for="owner_token">主密碼</label>
    <input id="owner_token" type="password" name="owner_token" placeholder="請輸入主密碼" required autofocus />
    <button type="submit">登入</button>
  </form>
</body>
</html>`;
}

export function renderPreviewViewerHtml(webPath: string, item: PreviewMediaItem, signedToken: string): string {
  const rawUrl = `${webPath}/preview/${encodeURIComponent(signedToken)}/raw`;
  const dims = item.width && item.height ? `${item.width} × ${item.height}` : "未知尺寸";
  const layoutWarnings = item.visualAudit?.layoutWarnings ?? [];
  const privacyWarnings = item.visualAudit?.privacyWarnings ?? [];
  const allWarnings = [...layoutWarnings, ...privacyWarnings];
  const auditHtml = allWarnings.length === 0
    ? `<span class="status-tag ok">視覺與版面檢查正常</span>`
    : `<div class="warn-box">${allWarnings.map((w) => `<div>${escHtml(w)}</div>`).join("")}</div>`;

  return `<!doctype html>
<html lang="zh-Hant">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="color-scheme" content="light dark" />
  <title>預覽 · ${escHtml(item.title || item.fileName)}</title>
  <style>${BASE_TOKENS_CSS}
    body { padding: 24px; max-width: 1120px; margin: 0 auto; }
    .top {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      margin-bottom: 16px;
    }
    .title { font-size: var(--fs-lg); font-weight: 700; }
    .meta { font-size: var(--fs-xs); color: var(--ink-muted); }
    .status-tag {
      display: inline-block;
      padding: 4px 10px;
      border-radius: 6px;
      font-size: var(--fs-xs);
      font-weight: 600;
    }
    .status-tag.ok { background: var(--ok-bg); color: var(--ok); }
    .warn-box {
      padding: 12px 14px;
      border-radius: 8px;
      background: var(--warn-bg);
      color: var(--warn);
      font-size: var(--fs-sm);
      margin-bottom: 16px;
    }
    .frame {
      padding: 12px;
      border-radius: var(--r-panel);
      background: var(--surface);
      border: 1px solid var(--border);
    }
    img {
      max-width: 100%;
      height: auto;
      border-radius: var(--r-control);
      display: block;
    }
  </style>
</head>
<body>
  <div class="top">
    <div>
      <div class="title">${escHtml(item.title || item.fileName)}</div>
      <div class="meta">${escHtml(item.fileName)} · ${escHtml(dims)} · ${item.bytes} bytes · 有效至 ${escHtml(new Date(item.expiresAt).toISOString().replace("T", " ").slice(0, 19))} UTC</div>
    </div>
    <a href="${rawUrl}" target="_blank" rel="noopener">開啟原始圖檔</a>
  </div>
  ${auditHtml}
  <div class="frame">
    <img src="${rawUrl}" alt="${escHtml(item.title || item.fileName)}" />
  </div>
</body>
</html>`;
}

export function renderDashboardHtml(data: DashboardRenderData): string {
  const base = data.webPath;
  const pendingApprovals = data.approvals.filter((a) => a.status === "pending");
  const pendingChoices = data.pendingChoices ?? [];
  const previews = data.previews ?? [];
  const pendingCount = pendingApprovals.length + pendingChoices.length;

  const stepStatusLabel = (st: string): string => {
    if (st === "done") return "完成";
    if (st === "in_progress") return "進行中";
    if (st === "skipped") return "略過";
    if (st === "failed") return "失敗";
    return "待辦";
  };

  const plansHtml = data.plans.length === 0
    ? `<p class="empty">目前沒有進行中的計畫。</p>`
    : data.plans
        .map((p) => {
          const totalSteps = p.steps.length;
          const doneSteps = p.steps.filter((s) => s.status === "done").length;
          const pct = totalSteps > 0 ? Math.round((doneSteps / totalSteps) * 100) : 0;
          const progressHtml = totalSteps > 0
            ? `<div class="progress-wrap"><div class="progress-track"><div class="progress-fill" style="width:${pct}%"></div></div><span class="meta">${doneSteps}/${totalSteps} (${pct}%)</span></div>`
            : "";
          const stepsHtml = p.steps.length === 0
            ? `<p class="empty">尚無步驟紀錄。</p>`
            : `<ul class="plan-steps">${p.steps
                .map(
                  (s) =>
                    `<li class="plan-step"><span class="step-tag st-${escHtml(s.status)}">${stepStatusLabel(s.status)}</span><span class="step-title">${escHtml(s.title)}</span>${s.note ? `<span class="step-note"> — ${escHtml(s.note)}</span>` : ""}</li>`,
                )
                .join("")}</ul>`;
          const findingsHtml = p.findings.length === 0
            ? ""
            : `<div class="plan-findings"><div class="sub-label">已確認結論</div><ul>${p.findings
                .map((f) => `<li>${escHtml(f)}</li>`)
                .join("")}</ul></div>`;
          return `<div class="item-row plan-card">
  <div class="row-head">
    <strong class="row-title">${escHtml(p.goal || "未命名計畫")}</strong>
    <span class="meta"><code>${escHtml(p.sessionId.slice(0, 8))}</code> · ${escHtml(p.updatedAt.replace("T", " ").slice(0, 19))}</span>
  </div>
  ${progressHtml}
  ${stepsHtml}
  ${findingsHtml}
</div>`;
        })
        .join("");

  const approvalsHtml = pendingApprovals.length === 0
    ? `<p class="empty">目前沒有待審批操作。</p>`
    : pendingApprovals.map((a) => `<div class="item-row">
        <div class="row-head">
          <span class="tag warn">待審批</span>
          <strong class="mono-title">${escHtml(a.tool)}</strong>
          <span class="meta">${escHtml(a.id.slice(0, 8))}</span>
        </div>
        <pre class="code-box">${escHtml(a.summary)}</pre>
        <div class="btn-row">
          <form method="post" action="${base}/api/approvals/${escHtml(a.id)}/approve"><button class="btn primary" type="submit">核准</button></form>
          <form method="post" action="${base}/api/approvals/${escHtml(a.id)}/deny"><button class="btn danger" type="submit">拒絕</button></form>
        </div>
      </div>`).join("\n");

  const previewsHtml = previews.length === 0
    ? `<p class="empty">尚無網頁預覽截圖。</p>`
    : previews.map((p) => {
        const warnCount = (p.visualAudit?.layoutWarnings?.length ?? 0) + (p.visualAudit?.privacyWarnings?.length ?? 0);
        const dims = p.width && p.height ? `${p.width}×${p.height}` : "";
        return `<div class="list-row">
          <a class="row-link" href="${escHtml(p.previewUrl)}" target="_blank" rel="noopener">${escHtml(p.title || p.fileName || p.id)}</a>
          <span class="tag ${warnCount > 0 ? "warn" : "ok"}">${warnCount > 0 ? `${warnCount} 項提醒` : "正常"}</span>
          <span class="meta">${escHtml([dims, p.fileName].filter(Boolean).join(" · "))}</span>
        </div>`;
      }).join("\n");

  const checkpointsHtml = data.checkpoints.length === 0
    ? `<p class="empty">尚無檢查點。</p>`
    : data.checkpoints.map((c) => `<div class="diff-group">
        <div class="list-row">
          <span class="tag ${c.kind === "git" ? "ok" : "warn"}">${escHtml(c.kind.toUpperCase())}</span>
          ${c.status === "pending" ? `<span class="tag danger">未完成</span>` : c.status === "aborted" ? `<span class="tag warn">已中止</span>` : ""}
          <strong class="mono-title">#${c.id}</strong>
          <span class="truncate">${escHtml(c.summary)}</span>
          <span class="meta">${c.fileCount} 檔 · ${new Date(c.createdAt).toISOString().replace("T", " ").slice(0, 19)}</span>
          <button class="btn ghost diff-btn" type="button" data-diff-url="${base}/api/checkpoints/${c.id}/diff" data-diff-target="ckpt-diff-${c.id}">檢視差異</button>
          <form method="post" action="${base}/api/checkpoints/${c.id}/undo"><button class="btn" type="submit">還原</button></form>
        </div>
        <div id="ckpt-diff-${c.id}" class="diff-box" hidden></div>
      </div>`).join("\n");

  const snapshotsHtml = data.snapshots.length === 0
    ? `<p class="empty">尚無檔案快照。</p>`
    : data.snapshots.map((s) => `<div class="diff-group">
        <div class="list-row">
          <span class="tag ${s.existedBefore ? "ok" : "warn"}">${s.existedBefore ? "修改" : "新增"}</span>
          <code class="truncate">${escHtml(s.filePath)}</code>
          <span class="meta">${escHtml(s.tool)} · ${s.originalSize} B</span>
          <button class="btn ghost diff-btn" type="button" data-diff-url="${base}/api/snapshots/${s.id}/diff" data-diff-target="snap-diff-${s.id}">差異</button>
          <form method="post" action="${base}/api/snapshots/${s.id}/undo"><button class="btn" type="submit">還原</button></form>
        </div>
        <div id="snap-diff-${s.id}" class="diff-box" hidden></div>
      </div>`).join("\n");

  const hubServers = data.mcpHub?.servers ?? [];
  const hubHtml = !data.mcpHub?.enabled && hubServers.length === 0
    ? `<p class="empty">MCP Hub 尚未啟用（可於設定檔開啟）。</p>`
    : hubServers.length === 0
      ? `<p class="empty">已啟用 MCP Hub，目前無下游伺服器。</p>`
      : hubServers.map((s) => `<div class="list-row">
          <span class="tag ${s.status === "connected" ? "ok" : s.status === "error" ? "danger" : "warn"}">${escHtml(s.status)}</span>
          <strong class="mono-title">${escHtml(s.id)}</strong>
          <span class="meta">${escHtml(s.mode)}${s.readOnly ? " · 唯讀" : ""} · ${s.toolsCount} 工具${s.lastError ? ` · ${escHtml(s.lastError)}` : ""}</span>
          <button class="btn hub-toggle-btn ${s.enabled ? "danger" : "primary"}" type="button" data-hub-id="${escHtml(s.id)}" data-hub-enabled="${s.enabled ? "true" : "false"}">${s.enabled ? "停用" : "啟用"}</button>
        </div>`).join("\n");

  const pendingWrites = data.pendingCheckpoints ?? [];
  const pendingWritesBannerHtml = pendingWrites.length === 0
    ? ""
    : `<div id="pending-writes-banner" class="alert-bar warn">
      <span>偵測到 ${pendingWrites.length} 筆未完成的多檔寫入交易（#${pendingWrites.map((p) => p.id).join(", #")}），建議確認或還原。</span>
      <div class="btn-row">
        ${pendingWrites.map((p) => `<form method="post" action="${base}/api/checkpoints/${p.id}/undo"><button class="btn" type="submit">還原 #${p.id}</button></form>`).join("")}
      </div>
    </div>`;

  const sessionChips = [
    `<a class="chip ${!data.selectedSession ? "active" : ""}" href="${base}/">全部 (${data.sessions.reduce((n, s) => n + s.callCount, 0)})</a>`,
    ...data.sessions.map((s) => {
      const active = data.selectedSession === s.mcpSessionId ? "active" : "";
      const short = s.mcpSessionId === "stateless" ? "stateless" : s.mcpSessionId.slice(0, 8);
      return `<a class="chip ${active}" href="${base}/?session=${encodeURIComponent(s.mcpSessionId)}">${escHtml(short)} (${s.callCount}${s.errorCount ? ` · ${s.errorCount} 錯` : ""})</a>`;
    }),
  ].join("");

  const callRows = data.calls.length === 0
    ? `<p class="empty">尚無工具呼叫紀錄。</p>`
    : data.calls
        .map(
          (c) => `<details class="call-row ${c.isError ? "is-err" : ""}">
  <summary>
    <span class="tag ${c.isError ? "danger" : "ok"}">${c.isError ? "失敗" : "成功"}</span>
    <strong class="mono-title">${escHtml(c.tool)}</strong>
    <span class="meta">${escHtml(c.mcpSessionId.slice(0, 8))} · ${c.durationMs} ms · ${escHtml(c.createdAt.replace("T", " ").slice(0, 19))}</span>
  </summary>
  <div class="call-detail">
    <div class="sub-label">參數</div>
    <pre class="code-box">${escHtml(c.argsJson)}</pre>
    <div class="sub-label">回傳摘要</div>
    <pre class="code-box">${escHtml(c.outputPreview)}</pre>
  </div>
</details>`,
        )
        .join("\n");

  const slowHtml = data.stats.slowCommands.length === 0
    ? `<p class="empty">沒有超過 ${Math.round(data.stats.slowThresholdMs / 1000)} 秒的慢指令。</p>`
    : data.stats.slowCommands.map((c) => `<div class="list-row"><code class="truncate">${escHtml(c.commandPreview)}</code><span class="meta">${Math.round(c.durationMs / 1000)}s · ${escHtml(c.mcpSessionId.slice(0, 8))}</span></div>`).join("\n");

  const heavyHtml = data.stats.heavySessions.length === 0
    ? `<p class="empty">尚無工作階段耗量統計。</p>`
    : data.stats.heavySessions.map((s) => `<div class="list-row"><code>${escHtml(s.mcpSessionId.slice(0, 12))}</code><span class="meta">${s.totalOutputBytes} B · ${s.callCount} 次 · 均 ${s.avgDurationMs} ms</span></div>`).join("\n");

  const defaultTab: "desk" | "artifacts" | "tools" | "history" = data.selectedSession ? "history" : "desk";

  return `<!doctype html>
<html lang="zh-Hant">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="color-scheme" content="light dark" />
  ${COLOR_SCHEME_INIT_SCRIPT}
  <title>DevSpace 控制台</title>
  <style>${BASE_TOKENS_CSS}
    .top-bar {
      position: sticky;
      top: 0;
      z-index: 10;
      background: var(--surface);
      border-bottom: 1px solid var(--border);
    }
    .top-bar-inner {
      max-width: 1040px;
      margin: 0 auto;
      padding: 12px 20px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
    }
    .brand-group {
      display: flex;
      align-items: center;
      gap: 12px;
      min-width: 0;
    }
    .brand {
      font-size: var(--fs-lg);
      font-weight: 700;
      letter-spacing: -0.01em;
      white-space: nowrap;
    }
    .conn-pill {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      font-size: var(--fs-xs);
      color: var(--ink-muted);
      white-space: nowrap;
    }
    .conn-dot {
      width: 8px;
      height: 8px;
      border-radius: 50%;
      background: var(--ink-muted);
      flex-shrink: 0;
    }
    .conn-dot.live { background: var(--ok); }
    .conn-dot.err { background: var(--warn); }
    .top-actions {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-shrink: 0;
    }
    .top-actions form { margin: 0; }
    .tabs-bar {
      max-width: 1040px;
      margin: 0 auto;
      padding: 0 20px;
      display: flex;
      gap: 4px;
      overflow-x: auto;
      scrollbar-width: none;
    }
    .tabs-bar::-webkit-scrollbar { display: none; }
    .tab-btn {
      position: relative;
      flex: none;
      padding: 10px 14px;
      border: 0;
      background: transparent;
      color: var(--ink-muted);
      font-size: var(--fs-sm);
      font-weight: 500;
      cursor: pointer;
      white-space: nowrap;
    }
    .tab-btn:hover { color: var(--ink); }
    .tab-btn[aria-selected="true"] {
      color: var(--ink);
    }
    .tab-btn[aria-selected="true"]::after {
      content: "";
      position: absolute;
      inset: auto 10px 0;
      border-block-end: 2px solid var(--accent);
    }
    .tab-count {
      display: inline-block;
      margin-left: 6px;
      padding: 0 6px;
      border-radius: 999px;
      background: var(--warn-bg);
      color: var(--warn);
      font-size: var(--fs-xs);
      font-weight: 600;
    }
    .tab-count[hidden] { display: none; }
    .page {
      max-width: 1040px;
      margin: 0 auto;
      padding: 24px 20px 56px;
    }
    .alert-bar {
      margin-bottom: 16px;
      padding: 12px 16px;
      border-radius: var(--r-panel);
      font-size: var(--fs-sm);
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      flex-wrap: wrap;
    }
    .alert-bar[hidden] { display: none; }
    .alert-bar.danger { background: var(--danger-bg); color: var(--danger); border: 1px solid var(--border); }
    .alert-bar.warn { background: var(--warn-bg); color: var(--warn); border: 1px solid var(--border); }
    .tab-panel { display: block; }
    .tab-body { display: flex; flex-direction: column; gap: 20px; }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--r-panel);
      padding: 16px;
    }
    .card[hidden] { display: none; }
    .card-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      flex-wrap: wrap;
      margin-bottom: 12px;
    }
    .card-head h2 {
      margin: 0;
      font-size: var(--fs-md);
      font-weight: 600;
    }
    .card-head form { margin: 0; }
    .control-bar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
      flex-wrap: wrap;
    }
    .control-group {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
      min-width: 0;
    }
    .control-label {
      font-size: var(--fs-xs);
      color: var(--ink-muted);
      font-weight: 600;
      white-space: nowrap;
    }
    select, input[type="text"] {
      padding: 6px 10px;
      border-radius: var(--r-control);
      border: 1px solid var(--border-strong);
      background: var(--surface);
      font-size: var(--fs-sm);
      max-width: 100%;
    }
    .segmented {
      display: inline-flex;
      padding: 3px;
      border-radius: 10px;
      background: var(--surface-subtle);
      border: 1px solid var(--border);
      gap: 2px;
    }
    .seg-btn {
      padding: 5px 10px;
      border: 0;
      border-radius: 7px;
      background: transparent;
      color: var(--ink-muted);
      font-size: var(--fs-xs);
      font-weight: 600;
      cursor: pointer;
      white-space: nowrap;
    }
    .seg-btn:hover { color: var(--ink); }
    .seg-btn.is-active {
      background: var(--surface);
      color: var(--ink);
      border: 1px solid var(--border);
    }
    .btn {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 6px;
      padding: 6px 12px;
      border-radius: var(--r-control);
      border: 1px solid var(--border-strong);
      background: var(--surface);
      color: var(--ink);
      font-size: var(--fs-sm);
      font-weight: 500;
      cursor: pointer;
      white-space: nowrap;
    }
    .btn:hover { background: var(--surface-subtle); text-decoration: none; }
    .btn.ghost { border-color: transparent; background: transparent; color: var(--ink-muted); }
    .btn.ghost:hover { background: var(--surface-subtle); color: var(--ink); }
    .btn.primary, .btn.approve {
      background: var(--accent);
      border-color: var(--accent);
      color: var(--accent-ink);
      font-weight: 600;
    }
    .btn.primary:hover, .btn.approve:hover { opacity: 0.92; background: var(--accent); }
    .btn.danger, .btn.deny {
      background: var(--danger-bg);
      border-color: transparent;
      color: var(--danger);
      font-weight: 600;
    }
    .btn.danger:hover, .btn.deny:hover { border-color: var(--danger); background: var(--danger-bg); }
    .btn-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
    .btn-row form { margin: 0; }
    .meta { font-size: var(--fs-xs); color: var(--ink-muted); }
    .ws-path { margin-top: 8px; font-size: var(--fs-xs); color: var(--ink-muted); word-break: break-all; }
    .empty { margin: 0; font-size: var(--fs-sm); color: var(--ink-muted); }
    .quiet-empty {
      padding: 28px 16px;
      text-align: center;
      font-size: var(--fs-sm);
      color: var(--ink-muted);
      border: 1px dashed var(--border);
      border-radius: var(--r-panel);
    }
    .quiet-empty[hidden] { display: none; }
    .item-row {
      padding: 14px 0;
      border-top: 1px solid var(--border);
    }
    .item-row:first-child { border-top: 0; padding-top: 0; }
    .item-row:last-child { padding-bottom: 0; }
    .row-head {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
      margin-bottom: 8px;
    }
    .row-head .meta { margin-left: auto; }
    .row-title { font-size: var(--fs-md); font-weight: 600; }
    .mono-title { font-family: var(--font-mono); font-size: var(--fs-sm); font-weight: 600; }
    .tag {
      display: inline-block;
      padding: 2px 7px;
      border-radius: 5px;
      font-size: var(--fs-xs);
      font-weight: 600;
      background: var(--surface-subtle);
      color: var(--ink-muted);
    }
    .tag.ok { background: var(--ok-bg); color: var(--ok); }
    .tag.warn { background: var(--warn-bg); color: var(--warn); }
    .tag.danger { background: var(--danger-bg); color: var(--danger); }
    .code-box {
      margin: 0 0 10px;
      padding: 10px 12px;
      border-radius: var(--r-control);
      background: var(--surface-subtle);
      font-size: var(--fs-xs);
      white-space: pre-wrap;
      word-break: break-word;
      max-height: 240px;
      overflow: auto;
    }
    .list-row {
      display: flex;
      align-items: center;
      gap: 10px;
      padding: 10px 0;
      border-top: 1px solid var(--border);
      font-size: var(--fs-sm);
      flex-wrap: wrap;
    }
    .list-row:first-child { border-top: 0; padding-top: 0; }
    .list-row:last-child { padding-bottom: 0; }
    .list-row .meta { margin-left: auto; }
    .list-row form { margin: 0; }
    .row-link { font-weight: 600; word-break: break-all; }
    .truncate { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; max-width: 420px; }
    .plan-steps { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 6px; }
    .progress-wrap { display: flex; align-items: center; gap: 10px; margin: 4px 0 8px; }
    .progress-track {
      position: relative;
      flex: 1;
      height: 6px;
      border-radius: 999px;
      background: var(--surface-subtle);
      overflow: hidden;
    }
    .progress-fill {
      height: 100%;
      border-radius: 999px;
      background: var(--accent);
      transition: width 220ms ease;
    }
    .progress-fill.indeterminate {
      position: absolute;
      width: 38%;
      animation: ds-indeterminate 1.4s ease-in-out infinite;
    }
    @keyframes ds-indeterminate {
      0% { left: -38%; }
      50% { left: 45%; }
      100% { left: 100%; }
    }
    @media (prefers-reduced-motion: reduce) {
      .progress-fill.indeterminate { animation: none; left: 0; width: 100%; opacity: 0.45; }
      .recent-chevron { transition: none; }
    }
    .task-tail {
      margin: 4px 0 6px;
      padding: 8px 10px;
      border-radius: var(--r-control);
      background: var(--surface-subtle);
      color: var(--ink-muted);
      font-size: var(--fs-xs);
      white-space: pre-wrap;
      word-break: break-word;
      max-height: 84px;
      overflow: auto;
    }
    .task-details { margin-top: 4px; }
    .task-details summary {
      cursor: pointer;
      font-size: var(--fs-xs);
      color: var(--ink-muted);
      user-select: none;
    }
    .task-details .code-box { margin-top: 6px; margin-bottom: 0; }
    .recent-stats {
      font-size: var(--fs-xs);
      color: var(--ink-muted);
      font-variant-numeric: tabular-nums;
      padding: 6px 10px;
      border-radius: var(--r-control);
      background: var(--surface-subtle);
      margin-bottom: 10px;
      line-height: 1.4;
    }
    .recent-stat-err {
      color: var(--danger);
      font-weight: 600;
    }
    .recent-list {
      display: flex;
      flex-direction: column;
      gap: 8px;
    }
    .recent-item {
      border: 1px solid var(--border);
      border-radius: 8px;
      background: var(--surface);
      transition: border-color 120ms ease, background-color 120ms ease;
    }
    .recent-item.is-err {
      background: var(--danger-bg);
      background: color-mix(in srgb, var(--danger-bg) 55%, var(--surface));
      border-color: var(--danger);
      border-color: color-mix(in srgb, var(--danger) 40%, var(--border));
    }
    details.recent-item:hover {
      border-color: var(--border-strong);
    }
    details.recent-item.is-err:hover {
      border-color: var(--danger);
    }
    .recent-trigger {
      display: flex;
      flex-direction: column;
      gap: 4px;
      padding: 9px 12px;
    }
    details.recent-item > summary.recent-trigger {
      list-style: none;
      cursor: pointer;
      user-select: none;
    }
    details.recent-item > summary.recent-trigger::-webkit-details-marker {
      display: none;
    }
    details.recent-item > summary.recent-trigger:focus-visible {
      outline: 2px solid var(--accent);
      outline-offset: -2px;
      border-radius: 8px;
    }
    .recent-top {
      display: flex;
      align-items: center;
      gap: 8px;
      min-width: 0;
    }
    .recent-dot {
      width: 7px;
      height: 7px;
      border-radius: 50%;
      flex-shrink: 0;
      background: var(--ok);
    }
    .recent-dot.err { background: var(--danger); }
    .recent-label {
      font-weight: 600;
      font-size: var(--fs-sm);
      color: var(--ink);
      flex-shrink: 0;
    }
    .recent-meta {
      margin-left: auto;
      color: var(--ink-muted);
      font-size: var(--fs-xs);
      font-variant-numeric: tabular-nums;
      white-space: nowrap;
      flex-shrink: 0;
    }
    .recent-chevron {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      width: 14px;
      height: 14px;
      font-size: 11px;
      line-height: 1;
      color: var(--ink-muted);
      flex-shrink: 0;
      transition: transform 140ms ease, color 120ms ease;
    }
    details.recent-item[open] > summary .recent-chevron {
      transform: rotate(90deg);
      color: var(--ink);
    }
    .recent-summary {
      display: -webkit-box;
      -webkit-line-clamp: 3;
      -webkit-box-orient: vertical;
      overflow: hidden;
      word-break: break-word;
      color: var(--ink-muted);
      font-size: var(--fs-xs);
      line-height: 1.45;
    }
    details.recent-item[open] > summary .recent-summary {
      display: block;
      -webkit-line-clamp: unset;
      overflow: visible;
      color: var(--ink);
    }
    .recent-detail {
      padding: 8px 12px 10px;
      border-top: 1px solid var(--border);
      display: flex;
      flex-direction: column;
      gap: 6px;
    }
    .recent-item.is-err .recent-detail {
      border-top-color: color-mix(in srgb, var(--danger) 28%, var(--border));
    }
    .recent-sub-label {
      font-size: var(--fs-xs);
      font-weight: 600;
      color: var(--ink-muted);
    }
    .recent-detail .code-box.recent-code {
      margin: 0;
    }
    .recent-code.is-err {
      background: var(--danger-bg);
      border: 1px solid var(--danger);
      border-color: color-mix(in srgb, var(--danger) 40%, var(--border));
      border-left: 3px solid var(--danger);
      color: var(--danger);
    }
    .plan-step { display: flex; align-items: baseline; gap: 8px; font-size: var(--fs-sm); }
    .step-tag {
      font-family: var(--font-mono);
      font-size: var(--fs-xs);
      padding: 1px 6px;
      border-radius: 4px;
      background: var(--surface-subtle);
      color: var(--ink-muted);
      flex-shrink: 0;
    }
    .st-in_progress { background: var(--accent-soft); color: var(--accent); }
    .st-done { background: var(--ok-bg); color: var(--ok); }
    .st-failed { background: var(--danger-bg); color: var(--danger); }
    .step-note { color: var(--ink-muted); font-size: var(--fs-xs); }
    .plan-findings { margin-top: 10px; padding-top: 10px; border-top: 1px solid var(--border); }
    .plan-findings ul { margin: 6px 0 0 18px; padding: 0; font-size: var(--fs-sm); color: var(--ink-muted); }
    .sub-label { font-size: var(--fs-xs); font-weight: 600; color: var(--ink-muted); margin-bottom: 6px; }
    .choice-q { margin-bottom: 12px; }
    .choice-opt {
      display: flex;
      align-items: center;
      gap: 8px;
      padding: 6px 8px;
      border-radius: var(--r-control);
      font-size: var(--fs-sm);
      cursor: pointer;
    }
    .choice-opt:hover { background: var(--surface-subtle); }
    .choice-note { width: 100%; margin: 6px 0 12px; }
    .policy-grid {
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(220px, 1fr));
      gap: 8px;
    }
    .policy-item {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      padding: 8px 10px;
      border-radius: var(--r-control);
      background: var(--surface-subtle);
      font-size: var(--fs-xs);
    }
    .policy-item select { padding: 3px 6px; font-size: var(--fs-xs); }
    .diff-box {
      margin: 8px 0 4px;
      padding: 10px;
      border-radius: var(--r-control);
      background: var(--surface-subtle);
      font-family: var(--font-mono);
      font-size: var(--fs-xs);
      max-height: 320px;
      overflow: auto;
    }
    .diff-line { white-space: pre-wrap; word-break: break-word; padding: 1px 4px; }
    .diff-add { background: var(--ok-bg); color: var(--ok); }
    .diff-del { background: var(--danger-bg); color: var(--danger); }
    .diff-hunk { color: var(--accent); }
    .diff-hdr { font-weight: 700; }
    .chips { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 12px; }
    .chip {
      padding: 4px 10px;
      border-radius: 999px;
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--ink-muted);
      font-size: var(--fs-xs);
    }
    .chip.active {
      background: var(--accent-soft);
      border-color: var(--accent);
      color: var(--accent);
      font-weight: 600;
    }
    details.call-row {
      border-top: 1px solid var(--border);
    }
    details.call-row:first-of-type { border-top: 0; }
    details.call-row > summary {
      display: flex;
      align-items: center;
      gap: 10px;
      padding: 10px 0;
      cursor: pointer;
      list-style: none;
      font-size: var(--fs-sm);
    }
    details.call-row > summary .meta { margin-left: auto; }
    .call-detail { padding: 4px 0 12px; }
    details.disclosure > summary {
      cursor: pointer;
      font-size: var(--fs-sm);
      font-weight: 600;
      color: var(--ink);
      list-style: none;
      display: flex;
      align-items: center;
      justify-content: space-between;
    }
    details.disclosure > summary::after {
      content: "展開";
      font-size: var(--fs-xs);
      color: var(--ink-muted);
      font-weight: 500;
    }
    details.disclosure[open] > summary::after { content: "收合"; }
    .disclosure-body { margin-top: 12px; display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 16px; }
    .setting-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
      flex-wrap: wrap;
      padding: 12px 0;
      border-top: 1px solid var(--border);
    }
    .setting-row:first-child { border-top: 0; padding-top: 0; }
    .setting-row:last-child { padding-bottom: 0; }
    .setting-title { font-size: var(--fs-sm); font-weight: 600; }
    .setting-desc { font-size: var(--fs-xs); color: var(--ink-muted); margin-top: 2px; }
    dialog.modal {
      width: min(520px, calc(100vw - 32px));
      padding: 0;
      border: 1px solid var(--border);
      border-radius: 14px;
      background: var(--surface);
      color: var(--ink);
    }
    dialog.modal::backdrop { background: rgba(0, 0, 0, 0.45); }
    .modal-inner { padding: 20px; }
    .modal-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      margin-bottom: 16px;
    }
    .modal-head h2 { margin: 0; font-size: var(--fs-lg); font-weight: 700; }
    .secret-box {
      margin-top: 10px;
      padding: 12px;
      border-radius: var(--r-control);
      background: var(--surface-subtle);
      border: 1px solid var(--border);
      display: flex;
      flex-direction: column;
      gap: 8px;
    }
    .secret-box[hidden] { display: none; }
    .secret-code {
      font-size: var(--fs-md);
      font-weight: 700;
      letter-spacing: 0.08em;
      word-break: break-all;
    }
    .secret-code.token { font-size: var(--fs-xs); letter-spacing: 0; font-weight: 600; }
    @media (max-width: 640px) {
      .top-bar-inner { padding: 10px 14px; }
      .tabs-bar { padding: 0 14px; }
      .page { padding: 16px 14px 40px; }
      .conn-sessions, #sse-status { display: none; }
      .top-actions { gap: 6px; }
      .top-actions .btn { padding: 6px 10px; }
      .truncate { max-width: 100%; }
    }
  </style>
</head>
<body>
  <header class="top-bar">
    <div class="top-bar-inner">
      <div class="brand-group">
        <span class="brand">DevSpace</span>
        <span class="conn-pill">
          <span id="conn-dot" class="conn-dot" aria-label="連線狀態"></span>
          <span id="sse-status">連線中</span>
          <span class="conn-sessions">· 工作階段 <strong id="live-sessions">${data.activeSessions}</strong></span>
        </span>
      </div>
      <div class="top-actions">
        <button id="open-keys-dialog-btn" class="btn" type="button">配對與金鑰</button>
        <button id="pause-writes-btn" class="btn ${data.writesPaused ? "approve" : "deny"}" type="button" data-paused="${data.writesPaused ? "true" : "false"}">${data.writesPaused ? "恢復寫入" : "暫停寫入"}</button>
        <form method="post" action="${base}/logout"><button class="btn ghost" type="submit">登出</button></form>
      </div>
    </div>
    <div class="tabs-bar" role="tablist" aria-label="控制台分頁">
      <button type="button" role="tab" id="tab-desk" class="tab-btn" data-tab="desk" aria-selected="${defaultTab === "desk" ? "true" : "false"}">工作台<span id="tab-desk-count" class="tab-count"${pendingCount === 0 ? " hidden" : ""}>${pendingCount}</span></button>
      <button type="button" role="tab" id="tab-artifacts" class="tab-btn" data-tab="artifacts" aria-selected="false">預覽與還原</button>
      <button type="button" role="tab" id="tab-tools" class="tab-btn" data-tab="tools" aria-selected="false">工具與連線</button>
      <button type="button" role="tab" id="tab-history" class="tab-btn" data-tab="history" aria-selected="${defaultTab === "history" ? "true" : "false"}">紀錄與設定</button>
    </div>
  </header>

  <main class="page">
    <div id="ui-error-banner" class="alert-bar danger" role="alert" hidden>
      <span id="ui-error-message"></span>
      <button id="ui-error-dismiss" class="btn ghost" type="button" aria-label="關閉錯誤">關閉</button>
    </div>
    <div id="writes-paused-banner" class="alert-bar danger"${data.writesPaused ? "" : " hidden"}>
      <span>緊急暫停寫入已開啟：所有遠端寫入與指令執行已凍結，唯讀查詢與強制終止仍可使用。</span>
    </div>
    ${pendingWritesBannerHtml}

    <div role="tabpanel" id="panel-desk" class="tab-panel" aria-labelledby="tab-desk"${defaultTab === "desk" ? "" : ` hidden="until-found"`}>
      <div class="tab-body">
        <section class="card" id="workspace-lock-panel">
          <div class="control-bar">
            ${data.workspaceState ? `<div class="control-group">
              <span class="control-label">工作區</span>
              <select id="workspace-select" aria-label="選擇目前工作區">
                ${data.workspaceState.workspaces.map((w) => `<option value="${escHtml(w.name)}"${w.name === data.workspaceState?.activeWorkspace ? " selected" : ""}>${escHtml(w.name)}</option>`).join("")}
              </select>
              <button id="workspace-lock-btn" class="btn ${data.workspaceState.workspaceLocked ? "primary" : ""}" type="button" data-locked="${data.workspaceState.workspaceLocked ? "true" : "false"}">${data.workspaceState.workspaceLocked ? "寫入鎖定：開" : "寫入鎖定：關"}</button>
            </div>` : ""}
            <div class="control-group">
              <span class="control-label">權限檔位</span>
              <div class="segmented" id="profile-switcher" data-profile="${escHtml(data.securityProfile)}">
                <button class="seg-btn profile-btn ${data.securityProfile === "power" ? "is-active" : ""}" type="button" data-profile-val="power">完整</button>
                <button class="seg-btn profile-btn ${data.securityProfile === "standard" ? "is-active" : ""}" type="button" data-profile-val="standard">標準</button>
                <button class="seg-btn profile-btn ${data.securityProfile === "readonly" ? "is-active" : ""}" type="button" data-profile-val="readonly">唯讀</button>
              </div>
            </div>
          </div>
          ${data.workspaceState ? `<div id="workspace-lock-summary" class="ws-path"><span id="workspace-path-summary">目前路徑：<code>${escHtml(data.workspaceState.activePath)}</code></span><span id="cf-tunnel-summary">${data.cfTunnel?.enabled ? ` · Cloudflare 隧道：${data.cfTunnel.connected ? "已連線" : "重連中"}` : ""}</span></div>` : ""}
        </section>

        <section id="pending-choices-panel" class="card"${pendingChoices.length === 0 ? " hidden" : ""}>
          <div class="card-head"><h2>待回覆選擇卡</h2></div>
          <div id="live-choices"><p class="empty">目前沒有待回覆選擇卡。</p></div>
        </section>

        <section id="pending-approvals-panel" class="card"${pendingApprovals.length === 0 ? " hidden" : ""}>
          <div class="card-head"><h2>待審批操作</h2></div>
          <div id="live-approvals">${approvalsHtml}</div>
        </section>

        <section id="active-plans-panel" class="card"${data.plans.length === 0 ? " hidden" : ""}>
          <div class="card-head"><h2>執行計畫</h2></div>
          <div id="live-plans">${plansHtml}</div>
        </section>

        <section id="running-tasks-panel" class="card" hidden>
          <div class="card-head"><h2>執行中指令</h2></div>
          <div id="live-tasks"><p class="empty">目前沒有執行中的指令。</p></div>
        </section>

        <section id="recent-activity-panel" class="card" hidden>
          <div class="card-head"><h2>最近動態</h2></div>
          <div id="live-recent"><p class="empty">尚無近期動態。</p></div>
        </section>

        <div id="desk-quiet-empty" class="quiet-empty"${pendingCount > 0 || data.plans.length > 0 ? " hidden" : ""}>
          目前沒有待確認事項或進行中的任務。當 Gemini 執行工具、提出選擇卡、高風險審批或執行計畫時，會即時顯示在這裡。
        </div>
      </div>
    </div>

    <div role="tabpanel" id="panel-artifacts" class="tab-panel" aria-labelledby="tab-artifacts" hidden="until-found">
      <div class="tab-body">
        <section id="preview-gallery-panel" class="card">
          <div class="card-head"><h2>網頁預覽截圖</h2></div>
          <div id="live-previews">${previewsHtml}</div>
        </section>

        <section class="card">
          <div class="card-head">
            <h2>檢查點</h2>
            <form method="post" action="${base}/api/checkpoints"><button class="btn" type="submit">建立檢查點</button></form>
          </div>
          ${checkpointsHtml}
        </section>

        <section class="card">
          <div class="card-head"><h2>近期檔案快照</h2></div>
          ${snapshotsHtml}
        </section>
      </div>
    </div>

    <div role="tabpanel" id="panel-tools" class="tab-panel" aria-labelledby="tab-tools" hidden="until-found">
      <div class="tab-body">
        <section class="card">
          <div class="card-head"><h2>MCP Hub 下游服務</h2></div>
          <div id="live-mcp-hub">${hubHtml}</div>
        </section>

        <section class="card" id="tool-policies-panel">
          <div class="card-head"><h2>單工具權限規則</h2></div>
          <div id="tool-policies-list" class="policy-grid">
            ${(data.knownTools ?? []).length === 0
              ? `<p class="empty">目前沒有可調整的工具。</p>`
              : (data.knownTools ?? [])
                  .map((toolName) => {
                    const current = data.toolPolicies?.[toolName] ?? "default";
                    const opts = (["default", "allow", "ask", "deny"] as const)
                      .map((v) => `<option value="${v}"${current === v ? " selected" : ""}>${v}</option>`)
                      .join("");
                    return `<label class="policy-item"><code>${escHtml(toolName)}</code><select class="tool-policy-select" data-tool="${escHtml(toolName)}">${opts}</select></label>`;
                  })
                  .join("")}
          </div>
        </section>
      </div>
    </div>

    <div role="tabpanel" id="panel-history" class="tab-panel" aria-labelledby="tab-history"${defaultTab === "history" ? "" : ` hidden="until-found"`}>
      <div class="tab-body">
        <section class="card">
          <div class="card-head"><h2>偏好與安全</h2></div>
          <div class="setting-row">
            <div>
              <div class="setting-title">介面外觀</div>
              <div class="setting-desc">預設跟隨作業系統的淺色或深色設定。</div>
            </div>
            <div class="segmented" id="theme-switcher" role="group" aria-label="介面外觀">
              <button class="seg-btn" type="button" data-theme-val="system">跟隨系統</button>
              <button class="seg-btn" type="button" data-theme-val="light">淺色</button>
              <button class="seg-btn" type="button" data-theme-val="dark">深色</button>
            </div>
          </div>
          <div class="setting-row">
            <div>
              <div class="setting-title">工作階段與存取權</div>
              <div class="setting-desc">立即登出所有已授權的 Gemini 連線並失效所有擴充功能金鑰。</div>
            </div>
            <button id="revoke-sessions-btn" class="btn danger" type="button">吊銷全部工作階段</button>
          </div>
        </section>

        <section class="card">
          <details class="disclosure">
            <summary>效能與慢指令統計</summary>
            <div class="disclosure-body">
              <div>
                <div class="sub-label">慢指令（超過 ${Math.round(data.stats.slowThresholdMs / 1000)} 秒）</div>
                ${slowHtml}
              </div>
              <div>
                <div class="sub-label">工作階段耗量排行</div>
                ${heavyHtml}
              </div>
            </div>
          </details>
        </section>

        <section class="card">
          <div class="card-head">
            <h2>工具呼叫紀錄</h2>
            <a class="btn ghost" href="${base}/${data.selectedSession ? `?session=${encodeURIComponent(data.selectedSession)}` : ""}">重新整理</a>
          </div>
          <div class="chips">${sessionChips}</div>
          ${callRows}
        </section>
      </div>
    </div>
  </main>

  <dialog id="keys-dialog" class="modal" closedby="any" aria-labelledby="keys-dialog-title">
    <div class="modal-inner">
      <div class="modal-head">
        <h2 id="keys-dialog-title">配對與金鑰</h2>
        <button id="close-keys-dialog-btn" class="btn ghost" type="button">關閉</button>
      </div>

      <div class="setting-row">
        <div>
          <div class="setting-title">一次性 OAuth 配對碼</div>
          <div class="setting-desc">2 分鐘內有效、限用一次，供新裝置授權。</div>
        </div>
        <button id="pairing-code-btn" class="btn primary" type="button">產生配對碼</button>
      </div>
      <div id="pairing-code-box" class="secret-box" hidden>
        <code id="pairing-code-value" class="secret-code"></code>
        <div class="btn-row">
          <button id="copy-pairing-btn" class="btn" type="button">複製配對碼</button>
          <span id="pairing-code-countdown" class="meta"></span>
        </div>
      </div>

      <div class="setting-row" style="margin-top:12px;">
        <div>
          <div class="setting-title">Chrome 擴充功能金鑰</div>
          <div class="setting-desc">貼入瀏覽器擴充功能即可在 Gemini 網頁內即時操作。</div>
        </div>
        <button id="ext-token-btn" class="btn primary" type="button">產生金鑰</button>
      </div>
      <div id="ext-token-box" class="secret-box" hidden>
        <code id="ext-token-value" class="secret-code token"></code>
        <div class="btn-row">
          <button id="copy-ext-token-btn" class="btn" type="button">複製金鑰</button>
          <button id="ext-token-revoke-btn" class="btn danger" type="button">吊銷全部金鑰</button>
        </div>
      </div>
    </div>
  </dialog>

  <script>
    (() => {
      const base = ${JSON.stringify(base)};
      const sseStatus = document.getElementById("sse-status");
      const connDot = document.getElementById("conn-dot");
      const liveSessions = document.getElementById("live-sessions");
      const liveTasks = document.getElementById("live-tasks");
      const runningTasksPanel = document.getElementById("running-tasks-panel");
      const liveRecent = document.getElementById("live-recent");
      const recentActivityPanel = document.getElementById("recent-activity-panel");
      const liveApprovals = document.getElementById("live-approvals");
      const pendingApprovalsPanel = document.getElementById("pending-approvals-panel");
      const liveMcpHub = document.getElementById("live-mcp-hub");
      const activePlansPanel = document.getElementById("active-plans-panel");
      const livePlans = document.getElementById("live-plans");
      const pendingChoicesPanel = document.getElementById("pending-choices-panel");
      const liveChoices = document.getElementById("live-choices");
      const livePreviews = document.getElementById("live-previews");
      const deskQuietEmpty = document.getElementById("desk-quiet-empty");
      const tabDeskCount = document.getElementById("tab-desk-count");
      const pauseWritesBtn = document.getElementById("pause-writes-btn");
      const writesPausedBanner = document.getElementById("writes-paused-banner");
      const pairingCodeBtn = document.getElementById("pairing-code-btn");
      const pairingCodeBox = document.getElementById("pairing-code-box");
      const pairingCodeValue = document.getElementById("pairing-code-value");
      const pairingCodeCountdown = document.getElementById("pairing-code-countdown");
      const copyPairingBtn = document.getElementById("copy-pairing-btn");
      const extTokenBtn = document.getElementById("ext-token-btn");
      const extTokenBox = document.getElementById("ext-token-box");
      const extTokenValue = document.getElementById("ext-token-value");
      const copyExtTokenBtn = document.getElementById("copy-ext-token-btn");
      const extTokenRevokeBtn = document.getElementById("ext-token-revoke-btn");
      const keysDialog = document.getElementById("keys-dialog");
      const openKeysDialogBtn = document.getElementById("open-keys-dialog-btn");
      const closeKeysDialogBtn = document.getElementById("close-keys-dialog-btn");
      const profileSwitcher = document.getElementById("profile-switcher");
      const themeSwitcher = document.getElementById("theme-switcher");
      const revokeSessionsBtn = document.getElementById("revoke-sessions-btn");
      const uiErrorBanner = document.getElementById("ui-error-banner");
      const uiErrorMessage = document.getElementById("ui-error-message");
      const uiErrorDismiss = document.getElementById("ui-error-dismiss");
      const workspaceSelect = document.getElementById("workspace-select");
      const workspaceLockBtn = document.getElementById("workspace-lock-btn");
      const workspaceLockSummary = document.getElementById("workspace-lock-summary");
      const workspacePathSummary = document.getElementById("workspace-path-summary");
      const cfTunnelSummary = document.getElementById("cf-tunnel-summary");
      let pairingTimer = null;
      let latestState = { plans: ${data.plans.length}, choices: ${pendingChoices.length}, approvals: ${pendingApprovals.length}, tasks: 0, recent: 0 };

      const readErrorText = (err) => (err && err.message ? err.message : String(err || "Unknown error"));
      const showUiError = (msg) => {
        if (!uiErrorBanner || !uiErrorMessage) return;
        uiErrorMessage.textContent = String(msg || "操作失敗");
        uiErrorBanner.hidden = false;
      };
      const clearUiError = () => {
        if (!uiErrorBanner || !uiErrorMessage) return;
        uiErrorMessage.textContent = "";
        uiErrorBanner.hidden = true;
      };
      if (uiErrorDismiss) uiErrorDismiss.addEventListener("click", clearUiError);

      const el = (tag, cls, text) => {
        const node = document.createElement(tag);
        if (cls) node.className = cls;
        if (text !== undefined) node.textContent = String(text);
        return node;
      };

      const updateDeskSummary = () => {
        const pending = (latestState.choices || 0) + (latestState.approvals || 0);
        if (tabDeskCount) {
          tabDeskCount.textContent = String(pending);
          tabDeskCount.hidden = pending === 0;
        }
        if (deskQuietEmpty) {
          const hasAnything = pending > 0 || (latestState.plans || 0) > 0 || (latestState.tasks || 0) > 0 || (latestState.recent || 0) > 0;
          deskQuietEmpty.hidden = hasAnything;
        }
      };

      // Accessible Tabs with hidden="until-found" & keyboard navigation
      const tabs = Array.from(document.querySelectorAll('[role="tab"]'));
      const panels = Array.from(document.querySelectorAll('[role="tabpanel"]'));
      const selectTab = (tabId, focusTab) => {
        tabs.forEach((t) => {
          const active = t.getAttribute("data-tab") === tabId;
          t.setAttribute("aria-selected", active ? "true" : "false");
          t.tabIndex = active ? 0 : -1;
          if (active && focusTab) t.focus();
          if (active && typeof t.scrollIntoView === "function") {
            t.scrollIntoView({ block: "nearest", inline: "nearest" });
          }
        });
        panels.forEach((p) => {
          const active = p.id === "panel-" + tabId;
          if (active) {
            p.removeAttribute("hidden");
          } else {
            p.setAttribute("hidden", "until-found");
          }
        });
      };
      tabs.forEach((t, idx) => {
        t.tabIndex = t.getAttribute("aria-selected") === "true" ? 0 : -1;
        t.addEventListener("click", () => selectTab(t.getAttribute("data-tab"), false));
        t.addEventListener("keydown", (ev) => {
          if (ev.key === "ArrowRight") {
            ev.preventDefault();
            const next = tabs[(idx + 1) % tabs.length];
            selectTab(next.getAttribute("data-tab"), true);
          } else if (ev.key === "ArrowLeft") {
            ev.preventDefault();
            const prev = tabs[(idx - 1 + tabs.length) % tabs.length];
            selectTab(prev.getAttribute("data-tab"), true);
          }
        });
      });
      panels.forEach((p) => {
        p.addEventListener("beforematch", () => {
          const tabId = p.id.replace(/^panel-/, "");
          selectTab(tabId, false);
        });
      });

      // Theme switcher (3-state: system | light | dark via <meta name="color-scheme">)
      const colorMeta = document.querySelector('meta[name="color-scheme"]');
      const applyTheme = (mode, persist) => {
        const val = mode === "light" || mode === "dark" ? mode : "system";
        if (colorMeta) {
          colorMeta.content = val === "system" ? "light dark" : val;
        }
        if (val === "system") {
          delete document.documentElement.dataset.theme;
          document.documentElement.style.colorScheme = "light dark";
        } else {
          document.documentElement.dataset.theme = val;
          document.documentElement.style.colorScheme = val;
        }
        if (persist) {
          try {
            if (val === "system") localStorage.removeItem("devspace-color-scheme");
            else localStorage.setItem("devspace-color-scheme", val);
          } catch (err) {
            showUiError("無法保存外觀偏好：" + readErrorText(err));
          }
        }
        if (themeSwitcher) {
          themeSwitcher.querySelectorAll("[data-theme-val]").forEach((btn) => {
            btn.classList.toggle("is-active", btn.getAttribute("data-theme-val") === val);
          });
        }
      };
      const initialTheme = (() => {
        try {
          const stored = localStorage.getItem("devspace-color-scheme");
          return stored === "light" || stored === "dark" ? stored : "system";
        } catch (err) {
          void err;
          return "system";
        }
      })();
      applyTheme(initialTheme, false);
      if (themeSwitcher) {
        themeSwitcher.querySelectorAll("[data-theme-val]").forEach((btn) => {
          btn.addEventListener("click", () => applyTheme(btn.getAttribute("data-theme-val"), true));
        });
      }
      window.addEventListener("storage", (ev) => {
        if (ev.key === "devspace-color-scheme") {
          applyTheme(ev.newValue || "system", false);
        }
      });

      // Light-dismiss <dialog closedby="any"> + Safari fallback
      if (keysDialog && openKeysDialogBtn) {
        openKeysDialogBtn.addEventListener("click", () => {
          if (typeof keysDialog.showModal === "function") keysDialog.showModal();
          else keysDialog.setAttribute("open", "");
        });
      }
      if (keysDialog && closeKeysDialogBtn) {
        closeKeysDialogBtn.addEventListener("click", () => keysDialog.close());
      }
      if (keysDialog && !("closedBy" in HTMLDialogElement.prototype)) {
        keysDialog.addEventListener("click", (ev) => {
          if (ev.target !== keysDialog) return;
          const r = keysDialog.getBoundingClientRect();
          if (r.top <= ev.clientY && ev.clientY <= r.top + r.height && r.left <= ev.clientX && ev.clientX <= r.left + r.width) return;
          keysDialog.close();
        });
      }

      const bindCopyButton = (btn, sourceEl, label) => {
        if (!btn || !sourceEl) return;
        btn.addEventListener("click", async () => {
          const txt = (sourceEl.textContent || "").trim();
          if (!txt) return;
          try {
            await navigator.clipboard.writeText(txt);
            btn.textContent = "已複製";
            setTimeout(() => { btn.textContent = label; }, 1600);
          } catch (err) {
            showUiError("無法自動複製，請手動選取文字：" + readErrorText(err));
          }
        });
      };
      bindCopyButton(copyPairingBtn, pairingCodeValue, "複製配對碼");
      bindCopyButton(copyExtTokenBtn, extTokenValue, "複製金鑰");

      const syncProfileUi = (profile) => {
        if (!profileSwitcher) return;
        profileSwitcher.setAttribute("data-profile", String(profile || "power"));
        profileSwitcher.querySelectorAll(".profile-btn").forEach((btn) => {
          const val = btn.getAttribute("data-profile-val");
          btn.classList.toggle("is-active", val === profile);
        });
      };

      if (profileSwitcher) {
        profileSwitcher.querySelectorAll(".profile-btn").forEach((btn) => {
          btn.addEventListener("click", async () => {
            const nextProfile = btn.getAttribute("data-profile-val");
            if (!nextProfile) return;
            try {
              const resp = await fetch(base + "/api/security-profile", {
                method: "POST",
                headers: { "Content-Type": "application/json", "Accept": "application/json" },
                body: JSON.stringify({ profile: nextProfile }),
              });
              const payload = await resp.json().catch(() => null);
              if (!resp.ok || !payload || !payload.ok) {
                showUiError("更新權限檔位失敗：" + (payload && payload.error ? payload.error : "HTTP " + resp.status));
                return;
              }
              clearUiError();
              syncProfileUi(payload.securityProfile);
            } catch (err) {
              showUiError("更新權限檔位失敗：" + readErrorText(err));
            }
          });
        });
      }

      const syncWritesPausedUi = (paused) => {
        const isPaused = Boolean(paused);
        if (writesPausedBanner) writesPausedBanner.hidden = !isPaused;
        if (pauseWritesBtn) {
          pauseWritesBtn.setAttribute("data-paused", isPaused ? "true" : "false");
          pauseWritesBtn.textContent = isPaused ? "恢復寫入" : "暫停寫入";
          pauseWritesBtn.className = isPaused ? "btn approve" : "btn deny";
        }
      };

      if (pauseWritesBtn) {
        pauseWritesBtn.addEventListener("click", async () => {
          const nextPaused = pauseWritesBtn.getAttribute("data-paused") !== "true";
          try {
            const resp = await fetch(base + "/api/pause-writes", {
              method: "POST",
              headers: { "Content-Type": "application/json", "Accept": "application/json" },
              body: JSON.stringify({ paused: nextPaused }),
            });
            const payload = await resp.json().catch(() => null);
            if (!resp.ok || !payload || !payload.ok) {
              showUiError("Failed to toggle write pause: " + (payload && payload.error ? payload.error : "HTTP " + resp.status));
              return;
            }
            clearUiError();
            syncWritesPausedUi(payload.writesPaused);
          } catch (err) {
            showUiError("Failed to toggle write pause: " + readErrorText(err));
          }
        });
      }

      if (revokeSessionsBtn) {
        revokeSessionsBtn.addEventListener("click", async () => {
          try {
            const resp = await fetch(base + "/api/revoke-sessions", {
              method: "POST",
              headers: { "Accept": "application/json" },
            });
            const payload = await resp.json().catch(() => null);
            if (!resp.ok || !payload || !payload.ok) {
              showUiError("吊銷工作階段失敗：" + (payload && payload.error ? payload.error : "HTTP " + resp.status));
              return;
            }
            clearUiError();
            revokeSessionsBtn.textContent = "已吊銷（" + String(payload.revokedCount ?? 0) + "）";
            setTimeout(() => { revokeSessionsBtn.textContent = "吊銷全部工作階段"; }, 2500);
          } catch (err) {
            showUiError("吊銷工作階段失敗：" + readErrorText(err));
          }
        });
      }

      if (pairingCodeBtn) {
        pairingCodeBtn.addEventListener("click", async () => {
          try {
            const resp = await fetch(base + "/api/pairing-code", { method: "POST", headers: { "Accept": "application/json" } });
            const payload = await resp.json().catch(() => null);
            if (!resp.ok || !payload || !payload.code) {
              showUiError("產生配對碼失敗：" + (payload && payload.error ? payload.error : "HTTP " + resp.status));
              return;
            }
            clearUiError();
            if (pairingTimer) { clearInterval(pairingTimer); pairingTimer = null; }
            if (pairingCodeValue) pairingCodeValue.textContent = String(payload.code);
            if (pairingCodeBox) pairingCodeBox.hidden = false;
            const updateCountdown = () => {
              const remain = Math.max(0, Math.ceil((Number(payload.expiresAt) - Date.now()) / 1000));
              if (pairingCodeCountdown) pairingCodeCountdown.textContent = remain > 0 ? "剩餘 " + remain + " 秒" : "已過期";
              if (remain <= 0 && pairingTimer) { clearInterval(pairingTimer); pairingTimer = null; }
            };
            updateCountdown();
            pairingTimer = setInterval(updateCountdown, 1000);
          } catch (err) {
            showUiError("產生配對碼失敗：" + readErrorText(err));
          }
        });
      }

      if (extTokenBtn && extTokenBox && extTokenValue) {
        extTokenBtn.addEventListener("click", async () => {
          try {
            const resp = await fetch(base + "/api/extension-token", { method: "POST", headers: { "Accept": "application/json" } });
            const payload = await resp.json().catch(() => null);
            if (!resp.ok || !payload || !payload.token) {
              showUiError("產生擴充功能金鑰失敗：" + (payload && payload.error ? payload.error : "HTTP " + resp.status));
              return;
            }
            clearUiError();
            extTokenValue.textContent = payload.token;
            extTokenBox.hidden = false;
          } catch (err) {
            showUiError("產生擴充功能金鑰失敗：" + readErrorText(err));
          }
        });
      }
      if (extTokenRevokeBtn && extTokenBox && extTokenValue) {
        extTokenRevokeBtn.addEventListener("click", async () => {
          try {
            const resp = await fetch(base + "/api/extension-token", { method: "DELETE", headers: { "Accept": "application/json" } });
            if (!resp.ok) { showUiError("吊銷金鑰失敗：HTTP " + resp.status); return; }
            clearUiError();
            extTokenValue.textContent = "";
            extTokenBox.hidden = true;
          } catch (err) {
            showUiError("吊銷金鑰失敗：" + readErrorText(err));
          }
        });
      }

      const syncWorkspaceUi = (ws, cfTunnel) => {
        if (!ws || !workspaceSelect || !workspaceLockBtn) return;
        if (typeof ws.activeWorkspace === "string") workspaceSelect.value = ws.activeWorkspace;
        const locked = Boolean(ws.workspaceLocked);
        workspaceLockBtn.setAttribute("data-locked", locked ? "true" : "false");
        workspaceLockBtn.textContent = locked ? "寫入鎖定：開" : "寫入鎖定：關";
        workspaceLockBtn.className = locked ? "btn primary" : "btn";
        const pathTarget = workspacePathSummary || workspaceLockSummary;
        if (pathTarget) {
          pathTarget.replaceChildren(
            document.createTextNode("目前路徑："),
            el("code", "", String(ws.activePath || "")),
          );
        }
        if (cfTunnel !== undefined && cfTunnelSummary) {
          cfTunnelSummary.textContent = cfTunnel && cfTunnel.enabled
            ? " · Cloudflare 隧道：" + (cfTunnel.connected ? "已連線" : "重連中")
            : "";
        }
      };

      const updateWorkspaceLock = async (workspace, locked) => {
        try {
          const resp = await fetch(base + "/api/workspace-lock", {
            method: "POST",
            headers: { "Content-Type": "application/json", "Accept": "application/json" },
            body: JSON.stringify({ workspace, locked }),
          });
          const payload = await resp.json().catch(() => null);
          if (!resp.ok || !payload || !payload.ok) {
            showUiError("更新工作區鎖定失敗：" + (payload && payload.error ? payload.error : "HTTP " + resp.status));
            return;
          }
          clearUiError();
          syncWorkspaceUi(payload.workspaceState);
        } catch (err) {
          showUiError("更新工作區鎖定失敗：" + readErrorText(err));
        }
      };
      if (workspaceSelect) {
        workspaceSelect.addEventListener("change", () => {
          const locked = workspaceLockBtn && workspaceLockBtn.getAttribute("data-locked") === "true";
          void updateWorkspaceLock(workspaceSelect.value, locked);
        });
      }
      if (workspaceLockBtn) {
        workspaceLockBtn.addEventListener("click", () => {
          const nextLocked = workspaceLockBtn.getAttribute("data-locked") !== "true";
          void updateWorkspaceLock(workspaceSelect ? workspaceSelect.value : null, nextLocked);
        });
      }

      document.querySelectorAll(".tool-policy-select").forEach((sel) => {
        sel.addEventListener("change", async () => {
          const toolName = sel.getAttribute("data-tool");
          if (!toolName) return;
          try {
            const resp = await fetch(base + "/api/tool-policies", {
              method: "POST",
              headers: { "Content-Type": "application/json", "Accept": "application/json" },
              body: JSON.stringify({ tool: toolName, policy: sel.value }),
            });
            const payload = await resp.json().catch(() => null);
            if (!resp.ok || !payload || !payload.ok) {
              showUiError("更新工具權限失敗：" + (payload && payload.error ? payload.error : "HTTP " + resp.status));
              return;
            }
            clearUiError();
          } catch (err) {
            showUiError("更新工具權限失敗：" + readErrorText(err));
          }
        });
      });

      const bindHubToggleButtons = (root) => {
        root.querySelectorAll(".hub-toggle-btn").forEach((btn) => {
          btn.addEventListener("click", async () => {
            const id = btn.getAttribute("data-hub-id");
            const current = btn.getAttribute("data-hub-enabled") === "true";
            if (!id) return;
            try {
              const resp = await fetch(base + "/api/hub/toggle", {
                method: "POST",
                headers: { "Content-Type": "application/json", "Accept": "application/json" },
                body: JSON.stringify({ id, enabled: !current }),
              });
              const payload = await resp.json().catch(() => null);
              if (!resp.ok || !payload || !payload.ok) {
                showUiError("切換 MCP 服務失敗：" + (payload && payload.error ? payload.error : "HTTP " + resp.status));
                return;
              }
              clearUiError();
              if (payload.mcpHub) renderMcpHub(payload.mcpHub);
            } catch (err) {
              showUiError("切換 MCP 服務失敗：" + readErrorText(err));
            }
          });
        });
      };

      const renderMcpHub = (hub) => {
        if (!liveMcpHub || !hub) return;
        liveMcpHub.replaceChildren();
        const servers = Array.isArray(hub.servers) ? hub.servers : [];
        if (servers.length === 0) {
          liveMcpHub.appendChild(el("p", "empty", hub.enabled ? "已啟用 MCP Hub，目前無下游伺服器。" : "MCP Hub 尚未啟用。"));
          return;
        }
        for (const s of servers) {
          const row = el("div", "list-row");
          const stCls = s.status === "connected" ? "tag ok" : s.status === "error" ? "tag danger" : "tag warn";
          row.appendChild(el("span", stCls, String(s.status || "disconnected")));
          row.appendChild(el("strong", "mono-title", s.id));
          row.appendChild(el("span", "meta", String(s.mode || "") + (s.readOnly ? " · 唯讀" : "") + " · " + String(s.toolsCount || 0) + " 工具" + (s.lastError ? " · " + s.lastError : "")));
          const btn = el("button", "btn hub-toggle-btn " + (s.enabled ? "danger" : "primary"), s.enabled ? "停用" : "啟用");
          btn.type = "button";
          btn.setAttribute("data-hub-id", s.id);
          btn.setAttribute("data-hub-enabled", s.enabled ? "true" : "false");
          row.appendChild(btn);
          liveMcpHub.appendChild(row);
        }
        bindHubToggleButtons(liveMcpHub);
      };
      if (liveMcpHub) bindHubToggleButtons(liveMcpHub);

      const shortTaskId = (raw) => {
        const s = String(raw || "");
        const idx = s.lastIndexOf("/");
        if (idx >= 0 && idx + 1 < s.length) return s.slice(idx + 1);
        return s.length > 14 ? s.slice(0, 12) : s;
      };

      const compactCommand = (cmd) => {
        const first = String(cmd || "").split(/\\r?\\n/).map((l) => l.trim()).find(Boolean) || "";
        return first.length > 72 ? first.slice(0, 72) + "…" : first;
      };

      const tailOutput = (raw, maxLines = 3) => {
        const lines = String(raw || "").split(/\\r?\\n/).map((l) => l.trimEnd()).filter((l) => l.trim().length > 0);
        return lines.slice(-maxLines).join("\\n");
      };

      const formatRelativeTime = (iso) => {
        const ts = Date.parse(String(iso || ""));
        if (!Number.isFinite(ts)) return "";
        const diffSec = Math.max(0, Math.floor((Date.now() - ts) / 1000));
        if (diffSec < 5) return "剛剛";
        if (diffSec < 60) return diffSec + "秒前";
        const min = Math.floor(diffSec / 60);
        if (min < 60) return min + "分鐘前";
        const hr = Math.floor(min / 60);
        return hr < 24 ? hr + "小時前" : Math.floor(hr / 24) + "天前";
      };

      const formatDuration = (ms) => {
        const n = Number(ms || 0);
        if (!Number.isFinite(n) || n < 0) return "";
        return n >= 1000 ? (n / 1000).toFixed(1) + "s" : Math.round(n) + "ms";
      };

      const openTaskDetails = new Set();
      const openRecentDetails = new Set();
      let lastRecentKey = "";

      const renderTasks = (tasks) => {
        const list = Array.isArray(tasks) ? tasks : [];
        latestState.tasks = list.length;
        updateDeskSummary();
        if (runningTasksPanel) runningTasksPanel.hidden = list.length === 0;
        if (!liveTasks) return;
        liveTasks.replaceChildren();
        if (list.length === 0) {
          openTaskDetails.clear();
          liveTasks.appendChild(el("p", "empty", "目前沒有執行中的指令。"));
          return;
        }
        const activeKeys = new Set();
        for (const t of list) {
          const taskKey = String(t.sessionId || "") + ":" + String(t.taskId || "");
          activeKeys.add(taskKey);
          const card = el("div", "item-row");
          const head = el("div", "row-head");
          head.appendChild(el("span", "tag warn", t.backgrounded ? "背景" : "執行中"));
          const title = (t.toolSummary && String(t.toolSummary).trim()) || compactCommand(t.commandLine) || "執行中指令";
          head.appendChild(el("strong", "row-title", title));
          head.appendChild(el("span", "meta", Math.round((t.elapsedMs || 0) / 1000) + "s · " + shortTaskId(t.taskId)));
          const killBtn = el("button", "btn danger", "終止");
          killBtn.type = "button";
          killBtn.addEventListener("click", async () => {
            try {
              const resp = await fetch(base + "/api/tasks/kill", {
                method: "POST",
                headers: { "Content-Type": "application/json", "Accept": "application/json" },
                body: JSON.stringify({ sessionId: t.sessionId, taskId: t.taskId }),
              });
              const payload = await resp.json().catch(() => null);
              if (!resp.ok || !payload || !payload.ok) {
                showUiError("終止任務失敗：" + (payload && payload.error ? payload.error : "HTTP " + resp.status));
                return;
              }
              clearUiError();
            } catch (err) {
              showUiError("終止任務失敗：" + readErrorText(err));
            }
          });
          head.appendChild(killBtn);
          card.appendChild(head);

          const progWrap = el("div", "progress-wrap");
          const progTrack = el("div", "progress-track");
          progTrack.appendChild(el("div", "progress-fill indeterminate"));
          progWrap.appendChild(progTrack);
          card.appendChild(progWrap);

          const tail = tailOutput(t.last20Lines, 3);
          if (tail) card.appendChild(el("pre", "task-tail", tail));

          if (t.commandLine) {
            const det = document.createElement("details");
            det.className = "task-details";
            if (openTaskDetails.has(taskKey)) det.open = true;
            det.addEventListener("toggle", () => {
              if (det.open) openTaskDetails.add(taskKey);
              else openTaskDetails.delete(taskKey);
            });
            det.appendChild(el("summary", "", "查看完整指令"));
            det.appendChild(el("pre", "code-box", t.commandLine));
            card.appendChild(det);
          }
          liveTasks.appendChild(card);
        }
        for (const k of [...openTaskDetails]) {
          if (!activeKeys.has(k)) openTaskDetails.delete(k);
        }
      };

      const renderRecentCalls = (items) => {
        const list = Array.isArray(items) ? items : [];
        latestState.recent = list.length;
        updateDeskSummary();
        if (recentActivityPanel) recentActivityPanel.hidden = list.length === 0;
        if (!liveRecent) return;
        if (list.length === 0) {
          lastRecentKey = "";
          openRecentDetails.clear();
          liveRecent.replaceChildren(el("p", "empty", "尚無近期動態。"));
          return;
        }
        const nextKey = JSON.stringify(list);
        if (nextKey === lastRecentKey && liveRecent.children.length > 0) {
          liveRecent.querySelectorAll(".recent-meta[data-created-at]").forEach((metaNode) => {
            const nextText = [
              formatDuration(metaNode.dataset.durationMs),
              formatRelativeTime(metaNode.dataset.createdAt),
            ]
              .filter(Boolean)
              .join(" · ");
            if (metaNode.textContent !== nextText) metaNode.textContent = nextText;
          });
          return;
        }
        lastRecentKey = nextKey;
        liveRecent.replaceChildren();

        const total = list.length;
        let errors = 0;
        let durationSum = 0;
        let durationCount = 0;
        for (const c of list) {
          if (c && c.isError) errors += 1;
          const ms = Number(c && c.durationMs);
          if (Number.isFinite(ms) && ms >= 0) {
            durationSum += ms;
            durationCount += 1;
          }
        }
        const ok = total - errors;
        const avgMs = durationCount > 0 ? durationSum / durationCount : 0;

        const statsBar = el("div", "recent-stats");
        statsBar.appendChild(document.createTextNode("近 " + total + " 次 · 成功 " + ok + " · "));
        statsBar.appendChild(el("span", errors > 0 ? "recent-stat-err" : "", "失敗 " + errors));
        statsBar.appendChild(document.createTextNode(" · 均 " + (formatDuration(avgMs) || "0ms")));
        liveRecent.appendChild(statsBar);

        const listEl = el("div", "recent-list");
        const activeIds = new Set();

        for (const c of list) {
          const itemKey = String(c.id);
          const isErr = Boolean(c.isError);
          const hasDetailText = typeof c.detail === "string" && c.detail.trim().length > 0;
          const hasOutputSnippet = typeof c.outputSnippet === "string" && c.outputSnippet.trim().length > 0;
          const expandable = hasDetailText || hasOutputSnippet;
          if (expandable) activeIds.add(itemKey);

          const container = el(expandable ? "details" : "div", isErr ? "recent-item is-err" : "recent-item");
          if (expandable) {
            if (openRecentDetails.has(itemKey)) container.open = true;
            container.addEventListener("toggle", () => {
              if (container.open) openRecentDetails.add(itemKey);
              else openRecentDetails.delete(itemKey);
            });
          }

          const trigger = el(expandable ? "summary" : "div", "recent-trigger");
          const topRow = el("span", "recent-top");
          topRow.appendChild(el("span", isErr ? "recent-dot err" : "recent-dot"));
          const labelText = c.label || c.tool || "工具";
          topRow.appendChild(el("span", "recent-label", labelText));
          const metaParts = [formatDuration(c.durationMs), formatRelativeTime(c.createdAt)].filter(Boolean);
          const metaEl = el("span", "recent-meta", metaParts.join(" · "));
          metaEl.dataset.durationMs = String(c.durationMs ?? "");
          metaEl.dataset.createdAt = String(c.createdAt ?? "");
          topRow.appendChild(metaEl);
          if (expandable) {
            const chev = el("span", "recent-chevron", "▸");
            chev.setAttribute("aria-hidden", "true");
            topRow.appendChild(chev);
          }

          trigger.appendChild(topRow);
          const summaryText = typeof c.summary === "string" ? c.summary.trim() : "";
          if (summaryText.length > 0 && summaryText !== labelText) {
            const sumEl = el("span", "recent-summary", summaryText);
            sumEl.title = summaryText;
            trigger.appendChild(sumEl);
          }
          container.appendChild(trigger);

          if (expandable) {
            const detailBox = el("div", "recent-detail");
            if (hasDetailText) {
              detailBox.appendChild(el("div", "recent-sub-label", "執行內容"));
              detailBox.appendChild(el("pre", "code-box recent-code", c.detail));
            }
            if (hasOutputSnippet) {
              detailBox.appendChild(el("div", "recent-sub-label", isErr ? "錯誤輸出" : "結果預覽"));
              detailBox.appendChild(el("pre", isErr ? "code-box recent-code is-err" : "code-box recent-code", c.outputSnippet));
            }
            container.appendChild(detailBox);
          }

          listEl.appendChild(container);
        }

        for (const k of [...openRecentDetails]) {
          if (!activeIds.has(k)) openRecentDetails.delete(k);
        }

        liveRecent.appendChild(listEl);
      };

      const renderApprovals = (items) => {
        const list = Array.isArray(items) ? items : [];
        latestState.approvals = list.length;
        updateDeskSummary();
        if (pendingApprovalsPanel) pendingApprovalsPanel.hidden = list.length === 0;
        if (!liveApprovals) return;
        liveApprovals.replaceChildren();
        if (list.length === 0) {
          liveApprovals.appendChild(el("p", "empty", "目前沒有待審批操作。"));
          return;
        }
        for (const a of list) {
          const card = el("div", "item-row");
          const head = el("div", "row-head");
          head.appendChild(el("span", "tag warn", "待審批"));
          head.appendChild(el("strong", "mono-title", a.tool));
          head.appendChild(el("span", "meta", String(a.id).slice(0, 8)));
          card.appendChild(head);
          card.appendChild(el("pre", "code-box", a.summary));
          const actions = el("div", "btn-row");
          for (const act of ["approve", "deny"]) {
            const btn = el("button", act === "approve" ? "btn approve" : "btn deny", act === "approve" ? "核准" : "拒絕");
            btn.type = "button";
            btn.addEventListener("click", async () => {
              try {
                const resp = await fetch(base + "/api/approvals/" + encodeURIComponent(a.id) + "/" + act, {
                  method: "POST",
                  headers: { "Accept": "application/json" },
                });
                const payload = await resp.json().catch(() => null);
                if (!resp.ok || !payload || !payload.ok) {
                  showUiError("處理審批失敗：" + (payload && payload.error ? payload.error : "HTTP " + resp.status));
                  return;
                }
                clearUiError();
              } catch (err) {
                showUiError("處理審批失敗：" + readErrorText(err));
              }
            });
            actions.appendChild(btn);
          }
          card.appendChild(actions);
          liveApprovals.appendChild(card);
        }
      };

      const renderPlans = (plans) => {
        const list = Array.isArray(plans) ? plans : [];
        latestState.plans = list.length;
        updateDeskSummary();
        if (!activePlansPanel || !livePlans) return;
        activePlansPanel.hidden = list.length === 0;
        if (list.length === 0) {
          livePlans.replaceChildren(el("p", "empty", "目前沒有進行中的計畫。"));
          return;
        }
        const nodes = list.map((p) => {
          const card = el("div", "item-row plan-card");
          const head = el("div", "row-head");
          head.appendChild(el("strong", "row-title", p.goal || "未命名計畫"));
          const meta = el("span", "meta");
          meta.appendChild(el("code", "", String(p.sessionId || "").slice(0, 8)));
          meta.appendChild(document.createTextNode(" · " + String(p.updatedAt || "").replace("T", " ").slice(0, 19)));
          head.appendChild(meta);
          card.appendChild(head);
          const steps = Array.isArray(p.steps) ? p.steps : [];
          if (steps.length > 0) {
            const doneCount = steps.filter((s) => String(s.status || "") === "done").length;
            const pct = Math.round((doneCount / steps.length) * 100);
            const progWrap = el("div", "progress-wrap");
            const progTrack = el("div", "progress-track");
            const progFill = el("div", "progress-fill");
            progFill.style.width = pct + "%";
            progTrack.appendChild(progFill);
            progWrap.appendChild(progTrack);
            progWrap.appendChild(el("span", "meta", doneCount + "/" + steps.length + " (" + pct + "%)"));
            card.appendChild(progWrap);

            const ul = el("ul", "plan-steps");
            const stMap = { done: "完成", in_progress: "進行中", skipped: "略過", failed: "失敗", pending: "待辦" };
            steps.forEach((s) => {
              const li = el("li", "plan-step");
              const st = String(s.status || "pending");
              li.appendChild(el("span", "step-tag st-" + st, stMap[st] || "待辦"));
              li.appendChild(el("span", "step-title", String(s.title || "")));
              if (s.note) li.appendChild(el("span", "step-note", " — " + String(s.note)));
              ul.appendChild(li);
            });
            card.appendChild(ul);
          }
          const findings = Array.isArray(p.findings) ? p.findings : [];
          if (findings.length > 0) {
            const fBox = el("div", "plan-findings");
            fBox.appendChild(el("div", "sub-label", "已確認結論"));
            const ful = document.createElement("ul");
            findings.forEach((f) => ful.appendChild(el("li", "", String(f))));
            fBox.appendChild(ful);
            card.appendChild(fBox);
          }
          return card;
        });
        livePlans.replaceChildren(...nodes);
      };

      let lastChoicesKey = "";
      const renderChoices = (items) => {
        const list = Array.isArray(items) ? items : [];
        latestState.choices = list.length;
        updateDeskSummary();
        if (!pendingChoicesPanel || !liveChoices) return;
        pendingChoicesPanel.hidden = list.length === 0;
        const key = JSON.stringify(list);
        if (key === lastChoicesKey) return;
        lastChoicesKey = key;
        if (list.length === 0) {
          liveChoices.replaceChildren(el("p", "empty", "目前沒有待回覆選擇卡。"));
          return;
        }
        const cards = list.map((prompt) => {
          const card = el("div", "item-row");
          const head = el("div", "row-head");
          head.appendChild(el("strong", "row-title", prompt.title || "請選擇方案"));
          card.appendChild(head);
          const questionControls = [];
          for (const [qIdx, q] of (prompt.questions || []).entries()) {
            const qWrap = el("div", "choice-q");
            qWrap.appendChild(el("div", "sub-label", q.question || ""));
            const inputs = [];
            for (const opt of (q.options || [])) {
              const lbl = el("label", "choice-opt");
              const inp = document.createElement("input");
              inp.type = q.multiSelect ? "checkbox" : "radio";
              inp.name = "choice_" + prompt.id + "_" + qIdx;
              inp.value = opt;
              lbl.appendChild(inp);
              lbl.appendChild(document.createTextNode(opt));
              qWrap.appendChild(lbl);
              inputs.push(inp);
            }
            questionControls.push({ question: q.question, inputs });
            card.appendChild(qWrap);
          }
          let noteInput = null;
          if (prompt.allowCustom !== false) {
            noteInput = document.createElement("input");
            noteInput.type = "text";
            noteInput.className = "choice-note";
            noteInput.placeholder = "補充說明（選填）";
            card.appendChild(noteInput);
          }
          const actions = el("div", "btn-row");
          const submitBtn = el("button", "btn approve", "送出選擇");
          submitBtn.type = "button";
          submitBtn.addEventListener("click", async () => {
            const answers = questionControls.map((qc) => ({
              question: qc.question,
              selected: qc.inputs.filter((i) => i.checked).map((i) => i.value),
            }));
            try {
              const resp = await fetch(base + "/api/choices/" + encodeURIComponent(prompt.id) + "/answer", {
                method: "POST",
                headers: { "Content-Type": "application/json", "Accept": "application/json" },
                body: JSON.stringify({ answers, note: noteInput ? noteInput.value : "" }),
              });
              const payload = await resp.json().catch(() => null);
              if (!resp.ok || !payload || !payload.ok) {
                showUiError("送出選擇失敗：" + (payload && payload.error ? payload.error : "HTTP " + resp.status));
                return;
              }
              clearUiError();
            } catch (err) {
              showUiError("送出選擇失敗：" + readErrorText(err));
            }
          });
          const cancelBtn = el("button", "btn deny", "取消");
          cancelBtn.type = "button";
          cancelBtn.addEventListener("click", async () => {
            try {
              const resp = await fetch(base + "/api/choices/" + encodeURIComponent(prompt.id) + "/answer", {
                method: "POST",
                headers: { "Content-Type": "application/json", "Accept": "application/json" },
                body: JSON.stringify({ cancelled: true }),
              });
              if (!resp.ok) { showUiError("取消選擇失敗：HTTP " + resp.status); return; }
              clearUiError();
            } catch (err) {
              showUiError("取消選擇失敗：" + readErrorText(err));
            }
          });
          actions.appendChild(submitBtn);
          actions.appendChild(cancelBtn);
          card.appendChild(actions);
          return card;
        });
        liveChoices.replaceChildren(...cards);
      };

      let lastPreviewsKey = "";
      const renderPreviews = (items) => {
        if (!livePreviews) return;
        const list = Array.isArray(items) ? items : [];
        const key = JSON.stringify(list);
        if (key === lastPreviewsKey) return;
        lastPreviewsKey = key;
        if (list.length === 0) {
          livePreviews.replaceChildren(el("p", "empty", "尚無網頁預覽截圖。"));
          return;
        }
        const rows = list.map((p) => {
          const row = el("div", "list-row");
          const link = el("a", "row-link", p.title || p.fileName || p.id);
          link.href = p.previewUrl;
          link.target = "_blank";
          link.rel = "noopener";
          row.appendChild(link);
          const warnCount = ((p.visualAudit && p.visualAudit.layoutWarnings) ? p.visualAudit.layoutWarnings.length : 0)
            + ((p.visualAudit && p.visualAudit.privacyWarnings) ? p.visualAudit.privacyWarnings.length : 0);
          row.appendChild(el("span", warnCount > 0 ? "tag warn" : "tag ok", warnCount > 0 ? warnCount + " 項提醒" : "正常"));
          row.appendChild(el("span", "meta", (p.width && p.height ? p.width + "×" + p.height + " · " : "") + (p.fileName || "")));
          return row;
        });
        livePreviews.replaceChildren(...rows);
      };

      const renderUnifiedDiff = (container, diffText) => {
        container.replaceChildren();
        const lines = String(diffText || "").split("\\n");
        for (const line of lines) {
          let cls = "diff-line";
          if (line.startsWith("+++") || line.startsWith("---") || line.startsWith("diff --git")) cls += " diff-hdr";
          else if (line.startsWith("@@")) cls += " diff-hunk";
          else if (line.startsWith("+")) cls += " diff-add";
          else if (line.startsWith("-")) cls += " diff-del";
          container.appendChild(el("div", cls, line));
        }
      };

      document.querySelectorAll(".diff-btn").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const targetId = btn.getAttribute("data-diff-target");
          const url = btn.getAttribute("data-diff-url");
          const box = targetId ? document.getElementById(targetId) : null;
          if (!box || !url) return;
          if (!box.hidden) { box.hidden = true; return; }
          box.hidden = false;
          box.replaceChildren(el("div", "diff-line", "載入差異中…"));
          try {
            const resp = await fetch(url, { headers: { "Accept": "application/json" } });
            const payload = await resp.json();
            if (!payload.ok) {
              box.replaceChildren(el("div", "diff-line diff-del", payload.error || "載入失敗"));
              return;
            }
            renderUnifiedDiff(box, payload.diffText);
          } catch (err) {
            box.replaceChildren(el("div", "diff-line diff-del", String(err)));
          }
        });
      });

      const es = new EventSource(base + "/api/events");
      es.addEventListener("open", () => {
        if (sseStatus) sseStatus.textContent = "已連線";
        if (connDot) connDot.className = "conn-dot live";
      });
      es.addEventListener("error", () => {
        if (sseStatus) sseStatus.textContent = "重連中";
        if (connDot) connDot.className = "conn-dot err";
      });
      es.addEventListener("plan_updated", (ev) => {
        try {
          const data = JSON.parse(ev.data);
          if (Array.isArray(data.plans)) renderPlans(data.plans);
        } catch (err) {
          showUiError("解析計畫更新失敗：" + readErrorText(err));
        }
      });
      es.addEventListener("choice_updated", (ev) => {
        try {
          const data = JSON.parse(ev.data);
          if (Array.isArray(data.pending)) renderChoices(data.pending);
        } catch (err) {
          showUiError("解析選擇卡更新失敗：" + readErrorText(err));
        }
      });
      es.addEventListener("state", (ev) => {
        try {
          const data = JSON.parse(ev.data);
          if (liveSessions) liveSessions.textContent = String(data.activeSessions ?? 0);
          if (typeof data.writesPaused === "boolean") syncWritesPausedUi(data.writesPaused);
          if (typeof data.securityProfile === "string") syncProfileUi(data.securityProfile);
          if (data.mcpHub) renderMcpHub(data.mcpHub);
          if (data.workspaceState) syncWorkspaceUi(data.workspaceState, data.cfTunnel);
          else if (data.cfTunnel !== undefined && cfTunnelSummary) {
            cfTunnelSummary.textContent = data.cfTunnel && data.cfTunnel.enabled
              ? " · Cloudflare 隧道：" + (data.cfTunnel.connected ? "已連線" : "重連中")
              : "";
          }
          if (Array.isArray(data.plans)) renderPlans(data.plans);
          if (Array.isArray(data.pendingChoices)) renderChoices(data.pendingChoices);
          if (Array.isArray(data.previews)) renderPreviews(data.previews);
          renderTasks(data.runningTasks);
          renderApprovals(data.pendingApprovals);
          if (Array.isArray(data.recentCalls)) renderRecentCalls(data.recentCalls);
        } catch (err) {
          showUiError("解析狀態更新失敗：" + readErrorText(err));
        }
      });
    })();
  </script>
</body>
</html>`;
}
