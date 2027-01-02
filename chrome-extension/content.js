(() => {
  const HOST_ID = "devspace-floating-host";
  if (document.getElementById(HOST_ID)) return;

  const {
    POLL_INTERVAL_MS,
    isSafeHttpUrl,
    apiCall,
    createDraftStore,
    renderGovernanceControls,
    renderChoicesSection,
    renderApprovalsSection,
    renderPlansSection,
    renderRunningTasksSection,
    renderRecentActivitySection,
    renderPreviewsSection,
  } = globalThis.DevSpaceSharedUI;

  const DS_CLS = {
    controls: "ds-controls",
    segmented: "ds-segmented",
    segBtn: "ds-seg-btn",
    btn: "ds-btn",
    select: "ds-select",
    input: "ds-input",
    sectionTag: "div",
    section: "ds-section",
    sectionTitleTag: "div",
    sectionTitle: "ds-section-title",
    card: "ds-card",
    cardTitle: "ds-card-title",
    choiceQ: "ds-choice-q",
    optionList: "ds-option-list",
    optionLabel: "ds-option-label",
    row: "ds-row",
    muted: "ds-muted",
    planSteps: "ds-plan-steps",
    stepStatus: "ds-step-status",
    link: "ds-link",
    progressWrap: "ds-progress-wrap",
    progressTrack: "ds-progress-track",
    progressFill: "ds-progress-fill",
    taskTail: "ds-task-tail",
    taskDetails: "ds-task-details",
    codeBox: "ds-code-box",
    recentStats: "ds-recent-stats",
    recentStatErr: "ds-recent-stat-err",
    recentList: "ds-recent-list",
    recentItem: "ds-recent-item",
    recentTrigger: "ds-recent-trigger",
    recentTop: "ds-recent-top",
    recentDot: "ds-recent-dot",
    recentLabel: "ds-recent-label",
    recentSummary: "ds-recent-summary",
    recentMeta: "ds-recent-meta",
    recentChevron: "ds-recent-chevron",
    recentDetail: "ds-recent-detail",
    recentSubLabel: "ds-recent-sub-label",
    recentCode: "ds-recent-code",
  };

  const host = document.createElement("div");
  host.id = HOST_ID;
  host.style.position = "fixed";
  host.style.right = "18px";
  host.style.bottom = "18px";
  host.style.zIndex = "2147483640";
  document.documentElement.appendChild(host);

  const shadow = host.attachShadow({ mode: "open" });

  const style = document.createElement("style");
  style.textContent = `
    :host {
      all: initial;
      color-scheme: light dark;
      --bg: light-dark(#F7F7F5, #111315);
      --surface: light-dark(#FFFFFF, #181B1F);
      --surface-subtle: light-dark(#F1F2F0, #1F2329);
      --border: light-dark(#E5E7E4, #2A2F37);
      --border-strong: light-dark(#D1D5D0, #3A414C);
      --ink: light-dark(#16181A, #F2F4F7);
      --ink-muted: light-dark(#5C636E, #9BA3AF);
      --accent: light-dark(#0F766E, #2DD4BF);
      --accent-ink: light-dark(#FFFFFF, #082421);
      --warn: light-dark(#B45309, #F59E0B);
      --warn-bg: light-dark(#FEF3C7, #2B2111);
      --danger: light-dark(#B91C1C, #F87171);
      --danger-bg: light-dark(#FEE2E2, #2E1517);
      --ok: light-dark(#15803D, #4ADE80);
      --ok-bg: light-dark(#DCFCE7, #13281B);
      --fs-xs: 12px;
      --fs-sm: 13px;
      --fs-md: 15px;
      --fs-lg: 18px;
      font-family: system-ui, -apple-system, "Segoe UI", "Noto Sans TC", "Microsoft JhengHei", sans-serif;
      color: var(--ink);
      font-size: var(--fs-sm);
      line-height: 1.5;
      accent-color: var(--accent);
    }
    * { box-sizing: border-box; }
    .ds-root {
      display: flex;
      flex-direction: column;
      align-items: flex-end;
      gap: 10px;
    }
    .ds-pill {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      padding: 8px 14px;
      background: var(--surface);
      color: var(--ink);
      border: 1px solid var(--border-strong);
      border-radius: 999px;
      cursor: pointer;
      user-select: none;
      font-family: inherit;
      font-weight: 500;
      font-size: var(--fs-sm);
      transition: background-color 120ms ease, border-color 120ms ease;
    }
    .ds-pill:hover {
      background: var(--surface-subtle);
    }
    .ds-dot {
      width: 9px;
      height: 9px;
      border-radius: 50%;
      background: var(--ink-muted);
      flex-shrink: 0;
    }
    .ds-dot.connected { background: var(--ok); }
    .ds-dot.pending { background: var(--warn); }
    .ds-dot.paused { background: var(--danger); }
    .ds-badge {
      background: var(--warn-bg);
      color: var(--warn);
      border: 1px solid var(--warn);
      font-size: var(--fs-xs);
      font-weight: 600;
      padding: 0 6px;
      border-radius: 999px;
      min-width: 20px;
      text-align: center;
    }
    .ds-badge.running {
      background: var(--surface-subtle);
      color: var(--accent);
      border-color: var(--accent);
    }
    .ds-badge.hidden { display: none; }
    .ds-drawer {
      width: 392px;
      max-width: calc(100vw - 32px);
      max-height: min(76vh, 680px);
      background: var(--bg);
      border: 1px solid var(--border-strong);
      border-radius: 12px;
      display: flex;
      flex-direction: column;
      overflow: hidden;
    }
    .ds-drawer.hidden { display: none; }
    .ds-header {
      padding: 14px 16px;
      background: var(--surface);
      border-bottom: 1px solid var(--border);
      display: flex;
      flex-direction: column;
      gap: 10px;
    }
    .ds-header-top {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
    }
    .ds-title {
      font-weight: 600;
      font-size: var(--fs-md);
      color: var(--ink);
      display: flex;
      align-items: center;
      gap: 8px;
    }
    .ds-controls {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      align-items: center;
    }
    .ds-segmented {
      display: inline-flex;
      padding: 3px;
      gap: 2px;
      background: var(--surface-subtle);
      border: 1px solid var(--border);
      border-radius: 10px;
    }
    .ds-seg-btn {
      appearance: none;
      border: none;
      background: transparent;
      color: var(--ink-muted);
      border-radius: 7px;
      padding: 4px 9px;
      font-family: inherit;
      font-size: var(--fs-xs);
      font-weight: 500;
      cursor: pointer;
      transition: background-color 120ms ease, color 120ms ease;
    }
    .ds-seg-btn:hover { color: var(--ink); }
    .ds-seg-btn.active {
      background: var(--accent);
      color: var(--accent-ink);
      font-weight: 600;
    }
    .ds-seg-btn:disabled { opacity: 0.55; cursor: not-allowed; }
    .ds-btn {
      appearance: none;
      border: 1px solid var(--border-strong);
      background: var(--surface);
      color: var(--ink);
      border-radius: 6px;
      padding: 5px 10px;
      font-family: inherit;
      font-size: var(--fs-sm);
      font-weight: 500;
      cursor: pointer;
      transition: background-color 120ms ease, border-color 120ms ease, color 120ms ease;
    }
    .ds-btn:hover { background: var(--surface-subtle); }
    .ds-btn:disabled { opacity: 0.55; cursor: not-allowed; }
    .ds-btn.primary {
      background: var(--accent);
      border-color: var(--accent);
      color: var(--accent-ink);
      font-weight: 600;
    }
    .ds-btn.primary:hover { opacity: 0.92; background: var(--accent); }
    .ds-btn.danger {
      background: var(--danger-bg);
      border-color: var(--danger);
      color: var(--danger);
    }
    .ds-btn.success {
      background: var(--ok-bg);
      border-color: var(--ok);
      color: var(--ok);
    }
    .ds-select, .ds-input {
      border: 1px solid var(--border-strong);
      border-radius: 6px;
      padding: 5px 9px;
      font-family: inherit;
      font-size: var(--fs-sm);
      background: var(--surface);
      color: var(--ink);
      transition: border-color 120ms ease;
    }
    .ds-select:focus, .ds-input:focus {
      outline: none;
      border-color: var(--accent);
    }
    .ds-input { width: 100%; margin-top: 4px; }
    .ds-body {
      padding: 16px;
      overflow-y: auto;
      display: flex;
      flex-direction: column;
      gap: 16px;
    }
    .ds-section {
      display: flex;
      flex-direction: column;
      gap: 8px;
    }
    .ds-section-title {
      font-size: var(--fs-md);
      font-weight: 600;
      color: var(--ink);
    }
    .ds-card {
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 14px;
      background: var(--surface);
      display: flex;
      flex-direction: column;
      gap: 8px;
    }
    .ds-card.warn {
      border-color: var(--warn);
      background: var(--warn-bg);
    }
    .ds-card-title {
      font-size: var(--fs-md);
      font-weight: 600;
      color: var(--ink);
    }
    .ds-muted {
      color: var(--ink-muted);
      font-size: var(--fs-xs);
    }
    .ds-quiet-empty {
      color: var(--ink-muted);
      font-size: var(--fs-sm);
      padding: 4px 0;
    }
    .ds-error {
      padding: 12px 14px;
      border-radius: 12px;
      background: var(--danger-bg);
      border: 1px solid var(--danger);
      color: var(--danger);
      font-size: var(--fs-sm);
    }
    .ds-choice-q {
      font-weight: 600;
      font-size: var(--fs-sm);
    }
    .ds-option-list {
      display: flex;
      flex-direction: column;
      gap: 6px;
    }
    .ds-option-label {
      display: flex;
      align-items: center;
      gap: 8px;
      font-size: var(--fs-sm);
      cursor: pointer;
    }
    .ds-plan-steps {
      margin: 2px 0 0 0;
      padding-left: 18px;
      display: flex;
      flex-direction: column;
      gap: 6px;
    }
    .ds-step-status {
      display: inline-block;
      font-size: var(--fs-xs);
      font-weight: 500;
      padding: 1px 6px;
      border-radius: 6px;
      margin-right: 6px;
      background: var(--surface-subtle);
      color: var(--ink-muted);
    }
    .ds-step-status.done { background: var(--ok-bg); color: var(--ok); }
    .ds-step-status.in_progress { background: var(--warn-bg); color: var(--warn); }
    .ds-step-status.blocked, .ds-step-status.failed { background: var(--danger-bg); color: var(--danger); }
    .ds-link {
      color: var(--accent);
      text-decoration: none;
      font-weight: 600;
      word-break: break-all;
    }
    .ds-link:hover { text-decoration: underline; }
    .ds-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
    }
    .ds-progress-wrap {
      display: flex;
      align-items: center;
      gap: 8px;
    }
    .ds-progress-track {
      position: relative;
      flex: 1;
      height: 5px;
      border-radius: 999px;
      background: var(--surface-subtle);
      overflow: hidden;
    }
    .ds-progress-fill {
      height: 100%;
      border-radius: 999px;
      background: var(--accent);
      transition: width 220ms ease;
    }
    .ds-progress-fill.indeterminate {
      position: absolute;
      width: 38%;
      animation: ds-slide 1.4s ease-in-out infinite;
    }
    @keyframes ds-slide {
      0% { left: -38%; }
      50% { left: 45%; }
      100% { left: 100%; }
    }
    @media (prefers-reduced-motion: reduce) {
      .ds-progress-fill.indeterminate { animation: none; left: 0; width: 100%; opacity: 0.45; }
      .ds-recent-chevron { transition: none; }
    }
    .ds-task-tail {
      margin: 0;
      padding: 6px 8px;
      border-radius: 6px;
      background: var(--surface-subtle);
      color: var(--ink-muted);
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 11px;
      white-space: pre-wrap;
      word-break: break-word;
      max-height: 74px;
      overflow: auto;
    }
    .ds-task-details summary {
      cursor: pointer;
      font-size: var(--fs-xs);
      color: var(--ink-muted);
      user-select: none;
    }
    .ds-code-box {
      margin: 6px 0 0;
      padding: 8px;
      border-radius: 6px;
      background: var(--surface-subtle);
      color: var(--ink);
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 11px;
      white-space: pre-wrap;
      word-break: break-word;
      max-height: 160px;
      overflow: auto;
    }
    .ds-recent-stats {
      font-size: var(--fs-xs);
      color: var(--ink-muted);
      font-variant-numeric: tabular-nums;
      padding: 6px 10px;
      border-radius: 6px;
      background: var(--surface-subtle);
      line-height: 1.4;
    }
    .ds-recent-stat-err {
      color: var(--danger);
      font-weight: 600;
    }
    .ds-recent-list {
      display: flex;
      flex-direction: column;
      gap: 6px;
    }
    .ds-recent-item {
      border: 1px solid var(--border);
      border-radius: 8px;
      background: var(--surface);
      transition: border-color 120ms ease, background-color 120ms ease;
    }
    .ds-recent-item.is-err {
      background: var(--danger-bg);
      background: color-mix(in srgb, var(--danger-bg) 55%, var(--surface));
      border-color: var(--danger);
      border-color: color-mix(in srgb, var(--danger) 40%, var(--border));
    }
    details.ds-recent-item:hover {
      border-color: var(--border-strong);
    }
    details.ds-recent-item.is-err:hover {
      border-color: var(--danger);
    }
    .ds-recent-trigger {
      display: flex;
      flex-direction: column;
      gap: 4px;
      padding: 8px 10px;
    }
    details.ds-recent-item > summary.ds-recent-trigger {
      list-style: none;
      cursor: pointer;
      user-select: none;
    }
    details.ds-recent-item > summary.ds-recent-trigger::-webkit-details-marker {
      display: none;
    }
    details.ds-recent-item > summary.ds-recent-trigger:focus-visible {
      outline: 2px solid var(--accent);
      outline-offset: -2px;
      border-radius: 8px;
    }
    .ds-recent-top {
      display: flex;
      align-items: center;
      gap: 6px;
      min-width: 0;
    }
    .ds-recent-dot {
      width: 7px;
      height: 7px;
      border-radius: 50%;
      flex-shrink: 0;
      background: var(--ok);
    }
    .ds-recent-dot.err { background: var(--danger); }
    .ds-recent-label {
      font-weight: 600;
      font-size: var(--fs-sm);
      flex-shrink: 0;
      color: var(--ink);
    }
    .ds-recent-meta {
      margin-left: auto;
      color: var(--ink-muted);
      flex-shrink: 0;
      font-size: 11px;
      font-variant-numeric: tabular-nums;
      white-space: nowrap;
    }
    .ds-recent-chevron {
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
    details.ds-recent-item[open] > summary .ds-recent-chevron {
      transform: rotate(90deg);
      color: var(--ink);
    }
    .ds-recent-summary {
      display: -webkit-box;
      -webkit-line-clamp: 3;
      -webkit-box-orient: vertical;
      overflow: hidden;
      word-break: break-word;
      color: var(--ink-muted);
      font-size: var(--fs-xs);
      line-height: 1.45;
    }
    details.ds-recent-item[open] > summary .ds-recent-summary {
      display: block;
      -webkit-line-clamp: unset;
      overflow: visible;
      color: var(--ink);
    }
    .ds-recent-detail {
      padding: 8px 10px 10px;
      border-top: 1px solid var(--border);
      display: flex;
      flex-direction: column;
      gap: 6px;
    }
    .ds-recent-item.is-err .ds-recent-detail {
      border-top-color: color-mix(in srgb, var(--danger) 28%, var(--border));
    }
    .ds-recent-sub-label {
      font-size: 11px;
      font-weight: 600;
      color: var(--ink-muted);
    }
    .ds-recent-detail .ds-code-box.ds-recent-code {
      margin: 0;
    }
    .ds-recent-code.is-err {
      background: var(--danger-bg);
      border: 1px solid var(--danger);
      border-color: color-mix(in srgb, var(--danger) 40%, var(--border));
      border-left: 3px solid var(--danger);
      color: var(--danger);
    }
  `;
  shadow.appendChild(style);

  const root = document.createElement("div");
  root.className = "ds-root";
  shadow.appendChild(root);

  const drawer = document.createElement("div");
  drawer.className = "ds-drawer hidden";
  root.appendChild(drawer);

  const pill = document.createElement("button");
  pill.type = "button";
  pill.className = "ds-pill";
  root.appendChild(pill);

  const pillDot = document.createElement("span");
  pillDot.className = "ds-dot";
  const pillWs = document.createElement("span");
  pillWs.textContent = "DevSpace";
  const pillBadge = document.createElement("span");
  pillBadge.className = "ds-badge hidden";
  const pillToggleText = document.createElement("span");
  pillToggleText.className = "ds-muted";
  pillToggleText.textContent = "展開";
  pill.append(pillDot, pillWs, pillBadge, pillToggleText);

  let drawerOpen = false;
  let cachedServerUrl = "http://127.0.0.1:7676";
  let lastState = null;
  let lastError = null;
  let actionError = null;
  let lastStateJson = "";
  let pollTimer = null;
  let rafScheduled = false;
  const choiceDrafts = createDraftStore();
  const seenActionIds = new Set();
  const openTaskDetails = new Set();
  const openRecentDetails = new Set();

  function updateCachedServerUrl(raw) {
    if (typeof raw === "string") {
      const cleaned = raw.trim().replace(/\/+$/, "");
      if (isSafeHttpUrl(cleaned)) {
        cachedServerUrl = cleaned;
      }
    }
  }

  async function loadServerUrl() {
    try {
      const cfg = await chrome.runtime.sendMessage({ type: "get_config" });
      if (cfg && typeof cfg.serverUrl === "string") {
        updateCachedServerUrl(cfg.serverUrl);
      }
    } catch {
      // Fall back to default localhost URL.
    }
  }

  if (chrome.storage && chrome.storage.onChanged) {
    chrome.storage.onChanged.addListener((changes, area) => {
      if (area === "local" && changes.serverUrl) {
        updateCachedServerUrl(changes.serverUrl.newValue);
      }
    });
  }

  void loadServerUrl();

  function scheduleRender() {
    if (rafScheduled) return;
    rafScheduled = true;
    requestAnimationFrame(() => {
      rafScheduled = false;
      renderAll();
    });
  }

  function handleActionSuccess() {
    actionError = null;
    lastStateJson = "";
    return fetchState();
  }

  function handleActionError(msg) {
    actionError = String(msg || "操作失敗");
    lastStateJson = "";
    renderAll();
  }

  function toggleDrawer() {
    drawerOpen = !drawerOpen;
    scheduleRender();
    if (drawerOpen) {
      void fetchState();
    }
  }

  pill.addEventListener("click", () => {
    toggleDrawer();
  });

  document.addEventListener(
    "pointerdown",
    (ev) => {
      if (!drawerOpen) return;
      const path = typeof ev.composedPath === "function" ? ev.composedPath() : [];
      if (path.includes(host)) return;
      drawerOpen = false;
      scheduleRender();
    },
    true,
  );

  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape" && drawerOpen) {
      drawerOpen = false;
      scheduleRender();
    }
  });

  chrome.runtime.onMessage.addListener((msg) => {
    if (msg && msg.type === "toggle_drawer") {
      toggleDrawer();
    }
  });

  function renderPill() {
    const pendingChoices = Array.isArray(lastState?.pendingChoices) ? lastState.pendingChoices.length : 0;
    const pendingApprovals = Array.isArray(lastState?.pendingApprovals) ? lastState.pendingApprovals.length : 0;
    const runningCount = Array.isArray(lastState?.runningTasks) ? lastState.runningTasks.length : 0;
    const pendingTotal = pendingChoices + pendingApprovals;

    pillDot.className = "ds-dot";
    if (!lastState || lastError) {
      // muted disconnected dot
    } else if (lastState.writesPaused) {
      pillDot.classList.add("paused");
    } else if (pendingTotal > 0) {
      pillDot.classList.add("pending");
    } else {
      pillDot.classList.add("connected");
    }

    const wsName = lastState?.workspaceState?.activeWorkspace || "DevSpace";
    pillWs.textContent = wsName;

    pillBadge.className = "ds-badge";
    if (pendingTotal > 0) {
      pillBadge.textContent = String(pendingTotal);
    } else if (runningCount > 0) {
      pillBadge.textContent = `執行 ${runningCount}`;
      pillBadge.classList.add("running");
    } else {
      pillBadge.classList.add("hidden");
    }

    pillToggleText.textContent = drawerOpen ? "收合" : "展開";
  }

  function renderAll() {
    renderPill();
    if (!drawerOpen) {
      drawer.classList.add("hidden");
      return;
    }
    drawer.classList.remove("hidden");
    drawer.textContent = "";

    const sharedOpts = {
      cls: DS_CLS,
      radioPrefix: "choice",
      openTaskDetails,
      openRecentDetails,
      onSuccess: handleActionSuccess,
      onError: handleActionError,
    };

    // 1. Quick Governance Header
    const header = document.createElement("div");
    header.className = "ds-header";

    const headerTop = document.createElement("div");
    headerTop.className = "ds-header-top";
    const titleEl = document.createElement("div");
    titleEl.className = "ds-title";
    const statusDot = document.createElement("span");
    statusDot.className = pillDot.className;
    const titleText = document.createElement("span");
    titleText.textContent = "DevSpace 控制台";
    titleEl.append(statusDot, titleText);

    const headerActions = document.createElement("div");
    headerActions.className = "ds-controls";

    const dashBtn = document.createElement("button");
    dashBtn.type = "button";
    dashBtn.className = "ds-btn";
    dashBtn.textContent = "完整面板";
    dashBtn.addEventListener("click", () => {
      const dashBase = cachedServerUrl.replace(/\/web$/i, "");
      window.open(`${dashBase}/web/`, "_blank", "noopener,noreferrer");
    });

    const sideBtn = document.createElement("button");
    sideBtn.type = "button";
    sideBtn.className = "ds-btn";
    sideBtn.textContent = "側邊欄";
    sideBtn.addEventListener("click", async () => {
      await chrome.runtime.sendMessage({ type: "open_sidepanel" });
    });

    headerActions.append(dashBtn, sideBtn);
    headerTop.append(titleEl, headerActions);
    header.appendChild(headerTop);
    renderGovernanceControls(header, lastState, sharedOpts);
    drawer.appendChild(header);

    // Body
    const body = document.createElement("div");
    body.className = "ds-body";
    drawer.appendChild(body);

    if (actionError) {
      const actionErrBox = document.createElement("div");
      actionErrBox.className = "ds-error";
      actionErrBox.textContent = `操作失敗：${actionError}`;
      body.appendChild(actionErrBox);
    }

    if (lastError) {
      const errBox = document.createElement("div");
      errBox.className = "ds-error";
      errBox.textContent = `無法連線：${lastError}（請於擴充功能圖示設定位址與金鑰）`;
      body.appendChild(errBox);
      return;
    }

    if (!lastState) {
      const loading = document.createElement("div");
      loading.className = "ds-quiet-empty";
      loading.textContent = "載入中…";
      body.appendChild(loading);
      return;
    }

    const pendingChoices = Array.isArray(lastState.pendingChoices) ? lastState.pendingChoices : [];
    const pendingApprovals = Array.isArray(lastState.pendingApprovals) ? lastState.pendingApprovals : [];
    const runningTasks = Array.isArray(lastState.runningTasks) ? lastState.runningTasks : [];
    const plans = Array.isArray(lastState.plans) ? lastState.plans : [];
    const recentCalls = Array.isArray(lastState.recentCalls) ? lastState.recentCalls : [];
    const previews = Array.isArray(lastState.previews) ? lastState.previews : [];

    if (
      pendingChoices.length === 0 &&
      pendingApprovals.length === 0 &&
      runningTasks.length === 0 &&
      plans.length === 0 &&
      recentCalls.length === 0 &&
      previews.length === 0
    ) {
      openTaskDetails.clear();
      openRecentDetails.clear();
      const quiet = document.createElement("div");
      quiet.className = "ds-quiet-empty";
      quiet.textContent = "目前無待處理項目或近期活動。";
      body.appendChild(quiet);
      return;
    }

    const sections = [
      renderChoicesSection(pendingChoices, choiceDrafts, sharedOpts),
      renderApprovalsSection(pendingApprovals, sharedOpts),
      renderRunningTasksSection(runningTasks, sharedOpts),
      renderPlansSection(plans, sharedOpts),
      renderRecentActivitySection(recentCalls, sharedOpts),
      renderPreviewsSection(previews, sharedOpts),
    ];
    for (const sec of sections) {
      if (sec) body.appendChild(sec);
    }
  }

  function detectBrandNewAction(state) {
    if (!state) return false;
    const currentKeys = new Set();
    const choices = Array.isArray(state.pendingChoices) ? state.pendingChoices : [];
    const approvals = Array.isArray(state.pendingApprovals) ? state.pendingApprovals : [];
    for (const c of choices) {
      if (c && typeof c.id === "string") currentKeys.add(`choice:${c.id}`);
    }
    for (const a of approvals) {
      if (a && typeof a.id === "string") currentKeys.add(`approval:${a.id}`);
    }

    let hasBrandNew = false;
    for (const key of currentKeys) {
      if (!seenActionIds.has(key)) {
        hasBrandNew = true;
      }
      seenActionIds.add(key);
    }

    for (const existing of [...seenActionIds]) {
      if (!currentKeys.has(existing)) {
        seenActionIds.delete(existing);
      }
    }

    return hasBrandNew;
  }

  async function fetchState() {
    if (document.visibilityState !== "visible") return;
    let nextState = lastState;
    let nextError = lastError;
    try {
      const res = await apiCall("/web/api/ext/state", "GET");
      if (res && res.ok && res.data && res.data.ok) {
        nextState = res.data;
        nextError = null;
      } else {
        nextError = res?.error || "伺服器無回應";
      }
    } catch (err) {
      nextError = err instanceof Error ? err.message : String(err);
    }

    const hasBrandNewAction = detectBrandNewAction(nextState);
    let autoOpened = false;
    if (hasBrandNewAction && !drawerOpen) {
      drawerOpen = true;
      autoOpened = true;
    }

    const fingerprint = JSON.stringify({ state: nextState, error: nextError });
    if (fingerprint === lastStateJson && !autoOpened) return;
    lastStateJson = fingerprint;
    lastState = nextState;
    lastError = nextError;
    scheduleRender();
  }

  function startPolling() {
    if (pollTimer !== null || document.visibilityState !== "visible") return;
    void fetchState();
    pollTimer = setInterval(() => {
      void fetchState();
    }, POLL_INTERVAL_MS);
  }

  function stopPolling() {
    if (pollTimer !== null) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
  }

  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") {
      startPolling();
    } else {
      stopPolling();
    }
  });

  startPolling();
})();
