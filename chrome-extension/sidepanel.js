const {
  POLL_INTERVAL_MS,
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

const SP_CLS = {
  controls: "controls",
  segmented: "segmented",
  segBtn: "seg-btn",
  btn: "",
  select: "",
  input: "",
  sectionTag: "section",
  section: "",
  sectionTitleTag: "h2",
  sectionTitle: "",
  card: "card",
  cardTitle: "card-title",
  choiceQ: "choice-q",
  optionList: "option-list",
  optionLabel: "option-label",
  row: "row",
  muted: "muted",
  planSteps: "steps",
  stepStatus: "badge",
  link: "link",
  progressWrap: "progress-wrap",
  progressTrack: "progress-track",
  progressFill: "progress-fill",
  taskTail: "task-tail",
  taskDetails: "task-details",
  codeBox: "code-box",
  recentStats: "recent-stats",
  recentStatErr: "recent-stat-err",
  recentList: "recent-list",
  recentItem: "recent-item",
  recentTrigger: "recent-trigger",
  recentTop: "recent-top",
  recentDot: "recent-dot",
  recentLabel: "recent-label",
  recentSummary: "recent-summary",
  recentMeta: "recent-meta",
  recentChevron: "recent-chevron",
  recentDetail: "recent-detail",
  recentSubLabel: "recent-sub-label",
  recentCode: "recent-code",
};

const headerRoot = document.getElementById("headerRoot");
const mainRoot = document.getElementById("mainRoot");

let lastState = null;
let lastError = null;
let actionError = null;
let lastStateJson = "";
let pollTimer = null;
const choiceDrafts = createDraftStore();
const openTaskDetails = new Set();
const openRecentDetails = new Set();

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

function renderHeader(sharedOpts) {
  headerRoot.textContent = "";

  const pendingTotal =
    (Array.isArray(lastState?.pendingChoices) ? lastState.pendingChoices.length : 0) +
    (Array.isArray(lastState?.pendingApprovals) ? lastState.pendingApprovals.length : 0);

  const topBar = document.createElement("div");
  topBar.className = "top-bar";

  const brand = document.createElement("div");
  brand.className = "brand";
  const dot = document.createElement("span");
  dot.className = "dot";
  if (lastState && !lastError) {
    if (lastState.writesPaused) dot.classList.add("paused");
    else if (pendingTotal > 0) dot.classList.add("pending");
    else dot.classList.add("connected");
  }
  const label = document.createElement("span");
  label.textContent = "DevSpace 監控欄";
  brand.append(dot, label);

  const refreshBtn = document.createElement("button");
  refreshBtn.type = "button";
  refreshBtn.textContent = "重新整理";
  refreshBtn.addEventListener("click", async () => {
    actionError = null;
    lastStateJson = "";
    await fetchState();
  });

  topBar.append(brand, refreshBtn);
  headerRoot.appendChild(topBar);
  renderGovernanceControls(headerRoot, lastState, sharedOpts);
}

function renderMain(sharedOpts) {
  mainRoot.textContent = "";

  if (actionError) {
    const actionErrEl = document.createElement("div");
    actionErrEl.className = "error-banner";
    actionErrEl.textContent = `操作失敗：${actionError}`;
    mainRoot.appendChild(actionErrEl);
  }

  if (lastError) {
    const errEl = document.createElement("div");
    errEl.className = "error-banner";
    errEl.textContent = `無法連線：${lastError}（請於工具列彈窗設定位址與金鑰）`;
    mainRoot.appendChild(errEl);
    return;
  }

  if (!lastState) {
    const loading = document.createElement("div");
    loading.className = "quiet-empty";
    loading.textContent = "載入中…";
    mainRoot.appendChild(loading);
    return;
  }

  const choices = Array.isArray(lastState.pendingChoices) ? lastState.pendingChoices : [];
  const approvals = Array.isArray(lastState.pendingApprovals) ? lastState.pendingApprovals : [];
  const plans = Array.isArray(lastState.plans) ? lastState.plans : [];
  const tasks = Array.isArray(lastState.runningTasks) ? lastState.runningTasks : [];
  const recentCalls = Array.isArray(lastState.recentCalls) ? lastState.recentCalls : [];
  const previews = Array.isArray(lastState.previews) ? lastState.previews : [];

  if (
    choices.length === 0 &&
    approvals.length === 0 &&
    plans.length === 0 &&
    tasks.length === 0 &&
    recentCalls.length === 0 &&
    previews.length === 0
  ) {
    openTaskDetails.clear();
    openRecentDetails.clear();
    const quiet = document.createElement("div");
    quiet.className = "quiet-empty";
    quiet.textContent = "目前無待處理項目或近期活動。";
    mainRoot.appendChild(quiet);
    return;
  }

  const choiceSec = renderChoicesSection(choices, choiceDrafts, sharedOpts);
  if (choiceSec) mainRoot.appendChild(choiceSec);

  const approvalSec = renderApprovalsSection(approvals, sharedOpts);
  if (approvalSec) mainRoot.appendChild(approvalSec);

  const taskSec = renderRunningTasksSection(tasks, sharedOpts);
  if (taskSec) mainRoot.appendChild(taskSec);

  const planSec = renderPlansSection(plans, sharedOpts);
  if (planSec) mainRoot.appendChild(planSec);

  const recentSec = renderRecentActivitySection(recentCalls, sharedOpts);
  if (recentSec) mainRoot.appendChild(recentSec);

  const previewSec = renderPreviewsSection(previews, sharedOpts);
  if (previewSec) mainRoot.appendChild(previewSec);
}

function renderAll() {
  const sharedOpts = {
    cls: SP_CLS,
    radioPrefix: "sp_choice",
    approvalTimePrefix: "剩餘 ",
    includeDimensions: true,
    openTaskDetails,
    openRecentDetails,
    onSuccess: handleActionSuccess,
    onError: handleActionError,
  };
  renderHeader(sharedOpts);
  renderMain(sharedOpts);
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
  const fingerprint = JSON.stringify({ state: nextState, error: nextError });
  if (fingerprint === lastStateJson) return;
  lastStateJson = fingerprint;
  lastState = nextState;
  lastError = nextError;
  renderAll();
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
  if (document.visibilityState === "visible") startPolling();
  else stopPolling();
});

startPolling();
