(() => {
  const POLL_INTERVAL_MS = 2500;
  const PROFILES = ["power", "standard", "readonly"];

  function isSafeHttpUrl(raw) {
    return typeof raw === "string" && (raw.startsWith("http://") || raw.startsWith("https://"));
  }

  async function apiCall(path, method = "GET", body = undefined) {
    return await chrome.runtime.sendMessage({
      type: "devspace_api",
      path,
      method,
      body,
    });
  }

  function createDraftStore() {
    const map = new Map();
    return {
      getOrCreate(choiceId) {
        let draft = map.get(choiceId);
        if (!draft) {
          draft = { selections: new Map(), customTexts: new Map(), note: "" };
          map.set(choiceId, draft);
        }
        return draft;
      },
      delete(choiceId) {
        return map.delete(choiceId);
      },
      clear() {
        map.clear();
      },
    };
  }

  function btnClass(cls, variant) {
    const base = cls.btn || "";
    if (!variant) return base;
    return base ? `${base} ${variant}` : variant;
  }

  function createSectionEl(cls, titleText) {
    const sec = document.createElement(cls.sectionTag || "div");
    if (cls.section) sec.className = cls.section;
    const title = document.createElement(cls.sectionTitleTag || "div");
    if (cls.sectionTitle) title.className = cls.sectionTitle;
    title.textContent = titleText;
    sec.appendChild(title);
    return sec;
  }

  async function runAction(buttons, actionFn, opts, onOk) {
    const list = Array.isArray(buttons) ? buttons : [buttons];
    for (const el of list) {
      if (el) el.disabled = true;
    }
    try {
      const res = await actionFn();
      if (res && res.ok) {
        if (onOk) onOk(res);
        if (opts && typeof opts.onSuccess === "function") {
          await opts.onSuccess();
        }
        return;
      }
      for (const el of list) {
        if (el) el.disabled = false;
      }
      if (opts && typeof opts.onError === "function") {
        opts.onError((res && res.error) || "操作失敗");
      }
    } catch (err) {
      for (const el of list) {
        if (el) el.disabled = false;
      }
      if (opts && typeof opts.onError === "function") {
        opts.onError(err instanceof Error ? err.message : String(err || "操作失敗"));
      }
    }
  }

  function renderGovernanceControls(container, state, opts = {}) {
    const cls = opts.cls || {};

    // Row 1: Pause Writes + Security Profile segmented control
    const row1 = document.createElement("div");
    row1.className = cls.controls || "controls";

    const isPaused = Boolean(state && state.writesPaused);
    const pauseBtn = document.createElement("button");
    pauseBtn.type = "button";
    pauseBtn.className = btnClass(cls, isPaused ? "danger" : "success");
    pauseBtn.textContent = isPaused ? "恢復寫入" : "暫停寫入";
    pauseBtn.disabled = !state;
    pauseBtn.addEventListener("click", async () => {
      await runAction(
        pauseBtn,
        () => apiCall("/web/api/pause-writes", "POST", { paused: !isPaused }),
        opts,
      );
    });
    row1.appendChild(pauseBtn);

    const seg = document.createElement("div");
    seg.className = cls.segmented || "segmented";
    const activeProfile = (state && state.securityProfile) || "";
    const segBtnBase = cls.segBtn || "seg-btn";
    for (const profile of PROFILES) {
      const profBtn = document.createElement("button");
      profBtn.type = "button";
      profBtn.className = profile === activeProfile ? `${segBtnBase} active` : segBtnBase;
      profBtn.textContent = profile;
      profBtn.disabled = !state;
      profBtn.addEventListener("click", async () => {
        await runAction(
          profBtn,
          () => apiCall("/web/api/security-profile", "POST", { profile }),
          opts,
        );
      });
      seg.appendChild(profBtn);
    }
    row1.appendChild(seg);
    container.appendChild(row1);

    // Row 2: Workspace selector + Write lock toggle
    const wsState = state && state.workspaceState;
    const row2 = document.createElement("div");
    row2.className = cls.controls || "controls";

    const wsSelect = document.createElement("select");
    if (cls.select) wsSelect.className = cls.select;
    const workspaces = Array.isArray(wsState && wsState.workspaces) ? wsState.workspaces : [];
    wsSelect.disabled = !wsState || workspaces.length === 0;
    if (workspaces.length === 0) {
      const opt = document.createElement("option");
      opt.value = "";
      opt.textContent = "尚無工作區";
      wsSelect.appendChild(opt);
    } else {
      for (const ws of workspaces) {
        const opt = document.createElement("option");
        opt.value = ws.name;
        opt.textContent = ws.name;
        if (ws.name === wsState.activeWorkspace) opt.selected = true;
        wsSelect.appendChild(opt);
      }
    }

    const isLocked = Boolean(wsState && wsState.workspaceLocked);
    const lockBtn = document.createElement("button");
    lockBtn.type = "button";
    lockBtn.className = btnClass(cls, isLocked ? "danger" : "");
    lockBtn.textContent = isLocked ? "解除鎖定" : "鎖定寫入";
    lockBtn.disabled = !wsState;
    lockBtn.addEventListener("click", async () => {
      await runAction(
        lockBtn,
        () =>
          apiCall("/web/api/workspace-lock", "POST", {
            workspace: wsSelect.value || (wsState && wsState.activeWorkspace) || null,
            locked: !isLocked,
          }),
        opts,
      );
    });

    wsSelect.addEventListener("change", async () => {
      const previousWorkspace = (wsState && wsState.activeWorkspace) || "";
      const selectedWorkspace = wsSelect.value || null;
      await runAction(
        [wsSelect, lockBtn],
        () =>
          apiCall("/web/api/workspace-lock", "POST", {
            workspace: selectedWorkspace,
            locked: isLocked,
          }),
        {
          onSuccess: opts.onSuccess,
          onError: (msg) => {
            wsSelect.value = previousWorkspace;
            if (typeof opts.onError === "function") opts.onError(msg);
          },
        },
      );
    });

    row2.append(wsSelect, lockBtn);
    container.appendChild(row2);
  }

  function renderChoicesSection(choices, drafts, opts = {}) {
    if (!Array.isArray(choices) || choices.length === 0) return null;
    const cls = opts.cls || {};
    const radioPrefix = opts.radioPrefix || "choice";
    const section = createSectionEl(cls, `互動選擇卡 (${choices.length})`);

    for (const choice of choices) {
      const card = document.createElement("div");
      card.className = `${cls.card || "card"} warn`;
      const draft = drafts.getOrCreate(choice.id);

      const head = document.createElement("div");
      head.className = cls.cardTitle || "card-title";
      head.textContent = choice.title || choice.id;
      card.appendChild(head);

      const questions = Array.isArray(choice.questions) ? choice.questions : [];
      questions.forEach((q, qIdx) => {
        const qLabel = document.createElement("div");
        qLabel.className = cls.choiceQ || "choice-q";
        qLabel.textContent = `${qIdx + 1}. ${q.question}`;
        card.appendChild(qLabel);

        const optList = document.createElement("div");
        optList.className = cls.optionList || "option-list";
        const currentSelected = draft.selections.get(qIdx) || new Set();
        draft.selections.set(qIdx, currentSelected);

        const options = Array.isArray(q.options) ? q.options : [];
        for (const optText of options) {
          const label = document.createElement("label");
          label.className = cls.optionLabel || "option-label";
          const input = document.createElement("input");
          input.type = q.multiSelect ? "checkbox" : "radio";
          input.name = `${radioPrefix}_${choice.id}_${qIdx}`;
          input.value = optText;
          input.checked = currentSelected.has(optText);
          input.addEventListener("change", () => {
            if (q.multiSelect) {
              if (input.checked) currentSelected.add(optText);
              else currentSelected.delete(optText);
            } else {
              currentSelected.clear();
              if (input.checked) currentSelected.add(optText);
            }
          });
          const span = document.createElement("span");
          span.textContent = optText;
          label.append(input, span);
          optList.appendChild(label);
        }
        card.appendChild(optList);

        if (choice.allowCustom) {
          const customInput = document.createElement("input");
          customInput.type = "text";
          if (cls.input) customInput.className = cls.input;
          customInput.placeholder = "自訂回覆（選填）";
          customInput.value = draft.customTexts.get(qIdx) || "";
          customInput.addEventListener("input", () => {
            draft.customTexts.set(qIdx, customInput.value);
          });
          card.appendChild(customInput);
        }
      });

      const actions = document.createElement("div");
      actions.className = cls.controls || "controls";

      const submitBtn = document.createElement("button");
      submitBtn.type = "button";
      submitBtn.className = btnClass(cls, "primary");
      submitBtn.textContent = "送出選擇";

      const cancelBtn = document.createElement("button");
      cancelBtn.type = "button";
      cancelBtn.className = btnClass(cls, "");
      cancelBtn.textContent = "取消";

      submitBtn.addEventListener("click", async () => {
        const answers = questions.map((q, qIdx) => {
          const selected = [...(draft.selections.get(qIdx) || [])];
          const customText = (draft.customTexts.get(qIdx) || "").trim();
          const item = { question: q.question, selected };
          if (customText) item.customText = customText;
          return item;
        });
        await runAction(
          [submitBtn, cancelBtn],
          () =>
            apiCall(`/web/api/choices/${encodeURIComponent(choice.id)}/answer`, "POST", {
              answers,
            }),
          opts,
          () => {
            drafts.delete(choice.id);
          },
        );
      });

      cancelBtn.addEventListener("click", async () => {
        await runAction(
          [submitBtn, cancelBtn],
          () =>
            apiCall(`/web/api/choices/${encodeURIComponent(choice.id)}/answer`, "POST", {
              cancelled: true,
            }),
          opts,
          () => {
            drafts.delete(choice.id);
          },
        );
      });

      actions.append(submitBtn, cancelBtn);
      card.appendChild(actions);
      section.appendChild(card);
    }

    return section;
  }

  function renderApprovalsSection(approvals, opts = {}) {
    if (!Array.isArray(approvals) || approvals.length === 0) return null;
    const cls = opts.cls || {};
    const timePrefix = opts.approvalTimePrefix || "";
    const section = createSectionEl(cls, `待審批操作 (${approvals.length})`);

    for (const ap of approvals) {
      const card = document.createElement("div");
      card.className = `${cls.card || "card"} warn`;

      const top = document.createElement("div");
      top.className = cls.row || "row";
      const toolName = document.createElement("strong");
      toolName.textContent = ap.tool || "tool";
      const countdown = document.createElement("span");
      countdown.className = cls.muted || "muted";
      if (ap.expiresAt) {
        const remainSec = Math.max(0, Math.ceil((Date.parse(ap.expiresAt) - Date.now()) / 1000));
        countdown.textContent = Number.isFinite(remainSec) ? `${timePrefix}${remainSec}s` : "";
      }
      top.append(toolName, countdown);

      const summary = document.createElement("div");
      summary.textContent = ap.summary || "";

      const actions = document.createElement("div");
      actions.className = cls.controls || "controls";

      const approveBtn = document.createElement("button");
      approveBtn.type = "button";
      approveBtn.className = btnClass(cls, "success");
      approveBtn.textContent = "核准";

      const denyBtn = document.createElement("button");
      denyBtn.type = "button";
      denyBtn.className = btnClass(cls, "danger");
      denyBtn.textContent = "拒絕";

      approveBtn.addEventListener("click", async () => {
        await runAction(
          [approveBtn, denyBtn],
          () => apiCall(`/web/api/approvals/${encodeURIComponent(ap.id)}/approve`, "POST", {}),
          opts,
        );
      });

      denyBtn.addEventListener("click", async () => {
        await runAction(
          [approveBtn, denyBtn],
          () => apiCall(`/web/api/approvals/${encodeURIComponent(ap.id)}/deny`, "POST", {}),
          opts,
        );
      });

      actions.append(approveBtn, denyBtn);
      card.append(top, summary, actions);
      section.appendChild(card);
    }

    return section;
  }

  const STEP_STATUS_LABELS = {
    done: "完成",
    in_progress: "進行中",
    pending: "待辦",
    skipped: "略過",
    failed: "失敗",
  };

  function shortTaskId(raw) {
    const s = String(raw || "");
    const idx = s.lastIndexOf("/");
    if (idx >= 0 && idx + 1 < s.length) return s.slice(idx + 1);
    return s.length > 14 ? s.slice(0, 12) : s;
  }

  function compactCommand(cmd) {
    const first = String(cmd || "").split(/\r?\n/).map((l) => l.trim()).find(Boolean) || "";
    return first.length > 64 ? `${first.slice(0, 64)}…` : first;
  }

  function tailOutput(raw, maxLines = 3) {
    const lines = String(raw || "")
      .split(/\r?\n/)
      .map((l) => l.trimEnd())
      .filter((l) => l.trim().length > 0);
    return lines.slice(-maxLines).join("\n");
  }

  function formatRelativeTime(iso) {
    const ts = Date.parse(String(iso || ""));
    if (!Number.isFinite(ts)) return "";
    const diffSec = Math.max(0, Math.floor((Date.now() - ts) / 1000));
    if (diffSec < 5) return "剛剛";
    if (diffSec < 60) return `${diffSec}秒前`;
    const min = Math.floor(diffSec / 60);
    if (min < 60) return `${min}分鐘前`;
    const hr = Math.floor(min / 60);
    return hr < 24 ? `${hr}小時前` : `${Math.floor(hr / 24)}天前`;
  }

  function formatDuration(ms) {
    const n = Number(ms || 0);
    if (!Number.isFinite(n) || n < 0) return "";
    return n >= 1000 ? `${(n / 1000).toFixed(1)}s` : `${Math.round(n)}ms`;
  }

  function renderPlansSection(plans, opts = {}) {
    if (!Array.isArray(plans) || plans.length === 0) return null;
    const cls = opts.cls || {};
    const section = createSectionEl(cls, `執行計畫 (${plans.length})`);

    for (const plan of plans) {
      const card = document.createElement("div");
      card.className = cls.card || "card";
      const goal = document.createElement("div");
      goal.className = cls.cardTitle || "card-title";
      goal.textContent = plan.goal || plan.sessionId || "執行計畫";
      card.appendChild(goal);

      const steps = Array.isArray(plan.steps) ? plan.steps : [];
      if (steps.length > 0) {
        const doneCount = steps.filter((s) => String(s.status || "") === "done").length;
        const pct = Math.round((doneCount / steps.length) * 100);
        const progWrap = document.createElement("div");
        progWrap.className = cls.progressWrap || "progress-wrap";
        const track = document.createElement("div");
        track.className = cls.progressTrack || "progress-track";
        const fill = document.createElement("div");
        fill.className = cls.progressFill || "progress-fill";
        fill.style.width = `${pct}%`;
        track.appendChild(fill);
        const pctLabel = document.createElement("span");
        pctLabel.className = cls.muted || "muted";
        pctLabel.textContent = `${doneCount}/${steps.length} (${pct}%)`;
        progWrap.append(track, pctLabel);
        card.appendChild(progWrap);

        const ol = document.createElement("ol");
        ol.className = cls.planSteps || "steps";
        for (const step of steps) {
          const li = document.createElement("li");
          const badge = document.createElement("span");
          const st = String(step.status || "pending");
          badge.className = `${cls.stepStatus || "badge"} ${st}`;
          badge.textContent = STEP_STATUS_LABELS[st] || st;
          const text = document.createElement("span");
          text.textContent = step.note ? `${step.title} — ${step.note}` : step.title;
          li.append(badge, text);
          ol.appendChild(li);
        }
        card.appendChild(ol);
      }
      section.appendChild(card);
    }

    return section;
  }

  function renderRunningTasksSection(tasks, opts = {}) {
    const openTaskDetails = opts.openTaskDetails instanceof Set ? opts.openTaskDetails : null;
    if (!Array.isArray(tasks) || tasks.length === 0) {
      if (openTaskDetails) openTaskDetails.clear();
      return null;
    }
    const cls = opts.cls || {};
    const section = createSectionEl(cls, `執行中任務 (${tasks.length})`);
    const activeKeys = new Set();

    for (const task of tasks) {
      const taskKey = `${task.sessionId || ""}:${task.taskId || ""}`;
      activeKeys.add(taskKey);
      const card = document.createElement("div");
      card.className = cls.card || "card";

      const head = document.createElement("div");
      head.className = cls.row || "row";

      const title = document.createElement("div");
      title.className = cls.cardTitle || "card-title";
      title.textContent =
        (task.toolSummary && String(task.toolSummary).trim()) ||
        compactCommand(task.commandLine) ||
        "執行中指令";

      const killBtn = document.createElement("button");
      killBtn.type = "button";
      killBtn.className = btnClass(cls, "danger");
      killBtn.textContent = "終止";
      killBtn.addEventListener("click", async () => {
        await runAction(
          killBtn,
          () =>
            apiCall("/web/api/tasks/kill", "POST", {
              sessionId: task.sessionId,
              taskId: task.taskId,
            }),
          opts,
        );
      });
      head.append(title, killBtn);
      card.appendChild(head);

      const metaRow = document.createElement("div");
      metaRow.className = cls.row || "row";
      const statusTag = document.createElement("span");
      statusTag.className = `${cls.stepStatus || "badge"} in_progress`;
      statusTag.textContent = task.backgrounded ? "背景執行" : "執行中";
      const meta = document.createElement("span");
      meta.className = cls.muted || "muted";
      meta.textContent = `${Math.round((task.elapsedMs || 0) / 1000)}s · ${shortTaskId(task.taskId)}`;
      metaRow.append(statusTag, meta);
      card.appendChild(metaRow);

      const progWrap = document.createElement("div");
      progWrap.className = cls.progressWrap || "progress-wrap";
      const track = document.createElement("div");
      track.className = cls.progressTrack || "progress-track";
      const fill = document.createElement("div");
      fill.className = `${cls.progressFill || "progress-fill"} indeterminate`;
      track.appendChild(fill);
      progWrap.appendChild(track);
      card.appendChild(progWrap);

      const tail = tailOutput(task.last20Lines, 3);
      if (tail) {
        const tailPre = document.createElement("pre");
        tailPre.className = cls.taskTail || "task-tail";
        tailPre.textContent = tail;
        card.appendChild(tailPre);
      }

      if (task.commandLine) {
        const det = document.createElement("details");
        det.className = cls.taskDetails || "task-details";
        if (openTaskDetails && openTaskDetails.has(taskKey)) det.open = true;
        if (openTaskDetails) {
          det.addEventListener("toggle", () => {
            if (det.open) openTaskDetails.add(taskKey);
            else openTaskDetails.delete(taskKey);
          });
        }
        const sum = document.createElement("summary");
        sum.textContent = "查看完整指令";
        const pre = document.createElement("pre");
        pre.className = cls.codeBox || "code-box";
        pre.textContent = task.commandLine;
        det.append(sum, pre);
        card.appendChild(det);
      }

      section.appendChild(card);
    }

    if (openTaskDetails) {
      for (const k of [...openTaskDetails]) {
        if (!activeKeys.has(k)) openTaskDetails.delete(k);
      }
    }

    return section;
  }

  function renderRecentActivitySection(recentCalls, opts = {}) {
    const openRecentDetails = opts.openRecentDetails instanceof Set ? opts.openRecentDetails : null;
    if (!Array.isArray(recentCalls) || recentCalls.length === 0) {
      if (openRecentDetails) openRecentDetails.clear();
      return null;
    }
    const cls = opts.cls || {};
    const section = createSectionEl(cls, `最近動態 (${recentCalls.length})`);

    const card = document.createElement("div");
    card.className = cls.card || "card";

    // Lightweight stats strip computed from recentCalls
    const total = recentCalls.length;
    let errors = 0;
    let durationSum = 0;
    let durationCount = 0;
    for (const c of recentCalls) {
      if (c && c.isError) errors += 1;
      const ms = Number(c && c.durationMs);
      if (Number.isFinite(ms) && ms >= 0) {
        durationSum += ms;
        durationCount += 1;
      }
    }
    const ok = total - errors;
    const avgMs = durationCount > 0 ? durationSum / durationCount : 0;

    const statsBar = document.createElement("div");
    statsBar.className = cls.recentStats || "recent-stats";
    statsBar.append(document.createTextNode(`近 ${total} 次 · 成功 ${ok} · `));
    const errStat = document.createElement("span");
    if (errors > 0) errStat.className = cls.recentStatErr || "recent-stat-err";
    errStat.textContent = `失敗 ${errors}`;
    statsBar.append(
      errStat,
      document.createTextNode(` · 均 ${formatDuration(avgMs) || "0ms"}`),
    );
    card.appendChild(statsBar);

    const listEl = document.createElement("div");
    listEl.className = cls.recentList || "recent-list";

    const activeIds = new Set();
    const itemBaseCls = cls.recentItem || "recent-item";
    const triggerCls = cls.recentTrigger || "recent-trigger";
    const topCls = cls.recentTop || "recent-top";
    const dotBaseCls = cls.recentDot || "recent-dot";
    const labelCls = cls.recentLabel || "recent-label";
    const metaCls = cls.recentMeta || "recent-meta";
    const chevronCls = cls.recentChevron || "recent-chevron";
    const summaryCls = cls.recentSummary || "recent-summary";
    const detailCls = cls.recentDetail || "recent-detail";
    const subLabelCls = cls.recentSubLabel || "recent-sub-label";
    const codeCls = [cls.codeBox || "code-box", cls.recentCode || "recent-code"]
      .filter(Boolean)
      .join(" ");

    for (const c of recentCalls) {
      const itemKey = String(c.id);
      const isErr = Boolean(c.isError);
      const hasDetailText = typeof c.detail === "string" && c.detail.trim().length > 0;
      const hasOutputSnippet =
        typeof c.outputSnippet === "string" && c.outputSnippet.trim().length > 0;
      const expandable = hasDetailText || hasOutputSnippet;
      if (expandable) activeIds.add(itemKey);

      const container = document.createElement(expandable ? "details" : "div");
      container.className = isErr ? `${itemBaseCls} is-err` : itemBaseCls;

      if (expandable && openRecentDetails) {
        if (openRecentDetails.has(itemKey)) container.open = true;
        container.addEventListener("toggle", () => {
          if (container.open) openRecentDetails.add(itemKey);
          else openRecentDetails.delete(itemKey);
        });
      }

      const trigger = document.createElement(expandable ? "summary" : "div");
      trigger.className = triggerCls;

      const topRow = document.createElement("span");
      topRow.className = topCls;

      const dot = document.createElement("span");
      dot.className = isErr ? `${dotBaseCls} err` : dotBaseCls;

      const labelText = c.label || c.tool || "工具";
      const label = document.createElement("span");
      label.className = labelCls;
      label.textContent = labelText;

      const meta = document.createElement("span");
      meta.className = metaCls;
      meta.textContent = [formatDuration(c.durationMs), formatRelativeTime(c.createdAt)]
        .filter(Boolean)
        .join(" · ");

      topRow.append(dot, label, meta);

      if (expandable) {
        const chevron = document.createElement("span");
        chevron.className = chevronCls;
        chevron.setAttribute("aria-hidden", "true");
        chevron.textContent = "▸";
        topRow.appendChild(chevron);
      }

      trigger.appendChild(topRow);

      const summaryText = typeof c.summary === "string" ? c.summary.trim() : "";
      if (summaryText.length > 0 && summaryText !== labelText) {
        const summary = document.createElement("span");
        summary.className = summaryCls;
        summary.textContent = summaryText;
        summary.title = summaryText;
        trigger.appendChild(summary);
      }

      container.appendChild(trigger);

      if (expandable) {
        const detailBox = document.createElement("div");
        detailBox.className = detailCls;

        if (hasDetailText) {
          const detailLabel = document.createElement("div");
          detailLabel.className = subLabelCls;
          detailLabel.textContent = "執行內容";
          const detailPre = document.createElement("pre");
          detailPre.className = codeCls;
          detailPre.textContent = c.detail;
          detailBox.append(detailLabel, detailPre);
        }

        if (hasOutputSnippet) {
          const outLabel = document.createElement("div");
          outLabel.className = subLabelCls;
          outLabel.textContent = isErr ? "錯誤輸出" : "結果預覽";
          const outPre = document.createElement("pre");
          outPre.className = isErr ? `${codeCls} is-err` : codeCls;
          outPre.textContent = c.outputSnippet;
          detailBox.append(outLabel, outPre);
        }

        container.appendChild(detailBox);
      }

      listEl.appendChild(container);
    }

    if (openRecentDetails) {
      for (const k of [...openRecentDetails]) {
        if (!activeIds.has(k)) openRecentDetails.delete(k);
      }
    }

    card.appendChild(listEl);
    section.appendChild(card);
    return section;
  }

  function renderPreviewsSection(previews, opts = {}) {
    if (!Array.isArray(previews) || previews.length === 0) return null;
    const cls = opts.cls || {};
    const includeDimensions = Boolean(opts.includeDimensions);
    const section = createSectionEl(cls, `預覽截圖 (${previews.length})`);

    for (const pv of previews) {
      const card = document.createElement("div");
      card.className = cls.card || "card";

      const targetUrl = isSafeHttpUrl(pv.previewUrl)
        ? pv.previewUrl
        : isSafeHttpUrl(pv.imageUrl)
          ? pv.imageUrl
          : null;

      if (targetUrl) {
        const link = document.createElement("a");
        link.className = cls.link || "link";
        link.href = targetUrl;
        link.target = "_blank";
        link.rel = "noopener noreferrer";
        link.textContent = pv.title || pv.fileName || pv.id;
        card.appendChild(link);
      } else {
        const label = document.createElement("div");
        label.className = cls.cardTitle || "card-title";
        label.textContent = pv.title || pv.fileName || pv.id;
        card.appendChild(label);
      }

      const dims = includeDimensions && pv.width && pv.height ? `${pv.width}x${pv.height}` : "";
      const auditText =
        pv.visualAudit && typeof pv.visualAudit.summary === "string"
          ? `視覺檢查：${pv.visualAudit.summary}`
          : "";
      const metaText = [dims, auditText].filter(Boolean).join(" ｜ ");
      if (metaText) {
        const meta = document.createElement("div");
        meta.className = cls.muted || "muted";
        meta.textContent = metaText;
        card.appendChild(meta);
      }

      section.appendChild(card);
    }

    return section;
  }

  globalThis.DevSpaceSharedUI = {
    POLL_INTERVAL_MS,
    PROFILES,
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
  };
})();
