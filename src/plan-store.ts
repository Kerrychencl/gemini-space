import { AgyToolExecutionError } from "./agy-tool-schemas.js";
import { redactSecrets } from "./security.js";

export const PLAN_STEP_STATUSES = [
  "pending",
  "in_progress",
  "done",
  "skipped",
  "failed",
] as const;

export type PlanStepStatus = (typeof PLAN_STEP_STATUSES)[number];

export const MAX_PLAN_STEPS = 25;
export const MAX_PLAN_FINDINGS = 25;
export const MAX_PLAN_FIELD_CHARS = 300;
const MAX_ACTIVE_PLANS = 100;

export interface PlanStep {
  title: string;
  status: PlanStepStatus;
  note?: string;
}

export interface SessionPlan {
  sessionId: string;
  goal: string;
  steps: PlanStep[];
  findings: string[];
  updatedAt: string;
}

export interface SetPlanInput {
  goal?: string;
  steps?: ReadonlyArray<{ title: string; status: string; note?: string }>;
  findings?: ReadonlyArray<string>;
}

export interface PlanUpdateEvent {
  action: "set" | "clear";
  sessionId: string;
  plan: SessionPlan | null;
  plans: SessionPlan[];
}

export type PlanUpdateListener = (event: PlanUpdateEvent) => void;

const VALID_STATUS_SET = new Set<string>(PLAN_STEP_STATUSES);

function sanitizeField(raw: string): string {
  const cleaned = redactSecrets(raw.replace(/\r?\n+/g, " ").trim());
  if (cleaned.length <= MAX_PLAN_FIELD_CHARS) return cleaned;
  return `${cleaned.slice(0, MAX_PLAN_FIELD_CHARS - 1)}…`;
}

function clonePlan(plan: SessionPlan): SessionPlan {
  return {
    sessionId: plan.sessionId,
    goal: plan.goal,
    steps: plan.steps.map((s) => (s.note !== undefined ? { ...s } : { title: s.title, status: s.status })),
    findings: [...plan.findings],
    updatedAt: plan.updatedAt,
  };
}

export class PlanStore {
  private readonly plans = new Map<string, SessionPlan>();
  private readonly listeners = new Set<PlanUpdateListener>();

  subscribe(listener: PlanUpdateListener): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  private emit(action: "set" | "clear", sessionId: string, plan: SessionPlan | null): void {
    if (this.listeners.size === 0) return;
    const event: PlanUpdateEvent = {
      action,
      sessionId,
      plan: plan ? clonePlan(plan) : null,
      plans: this.listActive(),
    };
    for (const listener of [...this.listeners]) {
      try {
        listener(event);
      } catch {
        // Never allow UI listeners to break tool execution.
      }
    }
  }

  set(sessionId: string, input: SetPlanInput): SessionPlan {
    const key = sessionId.trim() || "default";
    const existing = this.plans.get(key);

    const goal = input.goal !== undefined
      ? sanitizeField(input.goal)
      : (existing?.goal ?? "");

    let steps: PlanStep[];
    if (input.steps !== undefined) {
      steps = [];
      for (const rawStep of input.steps.slice(0, MAX_PLAN_STEPS)) {
        const status = rawStep.status;
        if (!VALID_STATUS_SET.has(status)) {
          throw new AgyToolExecutionError(
            `Invalid plan step status "${String(status)}". Expected one of: ${PLAN_STEP_STATUSES.join(", ")}`,
          );
        }
        const title = sanitizeField(rawStep.title);
        if (!title) {
          throw new AgyToolExecutionError("Plan step Title must be a non-empty string.");
        }
        const step: PlanStep = {
          title,
          status: status as PlanStepStatus,
        };
        if (typeof rawStep.note === "string" && rawStep.note.trim().length > 0) {
          step.note = sanitizeField(rawStep.note);
        }
        steps.push(step);
      }
    } else {
      steps = existing ? existing.steps.map((s) => ({ ...s })) : [];
    }

    let findings: string[];
    if (input.findings !== undefined) {
      findings = input.findings
        .slice(0, MAX_PLAN_FINDINGS)
        .map((f) => sanitizeField(f))
        .filter((f) => f.length > 0);
    } else {
      findings = existing ? [...existing.findings] : [];
    }

    const plan: SessionPlan = {
      sessionId: key,
      goal,
      steps,
      findings,
      updatedAt: new Date().toISOString(),
    };

    // Refresh insertion order for LRU eviction if needed
    this.plans.delete(key);
    this.plans.set(key, plan);
    while (this.plans.size > MAX_ACTIVE_PLANS) {
      const oldestKey = this.plans.keys().next().value;
      if (oldestKey === undefined) break;
      this.plans.delete(oldestKey);
    }

    this.emit("set", key, plan);
    return clonePlan(plan);
  }

  get(sessionId: string): SessionPlan | null {
    const key = sessionId.trim() || "default";
    const plan = this.plans.get(key);
    return plan ? clonePlan(plan) : null;
  }

  clear(sessionId: string): boolean {
    const key = sessionId.trim() || "default";
    const existed = this.plans.delete(key);
    if (existed) {
      this.emit("clear", key, null);
    }
    return existed;
  }

  clearAll(): void {
    if (this.plans.size === 0) return;
    const keys = [...this.plans.keys()];
    this.plans.clear();
    for (const key of keys) {
      this.emit("clear", key, null);
    }
  }

  listActive(): SessionPlan[] {
    return [...this.plans.values()]
      .map(clonePlan)
      .sort((a, b) => Date.parse(b.updatedAt) - Date.parse(a.updatedAt));
  }
}

export function formatPlanText(plan: SessionPlan | null): string {
  if (!plan) {
    return "No active execution plan for this session.";
  }
  const lines: string[] = [];
  if (plan.goal) {
    lines.push(`Goal: ${plan.goal}`);
  }
  if (plan.steps.length > 0) {
    lines.push("Steps:");
    plan.steps.forEach((step, idx) => {
      const noteSuffix = step.note ? ` — ${step.note}` : "";
      lines.push(`  ${idx + 1}. [${step.status}] ${step.title}${noteSuffix}`);
    });
  } else {
    lines.push("Steps: (none)");
  }
  if (plan.findings.length > 0) {
    lines.push("Findings:");
    for (const f of plan.findings) {
      lines.push(`  - ${f}`);
    }
  }
  lines.push(`Updated: ${plan.updatedAt}`);
  return lines.join("\n");
}
