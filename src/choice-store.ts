import { randomBytes } from "node:crypto";
import { AgyToolExecutionError } from "./agy-tool-schemas.js";
import { redactSecrets } from "./security.js";

export const MAX_CHOICE_PROMPTS = 30;
export const MAX_CHOICE_QUESTIONS = 8;
export const MAX_CHOICE_OPTIONS = 12;
export const MAX_CHOICE_TEXT_CHARS = 300;
export const DEFAULT_CHOICE_WAIT_MS = 45_000;
export const MAX_CHOICE_WAIT_MS = 55_000;
export const DEFAULT_CHOICE_TTL_MS = 10 * 60 * 1000;

export interface ChoiceQuestion {
  question: string;
  options: string[];
  multiSelect?: boolean;
}

export interface ChoiceAnswer {
  question: string;
  selected: string[];
  customText?: string;
}

export type ChoicePromptStatus = "pending" | "answered" | "cancelled";

export interface ChoicePrompt {
  id: string;
  sessionId: string;
  title: string;
  questions: ChoiceQuestion[];
  allowCustom: boolean;
  status: ChoicePromptStatus;
  createdAt: string;
  answeredAt?: string;
  answers?: ChoiceAnswer[];
  note?: string;
}

export interface CreateChoicePromptInput {
  sessionId: string;
  title?: string;
  questions: ReadonlyArray<{
    question: string;
    options: ReadonlyArray<string>;
    multiSelect?: boolean;
  }>;
  allowCustom?: boolean;
}

export interface AnswerChoicePromptInput {
  answers?: ReadonlyArray<{
    question: string;
    selected?: ReadonlyArray<string>;
    customText?: string;
  }>;
  note?: string;
  cancelled?: boolean;
}

export interface ChoiceUpdateEvent {
  action: "created" | "answered" | "cancelled";
  prompt: ChoicePrompt;
  pending: ChoicePrompt[];
}

export type ChoiceUpdateListener = (event: ChoiceUpdateEvent) => void;

function sanitizeChoiceText(raw: string): string {
  const cleaned = redactSecrets(raw.replace(/\r?\n+/g, " ").trim(), "output");
  if (cleaned.length <= MAX_CHOICE_TEXT_CHARS) return cleaned;
  return `${cleaned.slice(0, MAX_CHOICE_TEXT_CHARS - 1)}…`;
}

function cloneQuestion(q: ChoiceQuestion): ChoiceQuestion {
  const cloned: ChoiceQuestion = {
    question: q.question,
    options: [...q.options],
  };
  if (q.multiSelect !== undefined) {
    cloned.multiSelect = q.multiSelect;
  }
  return cloned;
}

function cloneAnswer(a: ChoiceAnswer): ChoiceAnswer {
  const cloned: ChoiceAnswer = {
    question: a.question,
    selected: [...a.selected],
  };
  if (a.customText !== undefined) {
    cloned.customText = a.customText;
  }
  return cloned;
}

function clonePrompt(prompt: ChoicePrompt): ChoicePrompt {
  const cloned: ChoicePrompt = {
    id: prompt.id,
    sessionId: prompt.sessionId,
    title: prompt.title,
    questions: prompt.questions.map(cloneQuestion),
    allowCustom: prompt.allowCustom,
    status: prompt.status,
    createdAt: prompt.createdAt,
  };
  if (prompt.answeredAt !== undefined) {
    cloned.answeredAt = prompt.answeredAt;
  }
  if (prompt.answers !== undefined) {
    cloned.answers = prompt.answers.map(cloneAnswer);
  }
  if (prompt.note !== undefined) {
    cloned.note = prompt.note;
  }
  return cloned;
}

export class ChoiceStore {
  private readonly prompts = new Map<string, ChoicePrompt>();
  private readonly expiresAtById = new Map<string, number>();
  private readonly listeners = new Set<ChoiceUpdateListener>();
  private readonly waiters = new Map<string, Set<(prompt: ChoicePrompt) => void>>();
  private readonly ttlMs: number;

  constructor(options?: { ttlMs?: number }) {
    const rawTtl = options?.ttlMs;
    this.ttlMs = typeof rawTtl === "number" && Number.isFinite(rawTtl) && rawTtl > 0
      ? rawTtl
      : DEFAULT_CHOICE_TTL_MS;
  }

  subscribe(listener: ChoiceUpdateListener): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  private emit(action: "created" | "answered" | "cancelled", prompt: ChoicePrompt): void {
    if (this.listeners.size === 0) return;
    const event: ChoiceUpdateEvent = {
      action,
      prompt: clonePrompt(prompt),
      pending: this.listPending(),
    };
    for (const listener of [...this.listeners]) {
      try {
        listener(event);
      } catch {
        // Never allow UI listeners to break tool execution.
      }
    }
  }

  private pruneExpired(now = Date.now()): void {
    const expired: ChoicePrompt[] = [];
    for (const [id, prompt] of this.prompts) {
      if (prompt.status !== "pending") continue;
      const expiresAt = this.expiresAtById.get(id);
      if (expiresAt !== undefined && now >= expiresAt) {
        prompt.status = "cancelled";
        prompt.answeredAt = new Date(now).toISOString();
        prompt.note = prompt.note || "Expired";
        this.expiresAtById.delete(id);
        expired.push(prompt);
      }
    }
    for (const prompt of expired) {
      this.wakeWaiters(prompt.id, prompt);
      this.emit("cancelled", prompt);
    }
  }

  private evictExcessPrompts(): void {
    if (this.prompts.size <= MAX_CHOICE_PROMPTS) return;
    for (const [id, prompt] of this.prompts) {
      if (this.prompts.size <= MAX_CHOICE_PROMPTS) break;
      if (prompt.status !== "pending") {
        this.prompts.delete(id);
        this.expiresAtById.delete(id);
      }
    }
    if (this.prompts.size <= MAX_CHOICE_PROMPTS) return;
    const evictedPending: ChoicePrompt[] = [];
    const nowIso = new Date().toISOString();
    for (const [id, prompt] of this.prompts) {
      if (this.prompts.size <= MAX_CHOICE_PROMPTS) break;
      if (prompt.status === "pending") {
        prompt.status = "cancelled";
        prompt.answeredAt = nowIso;
        prompt.note = prompt.note || "Evicted";
        this.prompts.delete(id);
        this.expiresAtById.delete(id);
        evictedPending.push(prompt);
      }
    }
    for (const prompt of evictedPending) {
      this.wakeWaiters(prompt.id, prompt);
      this.emit("cancelled", prompt);
    }
  }

  private generateId(): string {
    for (let attempt = 0; attempt < 8; attempt++) {
      const id = `ask_${randomBytes(4).toString("hex")}`;
      if (!this.prompts.has(id)) return id;
    }
    return `ask_${randomBytes(6).toString("hex")}`;
  }

  createPrompt(input: CreateChoicePromptInput): ChoicePrompt {
    const now = Date.now();
    this.pruneExpired(now);
    const sessionId = sanitizeChoiceText(input.sessionId || "default") || "default";
    const title = input.title !== undefined ? sanitizeChoiceText(input.title) : "";

    if (!Array.isArray(input.questions) || input.questions.length === 0) {
      throw new AgyToolExecutionError("Choice prompt requires at least one question.");
    }

    const questions: ChoiceQuestion[] = [];
    for (const rawQuestion of input.questions.slice(0, MAX_CHOICE_QUESTIONS)) {
      const question = sanitizeChoiceText(String(rawQuestion.question ?? ""));
      if (!question) {
        throw new AgyToolExecutionError("Choice question text must be non-empty.");
      }
      if (!Array.isArray(rawQuestion.options) || rawQuestion.options.length === 0) {
        throw new AgyToolExecutionError(`Choice question "${question}" requires at least one option.`);
      }
      const options = (rawQuestion.options as ReadonlyArray<string>)
        .slice(0, MAX_CHOICE_OPTIONS)
        .map((opt: string) => sanitizeChoiceText(String(opt ?? "")))
        .filter((opt: string) => opt.length > 0);
      if (options.length === 0) {
        throw new AgyToolExecutionError(`Choice question "${question}" must have at least one non-empty option.`);
      }
      const normalized: ChoiceQuestion = { question, options };
      if (rawQuestion.multiSelect !== undefined) {
        normalized.multiSelect = Boolean(rawQuestion.multiSelect);
      }
      questions.push(normalized);
    }

    const prompt: ChoicePrompt = {
      id: this.generateId(),
      sessionId,
      title,
      questions,
      allowCustom: input.allowCustom ?? true,
      status: "pending",
      createdAt: new Date(now).toISOString(),
    };

    this.prompts.set(prompt.id, prompt);
    this.expiresAtById.set(prompt.id, now + this.ttlMs);
    this.evictExcessPrompts();
    this.emit("created", prompt);
    return clonePrompt(prompt);
  }

  getPrompt(id: string): ChoicePrompt | null {
    this.pruneExpired();
    const prompt = this.prompts.get(id);
    return prompt ? clonePrompt(prompt) : null;
  }

  listPending(): ChoicePrompt[] {
    this.pruneExpired();
    const result: ChoicePrompt[] = [];
    for (const prompt of this.prompts.values()) {
      if (prompt.status === "pending") {
        result.push(clonePrompt(prompt));
      }
    }
    return result;
  }

  waitForPrompt(id: string, waitMs = DEFAULT_CHOICE_WAIT_MS, signal?: AbortSignal): Promise<ChoicePrompt> {
    this.pruneExpired();
    const existing = this.prompts.get(id);
    if (!existing) {
      return Promise.reject(new AgyToolExecutionError(`Choice prompt not found: ${id}`));
    }
    if (existing.status !== "pending" || signal?.aborted) {
      return Promise.resolve(clonePrompt(existing));
    }

    const normalizedWait = Number.isFinite(waitMs) ? Math.floor(waitMs) : DEFAULT_CHOICE_WAIT_MS;
    const clampedMs = Math.max(100, Math.min(MAX_CHOICE_WAIT_MS, normalizedWait));

    return new Promise<ChoicePrompt>((resolve) => {
      let settled = false;

      const finish = (latest?: ChoicePrompt): void => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (signal) {
          signal.removeEventListener("abort", onAbort);
        }
        const set = this.waiters.get(id);
        if (set) {
          set.delete(onWake);
          if (set.size === 0) {
            this.waiters.delete(id);
          }
        }
        const current = latest ?? this.prompts.get(id) ?? existing;
        resolve(clonePrompt(current));
      };

      const onWake = (updated: ChoicePrompt): void => {
        finish(updated);
      };

      const onAbort = (): void => {
        finish();
      };

      let set = this.waiters.get(id);
      if (!set) {
        set = new Set();
        this.waiters.set(id, set);
      }
      set.add(onWake);

      const timer = setTimeout(() => finish(), clampedMs);
      if (signal) {
        signal.addEventListener("abort", onAbort, { once: true });
      }
    });
  }

  answerPrompt(
    id: string,
    input: AnswerChoicePromptInput,
  ): { ok: boolean; status: ChoicePromptStatus | "not_found"; prompt?: ChoicePrompt } {
    this.pruneExpired();
    const prompt = this.prompts.get(id);
    if (!prompt) {
      return { ok: false, status: "not_found" };
    }
    if (prompt.status !== "pending") {
      return { ok: false, status: prompt.status, prompt: clonePrompt(prompt) };
    }

    if (typeof input.note === "string" && input.note.trim().length > 0) {
      prompt.note = sanitizeChoiceText(input.note);
    }

    if (input.cancelled) {
      prompt.status = "cancelled";
      prompt.answeredAt = new Date().toISOString();
    } else {
      const answers: ChoiceAnswer[] = [];
      if (Array.isArray(input.answers)) {
        for (const rawAnswer of input.answers.slice(0, MAX_CHOICE_QUESTIONS)) {
          const question = sanitizeChoiceText(String(rawAnswer.question ?? ""));
          const selected = Array.isArray(rawAnswer.selected)
            ? (rawAnswer.selected as ReadonlyArray<string>)
                .slice(0, MAX_CHOICE_OPTIONS)
                .map((s: string) => sanitizeChoiceText(String(s ?? "")))
                .filter((s: string) => s.length > 0)
            : [];
          const normalized: ChoiceAnswer = { question, selected };
          if (typeof rawAnswer.customText === "string" && rawAnswer.customText.trim().length > 0) {
            normalized.customText = sanitizeChoiceText(rawAnswer.customText);
          }
          answers.push(normalized);
        }
      }
      prompt.status = "answered";
      prompt.answeredAt = new Date().toISOString();
      prompt.answers = answers;
    }

    this.expiresAtById.delete(id);
    this.wakeWaiters(id, prompt);
    this.evictExcessPrompts();
    this.emit(prompt.status, prompt);

    return { ok: true, status: prompt.status, prompt: clonePrompt(prompt) };
  }

  private wakeWaiters(id: string, prompt: ChoicePrompt): void {
    const set = this.waiters.get(id);
    if (!set) return;
    const callbacks = [...set];
    this.waiters.delete(id);
    for (const cb of callbacks) {
      try {
        cb(prompt);
      } catch {
        // Ignore waiter errors.
      }
    }
  }

  close(): void {
    for (const [id, set] of [...this.waiters.entries()]) {
      const prompt = this.prompts.get(id);
      const callbacks = [...set];
      this.waiters.delete(id);
      if (!prompt) continue;
      for (const cb of callbacks) {
        try {
          cb(prompt);
        } catch {
          // Ignore waiter errors on shutdown.
        }
      }
    }
    this.waiters.clear();
  }
}

export function formatChoicePromptText(prompt: ChoicePrompt): string {
  const lines: string[] = [];
  const header = prompt.title ? `${prompt.title} (${prompt.id})` : prompt.id;
  lines.push(`Choice Prompt: ${header} [${prompt.status}]`);

  if (prompt.questions.length > 0) {
    lines.push("Questions:");
    prompt.questions.forEach((q, idx) => {
      const mode = q.multiSelect ? " (multi-select)" : "";
      lines.push(`  ${idx + 1}. ${q.question}${mode}: ${q.options.join(" | ")}`);
    });
  }

  if (prompt.answers && prompt.answers.length > 0) {
    lines.push("Answers:");
    for (const ans of prompt.answers) {
      const parts: string[] = [];
      if (ans.selected.length > 0) parts.push(ans.selected.join(", "));
      if (ans.customText) parts.push(`custom: "${ans.customText}"`);
      const value = parts.length > 0 ? parts.join("; ") : "(none)";
      lines.push(`  - ${ans.question || "Response"}: ${value}`);
    }
  }

  if (prompt.note) {
    lines.push(`Note: ${prompt.note}`);
  }

  return lines.join("\n");
}
