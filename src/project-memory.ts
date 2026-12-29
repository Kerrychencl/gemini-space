import { randomBytes } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { basename, dirname, join, relative, resolve } from "node:path";
import { AgyToolExecutionError } from "./agy-tool-schemas.js";
import { redactSecrets } from "./security.js";

export const MAX_MEMORY_TOPIC_LEN = 48;
export const MAX_MEMORY_FILE_BYTES = 64 * 1024;
export const MAX_MEMORY_READ_CHARS = 8_000;
export const MEMORY_TOPIC_RE = /^[a-z0-9][a-z0-9_-]{0,47}$/;

export function sanitizeMemoryTopic(raw?: string): string {
  if (typeof raw !== "string") return "global";
  let cleaned = raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, "_")
    .replace(/^[_-]+|[_-]+$/g, "");

  if (cleaned.length > MAX_MEMORY_TOPIC_LEN) {
    cleaned = cleaned.slice(0, MAX_MEMORY_TOPIC_LEN).replace(/[_-]+$/g, "");
  }

  if (!cleaned || !MEMORY_TOPIC_RE.test(cleaned)) {
    return "global";
  }
  return cleaned;
}

export class ProjectMemoryStore {
  private readonly memoryDir: string;

  constructor(stateDir: string) {
    this.memoryDir = resolve(stateDir, "memory");
  }

  private resolveTopicFile(rawTopic?: string): { topic: string; filePath: string } {
    const topic = sanitizeMemoryTopic(rawTopic);
    const fileName = `${topic}.md`;
    const filePath = resolve(this.memoryDir, fileName);

    if (
      dirname(filePath) !== this.memoryDir ||
      basename(filePath) !== fileName ||
      relative(this.memoryDir, filePath) !== fileName
    ) {
      throw new AgyToolExecutionError(`Invalid memory topic path for "${topic}".`);
    }

    return { topic, filePath };
  }

  private writeAtomic(filePath: string, topic: string, content: string): number {
    const bytes = Buffer.byteLength(content, "utf8");
    if (bytes > MAX_MEMORY_FILE_BYTES) {
      throw new AgyToolExecutionError(
        `Memory topic "${topic}" exceeds maximum size of ${MAX_MEMORY_FILE_BYTES} bytes (${bytes} bytes).`,
      );
    }

    mkdirSync(this.memoryDir, { recursive: true, mode: 0o700 });
    const tmpPath = join(this.memoryDir, `.${topic}.${randomBytes(6).toString("hex")}.tmp`);
    try {
      writeFileSync(tmpPath, content, { encoding: "utf8", mode: 0o600 });
      renameSync(tmpPath, filePath);
    } catch (err) {
      try {
        rmSync(tmpPath, { force: true });
      } catch {
        // Ignore cleanup errors.
      }
      throw err;
    }
    return bytes;
  }

  listTopics(): string[] {
    if (!existsSync(this.memoryDir)) return [];
    const entries = readdirSync(this.memoryDir, { withFileTypes: true });
    const topics: string[] = [];
    for (const entry of entries) {
      if (!entry.isFile() || !entry.name.endsWith(".md")) continue;
      const stem = entry.name.slice(0, -3);
      if (MEMORY_TOPIC_RE.test(stem)) {
        topics.push(stem);
      }
    }
    return topics.sort();
  }

  read(topic?: string): {
    topic: string;
    exists: boolean;
    content: string;
    truncated: boolean;
    bytes: number;
  } {
    const resolved = this.resolveTopicFile(topic);
    if (!existsSync(resolved.filePath)) {
      return {
        topic: resolved.topic,
        exists: false,
        content: "",
        truncated: false,
        bytes: 0,
      };
    }

    const raw = readFileSync(resolved.filePath, "utf8");
    const bytes = Buffer.byteLength(raw, "utf8");
    const redacted = redactSecrets(raw, "output");
    if (redacted.length > MAX_MEMORY_READ_CHARS) {
      return {
        topic: resolved.topic,
        exists: true,
        content: redacted.slice(-MAX_MEMORY_READ_CHARS),
        truncated: true,
        bytes,
      };
    }
    return {
      topic: resolved.topic,
      exists: true,
      content: redacted,
      truncated: false,
      bytes,
    };
  }

  append(
    topic: string | undefined,
    content: string,
  ): { topic: string; bytes: number; path: string } {
    const redacted = redactSecrets(content, "output").trim();
    if (!redacted) {
      throw new AgyToolExecutionError("Memory content to append must be non-empty.");
    }

    const resolved = this.resolveTopicFile(topic);
    let existing = "";
    if (existsSync(resolved.filePath)) {
      existing = readFileSync(resolved.filePath, "utf8");
    }

    const next = existing.trim().length > 0
      ? `${existing.replace(/\s+$/, "")}\n\n${redacted}\n`
      : `${redacted}\n`;

    const bytes = this.writeAtomic(resolved.filePath, resolved.topic, next);
    return {
      topic: resolved.topic,
      bytes,
      path: resolved.filePath,
    };
  }

  replace(
    topic: string | undefined,
    content: string,
  ): { topic: string; bytes: number; path: string } {
    const redacted = redactSecrets(content, "output");
    const resolved = this.resolveTopicFile(topic);
    const bytes = this.writeAtomic(resolved.filePath, resolved.topic, redacted);
    return {
      topic: resolved.topic,
      bytes,
      path: resolved.filePath,
    };
  }

  remove(topic: string): { topic: string; deleted: boolean } {
    const resolved = this.resolveTopicFile(topic);
    if (!existsSync(resolved.filePath)) {
      return { topic: resolved.topic, deleted: false };
    }
    rmSync(resolved.filePath, { force: true });
    return { topic: resolved.topic, deleted: true };
  }
}
