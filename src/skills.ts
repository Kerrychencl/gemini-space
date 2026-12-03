import { existsSync, readdirSync, readFileSync, statSync, watch, type FSWatcher } from "node:fs";
import { homedir } from "node:os";
import { basename, join, resolve } from "node:path";
import { expandHomePath } from "./path-utils.js";

export interface DiscoveredSkill {
  name: string;
  description: string;
  path: string;
}

export interface SkillsDiscoveryConfig {
  enabled: boolean;
  paths: string[];
}

const MAX_DESCRIPTION_CHARS = 160;
const MAX_SKILLS_PROMPT_CHARS = 4_500;

export function resolveSkillCandidateRoots(config: SkillsDiscoveryConfig): string[] {
  const home = homedir();
  const raw = [
    ...config.paths.map((p) => resolve(expandHomePath(p))),
    join(home, ".agents", "skills"),
    join(home, ".claude", "skills"),
    join(home, ".codex", "skills"),
    join(home, ".devspace", "skills"),
  ];
  return Array.from(new Set(raw));
}

export function discoverLocalSkills(config: SkillsDiscoveryConfig): DiscoveredSkill[] {
  if (!config.enabled) return [];

  const candidates = resolveSkillCandidateRoots(config);
  const skillsByName = new Map<string, DiscoveredSkill>();

  for (const root of candidates) {
    if (!existsSync(root)) continue;

    let entries: string[];
    try {
      entries = readdirSync(root).sort();
    } catch {
      continue;
    }

    for (const entry of entries) {
      if (entry.startsWith(".")) continue;
      const skillDir = join(root, entry);
      try {
        if (!statSync(skillDir).isDirectory()) continue;
      } catch {
        continue;
      }

      const skillFile = join(skillDir, "SKILL.md");
      if (!existsSync(skillFile)) continue;

      try {
        const parsed = parseSkillMarkdown(readFileSync(skillFile, "utf8"), basename(skillDir), skillFile);
        if (!skillsByName.has(parsed.name)) {
          skillsByName.set(parsed.name, parsed);
        }
      } catch {
        // Ignore malformed SKILL.md files so startup never fails.
      }
    }
  }

  return [...skillsByName.values()];
}

export class SkillRegistry {
  private skills: DiscoveredSkill[] = [];
  private fingerprint = "";
  private readonly watchers = new Map<string, FSWatcher>();
  private debounceTimer: NodeJS.Timeout | undefined;
  private closed = false;

  constructor(private readonly config: SkillsDiscoveryConfig) {
    this.refresh();
    this.syncWatchers();
  }

  getSkills(): DiscoveredSkill[] {
    if (!this.config.enabled) return [];
    const currentFp = this.computeFingerprint();
    if (currentFp !== this.fingerprint) {
      this.refresh(currentFp);
      this.syncWatchers();
    }
    return this.skills;
  }

  getInstructionsSection(): string {
    return formatSkillsForInstructions(this.getSkills());
  }

  close(): void {
    this.closed = true;
    if (this.debounceTimer) {
      clearTimeout(this.debounceTimer);
      this.debounceTimer = undefined;
    }
    for (const watcher of this.watchers.values()) {
      try {
        watcher.close();
      } catch {
        // ignore
      }
    }
    this.watchers.clear();
  }

  private computeFingerprint(): string {
    if (!this.config.enabled) return "disabled";
    const roots = resolveSkillCandidateRoots(this.config);
    const parts: string[] = [];

    for (const root of roots) {
      try {
        const st = statSync(root);
        parts.push(`R:${root}:${st.mtimeMs}`);
        const entries = readdirSync(root).sort();
        for (const entry of entries) {
          if (entry.startsWith(".")) continue;
          const skillFile = join(root, entry, "SKILL.md");
          try {
            const fst = statSync(skillFile);
            if (fst.isFile()) {
              parts.push(`F:${skillFile}:${fst.mtimeMs}:${fst.size}`);
            }
          } catch {
            // missing SKILL.md
          }
        }
      } catch {
        parts.push(`R:${root}:missing`);
      }
    }
    return parts.join("|");
  }

  private refresh(knownFingerprint?: string): void {
    this.skills = discoverLocalSkills(this.config);
    this.fingerprint = knownFingerprint ?? this.computeFingerprint();
  }

  private scheduleRefresh(): void {
    if (this.closed) return;
    if (this.debounceTimer) clearTimeout(this.debounceTimer);
    this.debounceTimer = setTimeout(() => {
      this.debounceTimer = undefined;
      if (this.closed) return;
      this.refresh();
      this.syncWatchers();
    }, 300);
    this.debounceTimer.unref();
  }

  private syncWatchers(): void {
    if (this.closed || !this.config.enabled) return;
    const roots = resolveSkillCandidateRoots(this.config);
    for (const root of roots) {
      if (this.watchers.has(root) || !existsSync(root)) continue;
      try {
        const watcher = watch(root, { persistent: false }, () => {
          this.scheduleRefresh();
        });
        watcher.unref?.();
        watcher.on("error", () => {
          this.watchers.delete(root);
          try {
            watcher.close();
          } catch {
            // ignore
          }
        });
        this.watchers.set(root, watcher);
      } catch {
        // Ignore watch errors on unsupported filesystems or non-existent dirs
      }
    }
  }
}

export function formatSkillsForInstructions(skills: readonly DiscoveredSkill[]): string {
  if (skills.length === 0) return "";

  const lines: string[] = [
    "Available local skills (when a task matches a skill, read its SKILL.md with read_file first):",
  ];
  let totalChars = lines[0]!.length;

  for (const skill of skills) {
    const desc = skill.description.length > MAX_DESCRIPTION_CHARS
      ? `${skill.description.slice(0, MAX_DESCRIPTION_CHARS - 1)}…`
      : skill.description;
    const line = desc
      ? `- ${skill.name} (${skill.path}): ${desc}`
      : `- ${skill.name} (${skill.path})`;
    if (totalChars + line.length + 1 > MAX_SKILLS_PROMPT_CHARS) break;
    lines.push(line);
    totalChars += line.length + 1;
  }

  return lines.join("\n");
}

function parseSkillMarkdown(raw: string, fallbackName: string, skillPath: string): DiscoveredSkill {
  const normalized = raw.replace(/\r\n/g, "\n");
  if (!normalized.startsWith("---\n")) {
    return { name: fallbackName, description: firstParagraph(normalized), path: skillPath };
  }

  const endIdx = normalized.indexOf("\n---\n", 4);
  if (endIdx < 0) {
    return { name: fallbackName, description: firstParagraph(normalized), path: skillPath };
  }

  const frontmatter = normalized.slice(4, endIdx);
  const body = normalized.slice(endIdx + 5);
  let name = fallbackName;
  let description = "";

  const lines = frontmatter.split("\n");
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i]!;
    const match = line.match(/^([A-Za-z0-9_-]+):\s*(.*)$/);
    if (!match) continue;
    const key = match[1]!;
    let value = match[2]!.trim();

    if (value === "|" || value === ">" || value === "|-" || value === ">-") {
      const blockLines: string[] = [];
      while (i + 1 < lines.length && /^\s+/.test(lines[i + 1]!)) {
        i += 1;
        blockLines.push(lines[i]!.trim());
      }
      value = blockLines.join(" ");
    } else {
      value = stripQuotes(value);
    }

    if (key === "name" && value) name = value;
    if (key === "description" && value) description = value;
  }

  if (!description) {
    description = firstParagraph(body);
  }

  return {
    name,
    description: description.replace(/\s+/g, " ").trim(),
    path: skillPath,
  };
}

function stripQuotes(s: string): string {
  if ((s.startsWith("\"") && s.endsWith("\"")) || (s.startsWith("'") && s.endsWith("'"))) {
    return s.slice(1, -1);
  }
  return s;
}

function firstParagraph(text: string): string {
  for (const line of text.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    return trimmed;
  }
  return "";
}
