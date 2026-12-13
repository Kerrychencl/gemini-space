import { redactSecrets } from "./security.js";

export interface CompactOutputOptions {
  command?: string;
  exitCode?: number;
  maxChars?: number;
}

export interface CompactOutputResult {
  compacted: boolean;
  summary: string;
  originalChars: number;
  compactedChars: number;
  savedPct: number;
  framework: string;
}

const ANSI_CSI_RE = /\u001b\[[0-?]*[ -/]*[@-~]/g;
const ANSI_OSC_RE = /\u001b\][^\u0007\u001b]*(?:\u0007|\u001b\\)/g;
const ANSI_2BYTE_RE = /\u001b[@-Z\\-_]/g;

export function stripAnsiAndProgress(input: string): string {
  const noAnsi = input
    .replace(ANSI_OSC_RE, "")
    .replace(ANSI_CSI_RE, "")
    .replace(ANSI_2BYTE_RE, "");

  const normalized = noAnsi.replace(/\r\n/g, "\n");
  const rawLines = normalized.split("\n");
  const resolved: string[] = [];
  for (const line of rawLines) {
    if (!line.includes("\r")) {
      resolved.push(line);
      continue;
    }
    const parts = line.split("\r");
    let lastNonEmpty = "";
    for (let i = parts.length - 1; i >= 0; i -= 1) {
      if (parts[i]!.length > 0) {
        lastNonEmpty = parts[i]!;
        break;
      }
    }
    resolved.push(lastNonEmpty);
  }
  return resolved.join("\n");
}

function detectFramework(clean: string, command?: string): string {
  if (/(?:^|\n)(?:ℹ tests\b|not ok \d+|✖ )/m.test(clean) || (/(?:^|\n)✔ /m.test(clean) && /ℹ pass\b/.test(clean))) {
    return "node_test";
  }
  if (/error TS\d+:/m.test(clean)) {
    return "tsc";
  }
  if (
    /={3,}\s*test session starts\s*={3,}/i.test(clean)
    || /(?:^|\n)FAILED\s+\S+::/m.test(clean)
    || /={3,}\s*short test summary info\s*={3,}/i.test(clean)
  ) {
    return "pytest";
  }
  if (
    /(?:^|\n)\s*Test (?:Files|Suites)\s+/m.test(clean)
    || (/(?:^|\n)\s*(?:FAIL|PASS)\s+\S/m.test(clean) && /(?:Tests|Test Suites|Duration|Time):/m.test(clean))
  ) {
    return "vitest_jest";
  }
  if (/(?:^|\n)--- FAIL:\s/m.test(clean) || /(?:^|\n)(?:FAIL|ok)\t\S+/m.test(clean)) {
    return "go_test";
  }
  if (/(?:^|\n)error(?:\[E\d+\])?:/m.test(clean) || /(?:^|\n)test result:\s*(?:ok|FAILED)\./m.test(clean)) {
    return "cargo";
  }
  if (command) {
    if (/\btsc\b/i.test(command) && /\berror\b/i.test(clean)) return "tsc";
    if (/\bpytest\b/i.test(command)) return "pytest";
    if (/\b(?:vitest|jest)\b/i.test(command)) return "vitest_jest";
    if (/\bgo\s+test\b/i.test(command)) return "go_test";
    if (/\bcargo\b/i.test(command)) return "cargo";
  }
  return "generic";
}

function compactNodeTest(lines: string[]): string {
  const out: string[] = [];
  let inFailureBlock = false;
  let blockLines = 0;

  for (const line of lines) {
    const trimmed = line.trim();
    if (/^ℹ\s+(?:tests|suites|pass|fail|cancelled|skipped|todo|duration_ms)\b/.test(trimmed)) {
      inFailureBlock = false;
      out.push(line);
      continue;
    }
    if (/^(?:not ok \d+|✖ |failing tests:)/.test(trimmed)) {
      inFailureBlock = true;
      blockLines = 0;
      out.push(line);
      continue;
    }
    if (inFailureBlock) {
      if (trimmed === "" && blockLines > 0) {
        inFailureBlock = false;
        continue;
      }
      if (/^(?:ok \d+|✔ |▶ |ℹ )/.test(trimmed)) {
        inFailureBlock = false;
        continue;
      }
      if (blockLines < 12) {
        out.push(line);
        blockLines += 1;
      }
    }
  }

  return out.length > 0 ? out.join("\n") : compactGeneric(lines, 0);
}

function compactTsc(lines: string[]): string {
  const out: string[] = [];
  let errorCount = 0;
  let hasFoundSummary = false;
  let detailBudget = 0;

  for (const line of lines) {
    if (/error TS\d+:/.test(line)) {
      errorCount += 1;
      detailBudget = 2;
      out.push(line);
      continue;
    }
    if (/^Found \d+ error/i.test(line.trim())) {
      hasFoundSummary = true;
      detailBudget = 0;
      out.push(line);
      continue;
    }
    if (detailBudget > 0 && /^\s+\S/.test(line)) {
      out.push(line);
      detailBudget -= 1;
    } else {
      detailBudget = 0;
    }
  }

  if (errorCount > 0 && !hasFoundSummary) {
    out.push(`Found ${errorCount} TypeScript error(s).`);
  }
  return out.length > 0 ? out.join("\n") : compactGeneric(lines, 1);
}

function compactPytest(lines: string[]): string {
  const out: string[] = [];
  let inShortSummary = false;
  let eLines = 0;

  for (const line of lines) {
    const trimmed = line.trim();
    if (/^={3,}\s*short test summary info\s*={3,}$/i.test(trimmed)) {
      inShortSummary = true;
      out.push(line);
      continue;
    }
    if (inShortSummary) {
      out.push(line);
      continue;
    }
    if (/^FAILED\s+/.test(trimmed)) {
      out.push(line);
      continue;
    }
    if (/^E\s{2,}/.test(line) && eLines < 30) {
      out.push(line);
      eLines += 1;
      continue;
    }
    if (/^={3,}\s*.*\b(?:passed|failed|error|skipped)\b.*={3,}$/i.test(trimmed)) {
      out.push(line);
    }
  }

  return out.length > 0 ? out.join("\n") : compactGeneric(lines, 1);
}

function compactVitestJest(lines: string[]): string {
  const out: string[] = [];
  let inFailBlock = false;
  let failBudget = 0;

  for (const line of lines) {
    const trimmed = line.trim();
    if (/^(?:Test Files|Test Suites|Tests|Snapshots|Start at|Duration|Time):?/i.test(trimmed)) {
      inFailBlock = false;
      out.push(line);
      continue;
    }
    if (/^FAIL\s+\S/.test(trimmed) || /^[●×✕]\s+/.test(trimmed)) {
      inFailBlock = true;
      failBudget = 12;
      out.push(line);
      continue;
    }
    if (/^PASS\s+\S/.test(trimmed)) {
      inFailBlock = false;
      continue;
    }
    if (inFailBlock && failBudget > 0) {
      if (trimmed.length > 0) {
        out.push(line);
        failBudget -= 1;
      }
    }
  }

  return out.length > 0 ? out.join("\n") : compactGeneric(lines, 1);
}

function compactGoTest(lines: string[]): string {
  const out: string[] = [];
  let failBudget = 0;

  for (const line of lines) {
    const trimmed = line.trim();
    if (/^--- FAIL:\s/.test(trimmed)) {
      failBudget = 12;
      out.push(line);
      continue;
    }
    if (/^(?:FAIL|ok)\t\S+/.test(line) || /^FAIL$/.test(trimmed)) {
      failBudget = 0;
      out.push(line);
      continue;
    }
    if (failBudget > 0) {
      if (/^=== RUN\s|^--- PASS:/.test(trimmed)) {
        failBudget = 0;
        continue;
      }
      out.push(line);
      failBudget -= 1;
    }
  }

  return out.length > 0 ? out.join("\n") : compactGeneric(lines, 1);
}

function compactCargo(lines: string[]): string {
  const out: string[] = [];
  let errBudget = 0;
  let inFailures = false;

  for (const line of lines) {
    const trimmed = line.trim();
    if (/^error(?:\[E\d+\])?:/.test(trimmed)) {
      errBudget = 8;
      inFailures = false;
      out.push(line);
      continue;
    }
    if (/^failures:$/.test(trimmed)) {
      inFailures = true;
      errBudget = 0;
      out.push(line);
      continue;
    }
    if (/^test result:\s*(?:ok|FAILED)\./.test(trimmed)) {
      inFailures = false;
      errBudget = 0;
      out.push(line);
      continue;
    }
    if (errBudget > 0) {
      if (trimmed === "") {
        errBudget = 0;
        continue;
      }
      out.push(line);
      errBudget -= 1;
      continue;
    }
    if (inFailures && out.length < 120) {
      out.push(line);
    }
  }

  return out.length > 0 ? out.join("\n") : compactGeneric(lines, 1);
}

function compactGeneric(lines: string[], exitCode?: number): string {
  const nonEmpty = lines.filter((l, idx) => l.trim().length > 0 || (idx > 0 && lines[idx - 1]!.trim().length > 0));
  if (nonEmpty.length <= 30) {
    return nonEmpty.join("\n");
  }

  const isFailure = typeof exitCode === "number" && exitCode !== 0;
  if (!isFailure) {
    const head = nonEmpty.slice(0, 10);
    const tail = nonEmpty.slice(-15);
    const omitted = nonEmpty.length - head.length - tail.length;
    return [...head, `... (${omitted} lines omitted) ...`, ...tail].join("\n");
  }

  const errorRe = /\b(?:error|fail(?:ed|ure)?|exception|traceback|panic|fatal|assert(?:ion)?|enoent|econnrefused)\b/i;
  const keepIndices = new Set<number>();
  let matchedCount = 0;

  for (let i = 0; i < nonEmpty.length; i += 1) {
    if (errorRe.test(nonEmpty[i]!) && matchedCount < 40) {
      matchedCount += 1;
      if (i > 0) keepIndices.add(i - 1);
      keepIndices.add(i);
      if (i + 1 < nonEmpty.length) keepIndices.add(i + 1);
    }
  }

  const tailStart = Math.max(0, nonEmpty.length - 12);
  for (let i = tailStart; i < nonEmpty.length; i += 1) {
    keepIndices.add(i);
  }

  const sorted = [...keepIndices].sort((a, b) => a - b);
  const out: string[] = [];
  let prev = -1;
  for (const idx of sorted) {
    if (prev !== -1 && idx > prev + 1) {
      out.push(`... (${idx - prev - 1} lines omitted) ...`);
    }
    out.push(nonEmpty[idx]!);
    prev = idx;
  }
  return out.join("\n");
}

function enforceMaxChars(text: string, maxChars: number): string {
  if (text.length <= maxChars) return text;
  const divider = "\n... [compacted output truncated] ...\n";
  if (maxChars <= divider.length + 20) {
    return text.slice(text.length - maxChars);
  }
  const budget = maxChars - divider.length;
  const headLen = Math.floor(budget * 0.4);
  const tailLen = budget - headLen;
  return `${text.slice(0, headLen)}${divider}${text.slice(text.length - tailLen)}`;
}

export function compactCommandOutput(
  stdout: string,
  stderr: string,
  opts?: CompactOutputOptions,
): CompactOutputResult {
  const maxChars = Math.min(16_000, Math.max(300, Math.floor(opts?.maxChars ?? 4000)));
  const rawCombined = stdout && stderr ? `${stdout}\n${stderr}` : (stdout || stderr || "");
  const originalChars = rawCombined.length;

  const clean = stripAnsiAndProgress(rawCombined).trim();
  const framework = detectFramework(clean, opts?.command);

  if (clean.length === 0) {
    return {
      compacted: originalChars > 0,
      summary: "",
      originalChars,
      compactedChars: 0,
      savedPct: originalChars > 0 ? 100 : 0,
      framework,
    };
  }

  const lines = clean.split("\n");
  let extracted: string;
  switch (framework) {
    case "node_test":
      extracted = compactNodeTest(lines);
      break;
    case "tsc":
      extracted = compactTsc(lines);
      break;
    case "pytest":
      extracted = compactPytest(lines);
      break;
    case "vitest_jest":
      extracted = compactVitestJest(lines);
      break;
    case "go_test":
      extracted = compactGoTest(lines);
      break;
    case "cargo":
      extracted = compactCargo(lines);
      break;
    default:
      extracted = compactGeneric(lines, opts?.exitCode);
      break;
  }

  const redacted = redactSecrets(extracted.trim());
  const summary = enforceMaxChars(redacted, maxChars);
  const compactedChars = summary.length;
  const savedPct = originalChars > 0
    ? Math.max(0, Number((((originalChars - compactedChars) / originalChars) * 100).toFixed(1)))
    : 0;

  return {
    compacted: compactedChars < originalChars,
    summary,
    originalChars,
    compactedChars,
    savedPct,
    framework,
  };
}
