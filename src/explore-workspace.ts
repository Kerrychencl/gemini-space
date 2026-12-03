import { readFileSync, statSync } from "node:fs";
import { extname, resolve } from "node:path";
import { AgyToolExecutionError, formatAgyTimestamp } from "./agy-tool-schemas.js";
import {
  executeCodeModeGlob,
  executeCodeModeGrep,
  executeCodeModeTree,
} from "./code-mode-search.js";
import type { WorkspaceProfileConfig } from "./config.js";
import { redactSecrets, resolveSafePath, type PathGuardPolicy } from "./security.js";

export type ExploreMode = "glob" | "grep" | "tree" | "outline" | "workspaces";

export interface SymbolOutlineItem {
  file: string;
  line: number;
  kind: string;
  name: string;
  signature: string;
}

const MAX_OUTLINE_FILE_BYTES = 1024 * 1024; // 1 MB
const MAX_OUTLINE_FILES = 40;
const MAX_OUTLINE_ITEMS = 200;

interface LangRule {
  kind: string;
  regex: RegExp;
}

const TS_JS_RULES: LangRule[] = [
  { kind: "class", regex: /^\s*(?:export\s+)?(?:default\s+)?(?:abstract\s+)?class\s+([A-Za-z_$][A-Za-z0-9_$]*)/ },
  { kind: "interface", regex: /^\s*(?:export\s+)?interface\s+([A-Za-z_$][A-Za-z0-9_$]*)/ },
  { kind: "type", regex: /^\s*(?:export\s+)?type\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:<[^>]*>)?\s*=/ },
  { kind: "enum", regex: /^\s*(?:export\s+)?(?:const\s+)?enum\s+([A-Za-z_$][A-Za-z0-9_$]*)/ },
  { kind: "function", regex: /^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*[(<]/ },
  { kind: "const_fn", regex: /^\s*(?:export\s+)?const\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=]+)?=\s*(?:async\s+)?(?:\([^)]*\)|[A-Za-z_$][A-Za-z0-9_$]*)\s*=>/ },
];

const PY_RULES: LangRule[] = [
  { kind: "class", regex: /^\s*class\s+([A-Za-z_][A-Za-z0-9_]*)\s*[:(]/ },
  { kind: "function", regex: /^\s*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/ },
];

const GO_RULES: LangRule[] = [
  { kind: "function", regex: /^func\s+(?:\([^)]+\)\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*[([]/ },
  { kind: "type", regex: /^type\s+([A-Za-z_][A-Za-z0-9_]*)\s+(?:struct|interface)\b/ },
];

const RUST_RULES: LangRule[] = [
  { kind: "function", regex: /^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)/ },
  { kind: "struct", regex: /^\s*(?:pub(?:\([^)]*\))?\s+)?struct\s+([A-Za-z_][A-Za-z0-9_]*)/ },
  { kind: "enum", regex: /^\s*(?:pub(?:\([^)]*\))?\s+)?enum\s+([A-Za-z_][A-Za-z0-9_]*)/ },
  { kind: "trait", regex: /^\s*(?:pub(?:\([^)]*\))?\s+)?trait\s+([A-Za-z_][A-Za-z0-9_]*)/ },
  { kind: "impl", regex: /^\s*impl(?:<[^>]*>)?\s+([A-Za-z_][A-Za-z0-9_:<>]*)/ },
];

const MD_RULES: LangRule[] = [
  { kind: "heading", regex: /^(#{1,3})\s+(.+)$/ },
];

function rulesForFile(filePath: string): LangRule[] {
  const ext = extname(filePath).toLowerCase();
  if ([".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"].includes(ext)) return TS_JS_RULES;
  if (ext === ".py") return PY_RULES;
  if (ext === ".go") return GO_RULES;
  if (ext === ".rs") return RUST_RULES;
  if (ext === ".md") return MD_RULES;
  return [];
}

export function extractFileOutline(filePath: string, maxItems = MAX_OUTLINE_ITEMS): SymbolOutlineItem[] {
  const rules = rulesForFile(filePath);
  if (rules.length === 0) return [];

  let st;
  try {
    st = statSync(filePath);
  } catch {
    return [];
  }
  if (!st.isFile() || st.size > MAX_OUTLINE_FILE_BYTES) return [];

  let buf: Buffer;
  try {
    buf = readFileSync(filePath);
  } catch {
    return [];
  }
  if (buf.subarray(0, 8192).includes(0x00)) return [];

  const lines = buf.toString("utf8").split(/\r?\n/);
  const items: SymbolOutlineItem[] = [];
  const isMd = extname(filePath).toLowerCase() === ".md";

  for (let i = 0; i < lines.length && items.length < maxItems; i += 1) {
    const rawLine = lines[i]!;
    for (const rule of rules) {
      const m = rule.regex.exec(rawLine);
      if (!m) continue;
      const name = isMd ? m[2]!.trim() : m[1]!;
      const sig = redactSecrets(rawLine.trim()).slice(0, 140);
      items.push({
        file: filePath,
        line: i + 1,
        kind: isMd ? `h${m[1]!.length}` : rule.kind,
        name,
        signature: sig,
      });
      break;
    }
  }
  return items;
}

export interface ExploreWorkspaceOptions {
  activeWorkspaceName: string;
  activeWorkspaceRoot: string;
  policy: PathGuardPolicy;
  configuredWorkspaces: Record<string, WorkspaceProfileConfig>;
}

function resolveExplorePath(rawPath: unknown, activeWorkspaceRoot: string): string {
  return typeof rawPath === "string" && rawPath.trim().length > 0
    ? resolve(activeWorkspaceRoot, rawPath.trim())
    : activeWorkspaceRoot;
}

export function executeExploreWorkspace(
  args: Record<string, unknown>,
  options: ExploreWorkspaceOptions,
): { text: string; data: unknown } {
  const created = formatAgyTimestamp();
  const mode = String(args.Mode ?? "").trim() as ExploreMode;
  const maxResults = Math.max(
    1,
    Math.min(500, typeof args.MaxResults === "number" && Number.isInteger(args.MaxResults) ? args.MaxResults : 100),
  );
  const resolvedPath = resolveExplorePath(args.Path, options.activeWorkspaceRoot);

  let data: unknown;

  if (mode === "workspaces") {
    data = {
      activeWorkspace: options.activeWorkspaceName,
      activeRoot: options.activeWorkspaceRoot,
      configured: Object.entries(options.configuredWorkspaces).map(([name, ws]) => ({
        name,
        path: ws.path,
        allowedRoots: ws.allowedRoots,
      })),
    };
  } else if (mode === "glob") {
    const pattern = typeof args.Pattern === "string" && args.Pattern.trim() ? args.Pattern.trim() : "**/*";
    data = executeCodeModeGlob(
      {
        pattern,
        path: resolvedPath,
        maxResults,
      },
      options.policy,
    );
  } else if (mode === "grep") {
    const pattern = typeof args.Pattern === "string" ? args.Pattern : "";
    if (!pattern) {
      throw new AgyToolExecutionError("explore_workspace (grep): Pattern is required");
    }
    data = executeCodeModeGrep(
      {
        pattern,
        path: resolvedPath,
        glob: typeof args.Glob === "string" ? args.Glob : undefined,
        regex: args.Regex !== false,
        caseSensitive: args.CaseSensitive === true,
        maxResults,
      },
      options.policy,
    );
  } else if (mode === "tree") {
    data = executeCodeModeTree(
      {
        path: resolvedPath,
        maxDepth: typeof args.MaxDepth === "number" ? args.MaxDepth : 3,
        maxEntries: maxResults,
      },
      options.policy,
    );
  } else if (mode === "outline") {
    const safeTarget = resolveSafePath(resolvedPath, options.policy, { readOnly: true });
    let st;
    try {
      st = statSync(safeTarget);
    } catch {
      throw new AgyToolExecutionError(`explore_workspace (outline): target does not exist: ${safeTarget}`);
    }

    const limit = Math.min(maxResults, MAX_OUTLINE_ITEMS);
    const symbols: SymbolOutlineItem[] = [];
    let truncated = false;
    let filesScanned = 0;

    if (st.isFile()) {
      filesScanned = 1;
      const found = extractFileOutline(safeTarget, limit + 1);
      if (found.length > limit) {
        truncated = true;
        symbols.push(...found.slice(0, limit));
      } else {
        symbols.push(...found);
      }
    } else {
      const globRes = executeCodeModeGlob(
        {
          pattern: typeof args.Glob === "string" && args.Glob.trim() ? args.Glob.trim() : "**/*.{ts,tsx,js,jsx,mjs,cjs,py,go,rs,md}",
          path: safeTarget,
          maxResults: MAX_OUTLINE_FILES,
        },
        options.policy,
      );
      if (globRes.truncated) truncated = true;
      for (const file of globRes.files) {
        filesScanned += 1;
        const remaining = limit - symbols.length;
        if (remaining <= 0) {
          truncated = true;
          break;
        }
        const found = extractFileOutline(file, remaining + 1);
        if (found.length > remaining) {
          truncated = true;
          symbols.push(...found.slice(0, remaining));
          break;
        }
        symbols.push(...found);
      }
    }

    data = {
      root: safeTarget,
      filesScanned,
      symbolCount: symbols.length,
      truncated,
      symbols,
    };
  } else {
    throw new AgyToolExecutionError(
      `explore_workspace: unsupported Mode "${mode}"; expected one of 'glob', 'grep', 'tree', 'outline', 'workspaces'`,
    );
  }

  const completed = formatAgyTimestamp();
  return {
    text: `Created At: ${created}\nCompleted At: ${completed}\n${JSON.stringify(data, null, 2)}`,
    data,
  };
}
