export const DEFAULT_MAX_REGEX_LENGTH = 500;

export type RegexGuardErrorCode = "too_long" | "invalid_syntax" | "redos_risk";

export type RegexGuardResult =
  | { ok: true }
  | { ok: false; code: RegexGuardErrorCode; reason: string };

export interface RegexGuardOptions {
  maxLength?: number;
  flags?: string;
}

interface GroupFrame {
  startIdx: number;
  bodyStartIdx: number;
  hasInnerQuantifier: boolean;
  hasAlternation: boolean;
  topLevelPipeIndices: number[];
}

/**
 * Reads a quantifier token starting at `idx` in `pattern`.
 * Returns `{ repeating, endIdx }` where `repeating` is true for unbounded or
 * multi-iteration quantifiers (`+`, `*`, `{n,}`, `{n,m}` with `m >= 2`, `{n}` with `n >= 2`).
 */
function readQuantifier(
  pattern: string,
  idx: number,
): { kind: "repeating" | "optional_or_one"; endIdx: number } | null {
  const ch = pattern[idx];
  if (ch === "+" || ch === "*") {
    const next = pattern[idx + 1];
    const endIdx = next === "?" ? idx + 2 : idx + 1;
    return { kind: "repeating", endIdx };
  }
  if (ch === "?") {
    const next = pattern[idx + 1];
    const endIdx = next === "?" ? idx + 2 : idx + 1;
    return { kind: "optional_or_one", endIdx };
  }
  if (ch === "{") {
    const slice = pattern.slice(idx);
    const m = /^\{(\d+)(?:,(\d*))?\}(\?)?/.exec(slice);
    if (!m) return null;
    const min = Number(m[1]);
    const hasComma = m[0].includes(",");
    const maxRaw = m[2];
    const isRepeating = hasComma
      ? maxRaw === "" || Number(maxRaw) >= 2
      : min >= 2;
    return {
      kind: isRepeating ? "repeating" : "optional_or_one",
      endIdx: idx + m[0].length,
    };
  }
  return null;
}

function stripGroupPrefix(alt: string): string {
  return alt.replace(/^\(\?(?:[:=!]|<[=!])/, "");
}

function isWildcardOrBroadClass(alt: string): boolean {
  let inClass = false;
  for (let i = 0; i < alt.length; i += 1) {
    const ch = alt[i]!;
    if (ch === "\\") {
      const next = alt[i + 1];
      if (next && "wWdDsS".includes(next)) return true;
      i += 1;
      continue;
    }
    if (ch === "[" && !inClass) {
      inClass = true;
      return true;
    }
    if (ch === "]" && inClass) {
      inClass = false;
      continue;
    }
    if (!inClass && ch === ".") return true;
  }
  return false;
}

/**
 * Conservative overlap check for top-level alternatives inside a repeating group:
 * rejects duplicate branches, prefix-overlapping literals (e.g. `a|aa`, `foo|foobar`),
 * empty branches (`a|`), or wildcard/character-class branches that can overlap another branch
 * (e.g. `\w|\d`, `.|a`, `[a-z]|a`).
 */
function hasOverlappingAlternation(alternatives: readonly string[]): boolean {
  if (alternatives.length < 2) return false;
  const normalized = alternatives.map((a) => stripGroupPrefix(a));
  const seen = new Set<string>();
  for (const alt of normalized) {
    if (alt === "") return true;
    if (seen.has(alt)) return true;
    seen.add(alt);
  }
  for (let i = 0; i < normalized.length; i += 1) {
    const a = normalized[i]!;
    const aBroad = isWildcardOrBroadClass(a);
    for (let j = i + 1; j < normalized.length; j += 1) {
      const b = normalized[j]!;
      if (a.startsWith(b) || b.startsWith(a)) return true;
      const bBroad = isWildcardOrBroadClass(b);
      if (aBroad || bBroad) {
        // Two distinct fixed-literal starts with no broad class are safe;
        // if either branch uses a wildcard/char-class at or near start, treat as potentially overlapping.
        const aStartsBroad = /^(?:\.|\\[wWdDsS]|\[)/.test(a);
        const bStartsBroad = /^(?:\.|\\[wWdDsS]|\[)/.test(b);
        if (aStartsBroad || bStartsBroad) return true;
      }
    }
  }
  return false;
}

/**
 * Static ReDoS and syntax guard shared by Code Mode `grep` and fast `batch_search`.
 */
export function checkRegexSafety(
  pattern: string,
  options: RegexGuardOptions = {},
): RegexGuardResult {
  const maxLength = options.maxLength ?? DEFAULT_MAX_REGEX_LENGTH;
  if (pattern.length > maxLength) {
    return {
      ok: false,
      code: "too_long",
      reason: `regex pattern exceeds max length (${maxLength})`,
    };
  }

  // 1. Validate regex syntax
  const flags = options.flags ?? "";
  try {
    new RegExp(pattern, flags);
  } catch (err) {
    if (flags.includes("u")) {
      try {
        new RegExp(pattern, flags.replace(/u/g, ""));
      } catch {
        return {
          ok: false,
          code: "invalid_syntax",
          reason: `invalid regex syntax: ${err instanceof Error ? err.message : String(err)}`,
        };
      }
    } else {
      return {
        ok: false,
        code: "invalid_syntax",
        reason: `invalid regex syntax: ${err instanceof Error ? err.message : String(err)}`,
      };
    }
  }

  // 2. Scan structure for nested quantifiers, consecutive quantifiers, and overlapping quantified alternations
  const stack: GroupFrame[] = [];
  let inCharClass = false;
  let lastAtomWasQuantifier = false;

  for (let i = 0; i < pattern.length; i += 1) {
    const ch = pattern[i]!;

    if (ch === "\\") {
      // Skip escaped character
      i += 1;
      lastAtomWasQuantifier = false;
      continue;
    }

    if (inCharClass) {
      if (ch === "]") {
        inCharClass = false;
        lastAtomWasQuantifier = false;
      }
      continue;
    }

    if (ch === "[") {
      inCharClass = true;
      lastAtomWasQuantifier = false;
      continue;
    }

    if (ch === "(") {
      let bodyStartIdx = i + 1;
      if (pattern[i + 1] === "?") {
        const next2 = pattern.slice(i + 2);
        if (next2.startsWith(":") || next2.startsWith("=") || next2.startsWith("!")) {
          bodyStartIdx = i + 3;
        } else if (next2.startsWith("<=") || next2.startsWith("<!")) {
          bodyStartIdx = i + 4;
        } else if (next2.startsWith("<")) {
          const closeAngle = pattern.indexOf(">", i + 3);
          if (closeAngle > i + 2) bodyStartIdx = closeAngle + 1;
        }
      }
      stack.push({
        startIdx: i,
        bodyStartIdx,
        hasInnerQuantifier: false,
        hasAlternation: false,
        topLevelPipeIndices: [],
      });
      lastAtomWasQuantifier = false;
      continue;
    }

    if (ch === "|" && stack.length > 0) {
      const top = stack[stack.length - 1]!;
      top.hasAlternation = true;
      top.topLevelPipeIndices.push(i);
      lastAtomWasQuantifier = false;
      continue;
    }

    if (ch === ")" && stack.length > 0) {
      const frame = stack.pop()!;
      const q = readQuantifier(pattern, i + 1);
      if (q && q.kind === "repeating") {
        if (frame.hasInnerQuantifier) {
          return {
            ok: false,
            code: "redos_risk",
            reason:
              "regex rejected due to potential catastrophic backtracking: nested quantifier (ReDoS guard)",
          };
        }
        if (frame.hasAlternation) {
          const alts: string[] = [];
          let segStart = frame.bodyStartIdx;
          for (const pipeIdx of frame.topLevelPipeIndices) {
            alts.push(pattern.slice(segStart, pipeIdx));
            segStart = pipeIdx + 1;
          }
          alts.push(pattern.slice(segStart, i));
          if (hasOverlappingAlternation(alts)) {
            return {
              ok: false,
              code: "redos_risk",
              reason:
                "regex rejected due to potential catastrophic backtracking: overlapping quantified alternation (ReDoS guard)",
            };
          }
        }
        // Mark enclosing group as containing a repeating quantifier
        if (stack.length > 0) {
          stack[stack.length - 1]!.hasInnerQuantifier = true;
        }
        i = q.endIdx - 1;
        lastAtomWasQuantifier = true;
        continue;
      }

      // Propagate inner quantifier flag up to parent group
      if (frame.hasInnerQuantifier && stack.length > 0) {
        stack[stack.length - 1]!.hasInnerQuantifier = true;
      }
      lastAtomWasQuantifier = false;
      continue;
    }

    const q = readQuantifier(pattern, i);
    if (q) {
      if (lastAtomWasQuantifier) {
        return {
          ok: false,
          code: "redos_risk",
          reason:
            "regex rejected due to potential catastrophic backtracking: consecutive quantifiers (ReDoS guard)",
        };
      }
      if (q.kind === "repeating" && stack.length > 0) {
        stack[stack.length - 1]!.hasInnerQuantifier = true;
      }
      i = q.endIdx - 1;
      lastAtomWasQuantifier = true;
      continue;
    }

    lastAtomWasQuantifier = false;
  }

  return { ok: true };
}

export function assertSafeRegex(
  pattern: string,
  options: RegexGuardOptions & { context?: string } = {},
): void {
  const res = checkRegexSafety(pattern, options);
  if (!res.ok) {
    const prefix = options.context ? `${options.context} ` : "";
    throw new Error(`${prefix}${res.reason}`);
  }
}
