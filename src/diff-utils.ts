export function computeUnifiedDiff(
  displayPath: string,
  beforeText: string,
  afterText: string,
  options?: { contextLines?: number; maxOutputLines?: number },
): string {
  const context = options?.contextLines ?? 3;
  const maxOut = options?.maxOutputLines ?? 500;

  const normBefore = beforeText.replace(/\r\n/g, "\n");
  const normAfter = afterText.replace(/\r\n/g, "\n");
  if (normBefore === normAfter) {
    return `--- a/${displayPath}\n+++ b/${displayPath}\n(no changes)\n`;
  }

  const a = normBefore.length === 0 ? [] : normBefore.split("\n");
  const b = normAfter.length === 0 ? [] : normAfter.split("\n");

  // Guard against O(N*M) blowup on very large files
  if (a.length * b.length > 1_500_000) {
    return [
      `--- a/${displayPath}`,
      `+++ b/${displayPath}`,
      `@@ -1,${a.length} +1,${b.length} @@`,
      `(diff omitted: file too large for inline LCS [${a.length} -> ${b.length} lines])`,
    ].join("\n") + "\n";
  }

  const m = a.length;
  const n = b.length;
  const dp = new Uint32Array((m + 1) * (n + 1));
  const width = n + 1;

  for (let i = m - 1; i >= 0; i -= 1) {
    const rowOff = i * width;
    const nextOff = (i + 1) * width;
    for (let j = n - 1; j >= 0; j -= 1) {
      if (a[i] === b[j]) {
        dp[rowOff + j] = dp[nextOff + j + 1]! + 1;
      } else {
        const down = dp[nextOff + j]!;
        const right = dp[rowOff + j + 1]!;
        dp[rowOff + j] = down >= right ? down : right;
      }
    }
  }

  type Op = { kind: " " | "-" | "+"; line: string; oldLine: number; newLine: number };
  const ops: Op[] = [];
  let i = 0;
  let j = 0;
  let oldLn = 1;
  let newLn = 1;
  while (i < m && j < n) {
    if (a[i] === b[j]) {
      ops.push({ kind: " ", line: a[i]!, oldLine: oldLn++, newLine: newLn++ });
      i += 1;
      j += 1;
    } else if (dp[(i + 1) * width + j]! >= dp[i * width + (j + 1)]!) {
      ops.push({ kind: "-", line: a[i]!, oldLine: oldLn++, newLine: newLn });
      i += 1;
    } else {
      ops.push({ kind: "+", line: b[j]!, oldLine: oldLn, newLine: newLn++ });
      j += 1;
    }
  }
  while (i < m) {
    ops.push({ kind: "-", line: a[i]!, oldLine: oldLn++, newLine: newLn });
    i += 1;
  }
  while (j < n) {
    ops.push({ kind: "+", line: b[j]!, oldLine: oldLn, newLine: newLn++ });
    j += 1;
  }

  // Group into hunks with context
  const changedIndices: number[] = [];
  for (let k = 0; k < ops.length; k += 1) {
    if (ops[k]!.kind !== " ") changedIndices.push(k);
  }
  if (changedIndices.length === 0) {
    return `--- a/${displayPath}\n+++ b/${displayPath}\n(no changes)\n`;
  }

  const out: string[] = [`--- a/${displayPath}`, `+++ b/${displayPath}`];
  let idx = 0;
  while (idx < changedIndices.length) {
    const startChange = changedIndices[idx]!;
    let endChange = startChange;
    while (idx + 1 < changedIndices.length && changedIndices[idx + 1]! - endChange <= context * 2 + 1) {
      idx += 1;
      endChange = changedIndices[idx]!;
    }
    const hunkStart = Math.max(0, startChange - context);
    const hunkEnd = Math.min(ops.length - 1, endChange + context);
    const slice = ops.slice(hunkStart, hunkEnd + 1);
    const oldStart = slice[0]!.oldLine;
    const newStart = slice[0]!.newLine;
    const oldCount = slice.filter((o) => o.kind !== "+").length;
    const newCount = slice.filter((o) => o.kind !== "-").length;
    out.push(`@@ -${oldStart},${oldCount} +${newStart},${newCount} @@`);
    for (const op of slice) {
      out.push(`${op.kind}${op.line}`);
      if (out.length >= maxOut) {
        out.push("... (diff truncated)");
        return out.join("\n") + "\n";
      }
    }
    idx += 1;
  }
  return out.join("\n") + "\n";
}
