import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { HitlGate } from "./hitl-gate.js";

test("HitlGate detects dangerous commands, protected git branches, and protectedWritePaths", () => {
  const stateDir = mkdtempSync(join(tmpdir(), "devspace-hitl-"));
  const protectedPath = join(stateDir, "critical.json");
  const gate = new HitlGate(stateDir, {
    enabled: true,
    approvalTtlSeconds: 300,
    protectedBranches: ["main", "production"],
    dangerousCommandPatterns: ["\\brm\\s+-rf\\b"],
    protectedWritePaths: [protectedPath],
  });
  try {
    assert.ok(gate.isHighRisk({ tool: "run_command", targetOrCommand: "rm -rf /tmp/foo" }));
    assert.ok(gate.isHighRisk({ tool: "run_command", targetOrCommand: "git branch -D main" }));
    assert.equal(gate.isHighRisk({ tool: "run_command", targetOrCommand: "git status" }), null);
    assert.ok(gate.isHighRisk({ tool: "write_file", targetOrCommand: protectedPath }));
    assert.ok(gate.isHighRisk({ tool: "edit_file", targetOrCommand: protectedPath }));
    assert.equal(gate.isHighRisk({ tool: "write_file", targetOrCommand: join(stateDir, "normal.txt") }), null);
  } finally {
    gate.close();
    rmSync(stateDir, { recursive: true, force: true });
  }
});

test("HitlGate rejects immediately when denied in /web/", async () => {
  const stateDir = mkdtempSync(join(tmpdir(), "devspace-hitl-deny-"));
  const gate = new HitlGate(stateDir, {
    enabled: true,
    approvalTtlSeconds: 300,
    protectedBranches: ["main"],
    dangerousCommandPatterns: ["\\brm\\s+-rf\\b"],
    protectedWritePaths: [],
  });
  try {
    const req = {
      tool: "run_command" as const,
      targetOrCommand: "rm -rf ./tmp",
      cwd: stateDir,
      contentForFingerprint: "rm -rf ./tmp",
      summary: "rm -rf ./tmp",
      holdMs: 5_000,
    };

    const pendingPromise = gate.checkOrAwaitApproval(req);
    await new Promise((r) => setTimeout(r, 50));
    const ticket = gate.listApprovals(10)[0]!;
    assert.equal(gate.decide(ticket.id, "denied"), true);

    await assert.rejects(() => pendingPromise, /HITL rejected/);
  } finally {
    gate.close();
    rmSync(stateDir, { recursive: true, force: true });
  }
});

test("HitlGate redacts summary, times out to pending, and enforces atomic one-time approval", async () => {
  const stateDir = mkdtempSync(join(tmpdir(), "devspace-hitl-flow-"));
  const gate = new HitlGate(stateDir, {
    enabled: true,
    approvalTtlSeconds: 300,
    protectedBranches: ["main"],
    dangerousCommandPatterns: ["\\brm\\s+-rf\\b"],
    protectedWritePaths: [],
  });
  try {
    const req = {
      tool: "run_command" as const,
      targetOrCommand: "rm -rf ./tmp && echo Bearer supersecrettokenvalue123456",
      cwd: stateDir,
      contentForFingerprint: "rm -rf ./tmp && echo Bearer supersecrettokenvalue123456",
      summary: "rm -rf ./tmp && echo Bearer supersecrettokenvalue123456",
      holdMs: 1_000,
    };

    await assert.rejects(() => gate.checkOrAwaitApproval(req), /HITL approval required \(pending\)/);

    const approvals = gate.listApprovals(10);
    assert.equal(approvals.length, 1);
    const ticket = approvals[0]!;
    assert.equal(ticket.status, "pending");
    assert.ok(ticket.summary.includes("[REDACTED:BEARER_TOKEN]"));
    assert.ok(!ticket.summary.includes("supersecrettokenvalue123456"));

    assert.equal(gate.decide(ticket.id, "approved"), true);

    // First retry succeeds and consumes the one-time approval atomically
    await gate.checkOrAwaitApproval(req);

    // Second retry with same fingerprint must require a new approval
    await assert.rejects(() => gate.checkOrAwaitApproval(req), /HITL approval required \(pending\)/);
  } finally {
    gate.close();
    rmSync(stateDir, { recursive: true, force: true });
  }
});
