import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import express from "express";
import { ActivityStore } from "./activity-store.js";
import { createActivityWebRouter, WORKSPACE_WEB_PATH } from "./activity-web.js";
import { AgyBridge, buildServerInstructions } from "./agy-bridge.js";
import { DEFAULT_AGY_EXPOSED_TOOLS } from "./config-schema.js";
import {
  MAX_PLAN_FIELD_CHARS,
  MAX_PLAN_FINDINGS,
  MAX_PLAN_STEPS,
  PlanStore,
} from "./plan-store.js";
import {
  assertNoWindowsReparseEscape,
  collectPathPrefixes,
  resolveSafePath,
  type PathGuardPolicy,
  type WindowsReparseInspector,
} from "./security.js";

function makeTempDir(prefix: string): string {
  return mkdtempSync(join(tmpdir(), prefix));
}

function makeTestBridge(workspace: string, stateDir: string, profile: "power" | "standard" | "readonly" = "power") {
  return new AgyBridge(
    {
      bin: "agy",
      workspace,
      agyHome: join(stateDir, "agy-home"),
      modelId: "gemini-2.5-pro",
      wireProtocol: "genai",
      holdMs: 5_000,
      callTimeoutMs: 30_000,
      maxTurnsPerSession: 50,
      sessionIdleTtlMs: 300_000,
      exposedTools: [...DEFAULT_AGY_EXPOSED_TOOLS],
    },
    {
      level: "error",
      format: "json",
      requests: false,
      assets: false,
      toolCalls: false,
      shellCommands: false,
      trustProxy: false,
    },
    {
      security: {
        profile,
        allowedRoots: [workspace],
        readOnlyAllowedRoots: [],
        deniedPaths: ["**/.env"],
        hitl: {
          enabled: true,
          approvalTtlSeconds: 60,
          protectedBranches: [],
          dangerousCommandPatterns: [],
          protectedWritePaths: [],
        },
      },
    },
  );
}

// ---------------------------------------------------------------------------
// Module 2: PlanStore + manage_plan + /web/ GET /api/plans + SSE plan_updated
// ---------------------------------------------------------------------------
test("manage_plan: enforces status validation, step/finding/field limits, secret redaction, and works in readonly/paused modes", async () => {
  const root = makeTempDir("devspace-plan-unit-");
  const ws = join(root, "ws");
  const state = join(root, "state");
  mkdirSync(ws, { recursive: true });
  mkdirSync(state, { recursive: true });

  const bridge = makeTestBridge(ws, state, "readonly");
  await bridge.start();
  bridge.setWritesPaused(true);

  try {
    const tools = await bridge.listTools();
    assert.ok(tools.some((t) => t.name === "manage_plan"), "manage_plan should be exposed by default");

    const instructions = buildServerInstructions(45_000);
    assert.match(instructions, /manage_plan/);

    // Invalid status rejected by schema / store
    const badStatus = await bridge.callTool("sess-a", "manage_plan", {
      Action: "set",
      Goal: "Test invalid status",
      Steps: [{ Title: "Step 1", Status: "bogus" }],
    });
    assert.equal(badStatus.isError, true);

    // Build oversized inputs + secrets
    const longGoal = "Goal with sk-proj-1234567890abcdefghijklmnop " + "x".repeat(400);
    const manySteps = Array.from({ length: 30 }, (_, i) => ({
      title: `Step ${i + 1} Bearer supersecrettoken1234567890 ` + "y".repeat(350),
      status: i === 0 ? "in_progress" : "pending",
      note: "Note ghp_1234567890abcdefghij1234567890 " + "z".repeat(350),
    }));
    const manyFindings = Array.from({ length: 30 }, (_, i) =>
      `Finding ${i + 1} AKIAIOSFODNN7EXAMPLE ` + "w".repeat(350),
    );

    // Direct PlanStore enforces caps cleanly (schema caps at 25 for MCP calls)
    const store = bridge.getPlanStore();
    const capped = store.set("sess-cap", {
      goal: longGoal,
      steps: manySteps,
      findings: manyFindings,
    });
    assert.equal(capped.steps.length, MAX_PLAN_STEPS);
    assert.equal(capped.findings.length, MAX_PLAN_FINDINGS);
    assert.ok(capped.goal.length <= MAX_PLAN_FIELD_CHARS);
    assert.ok(!capped.goal.includes("sk-proj-1234567890"));
    assert.match(capped.goal, /\[REDACTED:API_KEY\]/);
    assert.ok(capped.steps[0]!.title.length <= MAX_PLAN_FIELD_CHARS);
    assert.match(capped.steps[0]!.title, /\[REDACTED:BEARER_TOKEN\]/);
    assert.ok((capped.steps[0]!.note ?? "").length <= MAX_PLAN_FIELD_CHARS);
    assert.match(capped.steps[0]!.note ?? "", /\[REDACTED:API_KEY\]/);
    assert.ok(capped.findings[0]!.length <= MAX_PLAN_FIELD_CHARS);
    assert.match(capped.findings[0]!, /\[REDACTED:API_KEY\]/);

    // MCP callTool set/get/clear works even in readonly + writesPaused (no HITL)
    const setRes = await bridge.callTool("sess-a", "manage_plan", {
      Action: "set",
      Goal: "Audit repo with token sk-proj-1234567890abcdefghijklmnop",
      Steps: [
        { Title: "Inspect files", Status: "done", Note: "Found 2 modules" },
        { Title: "Write tests", Status: "in_progress" },
      ],
      Findings: ["Verified Bearer abcdefghijklmnopqrstuvwxyz123456"],
    });
    assert.notEqual(setRes.isError, true);
    const setText = setRes.content[0]?.type === "text" ? setRes.content[0].text : "";
    assert.match(setText, /\[REDACTED:API_KEY\]/);
    assert.match(setText, /\[done\] Inspect files/);
    assert.match(setText, /\[in_progress\] Write tests/);

    const getRes = await bridge.callTool("sess-a", "manage_plan", { Action: "get" });
    assert.notEqual(getRes.isError, true);
    const getText = getRes.content[0]?.type === "text" ? getRes.content[0].text : "";
    assert.match(getText, /\[REDACTED:BEARER_TOKEN\]/);

    // Session drop clears its plan
    bridge.dropMcpSession("sess-a");
    assert.equal(store.get("sess-a"), null);

    // Clear action works cleanly
    const clearAgain = await bridge.callTool("sess-a", "manage_plan", { Action: "clear" });
    assert.notEqual(clearAgain.isError, true);
    assert.match(
      clearAgain.content[0]?.type === "text" ? clearAgain.content[0].text : "",
      /No active execution plan/,
    );
  } finally {
    await bridge.close();
    rmSync(root, { recursive: true, force: true });
  }
});

test("manage_plan /web/ integration: GET /api/plans, HTML XSS escaping, and SSE plan_updated broadcast", async () => {
  const root = makeTempDir("devspace-plan-web-");
  const activity = new ActivityStore(root, 100);
  const planStore = new PlanStore();
  const ownerToken = "test-owner-token-1234567890";

  const webRouter = createActivityWebRouter({
    ownerToken,
    activity,
    planStore,
    activeMcpSessions: () => 1,
  });

  const app = express();
  app.use(express.urlencoded({ extended: false }));
  app.use(WORKSPACE_WEB_PATH, webRouter);

  const server = await new Promise<import("node:http").Server>((resolveServer) => {
    const s = app.listen(0, "127.0.0.1", () => resolveServer(s));
  });

  const port = (server.address() as AddressInfo).port;
  const baseUrl = `http://127.0.0.1:${port}${WORKSPACE_WEB_PATH}`;

  try {
    // Unauthenticated /api/plans must be 401
    const unauth = await fetch(`${baseUrl}/api/plans`);
    assert.equal(unauth.status, 401);

    // Log in to obtain session cookie
    const loginRes = await fetch(`${baseUrl}/login`, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Origin: `http://127.0.0.1:${port}`,
      },
      body: `owner_token=${encodeURIComponent(ownerToken)}`,
      redirect: "manual",
    });
    assert.equal(loginRes.status, 303);
    const rawCookie = loginRes.headers.get("set-cookie");
    assert.ok(rawCookie, "login should set session cookie");
    const cookie = rawCookie.split(";")[0]!;

    // Connect SSE stream and wait for initial state + plan_updated events
    const abortCtrl = new AbortController();
    const sseRes = await fetch(`${baseUrl}/api/events`, {
      headers: { Cookie: cookie },
      signal: abortCtrl.signal,
    });
    assert.equal(sseRes.status, 200);
    const reader = sseRes.body!.getReader();
    const decoder = new TextDecoder();

    let sseBuffer = "";
    const readUntil = async (needle: string, timeoutMs = 4000): Promise<string> => {
      const deadline = Date.now() + timeoutMs;
      while (!sseBuffer.includes(needle)) {
        if (Date.now() > deadline) {
          throw new Error(`Timed out waiting for "${needle}" in SSE stream. Buffer:\n${sseBuffer}`);
        }
        const { value, done } = await reader.read();
        if (done) break;
        sseBuffer += decoder.decode(value, { stream: true });
      }
      return sseBuffer;
    };

    // Wait for initial state event
    await readUntil("event: state");

    // Mutate plan with XSS payload and secret
    planStore.set("sess-xss", {
      goal: "<script>alert(1)</script> deploy",
      steps: [
        { Title: "ignored", Status: "done" } as unknown as { title: string; status: "done" },
      ].map(() => ({ title: "<b>Step 1</b>", status: "in_progress" as const, note: "sk-proj-1234567890abcdefghijklmnop" })),
      findings: ["<img src=x onerror=alert(1)>"],
    });

    // SSE must immediately receive plan_updated
    await readUntil("event: plan_updated");
    assert.match(sseBuffer, /"action":"set"/);
    assert.match(sseBuffer, /\[REDACTED:API_KEY\]/);

    // GET /api/plans returns active plan
    const plansRes = await fetch(`${baseUrl}/api/plans`, { headers: { Cookie: cookie } });
    assert.equal(plansRes.status, 200);
    const plansJson = (await plansRes.json()) as { ok: boolean; plans: Array<{ sessionId: string; goal: string }> };
    assert.equal(plansJson.ok, true);
    assert.equal(plansJson.plans.length, 1);
    assert.equal(plansJson.plans[0]!.sessionId, "sess-xss");

    // SSR dashboard HTML escapes XSS payloads
    const htmlRes = await fetch(`${baseUrl}/`, { headers: { Cookie: cookie } });
    assert.equal(htmlRes.status, 200);
    const html = await htmlRes.text();
    assert.ok(html.includes("執行計畫") && html.includes('id="active-plans-panel"'));
    assert.ok(!html.includes("<script>alert(1)</script>"));
    assert.ok(html.includes("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert.ok(!html.includes("<img src=x onerror=alert(1)>"));
    assert.ok(html.includes("&lt;img src=x onerror=alert(1)&gt;"));

    // Clear emits another plan_updated with empty plans
    planStore.clear("sess-xss");
    await readUntil('"action":"clear"');

    abortCtrl.abort();
    try {
      await reader.cancel();
    } catch {
      // expected on abort
    }
  } finally {
    webRouter.close();
    await new Promise<void>((r) => server.close(() => r()));
    activity.close();
    rmSync(root, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// Module 4: Windows NTFS Junction / Reparse Point prefix inspection
// ---------------------------------------------------------------------------
test("PathGuardPolicy: blocks Windows NTFS junction escapes, broken reparse points, and denied targets (cross-platform mock)", () => {
  const prefixes = collectPathPrefixes("C:\\Users\\dev\\workspace\\sub\\link\\file.txt", "win32");
  assert.deepEqual(prefixes, [
    "C:\\Users",
    "C:\\Users\\dev",
    "C:\\Users\\dev\\workspace",
    "C:\\Users\\dev\\workspace\\sub",
    "C:\\Users\\dev\\workspace\\sub\\link",
    "C:\\Users\\dev\\workspace\\sub\\link\\file.txt",
  ]);

  const roots = ["C:\\Users\\dev\\workspace"];

  // 1. Junction pointing outside allowedRoots must be rejected
  const escapeInspector: WindowsReparseInspector = (p) => {
    if (p.toLowerCase() === "c:\\users\\dev\\workspace\\sub\\link") {
      return { isReparsePoint: true, targetPath: "C:\\Windows\\System32", broken: false };
    }
    return { isReparsePoint: false };
  };
  assert.throws(
    () =>
      assertNoWindowsReparseEscape("C:\\Users\\dev\\workspace\\sub\\link\\cmd.exe", roots, {
        platform: "win32",
        inspector: escapeInspector,
      }),
    /traverses Windows NTFS junction\/reparse point.*outside allowedRoots/i,
  );

  // 2. Broken / dangling junction must fail closed
  const brokenInspector: WindowsReparseInspector = (p) => {
    if (p.toLowerCase() === "c:\\users\\dev\\workspace\\deadlink") {
      return { isReparsePoint: true, targetPath: null, broken: true };
    }
    return { isReparsePoint: false };
  };
  assert.throws(
    () =>
      assertNoWindowsReparseEscape("C:\\Users\\dev\\workspace\\deadlink\\a.txt", roots, {
        platform: "win32",
        inspector: brokenInspector,
      }),
    /broken Windows NTFS junction or reparse point/i,
  );

  // 3. Inspector throwing an unexpected error must fail closed
  const throwingInspector: WindowsReparseInspector = (p) => {
    if (p.toLowerCase() === "c:\\users\\dev\\workspace\\errlink") {
      throw new Error("EACCES");
    }
    return { isReparsePoint: false };
  };
  assert.throws(
    () =>
      assertNoWindowsReparseEscape("C:\\Users\\dev\\workspace\\errlink\\a.txt", roots, {
        platform: "win32",
        inspector: throwingInspector,
      }),
    /failed to inspect Windows reparse point/i,
  );

  // 4. Junction pointing inside allowedRoots (and not denied) is allowed
  const safeInspector: WindowsReparseInspector = (p) => {
    if (p.toLowerCase() === "c:\\users\\dev\\workspace\\alias") {
      return { isReparsePoint: true, targetPath: "C:\\Users\\dev\\workspace\\real-dir", broken: false };
    }
    return { isReparsePoint: false };
  };
  assert.doesNotThrow(() =>
    assertNoWindowsReparseEscape("C:\\Users\\dev\\workspace\\alias\\ok.ts", roots, {
      platform: "win32",
      inspector: safeInspector,
    }),
  );

  // 5. End-to-end via resolveSafePath with injected windowsReparseInspector
  const tmp = makeTempDir("devspace-win-reparse-");
  const ws = join(tmp, "ws");
  const outside = join(tmp, "outside");
  mkdirSync(join(ws, "junc"), { recursive: true });
  mkdirSync(outside, { recursive: true });
  try {
    const policy: PathGuardPolicy = {
      workspace: ws,
      allowedRoots: [ws],
      deniedPaths: ["**/.env"],
      windowsReparseInspector: (prefix) => {
        if (prefix.toLowerCase() === join(ws, "junc").toLowerCase()) {
          return { isReparsePoint: true, targetPath: outside, broken: false };
        }
        return { isReparsePoint: false };
      },
    };
    assert.throws(
      () => resolveSafePath(join(ws, "junc", "secret.txt"), policy, { platform: "win32" }),
      /traverses Windows NTFS junction\/reparse point.*outside allowedRoots/i,
    );
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
