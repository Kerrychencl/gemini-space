import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import express from "express";
import { ActivityStore } from "./activity-store.js";
import { createActivityWebRouter, WORKSPACE_WEB_PATH } from "./activity-web.js";
import { runBatchSearch } from "./agy-fast/tools/batch-search.js";
import { runWithFastFsSecurity } from "./agy-fast/utils/fs-utils.js";
import { classifyIpAddress } from "./browser-egress-proxy.js";
import { SqliteOAuthStore } from "./oauth-store.js";
import { assertNoWindowsReparseEscape, isPathDenied, type WindowsReparseInspector } from "./security.js";

function sha256(value: string): string {
  return createHash("sha256").update(value).digest("hex");
}

function makeTempDir(prefix: string): string {
  return mkdtempSync(join(tmpdir(), prefix));
}

// ---------------------------------------------------------------------------
// Item 4: Per-IP /web/login rate limiting (IP A 429 must not lock out IP B)
// ---------------------------------------------------------------------------
test("Item 4: /web/login rate limiting is scoped per IP so one IP hitting 429 never locks out another IP", async (t) => {
  const root = makeTempDir("devspace-batch1-web-");
  const stateDir = join(root, "state");
  mkdirSync(stateDir, { recursive: true });

  const ownerToken = "correct-owner-passphrase-batch1";
  const activity = new ActivityStore(stateDir, 50);
  const webRouter = createActivityWebRouter({
    ownerToken,
    activity,
    activeMcpSessions: () => 0,
    trustProxy: true,
  });

  const app = express();
  app.set("trust proxy", true);
  app.use(WORKSPACE_WEB_PATH, webRouter);

  const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });
  t.after(async () => {
    webRouter.close();
    server.closeAllConnections?.();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    activity.close();
    rmSync(root, { recursive: true, force: true, maxRetries: 5 });
  });

  const { port } = server.address() as AddressInfo;
  const loginUrl = `http://127.0.0.1:${port}${WORKSPACE_WEB_PATH}/login`;

  const postLogin = (ip: string, token: string) =>
    fetch(loginUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Forwarded-For": ip,
      },
      body: `owner_token=${encodeURIComponent(token)}`,
      redirect: "manual",
    });

  // IP A fails 10 times -> 401 each time, then 11th attempt -> 429
  for (let i = 0; i < 10; i++) {
    const res = await postLogin("203.0.113.10", "wrong-password");
    assert.equal(res.status, 401, `attempt ${i + 1} from IP A should return 401`);
  }
  const lockedRes = await postLogin("203.0.113.10", ownerToken);
  assert.equal(lockedRes.status, 429, "IP A should be locked out with 429 after 10 failures");

  // IP B with valid password still succeeds (303 redirect + session cookie)
  const ipBRes = await postLogin("198.51.100.20", ownerToken);
  assert.equal(ipBRes.status, 303, "IP B must not be locked out by IP A failures");
  const setCookie = ipBRes.headers.get("set-cookie") ?? "";
  assert.match(setCookie, /devspace_web_session=/, "IP B should receive a valid session cookie");
});

// ---------------------------------------------------------------------------
// Item 5: classifyIpAddress blocks tunneling / embedded-IPv4 / RFC 6890 ranges
// ---------------------------------------------------------------------------
test("Item 5: classifyIpAddress rejects tunneling, embedded-IPv4, and RFC 6890 non-global ranges while accepting public IPs", () => {
  const mustBlock = [
    "::127.0.0.1",
    "::169.254.169.254",
    "64:ff9b::127.0.0.1",
    "64:ff9b:1::1",
    "2002:7f00:0001::1",
    "2001:0000:4136:e378:8000:63bf:3fff:fdd2",
    "192.0.0.1",
    "192.0.2.1",
    "198.18.0.1",
    "198.51.100.1",
    "203.0.113.1",
  ];

  for (const ip of mustBlock) {
    const res = classifyIpAddress(ip);
    assert.equal(res.kind, "blocked", `expected ${ip} to be blocked, got ${JSON.stringify(res)}`);
  }

  const mustAllow = [
    "93.184.216.34",
    "8.8.8.8",
    "2606:2800:220:1:248:1893:25c8:1946",
  ];

  for (const ip of mustAllow) {
    const res = classifyIpAddress(ip);
    assert.deepEqual(res, { kind: "public" }, `expected ${ip} to be public, got ${JSON.stringify(res)}`);
  }
});

// ---------------------------------------------------------------------------
// Item 7: OAuthStore grace-window cache miss repopulates graceCache without extending rotated_at
// ---------------------------------------------------------------------------
test("Item 7: SqliteOAuthStore caches reissued pair on post-restart grace miss and revokes family after grace expires", (t) => {
  const root = makeTempDir("devspace-batch1-oauth-");
  const realDateNow = Date.now;
  t.after(() => {
    Date.now = realDateNow;
    rmSync(root, { recursive: true, force: true, maxRetries: 5 });
  });

  const graceMs = 10_000;
  let nowMs = 1_800_000_000_000;
  Date.now = () => nowMs;

  let clientId = "client-1";
  let seq = 0;
  const buildPair = (familyId: string) => {
    seq += 1;
    const accessToken = `at-${seq}`;
    const refreshToken = `rt-${seq}`;
    const nowSec = Math.floor(nowMs / 1000);
    return {
      pair: {
        accessTokenHash: sha256(accessToken),
        accessToken: {
          clientId,
          scopes: ["devspace"],
          expiresAt: nowSec + 3600,
          familyId,
        },
        refreshTokenHash: sha256(refreshToken),
        refreshToken: {
          clientId,
          scopes: ["devspace"],
          expiresAt: nowSec + 86400,
          familyId,
          rotatedAt: 0,
        },
      },
      tokenResponse: {
        access_token: accessToken,
        token_type: "Bearer",
        expires_in: 3600,
        refresh_token: refreshToken,
        scope: "devspace",
      },
    };
  };

  const initialRefreshHash = sha256("rt-initial");
  const store1 = new SqliteOAuthStore(root, { refreshTokenGraceMs: graceMs });
  try {
    const registeredClient = store1.registerClient(
      { redirect_uris: ["https://gemini.google.com/callback"] },
      ["gemini.google.com"],
    );
    clientId = registeredClient.client_id;
    store1.saveRefreshToken(initialRefreshHash, {
      clientId,
      scopes: ["devspace"],
      expiresAt: Math.floor(nowMs / 1000) + 86400,
      familyId: "fam-1",
      rotatedAt: 0,
    });

    // Initial rotation at t=0
    const firstRot = store1.rotateTokenPair(initialRefreshHash, buildPair);
    assert.equal(firstRot.ok, true);
    assert.equal(firstRot.fromGraceCache, false);
  } finally {
    store1.close();
  }

  // Simulate server restart at t=+3s (within 10s grace window)
  nowMs += 3_000;
  const store2 = new SqliteOAuthStore(root, { refreshTokenGraceMs: graceMs });
  try {
    // First replay after restart: cache miss -> reissues and populates graceCache
    const replay1 = store2.rotateTokenPair(initialRefreshHash, buildPair);
    assert.equal(replay1.ok, true);
    assert.equal(replay1.fromGraceCache, false);
    assert.ok(replay1.tokens?.access_token);
    assert.ok(replay1.tokens?.refresh_token);

    // Second replay at t=+6s: must hit graceCache and return identical pair (no extra minting)
    nowMs += 3_000;
    const seqBefore = seq;
    const replay2 = store2.rotateTokenPair(initialRefreshHash, buildPair);
    assert.equal(replay2.ok, true);
    assert.equal(replay2.fromGraceCache, true);
    assert.equal(seq, seqBefore, "second replay within grace must not mint a new token pair");
    assert.equal(replay2.tokens?.access_token, replay1.tokens?.access_token);
    assert.equal(replay2.tokens?.refresh_token, replay1.tokens?.refresh_token);

    // Advance past original grace deadline (t=+11s > 10s, proving rotated_at was NOT extended)
    nowMs += 5_000;
    const afterExpiry = store2.rotateTokenPair(initialRefreshHash, buildPair);
    assert.equal(afterExpiry.ok, false);
    assert.equal(afterExpiry.familyRevoked, true);

    // Verify minted tokens in the family are revoked
    assert.equal(store2.getAccessToken(sha256(replay1.tokens!.access_token)), undefined);
    assert.equal(store2.getRefreshToken(sha256(replay1.tokens!.refresh_token!)), undefined);
  } finally {
    store2.close();
  }
});

// ---------------------------------------------------------------------------
// Item 8: batch_search glob/fuzzy deniedPaths filtering & Windows reparse deniedPaths options
// ---------------------------------------------------------------------------
test("Item 8: batch_search glob and fuzzy queries filter out deniedPaths while returning allowed files", async (t) => {
  const ws = makeTempDir("devspace-batch1-search-");
  t.after(() => rmSync(ws, { recursive: true, force: true }));

  mkdirSync(join(ws, "src"), { recursive: true });
  mkdirSync(join(ws, "secrets"), { recursive: true });
  writeFileSync(join(ws, "src", "app.ts"), "export const app = true;\n", "utf8");
  writeFileSync(join(ws, ".env"), "SECRET_KEY=topsecret\n", "utf8");
  writeFileSync(join(ws, "secrets", "api-key.txt"), "sk-secret-value\n", "utf8");

  const deniedPaths = ["**/.env", "secrets/**"];

  const result = await runWithFastFsSecurity({ workspace: ws, deniedPaths }, () =>
    runBatchSearch(
      {
        cwd: ws,
        queries: [
          { type: "glob", pattern: "**/*" },
          { type: "glob", pattern: ".env" },
          { type: "glob", path: ".env", pattern: "*" },
          { type: "fuzzy", pattern: "app" },
          { type: "fuzzy", pattern: "env" },
          { type: "fuzzy", pattern: "api-key" },
          { type: "fuzzy", path: ".env", pattern: "env" },
        ],
      },
      {},
    ),
  );

  assert.equal(result.isError, false);
  const bodyText = result.text
    .split(/\r?\n/)
    .filter((line) => !line.startsWith("## Query "))
    .join("\n");
  assert.match(bodyText, /src\/app\.ts/, "allowed file src/app.ts must appear in results");
  assert.doesNotMatch(bodyText, /(^|\s|\/)\.env(\s|$)/m, "denied .env must not appear in glob/fuzzy results");
  assert.doesNotMatch(bodyText, /secrets\/api-key\.txt/, "denied secrets/api-key.txt must not appear in glob/fuzzy results");
});

test("Item 8: assertNoWindowsReparseEscape honors workspace-relative and case-insensitive deniedPaths on win32", () => {
  const workspace = "C:\\Workspace\\Project";
  const deniedPaths = ["secrets/**", "**/.env"];

  assert.equal(
    isPathDenied("C:\\Workspace\\Project\\SECRETS\\Token.txt", deniedPaths, {
      workspace,
      platform: "win32",
    }),
    true,
  );

  const deniedInspector: WindowsReparseInspector = (prefix) => {
    if (prefix.toLowerCase() === "c:\\workspace\\project\\link") {
      return {
        isReparsePoint: true,
        targetPath: "C:\\Workspace\\Project\\SECRETS\\Token.txt",
        broken: false,
      };
    }
    return { isReparsePoint: false, targetPath: null, broken: false };
  };

  assert.throws(
    () =>
      assertNoWindowsReparseEscape("C:\\Workspace\\Project\\link\\file.txt", [workspace], {
        platform: "win32",
        inspector: deniedInspector,
        deniedPaths,
        workspace,
      }),
    /Windows reparse target matched denied rule/,
  );

  const allowedInspector: WindowsReparseInspector = (prefix) => {
    if (prefix.toLowerCase() === "c:\\workspace\\project\\link") {
      return {
        isReparsePoint: true,
        targetPath: "C:\\Workspace\\Project\\src\\index.ts",
        broken: false,
      };
    }
    return { isReparsePoint: false, targetPath: null, broken: false };
  };

  assert.doesNotThrow(() =>
    assertNoWindowsReparseEscape("C:\\Workspace\\Project\\link\\index.ts", [workspace], {
      platform: "win32",
      inspector: allowedInspector,
      deniedPaths,
      workspace,
    }),
  );
});
