import { createHash, randomBytes, randomInt, randomUUID } from "node:crypto";
import type { StatementSync } from "node:sqlite";
import type { OAuthRegisteredClientsStore } from "@modelcontextprotocol/sdk/server/auth/clients.js";
import { InvalidRequestError } from "@modelcontextprotocol/sdk/server/auth/errors.js";
import type { OAuthClientInformationFull, OAuthTokens } from "@modelcontextprotocol/sdk/shared/auth.js";
import { openDatabase, transaction, type DatabaseHandle } from "./db/client.js";

export const OAUTH_REFRESH_GRACE_MS = 10_000;
export const MAX_GRACE_CACHE_ENTRIES = 512;
export const ROTATED_TOKEN_RETENTION_MS = 24 * 60 * 60 * 1_000;

export interface OAuthStoreOptions {
  refreshTokenGraceMs?: number;
  onFamilyRevoked?: (familyId: string) => void;
  onRevokeAll?: (revokedCount: number) => void;
  database?: DatabaseHandle;
}

export interface RotateTokenPairResult {
  ok: boolean;
  tokens?: OAuthTokens;
  familyId?: string;
  familyRevoked?: boolean;
  fromGraceCache?: boolean;
}

export interface PersistedAccessTokenRecord {
  clientId: string;
  scopes: string[];
  expiresAt: number;
  resource?: string;
  familyId?: string;
}

export interface PersistedRefreshTokenRecord {
  clientId: string;
  scopes: string[];
  expiresAt: number;
  resource?: string;
  familyId?: string;
  rotatedAt?: number;
}

export interface PersistedTokenPair {
  accessTokenHash: string;
  accessToken: PersistedAccessTokenRecord;
  refreshTokenHash: string;
  refreshToken: PersistedRefreshTokenRecord;
}

export interface PairingCodeResult {
  code: string;
  expiresAt: number;
  ttlSec: number;
}

const PAIRING_CODE_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
const PAIRING_CODE_PATTERN = /^[23456789ABCDEFGHJKLMNPQRSTUVWXYZ]{8}$/;
const MAX_ACTIVE_PAIRING_CODES = 5;

function hashPairingCode(normalized: string): string {
  return createHash("sha256").update(normalized).digest("hex");
}

function redirectHostAllowed(redirectUri: string, allowedHosts: string[]): boolean {
  let parsed: URL;

  try {
    parsed = new URL(redirectUri);
  } catch {
    return false;
  }

  if (["localhost", "127.0.0.1", "[::1]"].includes(parsed.hostname)) return true;

  return allowedHosts.includes(parsed.hostname);
}

export function generateTokenFamilyId(): string {
  return `fam_${randomBytes(12).toString("hex")}`;
}

export class SqliteOAuthStore {
  private readonly database: DatabaseHandle;
  private readonly ownsDatabase: boolean;
  private readonly refreshTokenGraceSeconds: number;
  private readonly refreshTokenGraceMs: number;
  private readonly onFamilyRevoked?: (familyId: string) => void;
  private readonly onRevokeAll?: (revokedCount: number) => void;
  private readonly graceCache = new Map<string, { expiresAt: number; familyId: string; tokenResponse: OAuthTokens }>();
  private readonly getClientStmt: StatementSync;
  private readonly saveAccessTokenStmt: StatementSync;
  private readonly getAccessTokenStmt: StatementSync;
  private readonly deleteAccessTokenStmt: StatementSync;
  private readonly saveRefreshTokenStmt: StatementSync;
  private readonly getRefreshTokenStmt: StatementSync;
  private readonly deleteRefreshTokenStmt: StatementSync;

  constructor(stateDirOrDb: string | DatabaseHandle, graceOrOptions?: number | OAuthStoreOptions) {
    let externalDb: DatabaseHandle | undefined;
    if (typeof graceOrOptions === "number") {
      this.refreshTokenGraceSeconds = Math.max(0, graceOrOptions);
      this.refreshTokenGraceMs = Math.max(0, Math.round(graceOrOptions * 1000));
    } else if (graceOrOptions && typeof graceOrOptions === "object") {
      this.refreshTokenGraceMs = Math.max(0, graceOrOptions.refreshTokenGraceMs ?? OAUTH_REFRESH_GRACE_MS);
      this.refreshTokenGraceSeconds = Math.floor(this.refreshTokenGraceMs / 1000);
      this.onFamilyRevoked = graceOrOptions.onFamilyRevoked;
      this.onRevokeAll = graceOrOptions.onRevokeAll;
      externalDb = graceOrOptions.database;
    } else {
      this.refreshTokenGraceSeconds = 0;
      this.refreshTokenGraceMs = OAUTH_REFRESH_GRACE_MS;
    }
    if (typeof stateDirOrDb !== "string") {
      this.database = stateDirOrDb;
      this.ownsDatabase = false;
    } else if (externalDb) {
      this.database = externalDb;
      this.ownsDatabase = false;
    } else {
      this.database = openDatabase(stateDirOrDb);
      this.ownsDatabase = true;
    }
    this.getClientStmt = this.database.sqlite.prepare(
      "select client_json from oauth_clients where client_id = ?",
    );
    this.saveAccessTokenStmt = this.database.sqlite.prepare(
      `insert into oauth_access_tokens (token_hash, client_id, scopes_json, expires_at, resource, family_id)
       values (?, ?, ?, ?, ?, ?)
       on conflict(token_hash) do update set
         client_id = excluded.client_id,
         scopes_json = excluded.scopes_json,
         expires_at = excluded.expires_at,
         resource = excluded.resource,
         family_id = excluded.family_id`,
    );
    this.getAccessTokenStmt = this.database.sqlite.prepare(
      "select client_id, scopes_json, expires_at, resource, family_id from oauth_access_tokens where token_hash = ?",
    );
    this.deleteAccessTokenStmt = this.database.sqlite.prepare(
      "delete from oauth_access_tokens where token_hash = ?",
    );
    this.saveRefreshTokenStmt = this.database.sqlite.prepare(
      `insert into oauth_refresh_tokens (token_hash, client_id, scopes_json, expires_at, resource, family_id, rotated_at)
       values (?, ?, ?, ?, ?, ?, ?)
       on conflict(token_hash) do update set
         client_id = excluded.client_id,
         scopes_json = excluded.scopes_json,
         expires_at = excluded.expires_at,
         resource = excluded.resource,
         family_id = excluded.family_id,
         rotated_at = excluded.rotated_at`,
    );
    this.getRefreshTokenStmt = this.database.sqlite.prepare(
      "select client_id, scopes_json, expires_at, resource, family_id, rotated_at from oauth_refresh_tokens where token_hash = ?",
    );
    this.deleteRefreshTokenStmt = this.database.sqlite.prepare(
      "delete from oauth_refresh_tokens where token_hash = ?",
    );
    this.deleteExpiredTokens(Math.floor(Date.now() / 1000));
  }

  getClient(clientId: string): OAuthClientInformationFull | undefined {
    // SAFETY: The surrounding checks or construction already match this type.
    const row = this.getClientStmt.get(clientId) as { client_json: string } | undefined;

    // SAFETY: The surrounding checks or construction already match this type.
    return row ? (JSON.parse(row.client_json) as OAuthClientInformationFull) : undefined;
  }

  registerClient(
    client: Omit<OAuthClientInformationFull, "client_id" | "client_id_issued_at">,
    allowedRedirectHosts: string[],
  ): OAuthClientInformationFull {
    if (!client.redirect_uris.every((uri) => redirectHostAllowed(String(uri), allowedRedirectHosts))) {
      throw new InvalidRequestError("Client redirect_uri is not allowed for this DevSpace server");
    }

    const now = Math.floor(Date.now() / 1000);

    const registered: OAuthClientInformationFull = {
      ...client,
      client_id: `devspace-${randomUUID()}`,
      client_id_issued_at: now,
      token_endpoint_auth_method: client.token_endpoint_auth_method ?? "none",
      grant_types: client.grant_types ?? ["authorization_code", "refresh_token"],
      response_types: client.response_types ?? ["code"],
    };

    this.database.sqlite
      .prepare("insert into oauth_clients (client_id, client_json, issued_at) values (?, ?, ?)")
      .run(registered.client_id, JSON.stringify(registered), now);

    return registered;
  }

  saveAccessToken(tokenHash: string, record: PersistedAccessTokenRecord): void {
    this.saveAccessTokenStmt.run(
      tokenHash,
      record.clientId,
      JSON.stringify(record.scopes),
      record.expiresAt,
      record.resource ?? null,
      record.familyId ?? "",
    );
  }

  getAccessToken(tokenHash: string): PersistedAccessTokenRecord | undefined {
    // SAFETY: The surrounding checks or construction already match this type.
    const row = this.getAccessTokenStmt.get(tokenHash) as
      | {
          client_id: string;
          scopes_json: string;
          expires_at: number;
          resource: string | null;
          family_id: string;
        }
      | undefined;

    return row ? rowToAccessTokenRecord(row) : undefined;
  }

  deleteAccessToken(tokenHash: string): void {
    this.deleteAccessTokenStmt.run(tokenHash);
  }

  saveRefreshToken(tokenHash: string, record: PersistedRefreshTokenRecord): void {
    this.saveRefreshTokenStmt.run(
      tokenHash,
      record.clientId,
      JSON.stringify(record.scopes),
      record.expiresAt,
      record.resource ?? null,
      record.familyId ?? "",
      record.rotatedAt ?? 0,
    );
  }

  saveTokenPair(pair: PersistedTokenPair, consumedRefreshTokenHash?: string): boolean {
    return transaction(this.database.sqlite, () => {
      if (consumedRefreshTokenHash) {
        const now = Math.floor(Date.now() / 1000);

        // Retried rotations must not extend the original grace deadline or TTL.
        const result = this.refreshTokenGraceSeconds > 0
          ? this.database.sqlite
              .prepare("update oauth_refresh_tokens set expires_at = min(expires_at, ?) where token_hash = ? and expires_at >= ?")
              .run(now + this.refreshTokenGraceSeconds, consumedRefreshTokenHash, now)
          : this.database.sqlite
              .prepare("delete from oauth_refresh_tokens where token_hash = ?")
              .run(consumedRefreshTokenHash);

        if (result.changes !== 1) return false;
      }

      this.saveAccessToken(pair.accessTokenHash, pair.accessToken);
      this.saveRefreshToken(pair.refreshTokenHash, pair.refreshToken);

      return true;
    }, "immediate");
  }

  getRefreshToken(tokenHash: string): PersistedRefreshTokenRecord | undefined {
    // SAFETY: The surrounding checks or construction already match this type.
    const row = this.getRefreshTokenStmt.get(tokenHash) as
      | {
          client_id: string;
          scopes_json: string;
          expires_at: number;
          resource: string | null;
          family_id: string;
          rotated_at: number;
        }
      | undefined;

    return row ? rowToRefreshTokenRecord(row) : undefined;
  }

  rotateTokenPair(
    oldRefreshHash: string,
    buildNewPair: (familyId: string) => { pair: PersistedTokenPair; tokenResponse: OAuthTokens },
  ): RotateTokenPairResult {
    let revokedFamilyId: string | undefined;

    const result = transaction(this.database.sqlite, (): RotateTokenPairResult => {
      const nowMs = Date.now();
      const nowSec = Math.floor(nowMs / 1000);
      const row = this.database.sqlite
        .prepare("select expires_at, family_id, rotated_at from oauth_refresh_tokens where token_hash = ?")
        .get(oldRefreshHash) as { expires_at: number; family_id: string; rotated_at: number } | undefined;

      if (!row) {
        return { ok: false };
      }

      const familyId = row.family_id || generateTokenFamilyId();

      if (row.rotated_at === 0) {
        if (row.expires_at < nowSec) {
          return { ok: false };
        }
        const graceSeconds = Math.floor(this.refreshTokenGraceMs / 1000);
        const newGraceExpirySec = Math.min(row.expires_at, nowSec + graceSeconds);
        this.database.sqlite
          .prepare("update oauth_refresh_tokens set rotated_at = ?, expires_at = ?, family_id = ? where token_hash = ?")
          .run(nowMs, newGraceExpirySec, familyId, oldRefreshHash);

        const { pair, tokenResponse } = buildNewPair(familyId);
        this.saveAccessToken(pair.accessTokenHash, { ...pair.accessToken, familyId });
        this.saveRefreshToken(pair.refreshTokenHash, { ...pair.refreshToken, familyId, rotatedAt: 0 });

        if (this.refreshTokenGraceMs > 0) {
          this.putGraceCache(oldRefreshHash, {
            expiresAt: nowMs + this.refreshTokenGraceMs,
            familyId,
            tokenResponse,
          });
        }
        return { ok: true, tokens: tokenResponse, familyId, fromGraceCache: false };
      }

      // Already rotated: check whether still within multi-tab grace window.
      const withinGrace =
        this.refreshTokenGraceMs > 0
        && nowMs - row.rotated_at <= this.refreshTokenGraceMs
        && row.expires_at >= nowSec;

      if (withinGrace) {
        const cached = this.getGraceCache(oldRefreshHash, nowMs);
        if (cached) {
          return { ok: true, tokens: cached.tokenResponse, familyId, fromGraceCache: true };
        }
        // Cache miss (e.g. after restart): issue a fresh pair in the same family without extending rotated_at/expires_at.
        const { pair, tokenResponse } = buildNewPair(familyId);
        this.saveAccessToken(pair.accessTokenHash, { ...pair.accessToken, familyId });
        this.saveRefreshToken(pair.refreshTokenHash, { ...pair.refreshToken, familyId, rotatedAt: 0 });
        this.putGraceCache(oldRefreshHash, {
          expiresAt: row.rotated_at + this.refreshTokenGraceMs,
          familyId,
          tokenResponse,
        });
        return { ok: true, tokens: tokenResponse, familyId, fromGraceCache: false };
      }

      // Past grace window: suspected replay/theft -> revoke entire token family atomically.
      if (row.family_id) {
        this.database.sqlite.prepare("delete from oauth_access_tokens where family_id = ?").run(row.family_id);
        this.database.sqlite.prepare("delete from oauth_refresh_tokens where family_id = ?").run(row.family_id);
      }
      this.database.sqlite.prepare("delete from oauth_refresh_tokens where token_hash = ?").run(oldRefreshHash);
      this.clearGraceCacheForFamily(familyId);
      revokedFamilyId = familyId;
      return { ok: false, familyRevoked: true, familyId };
    }, "immediate");

    if (revokedFamilyId) {
      try {
        this.onFamilyRevoked?.(revokedFamilyId);
      } catch {
        // Callback errors must never mask token revocation.
      }
    }

    return result;
  }

  revokeAllSessions(): number {
    const revokedCount = transaction(this.database.sqlite, () => {
      const rAccess = this.database.sqlite.prepare("delete from oauth_access_tokens").run();
      const rRefresh = this.database.sqlite.prepare("delete from oauth_refresh_tokens").run();
      this.graceCache.clear();
      return Number(rAccess.changes) + Number(rRefresh.changes);
    }, "immediate");

    try {
      this.onRevokeAll?.(revokedCount);
    } catch {
      // Callback errors must never mask session revocation.
    }
    return revokedCount;
  }

  private putGraceCache(
    oldRefreshHash: string,
    entry: { expiresAt: number; familyId: string; tokenResponse: OAuthTokens },
  ): void {
    const nowMs = Date.now();
    for (const [k, v] of this.graceCache) {
      if (v.expiresAt < nowMs) this.graceCache.delete(k);
    }
    while (this.graceCache.size >= MAX_GRACE_CACHE_ENTRIES) {
      const oldestKey = this.graceCache.keys().next().value;
      if (oldestKey === undefined) break;
      this.graceCache.delete(oldestKey);
    }
    this.graceCache.set(oldRefreshHash, entry);
  }

  private getGraceCache(
    oldRefreshHash: string,
    nowMs: number,
  ): { expiresAt: number; familyId: string; tokenResponse: OAuthTokens } | undefined {
    const hit = this.graceCache.get(oldRefreshHash);
    if (!hit) return undefined;
    if (hit.expiresAt < nowMs) {
      this.graceCache.delete(oldRefreshHash);
      return undefined;
    }
    return hit;
  }

  private clearGraceCacheForFamily(familyId: string): void {
    for (const [k, v] of this.graceCache) {
      if (v.familyId === familyId) {
        this.graceCache.delete(k);
      }
    }
  }

  deleteRefreshToken(tokenHash: string): void {
    this.deleteRefreshTokenStmt.run(tokenHash);
  }

  createPairingCode(ttlSec = 120): PairingCodeResult {
    const effectiveTtlSec = Number.isFinite(ttlSec) ? ttlSec : 120;
    const nowMs = Date.now();
    const expiresAt = nowMs + Math.round(effectiveTtlSec * 1000);
    let raw = "";
    for (let i = 0; i < 8; i += 1) {
      raw += PAIRING_CODE_ALPHABET[randomInt(0, PAIRING_CODE_ALPHABET.length)]!;
    }
    const code = `${raw.slice(0, 4)}-${raw.slice(4)}`;
    const codeHash = hashPairingCode(raw);

    transaction(this.database.sqlite, () => {
      this.database.sqlite
        .prepare("delete from oauth_pairing_codes where expires_at < ?")
        .run(nowMs);
      this.database.sqlite
        .prepare(
          `insert or replace into oauth_pairing_codes (code_hash, expires_at, created_at)
           values (?, ?, ?)`,
        )
        .run(codeHash, expiresAt, nowMs);
      this.database.sqlite
        .prepare(
          `delete from oauth_pairing_codes
           where code_hash not in (
             select code_hash from oauth_pairing_codes
             order by created_at desc, rowid desc
             limit ?
           )`,
        )
        .run(MAX_ACTIVE_PAIRING_CODES);
    }, "immediate");

    return { code, expiresAt, ttlSec: effectiveTtlSec };
  }

  consumePairingCode(raw: string): boolean {
    const normalized = raw.replace(/[\s-]+/g, "").toUpperCase();
    if (!PAIRING_CODE_PATTERN.test(normalized)) {
      return false;
    }
    const codeHash = hashPairingCode(normalized);
    const nowMs = Date.now();

    return transaction(this.database.sqlite, () => {
      const row = this.database.sqlite
        .prepare("select expires_at from oauth_pairing_codes where code_hash = ?")
        .get(codeHash) as { expires_at: number } | undefined;
      if (!row) {
        return false;
      }
      this.database.sqlite
        .prepare("delete from oauth_pairing_codes where code_hash = ?")
        .run(codeHash);
      return row.expires_at >= nowMs;
    }, "immediate");
  }

  close(): void {
    if (this.ownsDatabase) {
      this.database.close();
    }
  }

  private deleteExpiredTokens(nowSeconds: number): void {
    const nowMs = Date.now();
    this.database.sqlite.prepare("delete from oauth_access_tokens where expires_at < ?").run(nowSeconds);
    this.database.sqlite
      .prepare(
        "delete from oauth_refresh_tokens where (rotated_at = 0 and expires_at < ?) or (rotated_at > 0 and rotated_at < ?)",
      )
      .run(nowSeconds, nowMs - ROTATED_TOKEN_RETENTION_MS);
    this.database.sqlite.prepare("delete from oauth_pairing_codes where expires_at < ?").run(nowMs);
  }
}

export class SqliteOAuthClientsStore implements OAuthRegisteredClientsStore {
  constructor(
    private readonly store: SqliteOAuthStore,
    private readonly allowedRedirectHosts: string[],
  ) {}

  getClient(clientId: string): OAuthClientInformationFull | undefined {
    return this.store.getClient(clientId);
  }

  registerClient(
    client: Omit<OAuthClientInformationFull, "client_id" | "client_id_issued_at">,
  ): OAuthClientInformationFull {
    return this.store.registerClient(client, this.allowedRedirectHosts);
  }
}

function rowToAccessTokenRecord(row: {
  client_id: string;
  scopes_json: string;
  expires_at: number;
  resource: string | null;
  family_id?: string;
}): PersistedAccessTokenRecord {
  return {
    clientId: row.client_id,
    // SAFETY: The surrounding checks or construction already match this type.
    scopes: JSON.parse(row.scopes_json) as string[],
    expiresAt: row.expires_at,
    resource: row.resource ?? undefined,
    familyId: row.family_id || undefined,
  };
}

function rowToRefreshTokenRecord(row: {
  client_id: string;
  scopes_json: string;
  expires_at: number;
  resource: string | null;
  family_id?: string;
  rotated_at?: number;
}): PersistedRefreshTokenRecord {
  return {
    clientId: row.client_id,
    // SAFETY: The surrounding checks or construction already match this type.
    scopes: JSON.parse(row.scopes_json) as string[],
    expiresAt: row.expires_at,
    resource: row.resource ?? undefined,
    familyId: row.family_id || undefined,
    rotatedAt: row.rotated_at ?? 0,
  };
}
