import { timingSafeEqual, randomBytes, randomUUID, createHash } from "node:crypto";
import type { Response } from "express";
import type { OAuthRegisteredClientsStore } from "@modelcontextprotocol/sdk/server/auth/clients.js";
import type { OAuthServerProvider, AuthorizationParams } from "@modelcontextprotocol/sdk/server/auth/provider.js";
import { AccessDeniedError, InvalidGrantError, InvalidRequestError, InvalidTokenError } from "@modelcontextprotocol/sdk/server/auth/errors.js";
import type { AuthInfo } from "@modelcontextprotocol/sdk/server/auth/types.js";
import type {
  OAuthClientInformationFull,
  OAuthTokenRevocationRequest,
  OAuthTokens,
} from "@modelcontextprotocol/sdk/shared/auth.js";
import { checkResourceAllowed, resourceUrlFromServerUrl } from "@modelcontextprotocol/sdk/shared/auth-utils.js";
import type { DatabaseHandle } from "./db/client.js";
import {
  generateTokenFamilyId,
  SqliteOAuthClientsStore,
  SqliteOAuthStore,
  type OAuthStoreOptions,
  type PairingCodeResult,
  type PersistedAccessTokenRecord,
} from "./oauth-store.js";

export interface OAuthConfig {
  ownerToken: string;
  accessTokenTtlSeconds: number;
  refreshTokenTtlSeconds: number;
  refreshTokenGraceSeconds?: number;
  refreshTokenGraceMs?: number;
  scopes: string[];
  allowedResourceUrls: string[];
  allowedRedirectHosts: string[];
}

interface AuthorizationCodeRecord {
  clientId: string;
  params: AuthorizationParams;
  expiresAtMs: number;
}

const CODE_TTL_MS = 5 * 60 * 1000;

function randomToken(): string {
  return randomBytes(32).toString("base64url");
}

function safeEquals(a: string, b: string): boolean {
  const left = Buffer.from(a);
  const right = Buffer.from(b);

  if (left.byteLength !== right.byteLength) return false;

  return timingSafeEqual(left, right);
}

function htmlEscape(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function formHtml(params: {
  error?: string;
  clientName: string;
  scopes: string[];
  resource?: URL;
  fields: Record<string, string | undefined>;
}): string {
  const scopeText = params.scopes.length > 0 ? params.scopes.join(" ") : "devspace";
  const resourceText = params.resource?.href ?? "DevSpace MCP endpoint";

  const error = params.error
    ? `<p class="error">${htmlEscape(params.error)}</p>`
    : "";

  const hiddenFields = Object.entries(params.fields)
    .filter((entry): entry is [string, string] => entry[1] !== undefined)
    .map(([name, value]) => `        <input type="hidden" name="${htmlEscape(name)}" value="${htmlEscape(value)}" />`)
    .join("\n");

  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>Connect DevSpace</title>
    <style>
      body { font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; margin: 0; background: #0f172a; color: #e2e8f0; }
      main { max-width: 440px; margin: 12vh auto; padding: 32px; background: #111827; border: 1px solid #334155; border-radius: 18px; box-shadow: 0 24px 80px rgba(0,0,0,.35); }
      h1 { margin: 0 0 12px; font-size: 28px; }
      p { line-height: 1.5; color: #cbd5e1; }
      dl { padding: 16px; background: #020617; border-radius: 12px; }
      dt { color: #94a3b8; font-size: 12px; text-transform: uppercase; letter-spacing: .06em; }
      dd { margin: 4px 0 12px; word-break: break-word; }
      label { display: block; margin: 18px 0 8px; font-weight: 600; }
      input { box-sizing: border-box; width: 100%; padding: 12px 14px; border-radius: 10px; border: 1px solid #475569; background: #020617; color: #e2e8f0; font-size: 16px; }
      button { margin-top: 18px; width: 100%; border: 0; border-radius: 10px; padding: 12px 14px; font-weight: 700; color: #020617; background: #38bdf8; cursor: pointer; }
      .error { color: #fecaca; background: #7f1d1d; border-radius: 10px; padding: 10px 12px; }
      .warning { color: #fde68a; }
    </style>
  </head>
  <body>
    <main>
      <h1>Connect DevSpace</h1>
      <p class="warning">Only approve this if you are intentionally connecting your own ChatGPT or MCP client to this local machine.</p>
      ${error}
      <dl>
        <dt>Client</dt><dd>${htmlEscape(params.clientName)}</dd>
        <dt>Scope</dt><dd>${htmlEscape(scopeText)}</dd>
        <dt>Resource</dt><dd>${htmlEscape(resourceText)}</dd>
      </dl>
      <form method="post">
${hiddenFields}
        <label for="owner_token">8 位一次性配對碼（XXXX-XXXX）或主密碼 / Pairing code or Owner password</label>
        <input id="owner_token" name="owner_token" type="password" placeholder="XXXX-XXXX 或主密碼" autocomplete="current-password" autofocus required />
        <button type="submit">Authorize DevSpace</button>
      </form>
    </main>
  </body>
</html>`;
}

const LEGACY_SCOPE_ALIASES = new Set(["gemini-workspace", "gemini-space"]);

function canonicalizeScope(scope: string): string {
  return LEGACY_SCOPE_ALIASES.has(scope) ? "devspace" : scope;
}

export function canonicalizeScopes(scopes: readonly string[]): string[] {
  return Array.from(new Set(scopes.map(canonicalizeScope)));
}

function requestedScopesAllowed(requested: string[], supported: string[]): boolean {
  const canonicalSupported = canonicalizeScopes(supported);
  return canonicalizeScopes(requested).every((scope) => canonicalSupported.includes(scope));
}

const TOKEN_CACHE_TTL_MS = 30_000;
const TOKEN_CACHE_MAX_ENTRIES = 256;
const MAX_AUTH_CODES = 512;

export class SingleUserOAuthProvider implements OAuthServerProvider {
  readonly clientsStore: OAuthRegisteredClientsStore;
  private readonly codes = new Map<string, AuthorizationCodeRecord>();
  private readonly tokenCache = new Map<string, { record: PersistedAccessTokenRecord; cachedAtMs: number }>();
  private readonly oauthStore: SqliteOAuthStore;
  private readonly resourceServerUrl: URL;
  private readonly allowedResourceUrls: Set<string>;

  constructor(
    private readonly config: OAuthConfig,
    resourceServerUrl: URL,
    stateDirOrDb: string | DatabaseHandle,
    storeCallbacks?: Pick<OAuthStoreOptions, "onFamilyRevoked" | "onRevokeAll">,
  ) {
    this.resourceServerUrl = resourceUrlFromServerUrl(resourceServerUrl);
    this.allowedResourceUrls = new Set(
      config.allowedResourceUrls.map((url) => resourceUrlFromServerUrl(url).href),
    );
    const graceMs = config.refreshTokenGraceMs
      ?? (config.refreshTokenGraceSeconds !== undefined ? config.refreshTokenGraceSeconds * 1000 : 0);
    this.oauthStore = new SqliteOAuthStore(stateDirOrDb, {
      refreshTokenGraceMs: graceMs,
      onFamilyRevoked: (familyId) => {
        this.tokenCache.clear();
        storeCallbacks?.onFamilyRevoked?.(familyId);
      },
      onRevokeAll: (revokedCount) => {
        this.tokenCache.clear();
        storeCallbacks?.onRevokeAll?.(revokedCount);
      },
    });
    this.clientsStore = new SqliteOAuthClientsStore(this.oauthStore, config.allowedRedirectHosts);
  }

  async authorize(
    client: OAuthClientInformationFull,
    params: AuthorizationParams,
    res: Response,
  ): Promise<void> {
    if (!params.resource || !this.isResourceAllowed(params.resource)) {
      throw new InvalidRequestError("Invalid or missing OAuth resource");
    }

    if (!requestedScopesAllowed(params.scopes ?? [], this.config.scopes)) {
      throw new InvalidRequestError("Requested scope is not supported");
    }

    if (res.req.method !== "POST") {
      res.status(200).setHeader("Content-Type", "text/html; charset=utf-8");
      res.send(
        formHtml({
          clientName: client.client_name ?? client.client_id,
          scopes: params.scopes ?? this.config.scopes,
          resource: params.resource,
          fields: authorizationFormFields(client, params),
        }),
      );

      return;
    }

    const providedToken = String(res.req.body?.owner_token ?? "");

    const accepted =
      this.oauthStore.consumePairingCode(providedToken)
      || safeEquals(providedToken, this.config.ownerToken);

    if (!accepted) {
      res.status(401).setHeader("Content-Type", "text/html; charset=utf-8");
      res.send(
        formHtml({
          error: "The pairing code or Owner password was not accepted.",
          clientName: client.client_name ?? client.client_id,
          scopes: params.scopes ?? this.config.scopes,
          resource: params.resource,
          fields: authorizationFormFields(client, params),
        }),
      );

      return;
    }

    const nowMs = Date.now();
    this.pruneExpiredCodes(nowMs);
    while (this.codes.size >= MAX_AUTH_CODES) {
      const oldestCode = this.codes.keys().next().value;
      if (oldestCode === undefined) break;
      this.codes.delete(oldestCode);
    }

    const code = `code-${randomUUID()}`;
    this.codes.set(code, {
      clientId: client.client_id,
      params,
      expiresAtMs: nowMs + CODE_TTL_MS,
    });

    const redirectUrl = new URL(params.redirectUri);
    redirectUrl.searchParams.set("code", code);

    if (params.state !== undefined) redirectUrl.searchParams.set("state", params.state);
    res.redirect(302, redirectUrl.href);
  }

  async challengeForAuthorizationCode(
    client: OAuthClientInformationFull,
    authorizationCode: string,
  ): Promise<string> {
    const record = this.validCodeRecord(client, authorizationCode);

    return record.params.codeChallenge;
  }

  async exchangeAuthorizationCode(
    client: OAuthClientInformationFull,
    authorizationCode: string,
    _codeVerifier?: string,
    redirectUri?: string,
    resource?: URL,
  ): Promise<OAuthTokens> {
    const record = this.validCodeRecord(client, authorizationCode);

    if (redirectUri && redirectUri !== record.params.redirectUri) {
      throw new InvalidGrantError("redirect_uri does not match the authorization request");
    }

    if (resource && (!record.params.resource || !sameResource(resource, record.params.resource))) {
      throw new InvalidGrantError("Invalid resource");
    }

    this.codes.delete(authorizationCode);

    return this.issueTokens(
      client.client_id,
      record.params.scopes ?? this.config.scopes,
      record.params.resource,
      generateTokenFamilyId(),
    );
  }

  async exchangeRefreshToken(
    client: OAuthClientInformationFull,
    refreshToken: string,
    scopes?: string[],
    resource?: URL,
  ): Promise<OAuthTokens> {
    const refreshTokenHash = hashToken(refreshToken);
    const record = this.oauthStore.getRefreshToken(refreshTokenHash);

    if (!record || record.clientId !== client.client_id) {
      throw new InvalidGrantError("Invalid refresh token");
    }

    const recordedResource = record.resource ? new URL(record.resource) : undefined;

    if (!recordedResource || !this.isResourceAllowed(recordedResource)) {
      throw new InvalidGrantError("Invalid resource");
    }

    if (resource && !sameResource(resource, recordedResource)) {
      throw new InvalidGrantError("Invalid resource");
    }

    const storedScopes = canonicalizeScopes(record.scopes);
    const requestedScopes = canonicalizeScopes(scopes ?? storedScopes);

    if (!requestedScopes.every((scope) => storedScopes.includes(scope))) {
      throw new AccessDeniedError("Refresh token cannot grant requested scopes");
    }

    const targetResource = resource ?? recordedResource;
    const rotated = this.oauthStore.rotateTokenPair(refreshTokenHash, (familyId) =>
      this.buildTokenPair(client.client_id, requestedScopes, targetResource, familyId),
    );

    if (!rotated.ok || !rotated.tokens) {
      throw new InvalidGrantError(
        rotated.familyRevoked
          ? "Refresh token replay detected; session family revoked"
          : "Invalid refresh token",
      );
    }

    return rotated.tokens;
  }

  async verifyAccessToken(token: string): Promise<AuthInfo> {
    const tokenHash = hashToken(token);
    const nowMs = Date.now();
    const nowSec = Math.floor(nowMs / 1000);
    const cached = this.tokenCache.get(tokenHash);
    let record: PersistedAccessTokenRecord | undefined;
    if (cached && nowMs - cached.cachedAtMs < TOKEN_CACHE_TTL_MS && cached.record.expiresAt >= nowSec) {
      record = cached.record;
    } else {
      record = this.oauthStore.getAccessToken(tokenHash);
      if (record && record.expiresAt >= nowSec) {
        if (this.tokenCache.size >= TOKEN_CACHE_MAX_ENTRIES) {
          this.tokenCache.clear();
        }
        this.tokenCache.set(tokenHash, { record, cachedAtMs: nowMs });
      } else {
        this.tokenCache.delete(tokenHash);
      }
    }

    if (!record || record.expiresAt < nowSec) {
      throw new InvalidTokenError("Invalid or expired access token");
    }

    return {
      token,
      clientId: record.clientId,
      scopes: canonicalizeScopes(record.scopes),
      expiresAt: record.expiresAt,
      resource: record.resource ? new URL(record.resource) : undefined,
      ...(record.familyId ? { extra: { familyId: record.familyId } } : {}),
    };
  }

  async revokeToken(_client: OAuthClientInformationFull, request: OAuthTokenRevocationRequest): Promise<void> {
    const hashed = hashToken(request.token);
    this.tokenCache.delete(hashed);
    this.oauthStore.deleteAccessToken(hashed);
    this.oauthStore.deleteRefreshToken(hashed);
  }

  createPairingCode(ttlSec = 120): PairingCodeResult {
    return this.oauthStore.createPairingCode(ttlSec);
  }

  revokeAllSessions(): number {
    this.tokenCache.clear();
    return this.oauthStore.revokeAllSessions();
  }

  close(): void {
    this.oauthStore.close();
  }

  isResourceAllowed(resource: URL): boolean {
    return checkResourceAllowed({
      requestedResource: resource,
      configuredResource: this.resourceServerUrl,
    }) || this.allowedResourceUrls.has(resourceUrlFromServerUrl(resource).href);
  }

  private pruneExpiredCodes(nowMs = Date.now()): void {
    for (const [key, rec] of this.codes) {
      if (rec.expiresAtMs < nowMs) {
        this.codes.delete(key);
      }
    }
  }

  private validCodeRecord(
    client: OAuthClientInformationFull,
    authorizationCode: string,
  ): AuthorizationCodeRecord {
    const nowMs = Date.now();
    this.pruneExpiredCodes(nowMs);
    const record = this.codes.get(authorizationCode);

    if (!record || record.clientId !== client.client_id || record.expiresAtMs < nowMs) {
      throw new InvalidGrantError("Invalid authorization code");
    }

    return record;
  }

  private buildTokenPair(
    clientId: string,
    scopes: string[],
    resource?: URL,
    familyId?: string,
  ): {
    pair: {
      accessTokenHash: string;
      accessToken: { clientId: string; scopes: string[]; expiresAt: number; resource?: string; familyId?: string };
      refreshTokenHash: string;
      refreshToken: { clientId: string; scopes: string[]; expiresAt: number; resource?: string; familyId?: string; rotatedAt: number };
    };
    tokenResponse: OAuthTokens;
  } {
    const now = Math.floor(Date.now() / 1000);
    const accessToken = randomToken();
    const refreshToken = randomToken();
    const accessExpiresAt = now + this.config.accessTokenTtlSeconds;
    const refreshExpiresAt = now + this.config.refreshTokenTtlSeconds;
    const effectiveFamilyId = familyId ?? generateTokenFamilyId();

    return {
      pair: {
        accessTokenHash: hashToken(accessToken),
        accessToken: {
          clientId,
          scopes,
          expiresAt: accessExpiresAt,
          resource: resource?.href,
          familyId: effectiveFamilyId,
        },
        refreshTokenHash: hashToken(refreshToken),
        refreshToken: {
          clientId,
          scopes,
          expiresAt: refreshExpiresAt,
          resource: resource?.href,
          familyId: effectiveFamilyId,
          rotatedAt: 0,
        },
      },
      tokenResponse: {
        access_token: accessToken,
        token_type: "bearer",
        expires_in: this.config.accessTokenTtlSeconds,
        refresh_token: refreshToken,
        scope: scopes.join(" "),
      },
    };
  }

  private issueTokens(
    clientId: string,
    scopes: string[],
    resource?: URL,
    familyId?: string,
  ): OAuthTokens {
    const { pair, tokenResponse } = this.buildTokenPair(clientId, scopes, resource, familyId);
    const saved = this.oauthStore.saveTokenPair(pair);
    if (!saved) {
      throw new InvalidGrantError("Failed to persist OAuth token pair");
    }
    return tokenResponse;
  }
}

function authorizationFormFields(
  client: OAuthClientInformationFull,
  params: AuthorizationParams,
) {
  return {
    response_type: "code",
    client_id: client.client_id,
    redirect_uri: params.redirectUri,
    code_challenge: params.codeChallenge,
    code_challenge_method: "S256",
    scope: params.scopes?.join(" "),
    state: params.state,
    resource: params.resource?.href,
  };
}

function hashToken(token: string): string {
  return createHash("sha256").update(token).digest("base64url");
}

function sameResource(left: URL, right: URL): boolean {
  return resourceUrlFromServerUrl(left).href === resourceUrlFromServerUrl(right).href;
}
