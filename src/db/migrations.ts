import { transaction, type SqliteDatabase } from "./sqlite.js";

/**
 * Idempotent OAuth-only schema setup.
 * Intentionally tolerates pre-existing `devspace_schema_migrations` rows written
 * by older DevSpace or Synrex builds so existing OAuth grants survive seamlessly.
 */
export function migrateDatabase(sqlite: SqliteDatabase): void {
  transaction(sqlite, () => {
    sqlite.exec(`
      create table if not exists devspace_schema_migrations (
        version integer primary key,
        name text not null,
        applied_at text not null
      );

      create table if not exists oauth_clients (
        client_id text primary key,
        client_json text not null,
        issued_at integer not null
      );

      create index if not exists oauth_clients_issued_at_idx
        on oauth_clients(issued_at desc);

      create table if not exists oauth_access_tokens (
        token_hash text primary key,
        client_id text not null,
        scopes_json text not null,
        expires_at integer not null,
        resource text,
        foreign key (client_id) references oauth_clients(client_id) on delete cascade
      );

      create index if not exists oauth_access_tokens_client_id_idx
        on oauth_access_tokens(client_id);

      create index if not exists oauth_access_tokens_expires_at_idx
        on oauth_access_tokens(expires_at);

      create table if not exists oauth_refresh_tokens (
        token_hash text primary key,
        client_id text not null,
        scopes_json text not null,
        expires_at integer not null,
        resource text,
        foreign key (client_id) references oauth_clients(client_id) on delete cascade
      );

      create index if not exists oauth_refresh_tokens_client_id_idx
        on oauth_refresh_tokens(client_id);

      create index if not exists oauth_refresh_tokens_expires_at_idx
        on oauth_refresh_tokens(expires_at);

      create table if not exists oauth_pairing_codes (
        code_hash text primary key,
        expires_at integer not null,
        created_at integer not null
      );

      create index if not exists oauth_pairing_codes_created_at_idx
        on oauth_pairing_codes(created_at desc);

      create table if not exists mcp_activity_calls (
        id integer primary key autoincrement,
        created_at text not null,
        mcp_session_id text not null,
        tool text not null,
        args_json text not null,
        output_preview text not null,
        duration_ms integer not null,
        is_error integer not null default 0
      );

      create index if not exists mcp_activity_calls_session_idx
        on mcp_activity_calls(mcp_session_id, id desc);

      create table if not exists hitl_approvals (
        id text primary key,
        fingerprint text not null,
        tool text not null,
        summary text not null,
        status text not null,
        created_at integer not null,
        expires_at integer not null,
        decided_at integer,
        consumed_at integer
      );

      create index if not exists hitl_approvals_lookup_idx
        on hitl_approvals(fingerprint, status, expires_at);

      create table if not exists file_snapshots (
        id integer primary key autoincrement,
        created_at integer not null,
        mcp_session_id text not null,
        tool text not null,
        file_path text not null,
        existed_before integer not null,
        compressed_bytes blob,
        compressed_size integer not null default 0,
        original_size integer not null default 0,
        sha256_before text
      );

      create index if not exists file_snapshots_created_idx
        on file_snapshots(created_at desc, id desc);

      create table if not exists checkpoints (
        id integer primary key autoincrement,
        created_at integer not null,
        mcp_session_id text not null,
        kind text not null,
        workspace_root text not null,
        git_tree text,
        summary text not null,
        file_count integer not null default 0
      );

      create index if not exists checkpoints_created_idx
        on checkpoints(created_at desc, id desc);

      create table if not exists web_extension_tokens (
        token_hash text primary key,
        created_at text not null,
        expires_at integer not null
      );

      create index if not exists web_extension_tokens_expires_at_idx
        on web_extension_tokens(expires_at);
    `);

    const snapCols = sqlite
      .prepare("pragma table_info(file_snapshots)")
      .all() as Array<{ name: string }>;
    if (!snapCols.some((c) => c.name === "checkpoint_id")) {
      sqlite.exec("alter table file_snapshots add column checkpoint_id integer");
    }
    sqlite.exec("create index if not exists file_snapshots_checkpoint_idx on file_snapshots(checkpoint_id, id desc)");

    const activityCols = sqlite
      .prepare("pragma table_info(mcp_activity_calls)")
      .all() as Array<{ name: string }>;
    if (!activityCols.some((c) => c.name === "output_bytes")) {
      sqlite.exec("alter table mcp_activity_calls add column output_bytes integer not null default 0");
    }

    const refreshCols = sqlite
      .prepare("pragma table_info(oauth_refresh_tokens)")
      .all() as Array<{ name: string }>;
    if (!refreshCols.some((c) => c.name === "family_id")) {
      sqlite.exec("alter table oauth_refresh_tokens add column family_id text not null default ''");
    }
    if (!refreshCols.some((c) => c.name === "rotated_at")) {
      sqlite.exec("alter table oauth_refresh_tokens add column rotated_at integer not null default 0");
    }
    sqlite.exec("create index if not exists idx_oauth_tokens_family on oauth_refresh_tokens(family_id)");

    const accessCols = sqlite
      .prepare("pragma table_info(oauth_access_tokens)")
      .all() as Array<{ name: string }>;
    if (!accessCols.some((c) => c.name === "family_id")) {
      sqlite.exec("alter table oauth_access_tokens add column family_id text not null default ''");
    }
    sqlite.exec("create index if not exists idx_oauth_access_tokens_family on oauth_access_tokens(family_id)");

    const ckptCols = sqlite
      .prepare("pragma table_info(checkpoints)")
      .all() as Array<{ name: string }>;
    if (!ckptCols.some((c) => c.name === "status")) {
      sqlite.exec("alter table checkpoints add column status text not null default 'committed'");
    }
    sqlite.exec("create index if not exists checkpoints_status_idx on checkpoints(status, id desc)");

    const hasOAuthMigration = sqlite
      .prepare("select 1 from devspace_schema_migrations where version = 2")
      .get();

    if (!hasOAuthMigration) {
      sqlite
        .prepare("insert into devspace_schema_migrations (version, name, applied_at) values (?, ?, ?)")
        .run(2, "oauth-state", new Date().toISOString());
    }
  }, "immediate");
}
