import { mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path, { dirname } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { restrictDirectoryPermissions } from '../security/cryptoVault.js';

let savepointSeq = 0;

/**
 * Opens a SQLite database using Node's built-in `node:sqlite`, enables WAL mode
 * and foreign key enforcement, and ensures all required tables and indexes exist.
 */
export function openDatabase(dbPath: string): DatabaseSync {
  if (dbPath !== ':memory:' && !dbPath.startsWith('file:')) {
    const parent = dirname(dbPath);
    mkdirSync(parent, { recursive: true });
    if (path.resolve(parent) !== path.resolve(tmpdir())) {
      restrictDirectoryPermissions(parent);
    }
  }

  const db = new DatabaseSync(dbPath);
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;
    PRAGMA busy_timeout = 5000;
    PRAGMA secure_delete = ON;
  `);

  initSchema(db);
  return db;
}

/**
 * Creates all application tables and indexes idempotently.
 */
export function initSchema(db: DatabaseSync): void {
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      login_name TEXT NOT NULL UNIQUE COLLATE NOCASE,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL CHECK (role IN ('Viewer', 'Operator', 'Administrator')),
      totp_enabled INTEGER NOT NULL DEFAULT 0,
      totp_secret_enc TEXT,
      totp_last_step INTEGER NOT NULL DEFAULT -1,
      recovery_codes_json TEXT NOT NULL DEFAULT '[]',
      google_sub TEXT,
      google_email TEXT,
      failed_login_count INTEGER NOT NULL DEFAULT 0,
      locked_until TEXT,
      is_disabled INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      last_login_at TEXT
    );

    CREATE TABLE IF NOT EXISTS passkeys (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      credential_id TEXT NOT NULL UNIQUE,
      public_key BLOB NOT NULL,
      counter INTEGER NOT NULL DEFAULT 0,
      device_type TEXT NOT NULL DEFAULT 'singleDevice',
      backed_up INTEGER NOT NULL DEFAULT 0,
      transports_json TEXT NOT NULL DEFAULT '[]',
      label TEXT NOT NULL DEFAULT 'Passkey',
      created_at TEXT NOT NULL,
      last_used_at TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_passkeys_user_id ON passkeys(user_id);

    CREATE TABLE IF NOT EXISTS sessions (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      token_hash TEXT NOT NULL UNIQUE,
      ip_address TEXT NOT NULL,
      user_agent TEXT NOT NULL,
      device_label TEXT NOT NULL,
      mfa_verified INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL,
      last_seen_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      idle_expires_at TEXT NOT NULL,
      revoked_at TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);
    CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);

    CREATE TABLE IF NOT EXISTS paired_devices (
      id TEXT PRIMARY KEY,
      user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
      device_name TEXT NOT NULL,
      public_key_pem TEXT NOT NULL,
      public_key_fingerprint TEXT NOT NULL UNIQUE,
      role_cap TEXT NOT NULL CHECK (role_cap IN ('Viewer', 'Operator', 'Administrator')),
      created_at TEXT NOT NULL,
      last_used_at TEXT,
      revoked_at TEXT
    );

    CREATE TABLE IF NOT EXISTS oracle_accounts (
      id TEXT PRIMARY KEY,
      label TEXT NOT NULL,
      tenancy_ocid_enc TEXT NOT NULL,
      tenancy_ocid_masked TEXT NOT NULL,
      user_ocid_enc TEXT NOT NULL,
      user_ocid_masked TEXT NOT NULL,
      home_region TEXT NOT NULL,
      regions_json TEXT NOT NULL DEFAULT '[]',
      key_fingerprint TEXT NOT NULL,
      private_key_pem_enc TEXT,
      has_private_key INTEGER NOT NULL DEFAULT 0,
      privilege_mode TEXT NOT NULL CHECK (privilege_mode IN ('read_only', 'operator')) DEFAULT 'read_only',
      provider_mode TEXT NOT NULL CHECK (provider_mode IN ('oci', 'sandbox_mock')) DEFAULT 'oci',
      enabled INTEGER NOT NULL DEFAULT 1,
      quota_json TEXT NOT NULL,
      last_sync_at TEXT,
      last_sync_status TEXT NOT NULL CHECK (last_sync_status IN ('ok', 'error', 'never')) DEFAULT 'never',
      last_error TEXT,
      currency TEXT NOT NULL DEFAULT 'USD',
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS oracle_compartments (
      id TEXT NOT NULL,
      oracle_account_id TEXT NOT NULL REFERENCES oracle_accounts(id) ON DELETE CASCADE,
      name TEXT NOT NULL,
      description TEXT,
      lifecycle_state TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      PRIMARY KEY (oracle_account_id, id)
    );

    CREATE TABLE IF NOT EXISTS instances (
      id TEXT PRIMARY KEY,
      oracle_account_id TEXT NOT NULL REFERENCES oracle_accounts(id) ON DELETE CASCADE,
      compartment_id TEXT NOT NULL,
      compartment_name TEXT NOT NULL DEFAULT '',
      region TEXT NOT NULL,
      oci_instance_id TEXT NOT NULL,
      display_name TEXT NOT NULL,
      shape TEXT NOT NULL,
      ocpus REAL NOT NULL DEFAULT 0,
      memory_gb REAL NOT NULL DEFAULT 0,
      os_type TEXT NOT NULL CHECK (os_type IN ('linux', 'windows', 'unknown')) DEFAULT 'unknown',
      os_name TEXT NOT NULL DEFAULT '',
      lifecycle_state TEXT NOT NULL DEFAULT 'UNKNOWN',
      tailscale_node_id TEXT,
      tailscale_ip TEXT,
      tailscale_hostname TEXT,
      private_ip TEXT,
      public_ip TEXT,
      ssh_port INTEGER NOT NULL DEFAULT 22,
      ssh_username TEXT NOT NULL DEFAULT 'ubuntu',
      rdp_port INTEGER NOT NULL DEFAULT 3389,
      rdp_username TEXT NOT NULL DEFAULT 'Administrator',
      is_always_free_candidate INTEGER NOT NULL DEFAULT 0,
      windows_license_notice TEXT,
      tls_check_url TEXT,
      tls_cert_expires_at TEXT,
      idle_risk_json TEXT,
      last_seen_at TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      UNIQUE (oracle_account_id, oci_instance_id)
    );
    CREATE INDEX IF NOT EXISTS idx_instances_account_id ON instances(oracle_account_id);
    CREATE INDEX IF NOT EXISTS idx_instances_state ON instances(lifecycle_state);

    CREATE TABLE IF NOT EXISTS instance_metrics (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      instance_id TEXT NOT NULL REFERENCES instances(id) ON DELETE CASCADE,
      timestamp_utc TEXT NOT NULL,
      cpu_percent REAL,
      memory_percent REAL,
      disk_used_percent REAL,
      disk_read_bytes_per_sec REAL,
      disk_write_bytes_per_sec REAL,
      net_in_bytes_per_sec REAL,
      net_out_bytes_per_sec REAL,
      uptime_seconds REAL
    );
    CREATE INDEX IF NOT EXISTS idx_instance_metrics_inst_ts ON instance_metrics(instance_id, timestamp_utc DESC);

    CREATE TABLE IF NOT EXISTS instance_volumes (
      id TEXT PRIMARY KEY,
      instance_id TEXT NOT NULL REFERENCES instances(id) ON DELETE CASCADE,
      oracle_account_id TEXT NOT NULL REFERENCES oracle_accounts(id) ON DELETE CASCADE,
      display_name TEXT NOT NULL,
      size_gb REAL NOT NULL,
      is_boot_volume INTEGER NOT NULL DEFAULT 0,
      state TEXT NOT NULL,
      backups_count INTEGER NOT NULL DEFAULT 0,
      last_backup_at TEXT,
      updated_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_instance_volumes_inst_id ON instance_volumes(instance_id);

    CREATE TABLE IF NOT EXISTS account_usages (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      account_id TEXT NOT NULL REFERENCES oracle_accounts(id) ON DELETE CASCADE,
      period_start TEXT NOT NULL,
      period_end TEXT NOT NULL,
      total_cost_usd REAL NOT NULL DEFAULT 0,
      forecast_month_end_usd REAL,
      currency TEXT NOT NULL DEFAULT 'USD',
      ampere_ocpu_hours_used REAL NOT NULL DEFAULT 0,
      ampere_gb_hours_used REAL NOT NULL DEFAULT 0,
      amd_micro_count_used INTEGER NOT NULL DEFAULT 0,
      block_storage_gb_used REAL NOT NULL DEFAULT 0,
      volume_backups_count_used INTEGER NOT NULL DEFAULT 0,
      outbound_egress_gb_used REAL NOT NULL DEFAULT 0,
      usage_source TEXT NOT NULL CHECK (usage_source IN ('oci_usage_api', 'estimated_from_inventory', 'sandbox_mock')),
      updated_at TEXT NOT NULL,
      UNIQUE (account_id, period_start)
    );
    CREATE INDEX IF NOT EXISTS idx_account_usages_acc_period ON account_usages(account_id, period_end DESC);

    CREATE TABLE IF NOT EXISTS alerts (
      id TEXT PRIMARY KEY,
      category TEXT NOT NULL,
      severity TEXT NOT NULL CHECK (severity IN ('info', 'warning', 'critical')),
      oracle_account_id TEXT REFERENCES oracle_accounts(id) ON DELETE CASCADE,
      instance_id TEXT REFERENCES instances(id) ON DELETE CASCADE,
      instance_name TEXT,
      title TEXT NOT NULL,
      message TEXT NOT NULL,
      metric_value REAL,
      threshold_value REAL,
      dedupe_key TEXT,
      created_at TEXT NOT NULL,
      acknowledged_at TEXT,
      acknowledged_by TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_alerts_ack_created ON alerts(acknowledged_at, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_alerts_dedupe ON alerts(dedupe_key, acknowledged_at);

    CREATE TABLE IF NOT EXISTS alert_rules (
      id TEXT PRIMARY KEY,
      cpu_high_percent REAL NOT NULL,
      memory_high_percent REAL NOT NULL,
      disk_almost_full_percent REAL NOT NULL,
      unusual_daily_cost_usd REAL NOT NULL,
      free_tier_warning_percent REAL NOT NULL,
      cert_expiry_warning_days INTEGER NOT NULL,
      heartbeat_stale_seconds INTEGER NOT NULL,
      updated_at TEXT NOT NULL,
      updated_by TEXT
    );

    CREATE TABLE IF NOT EXISTS push_subscriptions (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      endpoint TEXT NOT NULL UNIQUE,
      p256dh TEXT NOT NULL,
      auth TEXT NOT NULL,
      user_agent TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL,
      last_used_at TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_push_subs_user_id ON push_subscriptions(user_id);

    CREATE TABLE IF NOT EXISTS safety_locks (
      id TEXT PRIMARY KEY,
      instance_id TEXT REFERENCES instances(id) ON DELETE SET NULL,
      kind TEXT NOT NULL CHECK (kind IN ('firewall', 'tailscale', 'ssh_config', 'auth_policy')),
      description TEXT NOT NULL,
      proposed_by TEXT NOT NULL,
      created_at TEXT NOT NULL,
      deadline_at TEXT NOT NULL,
      status TEXT NOT NULL CHECK (status IN ('pending', 'confirmed', 'reverted', 'revert_failed')),
      resolved_at TEXT,
      rollback_summary TEXT NOT NULL,
      rollback_payload_enc TEXT,
      error_message TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_safety_locks_status_deadline ON safety_locks(status, deadline_at);

    CREATE TABLE IF NOT EXISTS hnmo_links (
      instance_id TEXT PRIMARY KEY REFERENCES instances(id) ON DELETE CASCADE,
      bridge_base_url TEXT NOT NULL,
      host_token_enc TEXT NOT NULL,
      enabled INTEGER NOT NULL DEFAULT 1,
      last_polled_at TEXT,
      last_status_json TEXT,
      last_error TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS hnmo_encrypted_backups (
      id TEXT PRIMARY KEY,
      instance_id TEXT NOT NULL,
      instance_label TEXT,
      file_name TEXT NOT NULL,
      sha256 TEXT NOT NULL,
      size_bytes INTEGER NOT NULL,
      created_utc TEXT NOT NULL,
      stored_path TEXT NOT NULL,
      key_id TEXT,
      source TEXT NOT NULL DEFAULT 'nightly',
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_hnmo_enc_backups_inst ON hnmo_encrypted_backups(instance_id, created_at DESC);

    CREATE TABLE IF NOT EXISTS audit_log (
      seq INTEGER PRIMARY KEY AUTOINCREMENT,
      id TEXT NOT NULL UNIQUE,
      timestamp_utc TEXT NOT NULL,
      actor_user_id TEXT,
      actor_login_name TEXT NOT NULL,
      actor_role TEXT NOT NULL,
      source_ip TEXT NOT NULL,
      device_id TEXT,
      operation TEXT NOT NULL,
      target_type TEXT NOT NULL,
      target_id TEXT NOT NULL,
      outcome TEXT NOT NULL CHECK (outcome IN ('success', 'denied', 'failed')),
      details_json TEXT NOT NULL,
      prev_hash TEXT NOT NULL,
      entry_hash TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_audit_log_ts ON audit_log(timestamp_utc DESC);
    CREATE INDEX IF NOT EXISTS idx_audit_log_op ON audit_log(operation);

    CREATE TABLE IF NOT EXISTS kv_config (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL,
      is_encrypted INTEGER NOT NULL DEFAULT 0,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS generated_oci_keys (
      id TEXT PRIMARY KEY,
      fingerprint TEXT NOT NULL,
      public_key_pem TEXT NOT NULL,
      private_key_pem_enc TEXT,
      created_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
      created_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      consumed_at TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_generated_oci_keys_created ON generated_oci_keys(created_at DESC);
  `);

  const genKeyCols = db
    .prepare('PRAGMA table_info(generated_oci_keys)')
    .all() as Array<{ name: string; notnull: number }>;
  const encCol = genKeyCols.find((c) => c.name === 'private_key_pem_enc');
  const hasExpires = genKeyCols.some((c) => c.name === 'expires_at');
  if ((encCol && encCol.notnull === 1) || !hasExpires) {
    db.exec(`
      CREATE TABLE generated_oci_keys_migrated (
        id TEXT PRIMARY KEY,
        fingerprint TEXT NOT NULL,
        public_key_pem TEXT NOT NULL,
        private_key_pem_enc TEXT,
        created_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        consumed_at TEXT
      );
      INSERT INTO generated_oci_keys_migrated (
        id, fingerprint, public_key_pem, private_key_pem_enc, created_by_user_id, created_at, expires_at, consumed_at
      )
      SELECT
        id,
        fingerprint,
        public_key_pem,
        CASE WHEN consumed_at IS NOT NULL THEN NULL ELSE private_key_pem_enc END,
        created_by_user_id,
        created_at,
        COALESCE(strftime('%Y-%m-%dT%H:%M:%fZ', created_at, '+1 hour'), created_at),
        consumed_at
      FROM generated_oci_keys;
      DROP TABLE generated_oci_keys;
      ALTER TABLE generated_oci_keys_migrated RENAME TO generated_oci_keys;
      CREATE INDEX IF NOT EXISTS idx_generated_oci_keys_created ON generated_oci_keys(created_at DESC);
    `);
  }
  db.exec('CREATE INDEX IF NOT EXISTS idx_generated_oci_keys_expires ON generated_oci_keys(expires_at);');

  const userCols = new Set(
    (
      db.prepare('PRAGMA table_info(users)').all() as Array<{ name: string }>
    ).map((col) => col.name),
  );
  if (!userCols.has('google_sub')) {
    db.exec('ALTER TABLE users ADD COLUMN google_sub TEXT;');
  }
  if (!userCols.has('google_email')) {
    db.exec('ALTER TABLE users ADD COLUMN google_email TEXT;');
  }
  db.exec(`
    CREATE UNIQUE INDEX IF NOT EXISTS idx_users_google_sub
      ON users(google_sub) WHERE google_sub IS NOT NULL;
    CREATE UNIQUE INDEX IF NOT EXISTS idx_users_google_email
      ON users(lower(google_email)) WHERE google_email IS NOT NULL;
  `);

  // Machines paired straight with HNMO (no Oracle account) hang off one hidden local
  // account of kind 'hnmo_direct'; every pre-existing account is a real Oracle/sandbox one.
  const accountCols = new Set(
    (
      db.prepare('PRAGMA table_info(oracle_accounts)').all() as Array<{ name: string }>
    ).map((col) => col.name),
  );
  if (!accountCols.has('account_kind')) {
    db.exec(
      "ALTER TABLE oracle_accounts ADD COLUMN account_kind TEXT NOT NULL DEFAULT 'oracle' CHECK (account_kind IN ('oracle', 'hnmo_direct'));",
    );
  }

  const instanceCols = new Set(
    (
      db.prepare('PRAGMA table_info(instances)').all() as Array<{ name: string }>
    ).map((col) => col.name),
  );
  if (!instanceCols.has('tailscale_node_id')) {
    db.exec('ALTER TABLE instances ADD COLUMN tailscale_node_id TEXT;');
  }

  const hnmoLinkCols = new Set(
    (
      db.prepare('PRAGMA table_info(hnmo_links)').all() as Array<{ name: string }>
    ).map((col) => col.name),
  );
  if (!hnmoLinkCols.has('paired_device_id')) {
    db.exec('ALTER TABLE hnmo_links ADD COLUMN paired_device_id TEXT;');
  }
  if (!hnmoLinkCols.has('paired_device_name')) {
    db.exec('ALTER TABLE hnmo_links ADD COLUMN paired_device_name TEXT;');
  }
  if (!hnmoLinkCols.has('paired_role')) {
    db.exec('ALTER TABLE hnmo_links ADD COLUMN paired_role TEXT;');
  }
  if (!hnmoLinkCols.has('auth_mode')) {
    db.exec("ALTER TABLE hnmo_links ADD COLUMN auth_mode TEXT NOT NULL DEFAULT 'bearer';");
  }
  if (!hnmoLinkCols.has('nightly_backup_enabled')) {
    db.exec('ALTER TABLE hnmo_links ADD COLUMN nightly_backup_enabled INTEGER NOT NULL DEFAULT 1;');
  }
  if (!hnmoLinkCols.has('backup_key_id')) {
    db.exec('ALTER TABLE hnmo_links ADD COLUMN backup_key_id TEXT;');
  }
  if (!hnmoLinkCols.has('backup_key_confirmed_at')) {
    db.exec('ALTER TABLE hnmo_links ADD COLUMN backup_key_confirmed_at TEXT;');
  }
  if (!hnmoLinkCols.has('last_encrypted_backup_at')) {
    db.exec('ALTER TABLE hnmo_links ADD COLUMN last_encrypted_backup_at TEXT;');
  }
  if (!hnmoLinkCols.has('last_encrypted_backup_sha256')) {
    db.exec('ALTER TABLE hnmo_links ADD COLUMN last_encrypted_backup_sha256 TEXT;');
  }
  if (!hnmoLinkCols.has('last_encrypted_backup_error')) {
    db.exec('ALTER TABLE hnmo_links ADD COLUMN last_encrypted_backup_error TEXT;');
  }
  if (!hnmoLinkCols.has('last_encrypted_backup_attempt_at')) {
    db.exec('ALTER TABLE hnmo_links ADD COLUMN last_encrypted_backup_attempt_at TEXT;');
  }
  if (!hnmoLinkCols.has('encrypted_backup_failures')) {
    db.exec('ALTER TABLE hnmo_links ADD COLUMN encrypted_backup_failures INTEGER NOT NULL DEFAULT 0;');
  }

  // Migrate hnmo_encrypted_backups to drop ON DELETE CASCADE so backups of removed servers are kept intentionally.
  const encFks = db.prepare('PRAGMA foreign_key_list(hnmo_encrypted_backups)').all() as Array<{ table: string }>;
  const encCols = new Set(
    (db.prepare('PRAGMA table_info(hnmo_encrypted_backups)').all() as Array<{ name: string }>).map((c) => c.name),
  );
  if (encFks.length > 0 || !encCols.has('instance_label')) {
    db.exec(`
      CREATE TABLE IF NOT EXISTS hnmo_encrypted_backups_new (
        id TEXT PRIMARY KEY,
        instance_id TEXT NOT NULL,
        instance_label TEXT,
        file_name TEXT NOT NULL,
        sha256 TEXT NOT NULL,
        size_bytes INTEGER NOT NULL,
        created_utc TEXT NOT NULL,
        stored_path TEXT NOT NULL,
        key_id TEXT,
        source TEXT NOT NULL DEFAULT 'nightly',
        created_at TEXT NOT NULL
      );
      INSERT INTO hnmo_encrypted_backups_new (id, instance_id, instance_label, file_name, sha256, size_bytes, created_utc, stored_path, key_id, source, created_at)
      SELECT id, instance_id, NULL, file_name, sha256, size_bytes, created_utc, stored_path, key_id, 'nightly', created_at
      FROM hnmo_encrypted_backups;
      DROP TABLE hnmo_encrypted_backups;
      ALTER TABLE hnmo_encrypted_backups_new RENAME TO hnmo_encrypted_backups;
      CREATE INDEX IF NOT EXISTS idx_hnmo_enc_backups_inst ON hnmo_encrypted_backups(instance_id, created_at DESC);
    `);
  } else if (!encCols.has('source')) {
    db.exec("ALTER TABLE hnmo_encrypted_backups ADD COLUMN source TEXT NOT NULL DEFAULT 'nightly';");
  }

  if ((encCol && encCol.notnull === 1) || !hasExpires) {
    checkpointWalTruncate(db);
  }
}

/**
 * Flushes and truncates the SQLite WAL back into the main database file so
 * scrubbed ciphertext or wiped secret pages do not linger in `-wal`.
 */
export function checkpointWalTruncate(db: DatabaseSync): void {
  if (db.isTransaction) {
    return;
  }
  try {
    db.exec('PRAGMA wal_checkpoint(TRUNCATE);');
  } catch {
    // Ignore checkpoint errors on in-memory test DBs or busy read handles.
  }
}

/**
 * Executes `fn` inside a database transaction (or nested savepoint if already in one),
 * rolling back automatically if `fn` throws.
 */
export function withTransaction<T>(db: DatabaseSync, fn: () => T): T {
  if (db.isTransaction) {
    savepointSeq += 1;
    const sp = `dktx_sp_${savepointSeq}`;
    db.exec(`SAVEPOINT ${sp}`);
    try {
      const result = fn();
      db.exec(`RELEASE SAVEPOINT ${sp}`);
      return result;
    } catch (err) {
      db.exec(`ROLLBACK TO SAVEPOINT ${sp}`);
      db.exec(`RELEASE SAVEPOINT ${sp}`);
      throw err;
    }
  }

  db.exec('BEGIN IMMEDIATE');
  try {
    const result = fn();
    db.exec('COMMIT');
    return result;
  } catch (err) {
    if (db.isTransaction) {
      db.exec('ROLLBACK');
    }
    throw err;
  }
}
