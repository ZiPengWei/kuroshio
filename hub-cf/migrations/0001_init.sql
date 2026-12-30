-- Kuroshio Hub (Cloudflare D1) 阶段 1 初始化表结构

CREATE TABLE IF NOT EXISTS admin_users (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  username TEXT NOT NULL,
  password_salt TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  iterations INTEGER NOT NULL DEFAULT 100000,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS admin_sessions (
  token_hash TEXT PRIMARY KEY,
  username TEXT NOT NULL,
  csrf_token TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_admin_sessions_exp ON admin_sessions(expires_at);

CREATE TABLE IF NOT EXISTS login_attempts (
  ip_hash TEXT PRIMARY KEY,
  fail_count INTEGER NOT NULL DEFAULT 0,
  window_start INTEGER NOT NULL,
  locked_until INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS clusters (
  cluster_id TEXT PRIMARY KEY,
  label TEXT NOT NULL,
  flag_emoji TEXT NOT NULL DEFAULT '🌐',
  region_badge TEXT NOT NULL DEFAULT 'AUTO',
  base_domain TEXT NOT NULL DEFAULT '',
  landing_host TEXT NOT NULL DEFAULT '',
  edge_host TEXT NOT NULL DEFAULT '',
  agent_token_hash TEXT NOT NULL,
  console_version TEXT NOT NULL DEFAULT '',
  relays_configured INTEGER NOT NULL DEFAULT 0,
  maintenance_muted INTEGER NOT NULL DEFAULT 0,
  offline_grace_sec INTEGER NOT NULL DEFAULT 120,
  online INTEGER NOT NULL DEFAULT 0,
  last_seen_at INTEGER NOT NULL DEFAULT 0,
  last_disconnect_at INTEGER NOT NULL DEFAULT 0,
  last_alerted_at INTEGER NOT NULL DEFAULT 0,
  applied_config_rev INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS join_tokens (
  token_hash TEXT PRIMARY KEY,
  cluster_id TEXT NOT NULL,
  label TEXT NOT NULL DEFAULT '',
  expires_at INTEGER NOT NULL,
  used_at INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_join_tokens_cluster ON join_tokens(cluster_id);

CREATE TABLE IF NOT EXISTS cluster_snapshots (
  cluster_id TEXT PRIMARY KEY,
  overview_json TEXT NOT NULL DEFAULT '{}',
  update_json TEXT NOT NULL DEFAULT '{}',
  settings_json TEXT NOT NULL DEFAULT '{}',
  updated_at INTEGER NOT NULL,
  FOREIGN KEY (cluster_id) REFERENCES clusters(cluster_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS global_settings (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  revision INTEGER NOT NULL DEFAULT 1,
  settings_json TEXT NOT NULL DEFAULT '{}',
  updated_at INTEGER NOT NULL,
  updated_by TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS cluster_overrides (
  cluster_id TEXT PRIMARY KEY,
  revision INTEGER NOT NULL DEFAULT 1,
  override_json TEXT NOT NULL DEFAULT '{}',
  updated_at INTEGER NOT NULL,
  updated_by TEXT NOT NULL DEFAULT '',
  FOREIGN KEY (cluster_id) REFERENCES clusters(cluster_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS ai_routes (
  domain TEXT PRIMARY KEY,
  route TEXT NOT NULL,
  locked INTEGER NOT NULL DEFAULT 0,
  ignored INTEGER NOT NULL DEFAULT 0,
  rtt_ms REAL NOT NULL DEFAULT 0,
  process TEXT NOT NULL DEFAULT '',
  evidence TEXT NOT NULL DEFAULT '',
  winner_reason TEXT NOT NULL DEFAULT '',
  bench_json TEXT NOT NULL DEFAULT 'null',
  source_cluster TEXT NOT NULL DEFAULT '',
  first_seen INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS notify_config (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  provider TEXT NOT NULL DEFAULT 'none',
  encrypted_payload TEXT NOT NULL DEFAULT '',
  masked_target TEXT NOT NULL DEFAULT '',
  telegram_chat_id TEXT NOT NULL DEFAULT '',
  has_secret INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL,
  updated_by TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS audit_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  level TEXT NOT NULL DEFAULT 'info',
  cluster_id TEXT NOT NULL DEFAULT '',
  event_type TEXT NOT NULL,
  message TEXT NOT NULL,
  actor TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_events_created ON audit_events(created_at DESC);

INSERT OR IGNORE INTO global_settings (id, revision, settings_json, updated_at, updated_by)
VALUES (1, 1, '{}', 0, '');

INSERT OR IGNORE INTO notify_config (id, provider, encrypted_payload, masked_target, telegram_chat_id, has_secret, updated_at, updated_by)
VALUES (1, 'none', '', '', '', 0, 0, '');
