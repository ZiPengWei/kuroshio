-- Kuroshio Hub 阶段 2：融合订阅配置与 AES-256-GCM 最小客户端凭据表

CREATE TABLE IF NOT EXISTS hub_sub_config (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  sub_token TEXT NOT NULL,
  profile_name TEXT NOT NULL DEFAULT 'Kuroshio-Hub',
  updated_at INTEGER NOT NULL,
  updated_by TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS cluster_client_profiles (
  cluster_id TEXT PRIMARY KEY,
  encrypted_profile TEXT NOT NULL,
  profile_hash TEXT NOT NULL,
  updated_at INTEGER NOT NULL,
  FOREIGN KEY (cluster_id) REFERENCES clusters(cluster_id) ON DELETE CASCADE
);
