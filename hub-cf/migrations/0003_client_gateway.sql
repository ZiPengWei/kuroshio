-- Kuroshio Hub 阶段 3：macOS Gateway 客户端机器接口鉴权与三网 CF 遥测表

CREATE TABLE IF NOT EXISTS hub_client_config (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  client_token_hash TEXT NOT NULL,
  client_token_encrypted TEXT NOT NULL,
  updated_at INTEGER NOT NULL,
  updated_by TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS hub_cf_telemetry (
  isp TEXT PRIMARY KEY,
  samples_json TEXT NOT NULL DEFAULT '[]',
  updated_at INTEGER NOT NULL
);
