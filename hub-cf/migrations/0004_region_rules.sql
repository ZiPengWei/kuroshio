-- Kuroshio Hub：按域名强制指定出口区域（日本/香港/美国等区域隔离分流）

CREATE TABLE IF NOT EXISTS region_domain_rules (
  domain TEXT PRIMARY KEY,
  zone_id TEXT NOT NULL,
  lane TEXT NOT NULL DEFAULT 'auto',
  note TEXT NOT NULL DEFAULT '',
  updated_at INTEGER NOT NULL,
  updated_by TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_region_domain_rules_zone ON region_domain_rules(zone_id, lane);
