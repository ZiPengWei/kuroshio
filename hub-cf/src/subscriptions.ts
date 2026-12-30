// 订阅配置、AES-256-GCM 最小客户端凭据存储与 VPS 本地兜底快照构建

import { loadHubCfTelemetryMap, type HubCfTelemetryMap } from "./client_gateway";
import { decryptAesGcm, encryptAesGcm, randomHex, sha256Hex } from "./crypto";
import type { IspCode } from "./isp";
import type { HubEnv } from "./notify";
import {
  mergeClusterSettings,
  normalizeClusterOverride,
  normalizePersonalSettings,
  type PersonalSettings,
} from "./settings_merge";
import {
  renderMergedClashYaml,
  renderMergedNodesTxt,
  renderSingleClusterClashYaml,
  sanitizeClientProfile,
  type AiRouteRuleItem,
  type ClusterSubInput,
  type HubClientProfile,
} from "./sub_renderer";

export interface HubSubConfig {
  sub_token: string;
  profile_name: string;
  updated_at: number;
  updated_by: string;
}

const PROFILE_NAME_RE = /^[A-Za-z0-9._-]{1,48}$/;

function nowSec(): number {
  return Math.floor(Date.now() / 1000);
}

export function normalizeProfileName(raw: string | undefined): string {
  const clean = (raw || "").trim();
  if (!clean) return "Kuroshio-Hub";
  if (!PROFILE_NAME_RE.test(clean)) {
    throw new Error("profile_name 仅允许字母/数字/._-，长度 1..48");
  }
  return clean;
}

/**
 * 并发安全的 hub_sub_config 懒初始化（避免在 SQL 迁移中硬编码订阅 Token）。
 */
export async function ensureHubSubConfig(env: HubEnv): Promise<HubSubConfig> {
  const existing = await env.DB.prepare(
    "SELECT sub_token, profile_name, updated_at, updated_by FROM hub_sub_config WHERE id = 1",
  ).first<HubSubConfig>();
  if (existing?.sub_token) return existing;

  const token = randomHex(16);
  const ts = nowSec();
  await env.DB.prepare(
    "INSERT OR IGNORE INTO hub_sub_config (id, sub_token, profile_name, updated_at, updated_by) VALUES (1, ?, 'Kuroshio-Hub', ?, 'hub')",
  )
    .bind(token, ts)
    .run();

  const row = await env.DB.prepare(
    "SELECT sub_token, profile_name, updated_at, updated_by FROM hub_sub_config WHERE id = 1",
  ).first<HubSubConfig>();
  if (!row?.sub_token) {
    throw new Error("初始化 hub_sub_config 失败");
  }
  return row;
}

export async function rotateHubSubConfig(
  env: HubEnv,
  actor: string,
  profileName?: string,
): Promise<HubSubConfig> {
  const cur = await ensureHubSubConfig(env);
  const nextName =
    profileName !== undefined ? normalizeProfileName(profileName) : cur.profile_name;
  const nextToken = randomHex(16);
  const ts = nowSec();
  await env.DB.prepare(
    "UPDATE hub_sub_config SET sub_token = ?, profile_name = ?, updated_at = ?, updated_by = ? WHERE id = 1",
  )
    .bind(nextToken, nextName, ts, actor.slice(0, 64))
    .run();
  return {
    sub_token: nextToken,
    profile_name: nextName,
    updated_at: ts,
    updated_by: actor.slice(0, 64),
  };
}

/**
 * 清洗并 AES-256-GCM 加密写入最小客户端凭据（hash 未变时跳过重复加密写入）。
 */
export async function saveEncryptedClientProfile(
  env: HubEnv,
  clusterId: string,
  rawProfile: unknown,
): Promise<{ updated: boolean; profile_hash: string }> {
  if (!env.HUB_ENCRYPTION_KEY || env.HUB_ENCRYPTION_KEY.trim().length < 16) {
    throw new Error("HUB_ENCRYPTION_KEY 未配置，拒绝存储客户端凭据");
  }
  const sanitized = sanitizeClientProfile(clusterId, rawProfile);
  const canonicalJson = JSON.stringify(sanitized);
  const profileHash = await sha256Hex(canonicalJson);

  const existing = await env.DB.prepare(
    "SELECT profile_hash FROM cluster_client_profiles WHERE cluster_id = ?",
  )
    .bind(clusterId)
    .first<{ profile_hash: string }>();

  if (existing && existing.profile_hash === profileHash) {
    return { updated: false, profile_hash: profileHash };
  }

  const encrypted = await encryptAesGcm(env.HUB_ENCRYPTION_KEY, canonicalJson);
  const ts = nowSec();
  await env.DB.prepare(
    "INSERT INTO cluster_client_profiles (cluster_id, encrypted_profile, profile_hash, updated_at) VALUES (?, ?, ?, ?) ON CONFLICT(cluster_id) DO UPDATE SET encrypted_profile = excluded.encrypted_profile, profile_hash = excluded.profile_hash, updated_at = excluded.updated_at",
  )
    .bind(clusterId, encrypted, profileHash, ts)
    .run();
  return { updated: true, profile_hash: profileHash };
}

export async function loadSubDataFromDb(env: HubEnv): Promise<{
  globalSettings: PersonalSettings;
  allClusters: ClusterSubInput[];
  hubTelemetryByIsp: HubCfTelemetryMap;
}> {
  const [gRow, hubTelemetryByIsp] = await Promise.all([
    env.DB.prepare("SELECT settings_json FROM global_settings WHERE id = 1").first<{
      settings_json: string;
    }>(),
    loadHubCfTelemetryMap(env).catch(() => ({} as HubCfTelemetryMap)),
  ]);
  let globalRaw: unknown = {};
  try {
    globalRaw = JSON.parse(gRow?.settings_json || "{}");
  } catch {
    globalRaw = {};
  }
  const globalSettings = normalizePersonalSettings(globalRaw);

  const rows = await env.DB.prepare(
    `SELECT c.cluster_id, c.label, c.flag_emoji, c.region_badge, c.online,
            p.encrypted_profile, s.overview_json, o.override_json
     FROM clusters c
     INNER JOIN cluster_client_profiles p ON c.cluster_id = p.cluster_id
     LEFT JOIN cluster_snapshots s ON c.cluster_id = s.cluster_id
     LEFT JOIN cluster_overrides o ON c.cluster_id = o.cluster_id
     ORDER BY c.created_at ASC`,
  ).all<{
    cluster_id: string;
    label: string;
    flag_emoji: string;
    region_badge: string;
    online: number;
    encrypted_profile: string;
    overview_json: string | null;
    override_json: string | null;
  }>();

  const allClusters: ClusterSubInput[] = [];
  for (const r of rows.results ?? []) {
    if (!env.HUB_ENCRYPTION_KEY || !r.encrypted_profile) continue;
    let profile: HubClientProfile;
    try {
      const plaintext = await decryptAesGcm(env.HUB_ENCRYPTION_KEY, r.encrypted_profile);
      profile = sanitizeClientProfile(r.cluster_id, JSON.parse(plaintext));
    } catch (err) {
      console.error(
        JSON.stringify({
          msg: "decrypt_client_profile_failed",
          cluster_id: r.cluster_id,
          error: err instanceof Error ? err.message : String(err),
        }),
      );
      continue;
    }

    let overview: Record<string, unknown> = {};
    try {
      const parsed = JSON.parse(r.overview_json || "{}");
      if (parsed && typeof parsed === "object") overview = parsed as Record<string, unknown>;
    } catch {
      overview = {};
    }

    let overrideRaw: unknown = {};
    try {
      overrideRaw = JSON.parse(r.override_json || "{}");
    } catch {
      overrideRaw = {};
    }
    const effectiveSettings = mergeClusterSettings(
      globalSettings,
      normalizeClusterOverride(overrideRaw),
    );

    allClusters.push({
      cluster_id: r.cluster_id,
      label: r.label,
      flag_emoji: r.flag_emoji,
      region_badge: r.region_badge,
      online: Boolean(r.online),
      profile,
      overview,
      effectiveSettings,
    });
  }
  return { globalSettings, allClusters, hubTelemetryByIsp };
}

export async function loadAiRouteItems(env: HubEnv): Promise<AiRouteRuleItem[]> {
  const rows = await env.DB.prepare(
    "SELECT domain, route, ignored FROM ai_routes ORDER BY domain ASC",
  ).all<AiRouteRuleItem>();
  return rows.results ?? [];
}

/**
 * 为指定集群生成写入 `/var/lib/kuroshio/hub-sub-fallback/` 的兜底订阅快照 JSON。
 */
export async function buildFallbackSnapshotPayload(
  env: HubEnv,
  hubOrigin: string,
  targetClusterId?: string,
  isp: IspCode = "default",
): Promise<string | null> {
  const [subCfg, { globalSettings, allClusters, hubTelemetryByIsp }] = await Promise.all([
    ensureHubSubConfig(env),
    loadSubDataFromDb(env),
  ]);
  if (allClusters.length === 0) return null;

  const mergedYaml = renderMergedClashYaml({
    allClusters,
    globalSettings,
    hubOrigin,
    hubSubToken: subCfg.sub_token,
    profileName: subCfg.profile_name,
    isp,
    includeOffline: false,
    hubTelemetryByIsp,
  });
  const mergedNodes = renderMergedNodesTxt({
    allClusters,
    isp,
    includeOffline: false,
    hubTelemetryByIsp,
  });
  let singleClashYaml = "";
  if (targetClusterId) {
    const target = allClusters.find((c) => c.cluster_id === targetClusterId);
    if (target) {
      singleClashYaml = renderSingleClusterClashYaml({
        cluster: target,
        hubOrigin,
        hubSubToken: subCfg.sub_token,
        isp,
        hubTelemetryByIsp,
      });
    }
  }
  return JSON.stringify({
    clash_yaml: mergedYaml.yaml,
    nodes_txt: mergedNodes.body,
    single_clash_yaml: singleClashYaml,
    updated_at: nowSec(),
  });
}
