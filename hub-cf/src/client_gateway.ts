// Kuroshio Hub 阶段 3：macOS Gateway 客户端机器接口、三网 CF 遥测与跨集群流量账本聚合

import { decryptAesGcm, encryptAesGcm, randomHex, sha256Hex, timingSafeEqualStr } from "./crypto";
import { type IspCode } from "./isp";
import type { HubEnv } from "./notify";
import {
  defaultPersonalSettings,
  isCloudflareIpv4,
  isValidDomain,
  normalizeDomain,
  normalizePersonalSettings,
} from "./settings_merge";
import { sanitizeClientProfile } from "./sub_renderer";
import { ensureHubSubConfig } from "./subscriptions";

export interface CfTelemetrySample {
  ip: string;
  rtt_ms: number;
}

export type HubCfTelemetryMap = Partial<Record<IspCode, CfTelemetrySample[]>>;

export interface HubClientConfigRow {
  client_token_hash: string;
  client_token_encrypted: string;
  updated_at: number;
  updated_by: string;
}

const TELEMETRY_MAX_AGE_SEC = 7 * 86400;
const TELEMETRY_MAX_RTT_MS = 5000;
const TELEMETRY_FRESH_RTT_MS = 1200;
const ISP_LIST: IspCode[] = ["ct", "cu", "cmcc", "default"];

function nowSec(): number {
  return Math.floor(Date.now() / 1000);
}

/**
 * 并发安全的 hub_client_config 懒初始化（独立于 admin session 与 agent token）。
 */
export async function ensureHubClientConfig(env: HubEnv): Promise<HubClientConfigRow> {
  const existing = await env.DB.prepare(
    "SELECT client_token_hash, client_token_encrypted, updated_at, updated_by FROM hub_client_config WHERE id = 1",
  ).first<HubClientConfigRow>();
  if (existing?.client_token_hash) return existing;

  if (!env.HUB_ENCRYPTION_KEY || env.HUB_ENCRYPTION_KEY.trim().length < 16) {
    throw new Error("HUB_ENCRYPTION_KEY 未配置，无法初始化客户端 Token");
  }
  const rawToken = randomHex(24);
  const hashHex = await sha256Hex(rawToken);
  const encToken = await encryptAesGcm(env.HUB_ENCRYPTION_KEY, rawToken);
  const ts = nowSec();
  await env.DB.prepare(
    "INSERT OR IGNORE INTO hub_client_config (id, client_token_hash, client_token_encrypted, updated_at, updated_by) VALUES (1, ?, ?, ?, 'hub')",
  )
    .bind(hashHex, encToken, ts)
    .run();

  const row = await env.DB.prepare(
    "SELECT client_token_hash, client_token_encrypted, updated_at, updated_by FROM hub_client_config WHERE id = 1",
  ).first<HubClientConfigRow>();
  if (!row?.client_token_hash) {
    throw new Error("初始化 hub_client_config 失败");
  }
  return row;
}

export async function rotateHubClientConfig(
  env: HubEnv,
  actor: string,
): Promise<{ token: string; updated_at: number; updated_by: string }> {
  if (!env.HUB_ENCRYPTION_KEY || env.HUB_ENCRYPTION_KEY.trim().length < 16) {
    throw new Error("HUB_ENCRYPTION_KEY 未配置，无法轮换客户端 Token");
  }
  const rawToken = randomHex(24);
  const hashHex = await sha256Hex(rawToken);
  const encToken = await encryptAesGcm(env.HUB_ENCRYPTION_KEY, rawToken);
  const ts = nowSec();
  const cleanActor = actor.slice(0, 64);
  await env.DB.prepare(
    "INSERT INTO hub_client_config (id, client_token_hash, client_token_encrypted, updated_at, updated_by) VALUES (1, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET client_token_hash = excluded.client_token_hash, client_token_encrypted = excluded.client_token_encrypted, updated_at = excluded.updated_at, updated_by = excluded.updated_by",
  )
    .bind(hashHex, encToken, ts, cleanActor)
    .run();
  return { token: rawToken, updated_at: ts, updated_by: cleanActor };
}

export async function verifyClientBearer(env: HubEnv, request: Request): Promise<boolean> {
  const auth = request.headers.get("Authorization") || "";
  if (!auth.startsWith("Bearer ")) return false;
  const supplied = auth.slice(7).trim();
  if (!supplied) return false;

  const row = await env.DB.prepare(
    "SELECT client_token_hash FROM hub_client_config WHERE id = 1",
  ).first<{ client_token_hash: string }>();
  if (!row?.client_token_hash) return false;
  const suppliedHash = await sha256Hex(supplied);
  return timingSafeEqualStr(suppliedHash, row.client_token_hash);
}

export function filterCfTelemetrySamples(rawSamples: unknown): CfTelemetrySample[] {
  if (!Array.isArray(rawSamples)) return [];
  const bestByIp = new Map<string, number>();
  for (const item of rawSamples) {
    if (!item || typeof item !== "object") continue;
    const obj = item as Record<string, unknown>;
    const ip = typeof obj.ip === "string" ? obj.ip.trim() : "";
    const rtt = Number(obj.rtt_ms);
    if (!isCloudflareIpv4(ip) || !Number.isFinite(rtt) || rtt <= 0 || rtt >= TELEMETRY_MAX_RTT_MS) {
      continue;
    }
    const prev = bestByIp.get(ip);
    if (prev === undefined || rtt < prev) {
      bestByIp.set(ip, Math.round(rtt * 10) / 10);
    }
  }
  return [...bestByIp.entries()]
    .map(([ip, rtt_ms]) => ({ ip, rtt_ms }))
    .sort((a, b) => a.rtt_ms - b.rtt_ms)
    .slice(0, 12);
}

export async function saveHubCfTelemetry(
  env: HubEnv,
  isp: IspCode,
  rawSamples: unknown,
): Promise<{ accepted: number; samples: CfTelemetrySample[]; updated_at: number }> {
  const clean = filterCfTelemetrySamples(rawSamples);
  if (clean.length === 0) {
    throw new Error("未包含合法的 Cloudflare IPv4 延迟样本");
  }
  const ts = nowSec();
  await env.DB.prepare(
    "INSERT INTO hub_cf_telemetry (isp, samples_json, updated_at) VALUES (?, ?, ?) ON CONFLICT(isp) DO UPDATE SET samples_json = excluded.samples_json, updated_at = excluded.updated_at",
  )
    .bind(isp, JSON.stringify(clean), ts)
    .run();
  return { accepted: clean.length, samples: clean, updated_at: ts };
}

export async function loadHubCfTelemetryMap(env: HubEnv, nowOverride?: number): Promise<HubCfTelemetryMap> {
  const now = nowOverride ?? nowSec();
  const rows = await env.DB.prepare(
    "SELECT isp, samples_json, updated_at FROM hub_cf_telemetry",
  ).all<{ isp: string; samples_json: string; updated_at: number }>();

  const out: HubCfTelemetryMap = {};
  for (const r of rows.results ?? []) {
    const key = r.isp.trim().toLowerCase() as IspCode;
    if (!ISP_LIST.includes(key)) continue;
    if (!r.updated_at || now - r.updated_at > TELEMETRY_MAX_AGE_SEC) continue;
    try {
      const parsed = JSON.parse(r.samples_json || "[]");
      const filtered = filterCfTelemetrySamples(parsed).filter((s) => s.rtt_ms < TELEMETRY_FRESH_RTT_MS);
      if (filtered.length > 0) {
        out[key] = filtered;
      }
    } catch {
      // ignore corrupted bucket
    }
  }
  return out;
}

export async function getHubCfTelemetrySummary(env: HubEnv): Promise<Record<string, unknown>> {
  const rows = await env.DB.prepare(
    "SELECT isp, samples_json, updated_at FROM hub_cf_telemetry",
  ).all<{ isp: string; samples_json: string; updated_at: number }>();
  const byKey = new Map<string, { samples_json: string; updated_at: number }>();
  for (const r of rows.results ?? []) {
    byKey.set(r.isp.trim().toLowerCase(), r);
  }
  const labels: Record<IspCode, string> = {
    ct: "电信",
    cu: "联通",
    cmcc: "移动",
    default: "默认",
  };
  const out: Record<string, unknown> = {};
  for (const isp of ISP_LIST) {
    const row = byKey.get(isp);
    let samples: CfTelemetrySample[] = [];
    if (row) {
      try {
        samples = filterCfTelemetrySamples(JSON.parse(row.samples_json || "[]"));
      } catch {
        samples = [];
      }
    }
    const best = samples[0] ?? null;
    out[isp] = {
      id: isp,
      label: labels[isp],
      count: samples.length,
      best_ip: best?.ip ?? "",
      best_rtt_ms: best?.rtt_ms ?? null,
      updated_at: row?.updated_at ?? 0,
    };
  }
  return out;
}

function sanitizeLedgerNode(
  raw: unknown,
  clusterId: string,
  clusterLabel: string,
  aggregateMode: boolean,
): Record<string, unknown> | null {
  if (!raw || typeof raw !== "object") return null;
  const o = raw as Record<string, unknown>;
  const rawId = typeof o.id === "string" ? o.id.trim() : "";
  if (!rawId) return null;
  const rawLabel = (typeof o.label === "string" ? o.label.trim() : "") || rawId;
  const tag = clusterId.toUpperCase();
  return {
    id: aggregateMode ? `${clusterId}:${rawId}` : rawId,
    label: aggregateMode ? `[${tag}] ${rawLabel}` : rawLabel,
    cluster_id: clusterId,
    cluster_label: clusterLabel,
    mode: typeof o.mode === "string" ? o.mode.trim() || "unlimited" : "unlimited",
    quota_gb: Number.isFinite(Number(o.quota_gb)) ? Number(o.quota_gb) : 0,
    accounting: typeof o.accounting === "string" ? o.accounting.trim() || "both" : "both",
    used_gb: Number.isFinite(Number(o.used_gb)) ? Number(o.used_gb) : 0,
    day_used_gb: Number.isFinite(Number(o.day_used_gb)) ? Number(o.day_used_gb) : 0,
    month_used_gb: Number.isFinite(Number(o.month_used_gb)) ? Number(o.month_used_gb) : 0,
    rx_gb: Number.isFinite(Number(o.rx_gb)) ? Number(o.rx_gb) : 0,
    tx_gb: Number.isFinite(Number(o.tx_gb)) ? Number(o.tx_gb) : 0,
    pct: Number.isFinite(Number(o.pct)) ? Number(o.pct) : 0,
    next_reset_cst: typeof o.next_reset_cst === "string" ? o.next_reset_cst : "",
  };
}

export async function buildAggregatedTrafficLedger(
  env: HubEnv,
  clusterIdFilter?: string,
): Promise<Array<Record<string, unknown>>> {
  const aggregateMode = !clusterIdFilter;
  const stmt = clusterIdFilter
    ? env.DB.prepare(
        `SELECT c.cluster_id, c.label, s.overview_json
         FROM clusters c
         LEFT JOIN cluster_snapshots s ON c.cluster_id = s.cluster_id
         WHERE c.cluster_id = ?
         ORDER BY c.created_at ASC`,
      ).bind(clusterIdFilter)
    : env.DB.prepare(
        `SELECT c.cluster_id, c.label, s.overview_json
         FROM clusters c
         LEFT JOIN cluster_snapshots s ON c.cluster_id = s.cluster_id
         ORDER BY c.created_at ASC`,
      );
  const rows = await stmt.all<{ cluster_id: string; label: string; overview_json: string | null }>();
  const out: Array<Record<string, unknown>> = [];
  for (const r of rows.results ?? []) {
    if (!r.overview_json) continue;
    let ov: Record<string, unknown> = {};
    try {
      const parsed = JSON.parse(r.overview_json);
      if (parsed && typeof parsed === "object") ov = parsed as Record<string, unknown>;
    } catch {
      continue;
    }
    const ledger = ov.traffic_ledger;
    if (!Array.isArray(ledger)) continue;
    for (const item of ledger) {
      const clean = sanitizeLedgerNode(item, r.cluster_id, r.label, aggregateMode);
      if (clean) out.push(clean);
    }
  }
  return out;
}

export async function buildClientGatewayConfigJson(
  env: HubEnv,
  hubOrigin: string,
): Promise<{
  token: string;
  updated_at: number;
  updated_by: string;
  config: Record<string, unknown>;
}> {
  const [clientRow, subCfg, gRow] = await Promise.all([
    ensureHubClientConfig(env),
    ensureHubSubConfig(env),
    env.DB.prepare("SELECT settings_json FROM global_settings WHERE id = 1").first<{
      settings_json: string;
    }>(),
  ]);
  const encKey = env.HUB_ENCRYPTION_KEY;
  if (!encKey || encKey.trim().length < 16) {
    throw new Error("HUB_ENCRYPTION_KEY 未配置，无法解密客户端 Token");
  }
  const token = await decryptAesGcm(encKey, clientRow.client_token_encrypted);

  let globalSettings = defaultPersonalSettings();
  try {
    globalSettings = normalizePersonalSettings(JSON.parse(gRow?.settings_json || "{}"));
  } catch {
    globalSettings = defaultPersonalSettings();
  }

  const originClean = hubOrigin.replace(/\/+$/, "");
  let hubHost = "";
  try {
    hubHost = new URL(originClean).hostname.toLowerCase();
  } catch {
    hubHost = "";
  }
  const seeds = Array.from(
    new Set([
      ...(globalSettings.cloudflare.preferred_seeds_ct || []),
      ...(globalSettings.cloudflare.preferred_seeds_cmcc || []),
      ...(globalSettings.cloudflare.preferred_seeds_cu || []),
    ]),
  ).filter((ip) => isCloudflareIpv4(ip));

  return {
    token,
    updated_at: clientRow.updated_at,
    updated_by: clientRow.updated_by,
    config: {
      brand_name: env.HUB_BRAND_NAME || "Kuroshio Hub",
      cluster_label: "Kuroshio Hub · 全集群融合",
      is_hub: true,
      base_domain: hubHost,
      edge_host: hubHost,
      landing_host: "",
      web_console_url: `${originClean}/`,
      console_base_url: `${originClean}/client`,
      console_urls: [`${originClean}/client`],
      sub_url_cf: `${originClean}/sub/${subCfg.sub_token}/clash.yaml`,
      sub_url_direct: "",
      api_bearer_token: token,
      cf_probe_seeds: seeds,
    },
  };
}

/**
 * 校验客户端上报的 AI 域名是否合法，且拦截 Hub 自身域名及全部已纳管集群的基础设施域（及子域）。
 */
export async function validateAiReportDomainAcrossFleet(
  env: HubEnv,
  rawDomain: string,
  hubOrigin: string,
): Promise<{ ok: true; domain: string } | { ok: false; error: string }> {
  const dom = normalizeDomain(rawDomain || "");
  if (!isValidDomain(dom, false)) {
    return { ok: false, error: `非法域名: ${rawDomain || ""}` };
  }

  const exactBlocked = new Set<string>();
  const prefixBlocked = new Set<string>();
  try {
    const h = new URL(hubOrigin).hostname.trim().toLowerCase();
    if (h) prefixBlocked.add(h);
  } catch {
    // ignore
  }

  const rows = await env.DB.prepare(
    `SELECT c.cluster_id, c.base_domain, c.landing_host, c.edge_host, p.encrypted_profile
     FROM clusters c
     LEFT JOIN cluster_client_profiles p ON c.cluster_id = p.cluster_id`,
  ).all<{
    cluster_id: string;
    base_domain: string;
    landing_host: string;
    edge_host: string;
    encrypted_profile: string | null;
  }>();

  for (const r of rows.results ?? []) {
    const base = normalizeDomain(r.base_domain || "");
    if (base) exactBlocked.add(base);
    for (const h of [r.landing_host, r.edge_host]) {
      const clean = normalizeDomain(h || "");
      if (clean) prefixBlocked.add(clean);
    }
    if (r.encrypted_profile && env.HUB_ENCRYPTION_KEY) {
      try {
        const pt = await decryptAesGcm(env.HUB_ENCRYPTION_KEY, r.encrypted_profile);
        const prof = sanitizeClientProfile(r.cluster_id, JSON.parse(pt));
        if (prof.domains.base_domain) exactBlocked.add(prof.domains.base_domain);
        for (const h of [
          prof.domains.landing_fqdn,
          prof.domains.ipv6_fqdn,
          prof.domains.edge_fqdn,
          prof.domains.relay_floating_fqdn,
          prof.domains.relay_floating_v6_fqdn,
        ]) {
          if (h) prefixBlocked.add(h.toLowerCase());
        }
        for (const rel of prof.relays) {
          if (rel.fqdn) prefixBlocked.add(rel.fqdn.toLowerCase());
          if (rel.v6_fqdn) prefixBlocked.add(rel.v6_fqdn.toLowerCase());
        }
      } catch {
        // ignore decrypt error for single cluster
      }
    }
  }

  if (exactBlocked.has(dom)) {
    return { ok: false, error: "禁止将 Hub 或集群基础设施域名写入 AI 学习规则" };
  }
  for (const h of prefixBlocked) {
    if (dom === h || dom.endsWith(`.${h}`)) {
      return { ok: false, error: "禁止将 Hub 或集群基础设施域名写入 AI 学习规则" };
    }
  }
  return { ok: true, domain: dom };
}
