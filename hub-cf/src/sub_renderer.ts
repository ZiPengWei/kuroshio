// Cloudflare 边缘融合订阅 / 单集群独立订阅 / Base64 节点 / Rule Providers 渲染引擎
// 严格执行：
// 1. 仅接受最小客户端连接凭据（严禁服务端私钥/管理密码/内部 Token 入库）。
// 2. 所有 AI 容灾组 100% 禁用 CF WS 节点。
// 3. `sniffer.skip-domain` 绝不包含任何 `edge.*` 或 `hub.*` 域名（防 TUN 回环）。
// 4. 大流量 CDN 分流规则与 UDP:443 REJECT 必须前置在 AI 域名规则之前。

import { bytesToBase64 } from "./crypto";
import type { IspCode } from "./isp";
import {
  defaultPersonalSettings,
  isValidIpv4,
  type PersonalSettings,
} from "./settings_merge";

export interface HubClientRelay {
  id: string;
  label: string;
  flag_emoji: string;
  region_code: string;
  priority: number;
  fqdn: string;
  v6_fqdn: string;
  public_ipv4: string;
  public_ipv6: string;
  network_mode: string;
  direct_exit_port: number;
  backup_v4_port: number;
  hy2_up_mbps: number;
  hy2_down_mbps: number;
  ai_exclusive: boolean;
}

export interface HubClientProfile {
  schema_version: 1;
  cluster_id: string;
  brand_name: string;
  sub_profile_name: string;
  region_badge: string;
  domains: {
    base_domain: string;
    landing_fqdn: string;
    ipv6_fqdn: string;
    edge_fqdn: string;
    relay_floating_fqdn: string;
    relay_floating_v6_fqdn: string;
  };
  landing: {
    id: string;
    label: string;
    flag_emoji: string;
    region_code: string;
    public_ipv4: string;
    public_ipv6: string;
    hy2_port_hop_range: string;
    hy2_hop_interval_sec: number;
    hy2_up_mbps: number;
    hy2_down_mbps: number;
  };
  relays: HubClientRelay[];
  client_credentials: {
    vless_uuid: string;
    warp_uuid: string;
    hy2_password: string;
    ws_path: string;
    landing_reality_public_key: string;
    landing_reality_short_id: string;
    relay_reality_public_key: string;
    relay_reality_short_id: string;
  };
  client: {
    upstream_ports: number[];
    hedged_escape_port: number;
    tun_enable: boolean;
  };
  anti_cn: {
    enable_warp_outbound: boolean;
  };
}

export interface ClusterSubInput {
  cluster_id: string;
  label: string;
  flag_emoji: string;
  region_badge: string;
  online: boolean;
  profile: HubClientProfile;
  overview: Record<string, unknown>;
  effectiveSettings: PersonalSettings;
}

export interface AiRouteRuleItem {
  domain: string;
  route: string;
  ignored?: number | boolean;
}

const DEFAULT_FALLBACK_IPS = [
  "172.64.229.50",
  "172.64.229.88",
  "172.64.229.156",
  "104.18.42.150",
];

const APPLE_DIRECT_SUFFIXES = [
  "push.apple.com",
  "itunes.apple.com",
  "apps.apple.com",
  "mzstatic.com",
  "phobos.apple.com",
  "updates.cdn-apple.com",
  "updates-http.cdn-apple.com",
  "swcdn.apple.com",
  "appldnld.apple.com",
  "oscdn.apple.com",
  "cds.apple.com",
  "cdsassets.apple.com",
  "download.developer.apple.com",
  "adcdownload.apple.com",
];

const GOOGLE_PLAY_PROXY_SUFFIXES = [
  "googleapis.cn",
  "google.cn",
  "gstatic.cn",
  "googlecnapps.cn",
  "googledownloads.cn",
  "gvt1-cn.com",
  "gvt2-cn.com",
  "xn--ngstr-lra8j.com",
  "gvt1.com",
  "gvt2.com",
  "ggpht.com",
];

const BULK_QUIC_BLOCK_DOMAINS = [
  "cdn.hf.co",
  "xethub.hf.co",
  "r2.cloudflarestorage.com",
  "civitai.com",
  "replicate.delivery",
  "fal.media",
  "youtube.com",
  "googlevideo.com",
  "ytimg.com",
  "x.com",
  "twitter.com",
  "twimg.com",
  "instagram.com",
  "cdninstagram.com",
  "tiktok.com",
  "tiktokv.com",
  "tiktokcdn.com",
  "discord.com",
  "discordapp.com",
  "reddit.com",
  "netflix.com",
  "nflxvideo.net",
  "ttvnw.net",
  "drive.google.com",
  "photos.google.com",
  "dropbox.com",
  "downloads.claude.ai",
  "dl.google.com",
];

const BULK_OFFLOAD_RULES = [
  "DOMAIN-SUFFIX,cdn.hf.co",
  "DOMAIN-SUFFIX,xethub.hf.co",
  "DOMAIN-KEYWORD,cdn-lfs",
  "DOMAIN-SUFFIX,r2.cloudflarestorage.com",
  "DOMAIN-SUFFIX,civitai.com",
  "DOMAIN-SUFFIX,replicate.delivery",
  "DOMAIN-SUFFIX,fal.media",
  "DOMAIN-SUFFIX,oaistatic.com",
  "DOMAIN-SUFFIX,oaiusercontent.com",
  "DOMAIN-SUFFIX,ghcr.io",
  "DOMAIN-SUFFIX,pkg-containers.githubusercontent.com",
  "DOMAIN-SUFFIX,registry-1.docker.io",
  "DOMAIN-SUFFIX,production.cloudflare.docker.com",
  "DOMAIN-SUFFIX,downloads.claude.ai",
  "DOMAIN-SUFFIX,dl.google.com",
  "DOMAIN-SUFFIX,vscode.download.prss.microsoft.com",
  "DOMAIN-SUFFIX,download.visualstudio.microsoft.com",
  "DOMAIN-SUFFIX,drive.google.com",
  "DOMAIN-SUFFIX,photos.google.com",
  "DOMAIN-SUFFIX,dropbox.com",
  "DOMAIN-SUFFIX,dropboxusercontent.com",
  "DOMAIN-SUFFIX,mega.nz",
  "DOMAIN-SUFFIX,files.pythonhosted.org",
  "DOMAIN-SUFFIX,static.crates.io",
  "DOMAIN-SUFFIX,static.rust-lang.org",
  "DOMAIN-SUFFIX,storage.googleapis.com",
  "DOMAIN-SUFFIX,s3.amazonaws.com",
  "DOMAIN-SUFFIX,blob.core.windows.net",
  "DOMAIN-SUFFIX,backblazeb2.com",
  "DOMAIN-SUFFIX,wasabisys.com",
  "DOMAIN-SUFFIX,digitaloceanspaces.com",
  "DOMAIN-SUFFIX,download.pytorch.org",
  "DOMAIN-SUFFIX,dl.fbaipublicfiles.com",
  "DOMAIN-SUFFIX,repo.anaconda.com",
  "DOMAIN-SUFFIX,conda.anaconda.org",
  "DOMAIN-SUFFIX,registry.npmjs.org",
  "DOMAIN-SUFFIX,registry.yarnpkg.com",
  "DOMAIN-SUFFIX,sourceforge.net",
  "DOMAIN-SUFFIX,releases.ubuntu.com",
  "DOMAIN-SUFFIX,dl.fedoraproject.org",
  "PROCESS-NAME,aria2c",
  "PROCESS-NAME,axel",
  "PROCESS-NAME,Motrix",
  "PROCESS-NAME,Thunder",
  "PROCESS-NAME,Folx",
  "PROCESS-NAME,Downie",
  "PROCESS-NAME,Transmission",
  "PROCESS-NAME,qBittorrent",
  "PROCESS-NAME,fdm",
  "PROCESS-NAME,yt-dlp",
];

const AI_SERVICE_SUFFIXES = [
  "openai.com",
  "chatgpt.com",
  "sora.com",
  "anthropic.com",
  "claude.ai",
  "claude.com",
  "claudeusercontent.com",
  "clau.de",
  "googleapis.com",
  "antigravity.google",
  "gemini.google.com",
  "aistudio.google.com",
  "makersuite.google.com",
  "ai.dev",
  "google.dev",
  "deepmind.google",
  "labs.google",
  "notebooklm.google",
  "cursor.sh",
  "cursor.com",
  "cursorapi.com",
  "cursor-cdn.com",
  "githubcopilot.com",
  "copilot.github.com",
  "codeium.com",
  "windsurf.com",
  "x.ai",
  "grok.com",
  "perplexity.ai",
  "pplx.ai",
  "openrouter.ai",
  "groq.com",
  "mistral.ai",
  "cohere.com",
  "together.ai",
  "fireworks.ai",
  "cerebras.ai",
  "poe.com",
  "replicate.com",
  "huggingface.co",
  "hf.co",
];

const MEDIA_APP_RULES = [
  "RULE-SET,telegramcidr,📺 视频与大流量分流,no-resolve",
  "DOMAIN-SUFFIX,t.me,📺 视频与大流量分流",
  "DOMAIN-SUFFIX,telegram.org,📺 视频与大流量分流",
  "DOMAIN-SUFFIX,discord.com,📺 视频与大流量分流",
  "DOMAIN-SUFFIX,discordapp.com,📺 视频与大流量分流",
  "DOMAIN-SUFFIX,discord.gg,📺 视频与大流量分流",
  "DOMAIN-SUFFIX,discord.media,📺 视频与大流量分流",
  "DOMAIN-SUFFIX,discordapp.net,📺 视频与大流量分流",
  "DOMAIN-SUFFIX,youtube.com,📺 视频与大流量分流",
  "DOMAIN-SUFFIX,googlevideo.com,📺 视频与大流量分流",
  "DOMAIN-SUFFIX,ytimg.com,📺 视频与大流量分流",
  "DOMAIN-SUFFIX,x.com,📺 视频与大流量分流",
  "DOMAIN-SUFFIX,twitter.com,📺 视频与大流量分流",
  "DOMAIN-SUFFIX,twimg.com,📺 视频与大流量分流",
  "DOMAIN-SUFFIX,instagram.com,📺 视频与大流量分流",
  "DOMAIN-SUFFIX,cdninstagram.com,📺 视频与大流量分流",
  "DOMAIN-SUFFIX,tiktok.com,📺 视频与大流量分流",
  "DOMAIN-SUFFIX,tiktokv.com,📺 视频与大流量分流",
  "DOMAIN-SUFFIX,tiktokcdn.com,📺 视频与大流量分流",
  "DOMAIN-SUFFIX,muscdn.com,📺 视频与大流量分流",
  "DOMAIN-SUFFIX,reddit.com,📺 视频与大流量分流",
  "DOMAIN-SUFFIX,netflix.com,📺 视频与大流量分流",
  "DOMAIN-SUFFIX,nflxvideo.net,📺 视频与大流量分流",
  "DOMAIN-SUFFIX,nflximg.net,📺 视频与大流量分流",
  "DOMAIN-SUFFIX,nflxso.net,📺 视频与大流量分流",
  "DOMAIN-SUFFIX,twitch.tv,📺 视频与大流量分流",
  "DOMAIN-SUFFIX,ttvnw.net,📺 视频与大流量分流",
  "DOMAIN-SUFFIX,disneyplus.com,📺 视频与大流量分流",
  "DOMAIN-SUFFIX,dssott.com,📺 视频与大流量分流",
  "DOMAIN-SUFFIX,bamgrid.com,📺 视频与大流量分流",
  "DOMAIN-SUFFIX,vimeo.com,📺 视频与大流量分流",
  "DOMAIN-SUFFIX,vimeocdn.com,📺 视频与大流量分流",
];

function cleanStr(raw: unknown, field: string, maxLen = 256): string {
  if (typeof raw !== "string") return "";
  for (let i = 0; i < raw.length; i++) {
    const code = raw.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      throw new Error(`字段 ${field} 包含非法控制字符`);
    }
  }
  return raw.trim().slice(0, maxLen);
}

function cleanInt(raw: unknown, fallback: number, min: number, max: number): number {
  const n = Number(raw);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, Math.round(n)));
}

function yamlStr(s: string): string {
  return JSON.stringify(s);
}

function uniqueStrings(items: string[]): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const item of items) {
    const v = item.trim();
    if (!v || seen.has(v)) continue;
    seen.add(v);
    out.push(v);
  }
  return out;
}

function countryToFlag(code: string, fallback: string): string {
  const clean = code.trim().toUpperCase();
  if (!/^[A-Z]{2}$/.test(clean) || clean === "XX") return fallback;
  const base = 0x1f1e6;
  return String.fromCodePoint(base + clean.charCodeAt(0) - 65, base + clean.charCodeAt(1) - 65);
}

function resolveFlag(
  rawFlag: string,
  regionCode: string,
  detectedFlag: string,
  fallbackEmoji: string,
): string {
  const rf = rawFlag.trim();
  if (!rf || rf.toLowerCase() === "auto" || rf === "🌐" || rf === "🚅") {
    const df = detectedFlag.trim();
    if (df && df !== "🌐" && df !== "🚅") return df;
    return countryToFlag(regionCode, fallbackEmoji);
  }
  return rf;
}

/**
 * 严格白名单清洗客户端连接凭据：丢弃任何未知字段（私钥/SSH/管理员密码/内部运维 Token 均绝不入库）。
 */
export function sanitizeClientProfile(clusterId: string, raw: unknown): HubClientProfile {
  if (!raw || typeof raw !== "object") {
    throw new Error("client_profile 必须为对象");
  }
  const src = raw as Record<string, unknown>;
  const domSrc = (src.domains && typeof src.domains === "object" ? src.domains : {}) as Record<string, unknown>;
  const landSrc = (src.landing && typeof src.landing === "object" ? src.landing : {}) as Record<string, unknown>;
  const credSrc = (
    src.client_credentials && typeof src.client_credentials === "object"
      ? src.client_credentials
      : {}
  ) as Record<string, unknown>;
  const cliSrc = (src.client && typeof src.client === "object" ? src.client : {}) as Record<string, unknown>;
  const antiSrc = (src.anti_cn && typeof src.anti_cn === "object" ? src.anti_cn : {}) as Record<string, unknown>;

  const landingFqdn = cleanStr(domSrc.landing_fqdn, "domains.landing_fqdn", 128).toLowerCase();
  const edgeFqdn = cleanStr(domSrc.edge_fqdn, "domains.edge_fqdn", 128).toLowerCase();
  const vlessUuid = cleanStr(credSrc.vless_uuid, "client_credentials.vless_uuid", 64);
  const hy2Password = cleanStr(credSrc.hy2_password, "client_credentials.hy2_password", 128);
  const wsPath = cleanStr(credSrc.ws_path, "client_credentials.ws_path", 128);
  const landingPub = cleanStr(
    credSrc.landing_reality_public_key,
    "client_credentials.landing_reality_public_key",
    128,
  );
  const landingSid = cleanStr(
    credSrc.landing_reality_short_id,
    "client_credentials.landing_reality_short_id",
    64,
  );

  if (!landingFqdn || !edgeFqdn) {
    throw new Error("client_profile 缺少 domains.landing_fqdn 或 domains.edge_fqdn");
  }
  if (!vlessUuid || !hy2Password || !wsPath.startsWith("/")) {
    throw new Error("client_profile 缺少合法的 vless_uuid / hy2_password / ws_path");
  }
  if (!landingPub || !landingSid) {
    throw new Error("client_profile 缺少 landing Reality 公钥或 short_id");
  }

  const relaysRaw = Array.isArray(src.relays) ? src.relays : [];
  const relays: HubClientRelay[] = [];
  for (let i = 0; i < Math.min(relaysRaw.length, 32); i++) {
    const r = relaysRaw[i];
    if (!r || typeof r !== "object") continue;
    const ro = r as Record<string, unknown>;
    const rid = cleanStr(ro.id, `relays[${i}].id`, 32).toLowerCase();
    if (!rid) continue;
    relays.push({
      id: rid,
      label: cleanStr(ro.label, `relays[${i}].label`, 64) || rid.toUpperCase(),
      flag_emoji: cleanStr(ro.flag_emoji, `relays[${i}].flag_emoji`, 12) || "auto",
      region_code: cleanStr(ro.region_code, `relays[${i}].region_code`, 12).toUpperCase() || "AUTO",
      priority: cleanInt(ro.priority, i + 1, 1, 999),
      fqdn: cleanStr(ro.fqdn, `relays[${i}].fqdn`, 128).toLowerCase(),
      v6_fqdn: cleanStr(ro.v6_fqdn, `relays[${i}].v6_fqdn`, 128).toLowerCase(),
      public_ipv4: cleanStr(ro.public_ipv4, `relays[${i}].public_ipv4`, 32),
      public_ipv6: cleanStr(ro.public_ipv6, `relays[${i}].public_ipv6`, 64),
      network_mode: cleanStr(ro.network_mode, `relays[${i}].network_mode`, 32) || "auto",
      direct_exit_port: cleanInt(ro.direct_exit_port, 10443, 1, 65535),
      backup_v4_port: cleanInt(ro.backup_v4_port, 11443, 1, 65535),
      hy2_up_mbps: cleanInt(ro.hy2_up_mbps, 45, 1, 10000),
      hy2_down_mbps: cleanInt(ro.hy2_down_mbps, 200, 1, 10000),
      ai_exclusive: Boolean(ro.ai_exclusive),
    });
  }
  relays.sort((a, b) => a.priority - b.priority || a.id.localeCompare(b.id));

  const upstreamPortsRaw = Array.isArray(cliSrc.upstream_ports) ? cliSrc.upstream_ports : [7897];
  const upstreamPorts = upstreamPortsRaw
    .map((p) => cleanInt(p, 0, 1, 65535))
    .filter((p) => p > 0);

  return {
    schema_version: 1,
    cluster_id: clusterId.trim().toLowerCase(),
    brand_name: cleanStr(src.brand_name, "brand_name", 48) || "Kuroshio",
    sub_profile_name: cleanStr(src.sub_profile_name, "sub_profile_name", 48) || "Kuroshio-Edge",
    region_badge: cleanStr(src.region_badge, "region_badge", 24) || "AUTO",
    domains: {
      base_domain: cleanStr(domSrc.base_domain, "domains.base_domain", 128).toLowerCase(),
      landing_fqdn: landingFqdn,
      ipv6_fqdn: cleanStr(domSrc.ipv6_fqdn, "domains.ipv6_fqdn", 128).toLowerCase(),
      edge_fqdn: edgeFqdn,
      relay_floating_fqdn: cleanStr(domSrc.relay_floating_fqdn, "domains.relay_floating_fqdn", 128).toLowerCase(),
      relay_floating_v6_fqdn: cleanStr(domSrc.relay_floating_v6_fqdn, "domains.relay_floating_v6_fqdn", 128).toLowerCase(),
    },
    landing: {
      id: cleanStr(landSrc.id, "landing.id", 32).toLowerCase() || "landing",
      label: cleanStr(landSrc.label, "landing.label", 64) || clusterId.toUpperCase(),
      flag_emoji: cleanStr(landSrc.flag_emoji, "landing.flag_emoji", 12) || "auto",
      region_code: cleanStr(landSrc.region_code, "landing.region_code", 12).toUpperCase() || "AUTO",
      public_ipv4: cleanStr(landSrc.public_ipv4, "landing.public_ipv4", 32),
      public_ipv6: cleanStr(landSrc.public_ipv6, "landing.public_ipv6", 64),
      hy2_port_hop_range: cleanStr(landSrc.hy2_port_hop_range, "landing.hy2_port_hop_range", 32) || "20000-40000",
      hy2_hop_interval_sec: cleanInt(landSrc.hy2_hop_interval_sec, 30, 5, 300),
      hy2_up_mbps: cleanInt(landSrc.hy2_up_mbps, 40, 1, 10000),
      hy2_down_mbps: cleanInt(landSrc.hy2_down_mbps, 110, 1, 10000),
    },
    relays,
    client_credentials: {
      vless_uuid: vlessUuid,
      warp_uuid: cleanStr(credSrc.warp_uuid, "client_credentials.warp_uuid", 64),
      hy2_password: hy2Password,
      ws_path: wsPath,
      landing_reality_public_key: landingPub,
      landing_reality_short_id: landingSid,
      relay_reality_public_key: cleanStr(
        credSrc.relay_reality_public_key,
        "client_credentials.relay_reality_public_key",
        128,
      ),
      relay_reality_short_id: cleanStr(
        credSrc.relay_reality_short_id,
        "client_credentials.relay_reality_short_id",
        64,
      ),
    },
    client: {
      upstream_ports: upstreamPorts.length > 0 ? upstreamPorts : [7897],
      hedged_escape_port: cleanInt(cliSrc.hedged_escape_port, 7895, 0, 65535),
      tun_enable: Boolean(cliSrc.tun_enable),
    },
    anti_cn: {
      enable_warp_outbound: Boolean(antiSrc.enable_warp_outbound),
    },
  };
}

function extractIpsFromSlotList(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  const out: string[] = [];
  for (const item of raw) {
    const ip =
      typeof item === "string"
        ? item.trim()
        : item && typeof item === "object" && typeof (item as Record<string, unknown>).ip === "string"
          ? String((item as Record<string, unknown>).ip).trim()
          : "";
    if (ip && isValidIpv4(ip)) out.push(ip);
  }
  return out;
}

export type CfTelemetrySampleLike = { ip: string; rtt_ms?: number };
export type HubCfTelemetryInput = Partial<Record<IspCode, CfTelemetrySampleLike[]>>;

export function resolveCfIpsForIsp(
  overview: Record<string, unknown>,
  effectiveSettings: PersonalSettings,
  isp: IspCode,
  hubTelemetryByIsp?: HubCfTelemetryInput,
): string[] {
  const cfState = (overview.cf_state && typeof overview.cf_state === "object"
    ? overview.cf_state
    : {}) as Record<string, unknown>;
  const byIsp = (cfState.by_isp && typeof cfState.by_isp === "object"
    ? cfState.by_isp
    : {}) as Record<string, unknown>;

  const defaults = defaultPersonalSettings().cloudflare;
  const seedKey =
    isp === "cmcc"
      ? "preferred_seeds_cmcc"
      : isp === "cu"
        ? "preferred_seeds_cu"
        : "preferred_seeds_ct";

  const hubIspIps = extractIpsFromSlotList(hubTelemetryByIsp?.[isp]);
  const hubDefaultIps = extractIpsFromSlotList(hubTelemetryByIsp?.default);

  const candidates = uniqueStrings([
    ...hubIspIps,
    ...extractIpsFromSlotList(byIsp[isp]),
    ...hubDefaultIps,
    ...extractIpsFromSlotList(byIsp.default),
    ...extractIpsFromSlotList(cfState.slots),
    ...(effectiveSettings.cloudflare[seedKey] || []),
    ...(effectiveSettings.cloudflare.preferred_seeds_ct || []),
    ...defaults[seedKey],
    ...DEFAULT_FALLBACK_IPS,
  ]);
  return candidates.slice(0, 4);
}

export interface RegionZoneInfo {
  zone_id: string;
  tag: string;
  flag: string;
  label: string;
  kind: "landing" | "relay_exit";
  cluster_id: string;
  supports_ai: boolean;
  group_auto: string;
  group_ai: string;
  group_media: string;
}

const REGION_ZH_NAMES: Record<string, string> = {
  JP: "日本",
  HK: "香港",
  US: "美国",
  SG: "新加坡",
  TW: "台湾",
  KR: "韩国",
  GB: "英国",
  UK: "英国",
  DE: "德国",
  NL: "荷兰",
  FR: "法国",
  CA: "加拿大",
  AU: "澳大利亚",
  IN: "印度",
  MY: "马来西亚",
};

function resolveRegionZhName(regionCode: string, fallback: string): string {
  const code = regionCode.trim().toUpperCase();
  return REGION_ZH_NAMES[code] || fallback;
}

function resolveLandingRegionCode(entry: ClusterSubInput): string {
  const cfgReg = (entry.profile.landing.region_code || "").trim().toUpperCase();
  if (/^[A-Z]{2}$/.test(cfgReg) && cfgReg !== "XX") return cfgReg;
  const antiObj = (entry.overview.anti_cn && typeof entry.overview.anti_cn === "object"
    ? entry.overview.anti_cn
    : {}) as Record<string, unknown>;
  const detReg = typeof antiObj.detected_region === "string" ? antiObj.detected_region.trim().toUpperCase() : "";
  if (/^[A-Z]{2}$/.test(detReg) && detReg !== "XX") return detReg;
  return "";
}

function resolveRelayRegionCode(entry: ClusterSubInput, activeRelay: HubClientRelay): string {
  const cfgReg = (activeRelay.region_code || "").trim().toUpperCase();
  if (/^[A-Z]{2}$/.test(cfgReg) && cfgReg !== "XX") return cfgReg;
  const rState = (entry.overview.relay_state && typeof entry.overview.relay_state === "object"
    ? entry.overview.relay_state
    : {}) as Record<string, unknown>;
  const rMap = (rState.relays && typeof rState.relays === "object"
    ? rState.relays
    : {}) as Record<string, unknown>;
  const sr = (rMap[activeRelay.id] && typeof rMap[activeRelay.id] === "object"
    ? rMap[activeRelay.id]
    : {}) as Record<string, unknown>;
  const srReg = typeof sr.region === "string" ? sr.region.trim().toUpperCase() : "";
  if (/^[A-Z]{2}$/.test(srReg) && srReg !== "XX") return srReg;
  return "";
}

interface ResolvedClusterProxies {
  clusterId: string;
  tag: string;
  hasRelays: boolean;
  landingFqdn: string;
  landingFlag: string;
  landingRegionCode: string;
  relayFlag: string;
  relayRegionCode: string;
  relayZoneId: string;
  relayZoneTag: string;
  relayZoneLabel: string;
  cfIps: string[];
  yamlBlocks: string[];
  relayExitYamlBlocks: string[];
  primarySelectNames: string[];
  autoLeafNames: string[];
  aiLeafNames: string[];
  relayAiLeafNames: string[];
  hedgeLeafNames: string[];
  realtimeLeafNames: string[];
  cfLeafNames: string[];
  landingDirectLeafNames: string[];
  directExitNames: string[];
  relayGiaPrimaryName: string | null;
  relayGiaHy2Name: string | null;
  landingRealityName: string;
  landingHy2Name: string;
  base64Links: string[];
}

function resolveClusterNodeMeta(entry: ClusterSubInput): {
  landingFlag: string;
  relayFlag: string;
  activeRelay: HubClientRelay | null;
} {
  const antiObj = (entry.overview.anti_cn && typeof entry.overview.anti_cn === "object"
    ? entry.overview.anti_cn
    : {}) as Record<string, unknown>;
  const detFlag = typeof antiObj.detected_flag === "string" ? antiObj.detected_flag : "";
  const detReg = typeof antiObj.detected_region === "string" ? antiObj.detected_region : "";
  const landingFlag = resolveFlag(
    entry.profile.landing.flag_emoji || entry.flag_emoji,
    detReg || entry.profile.landing.region_code,
    detFlag,
    "🌐",
  );

  const relays = entry.profile.relays;
  if (relays.length === 0) {
    return { landingFlag, relayFlag: landingFlag, activeRelay: null };
  }

  const rState = (entry.overview.relay_state && typeof entry.overview.relay_state === "object"
    ? entry.overview.relay_state
    : {}) as Record<string, unknown>;
  const rawActive =
    typeof rState.active_relay === "string" && rState.active_relay.trim()
      ? rState.active_relay
      : typeof rState.active_relay_id === "string"
        ? rState.active_relay_id
        : "";
  const activeId = rawActive.trim().toLowerCase();
  const activeRelay = relays.find((r) => r.id === activeId) || relays[0];

  const rMap = (rState.relays && typeof rState.relays === "object"
    ? rState.relays
    : {}) as Record<string, unknown>;
  const sr = (rMap[activeRelay.id] && typeof rMap[activeRelay.id] === "object"
    ? rMap[activeRelay.id]
    : {}) as Record<string, unknown>;
  const srFlag = typeof sr.flag_emoji === "string" ? sr.flag_emoji : "";
  const srReg = typeof sr.region === "string" ? sr.region : "";
  const relayFlag = resolveFlag(activeRelay.flag_emoji, srReg || activeRelay.region_code, srFlag, "🚅");
  return { landingFlag, relayFlag, activeRelay };
}

function buildClusterProxies(
  entry: ClusterSubInput,
  isp: IspCode,
  prefixTag: boolean,
  hubTelemetryByIsp?: HubCfTelemetryInput,
  relayZoneOverride?: { zoneId: string; tag: string; label: string },
): ResolvedClusterProxies {
  const { profile, overview, effectiveSettings } = entry;
  const tag = entry.cluster_id.toUpperCase();
  const pfx = prefixTag ? `[${tag}] ` : "";
  const { landingFlag, relayFlag, activeRelay } = resolveClusterNodeMeta(entry);
  const landingRegionCode = resolveLandingRegionCode(entry);
  const relayRegionCode = activeRelay ? resolveRelayRegionCode(entry, activeRelay) : "";
  const relayZoneId = relayZoneOverride?.zoneId || (relayRegionCode ? relayRegionCode.toLowerCase() : `relay_${entry.cluster_id}`);
  const relayZoneTag = relayZoneOverride?.tag || (relayRegionCode ? relayRegionCode.toUpperCase() : `${tag}-RELAY`);
  const relayZh = resolveRegionZhName(relayRegionCode, relayZoneTag);
  const relayZoneLabel = relayZoneOverride?.label || `${relayFlag} ${relayZh}专区`;
  const relayPfx = prefixTag ? `[${relayZoneTag}] ` : "";

  const dom = profile.domains;
  const cred = profile.client_credentials;
  const land = profile.landing;
  const cfIps = resolveCfIpsForIsp(overview, effectiveSettings, isp, hubTelemetryByIsp);
  const hasRelays = Boolean(activeRelay && dom.relay_floating_fqdn);

  const yamlBlocks: string[] = [];
  const relayExitYamlBlocks: string[] = [];
  const base64Links: string[] = [];
  const wsQuery = encodeURIComponent(cred.ws_path);

  let relayGiaPrimaryName: string | null = null;
  let relayGiaBackupName: string | null = null;
  let relayGiaHy2Name: string | null = null;
  let relayDirectHy2Name: string | null = null;
  let relayDirectRealityName: string | null = null;

  if (hasRelays && activeRelay) {
    const rUp = activeRelay.hy2_up_mbps || land.hy2_up_mbps;
    const rDown = activeRelay.hy2_down_mbps || land.hy2_down_mbps;
    const rDirectPort = activeRelay.direct_exit_port || 10443;
    const rBackupPort = activeRelay.backup_v4_port || 11443;
    const hasRelayPub = Boolean(cred.relay_reality_public_key && cred.relay_reality_short_id);

    relayGiaPrimaryName = `${pfx}${landingFlag} 落地原生 · 中转GIA主力 (TCP:443)`;
    relayGiaBackupName = `${pfx}${landingFlag} 落地原生 · 中转GIA备线 (TCP:${rBackupPort})`;
    relayGiaHy2Name = `${pfx}🚅 落地原生 · 中转GIA高速 (Hysteria2)`;
    relayDirectHy2Name = `${relayPfx}${relayFlag} ${relayZh}精品 · Hysteria2 极速直出`;

    yamlBlocks.push(
      [
        `  - name: ${yamlStr(relayGiaPrimaryName)}`,
        "    type: vless",
        `    server: ${yamlStr(dom.relay_floating_fqdn)}`,
        "    port: 443",
        `    uuid: ${yamlStr(cred.vless_uuid)}`,
        "    network: tcp",
        "    tls: true",
        "    udp: true",
        "    packet-encoding: xudp",
        "    flow: xtls-rprx-vision",
        `    servername: ${yamlStr(dom.landing_fqdn)}`,
        "    reality-opts:",
        `      public-key: ${yamlStr(cred.landing_reality_public_key)}`,
        `      short-id: ${yamlStr(cred.landing_reality_short_id)}`,
        "    client-fingerprint: safari",
      ].join("\n"),
      [
        `  - name: ${yamlStr(relayGiaBackupName)}`,
        "    type: vless",
        `    server: ${yamlStr(dom.relay_floating_fqdn)}`,
        `    port: ${rBackupPort}`,
        `    uuid: ${yamlStr(cred.vless_uuid)}`,
        "    network: tcp",
        "    tls: true",
        "    udp: true",
        "    packet-encoding: xudp",
        "    flow: xtls-rprx-vision",
        `    servername: ${yamlStr(dom.landing_fqdn)}`,
        "    reality-opts:",
        `      public-key: ${yamlStr(cred.landing_reality_public_key)}`,
        `      short-id: ${yamlStr(cred.landing_reality_short_id)}`,
        "    client-fingerprint: safari",
      ].join("\n"),
      [
        `  - name: ${yamlStr(relayGiaHy2Name)}`,
        "    type: hysteria2",
        `    server: ${yamlStr(dom.relay_floating_fqdn)}`,
        "    port: 443",
        `    password: ${yamlStr(cred.hy2_password)}`,
        `    auth: ${yamlStr(cred.hy2_password)}`,
        `    up: ${yamlStr(`${rUp} Mbps`)}`,
        `    down: ${yamlStr(`${rDown} Mbps`)}`,
        `    sni: ${yamlStr(dom.landing_fqdn)}`,
        "    alpn: [h3]",
        "    skip-cert-verify: false",
        "    initial-stream-receive-window: 8388608",
        "    max-stream-receive-window: 16777216",
        "    initial-connection-receive-window: 20971520",
        "    max-connection-receive-window: 33554432",
      ].join("\n"),
    );

    const directHy2Block = [
      `  - name: ${yamlStr(relayDirectHy2Name)}`,
      "    type: hysteria2",
      `    server: ${yamlStr(dom.relay_floating_fqdn)}`,
      `    port: ${rDirectPort}`,
      `    password: ${yamlStr(cred.hy2_password)}`,
      `    auth: ${yamlStr(cred.hy2_password)}`,
      `    up: ${yamlStr(`${rUp} Mbps`)}`,
      `    down: ${yamlStr(`${rDown} Mbps`)}`,
      `    sni: ${yamlStr(dom.relay_floating_fqdn)}`,
      "    alpn: [h3]",
      "    skip-cert-verify: false",
      "    initial-stream-receive-window: 8388608",
      "    max-stream-receive-window: 16777216",
      "    initial-connection-receive-window: 20971520",
      "    max-connection-receive-window: 33554432",
    ].join("\n");
    if (prefixTag) relayExitYamlBlocks.push(directHy2Block);
    else yamlBlocks.push(directHy2Block);

    base64Links.push(
      `vless://${cred.vless_uuid}@${dom.relay_floating_fqdn}:443?encryption=none&flow=xtls-rprx-vision` +
        `&security=reality&sni=${dom.landing_fqdn}&fp=safari&pbk=${cred.landing_reality_public_key}` +
        `&sid=${cred.landing_reality_short_id}&type=tcp#${encodeURIComponent(`${pfx}${landingFlag} 落地·中转GIA主力`)}`,
      `hysteria2://${encodeURIComponent(cred.hy2_password)}@${dom.relay_floating_fqdn}:443` +
        `?sni=${dom.landing_fqdn}&alpn=h3&upmbps=${rUp}&downmbps=${rDown}` +
        `#${encodeURIComponent(`${pfx}🚅 落地·中转GIA高速Hy2`)}`,
      `hysteria2://${encodeURIComponent(cred.hy2_password)}@${dom.relay_floating_fqdn}:${rDirectPort}` +
        `?sni=${dom.relay_floating_fqdn}&alpn=h3&upmbps=${rUp}&downmbps=${rDown}` +
        `#${encodeURIComponent(`${relayPfx}${relayFlag} ${relayZh}精品直出Hy2`)}`,
    );

    if (hasRelayPub) {
      relayDirectRealityName = `${relayPfx}${relayFlag} ${relayZh}精品 · Reality 极稳直出`;
      const directRealityBlock = [
        `  - name: ${yamlStr(relayDirectRealityName)}`,
        "    type: vless",
        `    server: ${yamlStr(dom.relay_floating_fqdn)}`,
        `    port: ${rDirectPort}`,
        `    uuid: ${yamlStr(cred.vless_uuid)}`,
        "    network: tcp",
        "    tls: true",
        "    udp: true",
        "    packet-encoding: xudp",
        "    flow: xtls-rprx-vision",
        `    servername: ${yamlStr(dom.relay_floating_fqdn)}`,
        "    reality-opts:",
        `      public-key: ${yamlStr(cred.relay_reality_public_key)}`,
        `      short-id: ${yamlStr(cred.relay_reality_short_id)}`,
        "    client-fingerprint: safari",
      ].join("\n");
      if (prefixTag) relayExitYamlBlocks.push(directRealityBlock);
      else yamlBlocks.push(directRealityBlock);
      base64Links.push(
        `vless://${cred.vless_uuid}@${dom.relay_floating_fqdn}:${rDirectPort}?encryption=none&flow=xtls-rprx-vision` +
          `&security=reality&sni=${dom.relay_floating_fqdn}&fp=safari&pbk=${cred.relay_reality_public_key}` +
          `&sid=${cred.relay_reality_short_id}&type=tcp#${encodeURIComponent(`${relayPfx}${relayFlag} ${relayZh}精品直出`)}`,
      );
    }
  }

  const cfLeafNames: string[] = [];
  cfIps.forEach((ip, idx) => {
    const slot = idx + 1;
    const label = idx < 2 ? "自动更新·WS" : "极速保底·WS";
    const name = `${pfx}${landingFlag} 落地原生 · CF优选${slot} (${label})`;
    cfLeafNames.push(name);
    yamlBlocks.push(
      [
        `  - name: ${yamlStr(name)}`,
        "    type: vless",
        `    server: ${yamlStr(ip)}`,
        "    port: 443",
        `    uuid: ${yamlStr(cred.vless_uuid)}`,
        "    network: ws",
        "    tls: true",
        "    udp: true",
        `    servername: ${yamlStr(dom.edge_fqdn)}`,
        "    client-fingerprint: safari",
        "    ws-opts:",
        `      path: ${yamlStr(cred.ws_path)}`,
        "      headers:",
        `        Host: ${yamlStr(dom.edge_fqdn)}`,
      ].join("\n"),
    );
    base64Links.push(
      `vless://${cred.vless_uuid}@${ip}:443?encryption=none&security=tls&sni=${dom.edge_fqdn}` +
        `&fp=safari&type=ws&host=${dom.edge_fqdn}&path=${wsQuery}` +
        `#${encodeURIComponent(`${pfx}${landingFlag} 落地·CF优选${slot}`)}`,
    );
  });

  const landingRealityName = `${pfx}${landingFlag} 落地原生 · Reality 极稳 (TCP直连)`;
  const landingHy2Name = `${pfx}${landingFlag} 落地原生 · Hysteria2 极速 (UDP直连)`;
  yamlBlocks.push(
    [
      `  - name: ${yamlStr(landingRealityName)}`,
      "    type: vless",
      `    server: ${yamlStr(dom.landing_fqdn)}`,
      "    port: 443",
      `    uuid: ${yamlStr(cred.vless_uuid)}`,
      "    network: tcp",
      "    tls: true",
      "    udp: true",
      "    packet-encoding: xudp",
      "    flow: xtls-rprx-vision",
      `    servername: ${yamlStr(dom.landing_fqdn)}`,
      "    reality-opts:",
      `      public-key: ${yamlStr(cred.landing_reality_public_key)}`,
      `      short-id: ${yamlStr(cred.landing_reality_short_id)}`,
      "    client-fingerprint: safari",
    ].join("\n"),
    [
      `  - name: ${yamlStr(landingHy2Name)}`,
      "    type: hysteria2",
      `    server: ${yamlStr(dom.landing_fqdn)}`,
      "    port: 443",
      `    ports: ${yamlStr(land.hy2_port_hop_range)}`,
      `    hop-interval: ${land.hy2_hop_interval_sec}`,
      `    password: ${yamlStr(cred.hy2_password)}`,
      `    auth: ${yamlStr(cred.hy2_password)}`,
      `    up: ${yamlStr(`${land.hy2_up_mbps} Mbps`)}`,
      `    down: ${yamlStr(`${land.hy2_down_mbps} Mbps`)}`,
      `    sni: ${yamlStr(dom.landing_fqdn)}`,
      "    alpn: [h3]",
      "    skip-cert-verify: false",
      "    initial-stream-receive-window: 8388608",
      "    max-stream-receive-window: 16777216",
      "    initial-connection-receive-window: 20971520",
      "    max-connection-receive-window: 33554432",
    ].join("\n"),
  );
  base64Links.push(
    `vless://${cred.vless_uuid}@${dom.landing_fqdn}:443?encryption=none&flow=xtls-rprx-vision` +
      `&security=reality&sni=${dom.landing_fqdn}&fp=safari&pbk=${cred.landing_reality_public_key}` +
      `&sid=${cred.landing_reality_short_id}&type=tcp#${encodeURIComponent(`${pfx}${landingFlag} 落地·Reality直连`)}`,
    `hysteria2://${encodeURIComponent(cred.hy2_password)}@${dom.landing_fqdn}:443` +
      `?mport=${land.hy2_port_hop_range}&sni=${dom.landing_fqdn}&alpn=h3&upmbps=${land.hy2_up_mbps}&downmbps=${land.hy2_down_mbps}` +
      `#${encodeURIComponent(`${pfx}${landingFlag} 落地·Hy2直连`)}`,
  );

  if (land.public_ipv6) {
    const v6Name = `${pfx}${landingFlag} 落地原生 · IPv6原生直连`;
    yamlBlocks.push(
      [
        `  - name: ${yamlStr(v6Name)}`,
        "    type: vless",
        `    server: ${yamlStr(land.public_ipv6)}`,
        "    port: 443",
        `    uuid: ${yamlStr(cred.vless_uuid)}`,
        "    network: tcp",
        "    tls: true",
        "    udp: true",
        "    packet-encoding: xudp",
        "    flow: xtls-rprx-vision",
        `    servername: ${yamlStr(dom.landing_fqdn)}`,
        "    reality-opts:",
        `      public-key: ${yamlStr(cred.landing_reality_public_key)}`,
        `      short-id: ${yamlStr(cred.landing_reality_short_id)}`,
        "    client-fingerprint: safari",
      ].join("\n"),
    );
  }

  const soloAiHy2 =
    !hasRelays &&
    (effectiveSettings.routing.solo_ai_primary || "reality").toLowerCase() === "hysteria2";
  const relayTcpNames = [relayGiaPrimaryName, relayGiaBackupName].filter(Boolean) as string[];
  const relayAutoNames = [relayGiaPrimaryName, relayGiaHy2Name, relayGiaBackupName].filter(
    Boolean,
  ) as string[];
  const directExitNames = [relayDirectRealityName, relayDirectHy2Name].filter(Boolean) as string[];

  // AI 容灾池严格 100% 禁用 CF WS（即使 solo_ai_primary 被误设为 cf_opt 也只使用 Reality/Hy2）
  const aiLeafNames = soloAiHy2
    ? [landingHy2Name, landingRealityName]
    : [...relayTcpNames, landingRealityName, landingHy2Name];
  const relayAiLeafNames = hasRelays
    ? [...directExitNames, ...(relayGiaPrimaryName ? [relayGiaPrimaryName] : []), landingRealityName, landingHy2Name]
    : [];
  const hedgeLeafNames = soloAiHy2
    ? [landingRealityName, landingHy2Name]
    : [landingHy2Name, ...relayTcpNames, landingRealityName];
  // 融合模式下实时直出严禁混入异地中转直出节点（如 HK 直出绝不混入 JP 组）
  const realtimeLeafNames =
    !prefixTag && hasRelays
      ? [...directExitNames, ...(relayGiaPrimaryName ? [relayGiaPrimaryName] : []), landingRealityName, landingHy2Name]
      : [...(relayGiaPrimaryName ? [relayGiaPrimaryName] : []), landingRealityName, landingHy2Name];
  const autoLeafNames = [...relayAutoNames, landingHy2Name, landingRealityName, ...cfLeafNames];
  const landingDirectLeafNames = [...cfLeafNames, landingRealityName, landingHy2Name];
  const primarySelectNames = [
    ...(relayGiaHy2Name ? [relayGiaHy2Name] : []),
    ...(relayGiaPrimaryName ? [relayGiaPrimaryName] : []),
    landingRealityName,
    landingHy2Name,
  ];

  return {
    clusterId: entry.cluster_id,
    tag,
    hasRelays,
    landingFqdn: dom.landing_fqdn,
    landingFlag,
    landingRegionCode,
    relayFlag,
    relayRegionCode,
    relayZoneId,
    relayZoneTag,
    relayZoneLabel,
    cfIps,
    yamlBlocks,
    relayExitYamlBlocks,
    primarySelectNames,
    autoLeafNames,
    aiLeafNames,
    relayAiLeafNames,
    hedgeLeafNames,
    realtimeLeafNames,
    cfLeafNames,
    landingDirectLeafNames,
    directExitNames,
    relayGiaPrimaryName,
    relayGiaHy2Name,
    landingRealityName,
    landingHy2Name,
    base64Links,
  };
}

/**
 * 自动从全部已同步集群与中转直出节点中发现完全隔离的区域清单（如 jp / hk / lax）。
 */
export function discoverRegionZones(allClusters: ClusterSubInput[]): RegionZoneInfo[] {
  const ordered = [...allClusters].sort((a, b) => {
    const aRelay = a.profile.relays.length > 0 && Boolean(a.profile.domains.relay_floating_fqdn);
    const bRelay = b.profile.relays.length > 0 && Boolean(b.profile.domains.relay_floating_fqdn);
    if (aRelay !== bRelay) return aRelay ? -1 : 1;
    return a.cluster_id.localeCompare(b.cluster_id);
  });

  const regCounts = new Map<string, number>();
  for (const c of ordered) {
    const code = resolveLandingRegionCode(c);
    if (code) regCounts.set(code, (regCounts.get(code) || 0) + 1);
  }

  const zones: RegionZoneInfo[] = [];
  const usedIds = new Set<string>();
  const usedTags = new Set<string>();

  for (const c of ordered) {
    const { landingFlag, relayFlag, activeRelay } = resolveClusterNodeMeta(c);
    const landCode = resolveLandingRegionCode(c);
    const tag = c.cluster_id.toUpperCase();
    const baseZh = resolveRegionZhName(landCode, tag);
    const dup = Boolean(landCode && (regCounts.get(landCode) || 0) > 1);
    const label = dup ? `${landingFlag} ${baseZh}专区 (${tag})` : `${landingFlag} ${baseZh}专区`;
    usedIds.add(c.cluster_id);
    usedTags.add(tag);

    zones.push({
      zone_id: c.cluster_id,
      tag,
      flag: landingFlag,
      label,
      kind: "landing",
      cluster_id: c.cluster_id,
      supports_ai: true,
      group_auto: label,
      group_ai: `🛡️ [${tag}] AI 零丢包容灾`,
      group_media: `📺 [${tag}] 视频与大流量`,
    });

    if (activeRelay && c.profile.domains.relay_floating_fqdn) {
      const rCode = resolveRelayRegionCode(c, activeRelay);
      let rZoneId = rCode ? rCode.toLowerCase() : `relay_${c.cluster_id}`;
      if (usedIds.has(rZoneId)) {
        rZoneId = `relay_${c.cluster_id}`;
      }
      let rTag = rCode ? rCode.toUpperCase() : `${tag}-R`;
      if (usedTags.has(rTag)) {
        rTag = `${tag}-R`;
      }
      usedIds.add(rZoneId);
      usedTags.add(rTag);
      const rZh = resolveRegionZhName(rCode, rTag);
      const rLabel = `${relayFlag} ${rZh}专区`;
      zones.push({
        zone_id: rZoneId,
        tag: rTag,
        flag: relayFlag,
        label: rLabel,
        kind: "relay_exit",
        cluster_id: c.cluster_id,
        supports_ai: false,
        group_auto: rLabel,
        group_ai: rLabel,
        group_media: rLabel,
      });
    }
  }
  return zones;
}

function collectClusterFqdnsAndIps(
  entries: ClusterSubInput[],
  hubOrigin: string,
): {
  allFqdns: string[];
  directNodeFqdns: string[];
  nodeV4Ips: string[];
  nodeV6Ips: string[];
  hubHost: string;
} {
  let hubHost = "";
  try {
    hubHost = new URL(hubOrigin).hostname.trim().toLowerCase();
  } catch {
    hubHost = "";
  }

  const allFqdns: string[] = [];
  const edgeHosts = new Set<string>();
  const nodeV4Ips: string[] = [];
  const nodeV6Ips: string[] = [];

  if (hubHost) {
    allFqdns.push(hubHost);
    edgeHosts.add(hubHost);
  }

  for (const e of entries) {
    const dom = e.profile.domains;
    if (dom.edge_fqdn) {
      allFqdns.push(dom.edge_fqdn.toLowerCase());
      edgeHosts.add(dom.edge_fqdn.toLowerCase());
    }
    if (dom.landing_fqdn) allFqdns.push(dom.landing_fqdn.toLowerCase());
    if (e.profile.landing.public_ipv6 && dom.ipv6_fqdn) {
      allFqdns.push(dom.ipv6_fqdn.toLowerCase());
    }
    if (e.profile.relays.length > 0) {
      if (dom.relay_floating_fqdn) allFqdns.push(dom.relay_floating_fqdn.toLowerCase());
      if (dom.relay_floating_v6_fqdn && e.profile.relays.some((r) => Boolean(r.public_ipv6))) {
        allFqdns.push(dom.relay_floating_v6_fqdn.toLowerCase());
      }
      for (const r of e.profile.relays) {
        if (r.fqdn) allFqdns.push(r.fqdn.toLowerCase());
        if (r.v6_fqdn) allFqdns.push(r.v6_fqdn.toLowerCase());
        if (r.public_ipv4) nodeV4Ips.push(r.public_ipv4);
        if (r.public_ipv6) nodeV6Ips.push(r.public_ipv6);
      }
    }
    if (e.profile.landing.public_ipv4) nodeV4Ips.push(e.profile.landing.public_ipv4);
    if (e.profile.landing.public_ipv6) nodeV6Ips.push(e.profile.landing.public_ipv6);
  }

  const uniqAll = uniqueStrings(allFqdns);
  // 严禁将任何 edge_fqdn 或 hubHost 写入 sniffer.skip-domain（防 TUN 回环与 ISP 退化）
  const directNodeFqdns = uniqAll.filter((h) => !edgeHosts.has(h));
  return {
    allFqdns: uniqAll,
    directNodeFqdns,
    nodeV4Ips: uniqueStrings(nodeV4Ips),
    nodeV6Ips: uniqueStrings(nodeV6Ips),
    hubHost,
  };
}

function buildRulesDnsHeaderAndFooter(params: {
  allFqdns: string[];
  directNodeFqdns: string[];
  nodeV4Ips: string[];
  nodeV6Ips: string[];
  settings: PersonalSettings;
  hubOrigin: string;
  hubSubToken: string;
  hasRelays: boolean;
  relayLockedTarget: string;
  mixedPort: number;
  hedgePort: number;
  regionZones?: RegionZoneInfo[];
}): { header: string; rulesSection: string } {
  const {
    allFqdns,
    directNodeFqdns,
    nodeV4Ips,
    nodeV6Ips,
    settings,
    hubOrigin,
    hubSubToken,
    hasRelays,
    relayLockedTarget,
    mixedPort,
    hedgePort,
    regionZones,
  } = params;
  const routing = settings.routing;
  const originClean = hubOrigin.replace(/\/+$/, "");
  const rulesBase = `${originClean}/rules/${hubSubToken}`;

  const regionProviderLines: string[] = [];
  const regionRuleLines: string[] = [];
  for (const z of regionZones || []) {
    regionProviderLines.push(
      `  region-${z.zone_id}-ai:`,
      "    type: http",
      "    behavior: domain",
      "    format: yaml",
      `    url: ${rulesBase}/region_${z.zone_id}_ai.yaml`,
      `    path: ./ruleset/kuroshio-region-${z.zone_id}-ai.yaml`,
      "    interval: 300",
      `  region-${z.zone_id}-media:`,
      "    type: http",
      "    behavior: domain",
      "    format: yaml",
      `    url: ${rulesBase}/region_${z.zone_id}_media.yaml`,
      `    path: ./ruleset/kuroshio-region-${z.zone_id}-media.yaml`,
      "    interval: 300",
      `  region-${z.zone_id}-auto:`,
      "    type: http",
      "    behavior: domain",
      "    format: yaml",
      `    url: ${rulesBase}/region_${z.zone_id}_auto.yaml`,
      `    path: ./ruleset/kuroshio-region-${z.zone_id}-auto.yaml`,
      "    interval: 300",
    );
    regionRuleLines.push(
      `  - AND,((NETWORK,UDP),(DST-PORT,443),(RULE-SET,region-${z.zone_id}-ai)),REJECT`,
      `  - RULE-SET,region-${z.zone_id}-ai,${z.group_ai}`,
      `  - AND,((NETWORK,UDP),(DST-PORT,443),(RULE-SET,region-${z.zone_id}-media)),REJECT`,
      `  - RULE-SET,region-${z.zone_id}-media,${z.group_media}`,
      `  - AND,((NETWORK,UDP),(DST-PORT,443),(RULE-SET,region-${z.zone_id}-auto)),REJECT`,
      `  - RULE-SET,region-${z.zone_id}-auto,${z.group_auto}`,
    );
  }

  const rulesLines: string[] = [
    "rule-providers:",
    ...regionProviderLines,
    "  learned-ai-landing:",
    "    type: http",
    "    behavior: domain",
    "    format: yaml",
    `    url: ${rulesBase}/landing_first.yaml`,
    "    path: ./ruleset/kuroshio-ai-landing.yaml",
    "    interval: 300",
    "  learned-ai-relay:",
    "    type: http",
    "    behavior: domain",
    "    format: yaml",
    `    url: ${rulesBase}/relay_direct.yaml`,
    "    path: ./ruleset/kuroshio-ai-relay.yaml",
    "    interval: 300",
    "  learned-ai-cf:",
    "    type: http",
    "    behavior: domain",
    "    format: yaml",
    `    url: ${rulesBase}/cf_opt.yaml`,
    "    path: ./ruleset/kuroshio-ai-cf.yaml",
    "    interval: 300",
    "  learned-ai-direct:",
    "    type: http",
    "    behavior: domain",
    "    format: yaml",
    `    url: ${rulesBase}/direct.yaml`,
    "    path: ./ruleset/kuroshio-ai-direct.yaml",
    "    interval: 300",
    "  telegramcidr:",
    "    type: http",
    "    behavior: ipcidr",
    "    format: yaml",
    "    url: https://fastly.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/telegramcidr.txt",
    "    path: ./ruleset/telegramcidr.yaml",
    "    interval: 86400",
    "  apple:",
    "    type: http",
    "    behavior: domain",
    "    format: yaml",
    "    url: https://fastly.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/apple.txt",
    "    path: ./ruleset/apple.yaml",
    "    interval: 86400",
    "  direct:",
    "    type: http",
    "    behavior: domain",
    "    format: yaml",
    "    url: https://fastly.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/direct.txt",
    "    path: ./ruleset/direct.yaml",
    "    interval: 86400",
    "  proxy:",
    "    type: http",
    "    behavior: domain",
    "    format: yaml",
    "    url: https://fastly.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/proxy.txt",
    "    path: ./ruleset/proxy.yaml",
    "    interval: 86400",
    "  cncidr:",
    "    type: http",
    "    behavior: ipcidr",
    "    format: yaml",
    "    url: https://fastly.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/cncidr.txt",
    "    path: ./ruleset/cncidr.yaml",
    "    interval: 86400",
    "",
    "rules:",
  ];

  const bodyRules: string[] = [];
  for (const fqdn of allFqdns) {
    bodyRules.push(`  - DOMAIN,${fqdn},DIRECT`);
  }
  bodyRules.push(
    "  - AND,((IN-TYPE,TUN),(PROCESS-NAME,kuroshio-gatewayd)),DIRECT",
    "  - AND,((IN-TYPE,TUN),(PROCESS-NAME,verge-mihomo)),DIRECT",
    "  - AND,((IN-TYPE,TUN),(PROCESS-NAME,mihomo-alpha)),DIRECT",
    "  - AND,((IN-TYPE,TUN),(PROCESS-NAME,mihomo-smart)),DIRECT",
    "  - AND,((IN-TYPE,TUN),(PROCESS-NAME,mihomo)),DIRECT",
  );
  for (const ip of nodeV4Ips) {
    bodyRules.push(`  - IP-CIDR,${ip}/32,DIRECT,no-resolve`);
  }
  for (const ip of nodeV6Ips) {
    bodyRules.push(`  - IP-CIDR6,${ip}/128,DIRECT,no-resolve`);
  }
  for (const d of routing.direct_bypass_domains || []) {
    bodyRules.push(`  - DOMAIN-SUFFIX,${d},DIRECT`);
  }
  bodyRules.push(
    "  - DOMAIN,dns.alidns.com,DIRECT",
    "  - DOMAIN,doh.pub,DIRECT",
    "  - IP-CIDR,223.5.5.5/32,DIRECT,no-resolve",
    "  - IP-CIDR,119.29.29.29/32,DIRECT,no-resolve",
    "  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
    "  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
    "  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
    "  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
    "  - IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
    "  - IP-CIDR,169.254.0.0/16,DIRECT,no-resolve",
    "  - IP-CIDR,224.0.0.0/4,DIRECT,no-resolve",
    "  - IP-CIDR6,::1/128,DIRECT,no-resolve",
    "  - IP-CIDR6,fc00::/7,DIRECT,no-resolve",
    "  - IP-CIDR6,fe80::/10,DIRECT,no-resolve",
    "  - IP-CIDR6,ff00::/8,DIRECT,no-resolve",
    "  - IP-CIDR,1.1.1.1/32,⚡ 自动最优,no-resolve",
    "  - IP-CIDR,8.8.8.8/32,⚡ 自动最优,no-resolve",
    "  - DOMAIN,captive.apple.com,DIRECT",
    "  - DOMAIN,connectivitycheck.gstatic.com,DIRECT",
    "  - DOMAIN-SUFFIX,msftconnecttest.com,DIRECT",
    "  - DOMAIN-SUFFIX,msftncsi.com,DIRECT",
    "  - DOMAIN-SUFFIX,invalid,REJECT",
    "  - DOMAIN,xpui.app.spotify.com,REJECT",
    "  - DOMAIN,pl.scdn.co,REJECT",
    ...regionRuleLines,
    "  - RULE-SET,learned-ai-direct,DIRECT",
    "  - DOMAIN-SUFFIX,release-assets.githubusercontent.com,🚀 节点选择",
    "  - DOMAIN-SUFFIX,objects.githubusercontent.com,🚀 节点选择",
    "  - DOMAIN-SUFFIX,codeload.github.com,🚀 节点选择",
    "  - AND,((NETWORK,UDP),(DST-PORT,443),(RULE-SET,learned-ai-landing)),REJECT",
    "  - AND,((NETWORK,UDP),(DST-PORT,443),(RULE-SET,learned-ai-relay)),REJECT",
    "  - AND,((NETWORK,UDP),(DST-PORT,443),(RULE-SET,learned-ai-cf)),REJECT",
    "  - RULE-SET,learned-ai-landing,🤖 AI 服务",
    `  - RULE-SET,learned-ai-relay,${hasRelays ? "🛡️ AI 中转直出容灾" : "🤖 AI 服务"}`,
    "  - RULE-SET,learned-ai-cf,⚡ CF优选自动选最快",
    "  - DOMAIN-SUFFIX,turns.goog,⚡ 实时远程直出",
    "  - DOMAIN,stun.l.google.com,⚡ 实时远程直出",
    "  - DOMAIN,stun1.l.google.com,⚡ 实时远程直出",
    "  - DOMAIN,stun2.l.google.com,⚡ 实时远程直出",
    "  - DOMAIN,stun3.l.google.com,⚡ 实时远程直出",
    "  - DOMAIN,stun4.l.google.com,⚡ 实时远程直出",
    "  - AND,((RULE-SET,proxy),(DST-PORT,3478)),⚡ 实时远程直出",
    "  - AND,((RULE-SET,proxy),(DST-PORT,5349)),⚡ 实时远程直出",
    "  - AND,((RULE-SET,proxy),(DST-PORT,19302-19309)),⚡ 实时远程直出",
    "  - AND,((PROCESS-NAME,language_server),(DST-PORT,3478)),⚡ 实时远程直出",
    "  - AND,((PROCESS-NAME,language_server),(DST-PORT,5349)),⚡ 实时远程直出",
    "  - AND,((PROCESS-NAME,language_server),(DST-PORT,19302-19309)),⚡ 实时远程直出",
    "  - AND,((NETWORK,UDP),(DST-PORT,443),(RULE-SET,proxy)),REJECT",
  );

  const seenQuic = new Set<string>();
  for (const d of routing.landing_locked_domains || []) {
    if (!seenQuic.has(d)) {
      bodyRules.push(`  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,${d})),REJECT`);
      seenQuic.add(d);
    }
    bodyRules.push(`  - DOMAIN-SUFFIX,${d},🤖 AI 服务`);
  }
  if (hasRelays) {
    for (const d of routing.relay_locked_domains || []) {
      if (!seenQuic.has(d)) {
        bodyRules.push(`  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,${d})),REJECT`);
        seenQuic.add(d);
      }
      bodyRules.push(`  - DOMAIN-SUFFIX,${d},${relayLockedTarget}`);
    }
  }
  for (const d of routing.proxy_force_domains || []) {
    bodyRules.push(`  - DOMAIN-SUFFIX,${d},🚀 节点选择`);
  }
  for (const d of routing.media_offload_domains || []) {
    bodyRules.push(`  - DOMAIN-SUFFIX,${d},📺 视频与大流量分流`);
  }

  // 大流量/AI 模型权重 CDN 分流规则必须前置在 AI 服务域名规则之前
  if (routing.media_apps_via_landing) {
    for (const qd of BULK_QUIC_BLOCK_DOMAINS) {
      if (!seenQuic.has(qd)) {
        bodyRules.push(`  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,${qd})),REJECT`);
        seenQuic.add(qd);
      }
    }
    for (const rule of BULK_OFFLOAD_RULES) {
      bodyRules.push(`  - ${rule},📺 视频与大流量分流`);
    }
  }

  bodyRules.push(
    "  - DOMAIN,youtubei.googleapis.com,📺 视频与大流量分流",
    "  - DOMAIN,youtube.googleapis.com,📺 视频与大流量分流",
  );
  for (const d of AI_SERVICE_SUFFIXES) {
    if (!seenQuic.has(d)) {
      bodyRules.push(`  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,${d})),REJECT`);
      seenQuic.add(d);
    }
  }
  for (const d of AI_SERVICE_SUFFIXES) {
    bodyRules.push(`  - DOMAIN-SUFFIX,${d},🤖 AI 服务`);
  }
  if (routing.media_apps_via_landing) {
    for (const mr of MEDIA_APP_RULES) {
      bodyRules.push(`  - ${mr}`);
    }
  }
  for (const d of GOOGLE_PLAY_PROXY_SUFFIXES) {
    if (!seenQuic.has(d)) {
      bodyRules.push(`  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,${d})),REJECT`);
      seenQuic.add(d);
    }
    bodyRules.push(`  - DOMAIN-SUFFIX,${d},🚀 节点选择`);
  }
  for (const d of APPLE_DIRECT_SUFFIXES) {
    bodyRules.push(`  - DOMAIN-SUFFIX,${d},DIRECT`);
  }
  bodyRules.push(
    "  - RULE-SET,apple,DIRECT",
    "  - RULE-SET,direct,DIRECT",
    "  - RULE-SET,proxy,🚀 节点选择",
    "  - RULE-SET,cncidr,DIRECT,no-resolve",
    "  - GEOIP,CN,DIRECT",
    "  - DST-PORT,3478,⚡ 实时远程直出",
    "  - DST-PORT,5349,⚡ 实时远程直出",
    "  - DST-PORT,19302-19309,⚡ 实时远程直出",
    "  - AND,((NETWORK,UDP),(NOT,((DST-PORT,443))),(IP-CIDR,74.125.0.0/16,no-resolve)),⚡ 实时远程直出",
    "  - AND,((NETWORK,UDP),(NOT,((DST-PORT,443))),(IP-CIDR,142.250.0.0/15,no-resolve)),⚡ 实时远程直出",
    "  - AND,((PROCESS-NAME,language_server),(NETWORK,UDP),(NOT,((DST-PORT,443)))),⚡ 实时远程直出",
    "  - AND,((NETWORK,UDP),(DST-PORT,443)),REJECT",
    "  - MATCH,🚀 节点选择",
  );

  const tunExcludes = uniqueStrings([
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "169.254.0.0/16",
    "224.0.0.0/4",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
    ...nodeV4Ips.map((ip) => `${ip}/32`),
    ...nodeV6Ips.map((ip) => `${ip}/128`),
  ]);

  const bypassPlus = (routing.direct_bypass_domains || []).map((d) => `+.${d.replace(/^\.+/, "")}`);
  const lanPlus = (routing.extra_lan_suffixes || []).map((s) => `+.${s.replace(/^\.+/, "")}`);
  const lanSet = new Set(lanPlus.map((s) => s.toLowerCase()));
  const publicBypassPlus: string[] = [];
  const lanBypassPlus: string[] = [];
  for (const entry of bypassPlus) {
    if (lanSet.has(entry.toLowerCase())) continue;
    const bare = entry.slice(2);
    if (bare.includes(".")) publicBypassPlus.push(entry);
    else lanBypassPlus.push(entry);
  }

  const skipDomains = uniqueStrings(["Mijia Cloud", "+.push.apple.com", ...directNodeFqdns]);
  const fakeIpFilters = uniqueStrings([
    "+.lan",
    "+.local",
    "+.home.arpa",
    "+.internal",
    "+.ts.net",
    "time.*.com",
    "time.*.apple.com",
    "time.*.gov",
    "time.*.edu.cn",
    "+.ntp.org.cn",
    "pool.ntp.org",
    "ntp.*.com",
    ...allFqdns,
    ...lanBypassPlus,
    ...lanPlus,
    "+.msftconnecttest.com",
    "+.msftncsi.com",
    "captive.apple.com",
    "connectivitycheck.gstatic.com",
    "+.stun.*.*",
    "+.stun.*.*.*",
    "stun.*.*",
    "stun.*.*.*",
    "turn.*.*",
    "turn.*.*.*",
    "+.turn.*.*",
    "+.turn.*.*.*",
    "+.turns.goog",
    "stun.l.google.com",
    "stun1.l.google.com",
    "stun2.l.google.com",
    "stun3.l.google.com",
    "stun4.l.google.com",
    "dns.alidns.com",
    "doh.pub",
    "dns.google",
    "cloudflare-dns.com",
    "localhost.ptlogin2.qq.com",
    "localhost.sec.qq.com",
    "localhost.work.weixin.qq.com",
  ]);

  const nsOverseas = GOOGLE_PLAY_PROXY_SUFFIXES.map(
    (d) => `    "+.${d}":\n      - https://1.1.1.1/dns-query\n      - https://8.8.8.8/dns-query`,
  );
  const nsDomesticKeys = uniqueStrings([
    "rule-set:apple",
    "rule-set:direct",
    "rule-set:learned-ai-direct",
    ...allFqdns,
    "captive.apple.com",
    "connectivitycheck.gstatic.com",
    "+.msftconnecttest.com",
    "+.msftncsi.com",
    ...APPLE_DIRECT_SUFFIXES.map((d) => `+.${d}`),
    ...publicBypassPlus,
  ]);
  const nsDomestic = nsDomesticKeys.map(
    (k) => `    ${yamlStr(k)}:\n      - https://dns.alidns.com/dns-query\n      - https://doh.pub/dns-query`,
  );

  const listenersBlock =
    hedgePort > 0
      ? [
          "listeners:",
          "  - name: kuroshio-ai-hedge",
          "    type: mixed",
          `    port: ${hedgePort}`,
          "    listen: 127.0.0.1",
          '    proxy: "🛡️ AI 异构逃生专组"',
        ].join("\n") + "\n"
      : "";

  const header = [
    `mixed-port: ${mixedPort}`,
    "allow-lan: false",
    "mode: rule",
    "log-level: warning",
    "ipv6: true",
    "unified-delay: true",
    "tcp-concurrent: true",
    "keep-alive-idle: 12",
    "keep-alive-interval: 10",
    "geodata-loader: memconservative",
    "quic-go-disable-ecn: true",
    "quic-go-disable-gso: true",
    "tun:",
    `  enable: ${settings.client.tun_enable ? "true" : "false"}`,
    "  stack: mixed",
    "  auto-route: true",
    "  auto-detect-interface: true",
    "  strict-route: false",
    "  endpoint-independent-nat: true",
    "  dns-hijack:",
    "    - any:53",
    "    - tcp://any:53",
    "  route-exclude-address:",
    ...tunExcludes.map((c) => `    - ${c}`),
    listenersBlock.trimEnd(),
    "sniffer:",
    "  enable: true",
    "  parse-pure-ip: true",
    "  override-destination: false",
    "  sniff:",
    "    HTTP:",
    "      ports: [80, 8080-8880]",
    "      override-destination: true",
    "    TLS:",
    "      ports: [443, 8443]",
    "      override-destination: true",
    "    QUIC:",
    "      ports: [443, 8443]",
    "  skip-domain:",
    ...skipDomains.map((d) => `    - ${yamlStr(d)}`),
    "",
    "dns:",
    "  enable: true",
    "  ipv6: false",
    "  enhanced-mode: fake-ip",
    "  cache-algorithm: arc",
    "  respect-rules: true",
    "  follow-rule: true",
    "  direct-nameserver-follow-policy: true",
    "  default-nameserver:",
    "    - 223.5.5.5",
    "    - 119.29.29.29",
    "  proxy-server-nameserver:",
    "    - https://dns.alidns.com/dns-query",
    "    - https://doh.pub/dns-query",
    "  direct-nameserver:",
    "    - https://dns.alidns.com/dns-query",
    "    - https://doh.pub/dns-query",
    "  nameserver:",
    "    - https://1.1.1.1/dns-query",
    "    - https://8.8.8.8/dns-query",
    "  nameserver-policy:",
    ...nsOverseas,
    ...nsDomestic,
    "  fake-ip-filter:",
    ...fakeIpFilters.map((d) => `    - ${yamlStr(d)}`),
  ]
    .filter((line, idx, arr) => !(line === "" && arr[idx - 1] === ""))
    .join("\n");

  const rulesSection = [...rulesLines, ...uniqueStrings(bodyRules)].join("\n");
  return { header, rulesSection };
}

function selectActiveClusters(
  allClusters: ClusterSubInput[],
  includeOffline: boolean,
): { active: ClusterSubInput[]; offlineFallback: boolean; excludedOfflineIds: string[] } {
  if (allClusters.length === 0) {
    throw new Error("暂无已同步客户端凭据的集群");
  }
  if (includeOffline) {
    return { active: allClusters, offlineFallback: false, excludedOfflineIds: [] };
  }
  const online = allClusters.filter((c) => c.online);
  if (online.length === 0) {
    // 全部集群短暂离线时回退保留所有集群，避免下发空订阅
    return { active: allClusters, offlineFallback: true, excludedOfflineIds: [] };
  }
  const excludedOfflineIds = allClusters.filter((c) => !c.online).map((c) => c.cluster_id);
  return { active: online, offlineFallback: false, excludedOfflineIds };
}

function sortClustersByTier(clusters: ResolvedClusterProxies[]): ResolvedClusterProxies[] {
  return [...clusters].sort((a, b) => {
    if (a.hasRelays !== b.hasRelays) return a.hasRelays ? -1 : 1;
    return a.clusterId.localeCompare(b.clusterId);
  });
}

function pushGroup(
  out: string[],
  name: string,
  type: "select" | "fallback" | "url-test",
  proxies: string[],
  opts?: {
    hidden?: boolean;
    lazy?: boolean;
    url?: string;
    interval?: number;
    timeout?: number;
    tolerance?: number;
    maxFailedTimes?: number;
  },
): void {
  const cleanProxies = uniqueStrings(proxies);
  out.push(`  - name: ${yamlStr(name)}`);
  out.push(`    type: ${type}`);
  if (opts?.hidden) out.push("    hidden: true");
  if (opts?.lazy !== undefined) out.push(`    lazy: ${opts.lazy ? "true" : "false"}`);
  if (type !== "select") {
    out.push(`    url: ${opts?.url || "https://www.gstatic.com/generate_204"}`);
    out.push(`    interval: ${opts?.interval ?? 30}`);
    out.push(`    timeout: ${opts?.timeout ?? 2500}`);
    if (type === "url-test") out.push(`    tolerance: ${opts?.tolerance ?? 25}`);
    out.push(`    max-failed-times: ${opts?.maxFailedTimes ?? 2}`);
  }
  out.push("    proxies:");
  for (const p of cleanProxies) {
    out.push(`      - ${yamlStr(p)}`);
  }
}

export function renderMergedClashYaml(params: {
  allClusters: ClusterSubInput[];
  globalSettings: PersonalSettings;
  hubOrigin: string;
  hubSubToken: string;
  profileName: string;
  isp: IspCode;
  includeOffline?: boolean;
  hubTelemetryByIsp?: HubCfTelemetryInput;
}): {
  yaml: string;
  activeClusterIds: string[];
  excludedOfflineIds: string[];
  offlineFallback: boolean;
} {
  const {
    allClusters,
    globalSettings,
    hubOrigin,
    hubSubToken,
    profileName,
    isp,
    includeOffline,
    hubTelemetryByIsp,
  } = params;
  const { active, offlineFallback, excludedOfflineIds } = selectActiveClusters(
    allClusters,
    Boolean(includeOffline),
  );

  // 仅针对当前活跃集群生成区域清单与规则集，避免离线集群造成悬空引用
  const activeZones = discoverRegionZones(active);
  const landingZoneByCluster = new Map<string, RegionZoneInfo>();
  const relayZoneByCluster = new Map<string, RegionZoneInfo>();
  for (const z of activeZones) {
    if (z.kind === "landing") landingZoneByCluster.set(z.cluster_id, z);
    else relayZoneByCluster.set(z.cluster_id, z);
  }

  const orderedActive = [...active].sort((a, b) => {
    const aRelay = a.profile.relays.length > 0 && Boolean(a.profile.domains.relay_floating_fqdn);
    const bRelay = b.profile.relays.length > 0 && Boolean(b.profile.domains.relay_floating_fqdn);
    if (aRelay !== bRelay) return aRelay ? -1 : 1;
    return a.cluster_id.localeCompare(b.cluster_id);
  });

  const built = orderedActive.map((c) => {
    const rz = relayZoneByCluster.get(c.cluster_id);
    return buildClusterProxies(
      c,
      isp,
      true,
      hubTelemetryByIsp,
      rz ? { zoneId: rz.zone_id, tag: rz.tag, label: rz.label } : undefined,
    );
  });
  const landingZones = activeZones.filter((z) => z.kind === "landing");
  const relayZones = activeZones.filter((z) => z.kind === "relay_exit");
  const hasAnyRelayZones = relayZones.length > 0;

  // 顶层纯区域切换器（完全隔离，零跨区自动 fallback / url-test）
  const groupsLines: string[] = ["proxy-groups:"];
  pushGroup(groupsLines, "🚀 节点选择", "select", [
    ...activeZones.map((z) => z.group_auto),
    "DIRECT",
  ]);
  // AI 服务仅含落地专区非 CF AI 容灾组（100% 零 CF WS、零 HK、零跨区容灾）
  pushGroup(
    groupsLines,
    "🤖 AI 服务",
    "select",
    landingZones.map((z) => z.group_ai),
  );
  // 视频与大流量分流默认落地零中转（不含 🚀 节点选择，防日本视频误走低带宽中转 GIA）
  pushGroup(groupsLines, "📺 视频与大流量分流", "select", [
    ...landingZones.map((z) => z.group_media),
    ...relayZones.map((z) => z.group_media),
    "DIRECT",
  ]);

  // 隐藏兼容壳组：保持 gateway-rs / mihomo.rs / ai_learner.rs / :7895 100% 兼容且绝不跨区自动漂移
  pushGroup(groupsLines, "⚡ 自动最优", "select", ["🚀 节点选择"], { hidden: true });
  pushGroup(groupsLines, "🛡️ AI 零丢包自动容灾", "select", ["🤖 AI 服务"], { hidden: true });
  pushGroup(
    groupsLines,
    "🛡️ AI 异构逃生专组",
    "select",
    ["🤖 AI 服务", ...landingZones.map((z) => `🛡️ [${z.tag}] AI 异构逃生`)],
    { hidden: true },
  );
  if (hasAnyRelayZones) {
    pushGroup(
      groupsLines,
      "🛡️ AI 中转直出容灾",
      "select",
      [...relayZones.map((z) => z.group_auto), "🤖 AI 服务"],
      { hidden: true },
    );
  }
  pushGroup(
    groupsLines,
    "⚡ 实时远程直出",
    "select",
    ["🚀 节点选择", ...activeZones.map((z) => (z.kind === "landing" ? `⚡ [${z.tag}] 实时直出` : z.group_auto))],
    { hidden: true },
  );
  pushGroup(
    groupsLines,
    "⚡ CF优选自动选最快",
    "select",
    ["📺 视频与大流量分流", ...landingZones.map((z) => `⚡ [${z.tag}] CF优选选快`)],
    { hidden: true },
  );
  // 纯叶子单区 fallback（仅含主落地集群叶子节点，零跨区）
  pushGroup(groupsLines, "🧭 落地直连极速容灾", "fallback", built[0].landingDirectLeafNames, {
    hidden: true,
    lazy: false,
    interval: 30,
    timeout: 2500,
    maxFailedTimes: 2,
  });

  // 各区域 100% 独立策略套件（如 🇯🇵 日本专区 / 🇭🇰 香港专区 / 🇺🇸 美国专区）
  for (const b of built) {
    const lz = landingZoneByCluster.get(b.clusterId)!;
    const probeRelayUrl = b.hasRelays
      ? `https://${b.landingFqdn}/probe/relay-204`
      : "https://www.gstatic.com/generate_204";
    const probeAiUrl = b.hasRelays
      ? `https://${b.landingFqdn}/probe/ai-204`
      : "https://www.gstatic.com/generate_204";
    const probeHedgeUrl = b.hasRelays
      ? `https://${b.landingFqdn}/probe/hedge-204`
      : "https://www.gstatic.com/generate_204";
    pushGroup(groupsLines, lz.label, "select", [
      `[${b.tag}] 自动最优`,
      `🛡️ [${b.tag}] AI 零丢包容灾`,
      `📺 [${b.tag}] 视频与大流量`,
      ...b.autoLeafNames,
    ]);
    pushGroup(groupsLines, `[${b.tag}] 自动最优`, "fallback", b.autoLeafNames, {
      hidden: true,
      lazy: false,
      url: probeRelayUrl,
      interval: 30,
      timeout: b.hasRelays ? 3800 : 2500,
      maxFailedTimes: 2,
    });
    pushGroup(groupsLines, `🛡️ [${b.tag}] AI 零丢包容灾`, "fallback", b.aiLeafNames, {
      hidden: true,
      lazy: false,
      url: probeAiUrl,
      interval: 25,
      timeout: b.hasRelays ? 3800 : 2200,
      maxFailedTimes: 2,
    });
    pushGroup(groupsLines, `🛡️ [${b.tag}] AI 异构逃生`, "fallback", b.hedgeLeafNames, {
      hidden: true,
      lazy: false,
      url: probeHedgeUrl,
      interval: 25,
      timeout: b.hasRelays ? 1800 : 2200,
      maxFailedTimes: 1,
    });
    pushGroup(groupsLines, `⚡ [${b.tag}] 实时直出`, "fallback", b.realtimeLeafNames, {
      hidden: true,
      lazy: false,
      interval: 20,
      timeout: 1500,
      maxFailedTimes: 1,
    });
    pushGroup(groupsLines, `⚡ [${b.tag}] CF优选选快`, "url-test", b.cfLeafNames, {
      hidden: true,
      interval: 60,
      timeout: 1800,
      tolerance: 25,
      maxFailedTimes: 1,
    });
    pushGroup(groupsLines, `🧭 [${b.tag}] 落地直连极速容灾`, "fallback", b.landingDirectLeafNames, {
      hidden: true,
      lazy: false,
      interval: 30,
      timeout: 2500,
      maxFailedTimes: 2,
    });
    // 视频与大流量严格锁定零中转路径：CF 优选选快 → 落地直连 Reality → 落地直连 Hy2
    pushGroup(
      groupsLines,
      `📺 [${b.tag}] 视频与大流量`,
      "fallback",
      [
        `⚡ [${b.tag}] CF优选选快`,
        b.landingRealityName,
        b.landingHy2Name,
      ],
      {
        hidden: true,
        lazy: false,
        interval: 30,
        timeout: 2500,
        maxFailedTimes: 2,
      },
    );

    const rz = relayZoneByCluster.get(b.clusterId);
    if (rz && b.directExitNames.length > 0) {
      pushGroup(groupsLines, rz.label, "select", [
        `[${rz.tag}] 自动最优`,
        ...b.directExitNames,
      ]);
      pushGroup(groupsLines, `[${rz.tag}] 自动最优`, "fallback", b.directExitNames, {
        hidden: true,
        lazy: false,
        interval: 25,
        timeout: 2200,
        maxFailedTimes: 2,
      });
    }
  }

  const { allFqdns, directNodeFqdns, nodeV4Ips, nodeV6Ips } = collectClusterFqdnsAndIps(
    allClusters,
    hubOrigin,
  );
  const firstUpstreamPort = active[0]?.profile.client.upstream_ports[0] || 7897;
  const hedgePort = active[0]?.profile.client.hedged_escape_port ?? 7895;
  const { header, rulesSection } = buildRulesDnsHeaderAndFooter({
    allFqdns,
    directNodeFqdns,
    nodeV4Ips,
    nodeV6Ips,
    settings: globalSettings,
    hubOrigin,
    hubSubToken,
    hasRelays: hasAnyRelayZones,
    relayLockedTarget: hasAnyRelayZones ? relayZones[0].group_auto : "🤖 AI 服务",
    mixedPort: firstUpstreamPort,
    hedgePort,
    regionZones: activeZones,
  });

  const banner = [
    `# ${profileName} Unified Merged Subscription (Kuroshio Hub)`,
    `# Kuroshio-Relay-Mode: hub`,
    `# Kuroshio-Hub-Mode: merged`,
    `# Kuroshio-ISP: ${isp}`,
    `# Kuroshio-Region-Isolation: strict`,
    `# Active-Clusters: ${built.map((b) => b.clusterId).join(",")}`,
    `# Active-Zones: ${activeZones.map((z) => z.zone_id).join(",")}`,
    `# Offline-Fallback: ${offlineFallback ? "true" : "false"}`,
    ...(excludedOfflineIds.length > 0
      ? [`# Excluded-Offline: ${excludedOfflineIds.join(",")}`]
      : []),
  ].join("\n");

  const proxiesSection = [
    "proxies:",
    ...built.flatMap((b) => [...b.yamlBlocks, ...b.relayExitYamlBlocks]),
  ].join("\n");
  return {
    yaml: `${banner}\n${header}\n${proxiesSection}\n\n${groupsLines.join("\n")}\n\n${rulesSection}\n`,
    activeClusterIds: built.map((b) => b.clusterId),
    excludedOfflineIds,
    offlineFallback,
  };
}

export function renderSingleClusterClashYaml(params: {
  cluster: ClusterSubInput;
  hubOrigin: string;
  hubSubToken: string;
  isp: IspCode;
  hubTelemetryByIsp?: HubCfTelemetryInput;
}): string {
  const { cluster, hubOrigin, hubSubToken, isp, hubTelemetryByIsp } = params;
  const b = buildClusterProxies(cluster, isp, false, hubTelemetryByIsp);
  const dom = cluster.profile.domains;

  const groupsLines: string[] = ["proxy-groups:"];
  pushGroup(groupsLines, "🚀 节点选择", "select", [
    "⚡ 自动最优",
    "⚡ CF优选自动选最快",
    "🛡️ AI 零丢包自动容灾",
    ...b.primarySelectNames,
  ]);
  // 单集群模式同样严格执行 AI 组 100% 禁用 CF WS
  pushGroup(groupsLines, "🤖 AI 服务", "select", [
    "🛡️ AI 零丢包自动容灾",
    ...b.aiLeafNames,
  ]);
  // 单集群视频与大流量移除 🚀 节点选择，避免误导进低带宽中转 GIA
  pushGroup(groupsLines, "📺 视频与大流量分流", "select", [
    "📺 视频大流量自动选快",
    "⚡ CF优选自动选最快",
    "🧭 落地直连极速容灾",
    b.landingRealityName,
    b.landingHy2Name,
  ]);
  if (b.hasRelays) {
    pushGroup(groupsLines, `${b.relayFlag} 中转直出专线`, "select", b.directExitNames);
    pushGroup(groupsLines, "🛡️ AI 中转直出容灾", "fallback", b.relayAiLeafNames, {
      hidden: true,
      interval: 45,
      timeout: 2200,
      maxFailedTimes: 2,
    });
  }

  const probeRelayUrl = b.hasRelays
    ? `https://${dom.landing_fqdn}/probe/relay-204`
    : "https://www.gstatic.com/generate_204";
  const probeAiUrl = b.hasRelays
    ? `https://${dom.landing_fqdn}/probe/ai-204`
    : "https://www.gstatic.com/generate_204";
  const probeHedgeUrl = b.hasRelays
    ? `https://${dom.landing_fqdn}/probe/hedge-204`
    : "https://www.gstatic.com/generate_204";

  pushGroup(groupsLines, "⚡ 自动最优", "fallback", b.autoLeafNames, {
    url: probeRelayUrl,
    lazy: false,
    interval: 30,
    timeout: 3800,
    maxFailedTimes: 2,
  });
  pushGroup(groupsLines, "🛡️ AI 零丢包自动容灾", "fallback", b.aiLeafNames, {
    hidden: true,
    lazy: false,
    url: probeAiUrl,
    interval: 30,
    timeout: 3800,
    maxFailedTimes: 2,
  });
  pushGroup(groupsLines, "🛡️ AI 异构逃生专组", "fallback", b.hedgeLeafNames, {
    hidden: true,
    lazy: false,
    url: probeHedgeUrl,
    interval: 45,
    timeout: 1800,
    maxFailedTimes: 1,
  });
  pushGroup(groupsLines, "⚡ 实时远程直出", "fallback", b.realtimeLeafNames, {
    hidden: true,
    lazy: false,
    interval: 20,
    timeout: 1500,
    maxFailedTimes: 1,
  });
  pushGroup(groupsLines, "⚡ CF优选自动选最快", "url-test", b.cfLeafNames, {
    interval: 90,
    timeout: 1800,
    tolerance: 25,
    maxFailedTimes: 1,
  });
  pushGroup(groupsLines, "📺 视频大流量自动选快", "url-test", b.cfLeafNames, {
    hidden: true,
    interval: 90,
    timeout: 1800,
    tolerance: 25,
    maxFailedTimes: 1,
  });
  pushGroup(groupsLines, "🧭 落地直连极速容灾", "fallback", b.landingDirectLeafNames, {
    hidden: true,
    lazy: false,
    interval: 45,
    timeout: 2200,
    maxFailedTimes: 2,
  });

  const { allFqdns, directNodeFqdns, nodeV4Ips, nodeV6Ips } = collectClusterFqdnsAndIps(
    [cluster],
    hubOrigin,
  );
  const { header, rulesSection } = buildRulesDnsHeaderAndFooter({
    allFqdns,
    directNodeFqdns,
    nodeV4Ips,
    nodeV6Ips,
    settings: cluster.effectiveSettings,
    hubOrigin,
    hubSubToken,
    hasRelays: b.hasRelays,
    relayLockedTarget: `${b.relayFlag} 中转直出专线`,
    mixedPort: cluster.profile.client.upstream_ports[0] || 7897,
    hedgePort: cluster.profile.client.hedged_escape_port ?? 7895,
  });

  const banner = [
    `# ${cluster.profile.sub_profile_name} Single-Cluster Subscription (Kuroshio Hub)`,
    `# Kuroshio-Hub-Mode: single`,
    `# Kuroshio-Cluster: ${cluster.cluster_id}`,
    `# Kuroshio-Relay-Mode: ${b.hasRelays ? "normal" : "solo"}`,
    `# Kuroshio-ISP: ${isp}`,
  ].join("\n");

  const proxiesSection = ["proxies:", ...b.yamlBlocks].join("\n");
  return `${banner}\n${header}\n${proxiesSection}\n\n${groupsLines.join("\n")}\n\n${rulesSection}\n`;
}

function encodeUtf8Base64(text: string): string {
  const bytes = new TextEncoder().encode(text);
  return bytesToBase64(bytes) + "\n";
}

export function renderMergedNodesTxt(params: {
  allClusters: ClusterSubInput[];
  isp: IspCode;
  includeOffline?: boolean;
  hubTelemetryByIsp?: HubCfTelemetryInput;
}): {
  body: string;
  activeClusterIds: string[];
  excludedOfflineIds: string[];
  offlineFallback: boolean;
} {
  const { active, offlineFallback, excludedOfflineIds } = selectActiveClusters(
    params.allClusters,
    Boolean(params.includeOffline),
  );
  const activeZones = discoverRegionZones(active);
  const relayZoneByCluster = new Map<string, RegionZoneInfo>();
  for (const z of activeZones) {
    if (z.kind === "relay_exit") relayZoneByCluster.set(z.cluster_id, z);
  }
  const built = sortClustersByTier(
    active.map((c) => {
      const rz = relayZoneByCluster.get(c.cluster_id);
      return buildClusterProxies(
        c,
        params.isp,
        true,
        params.hubTelemetryByIsp,
        rz ? { zoneId: rz.zone_id, tag: rz.tag, label: rz.label } : undefined,
      );
    }),
  );
  const links = built.flatMap((b) => b.base64Links);
  return {
    body: encodeUtf8Base64(links.join("\n") + "\n"),
    activeClusterIds: built.map((b) => b.clusterId),
    excludedOfflineIds,
    offlineFallback,
  };
}

export function renderSingleClusterNodesTxt(
  cluster: ClusterSubInput,
  isp: IspCode,
  hubTelemetryByIsp?: HubCfTelemetryInput,
): string {
  const b = buildClusterProxies(cluster, isp, false, hubTelemetryByIsp);
  return encodeUtf8Base64(b.base64Links.join("\n") + "\n");
}

export function canonicalRuleRoute(raw: string): string | null {
  const stripped = raw.trim().toLowerCase().replace(/\.yaml$/, "");
  switch (stripped) {
    case "landing_first":
    case "jp_gia":
    case "learned-ai-jp":
    case "learned-ai-landing":
      return "landing_first";
    case "relay_direct":
    case "hk_gia":
    case "learned-ai-hk":
    case "learned-ai-relay":
      return "relay_direct";
    case "cf_opt":
    case "learned-ai-cf":
      return "cf_opt";
    case "direct":
    case "learned-ai-direct":
      return "direct";
    default:
      return null;
  }
}

export function renderDomainPayloadYaml(domains: string[]): string {
  const lines = ["payload:"];
  const seen = new Set<string>();
  for (const raw of domains) {
    const dom = raw.trim().toLowerCase();
    if (!dom || seen.has(dom)) continue;
    seen.add(dom);
    lines.push(`  - '+.${dom}'`);
  }
  if (lines.length === 1) {
    lines.push("  - '+.invalid.kuroshio.local'");
  }
  return lines.join("\n") + "\n";
}

export function renderRuleProviderYaml(rows: AiRouteRuleItem[], rawRoute: string): string | null {
  const target = canonicalRuleRoute(rawRoute);
  if (!target) return null;

  const lines = ["payload:"];
  const seen = new Set<string>();
  for (const r of rows) {
    if (r.ignored) continue;
    const dom = r.domain.trim().toLowerCase();
    if (!dom || seen.has(dom)) continue;
    const curRaw = r.route.trim().toLowerCase();
    const cur = curRaw === "auto" ? "auto" : canonicalRuleRoute(curRaw) || curRaw;
    const matched = cur === target || (target === "landing_first" && cur === "auto");
    if (matched) {
      seen.add(dom);
      lines.push(`  - '+.${dom}'`);
    }
  }
  if (lines.length === 1) {
    lines.push("  - '+.invalid.kuroshio.local'");
  }
  return lines.join("\n") + "\n";
}
