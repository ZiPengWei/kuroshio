// 全局默认 + 按集群可覆写（Overlay）配置模型与严格校验
// 字段结构与 console-rs/src/settings.rs PersonalSettings 保持 1:1 对齐。

export interface IspTargetPref {
  id: string;
  label: string;
  ip: string;
}

export interface RoutingPrefs {
  direct_bypass_domains: string[];
  proxy_force_domains: string[];
  landing_locked_domains: string[];
  relay_locked_domains: string[];
  media_offload_domains: string[];
  extra_lan_suffixes: string[];
  media_apps_via_landing: boolean;
  solo_ai_primary: "reality" | "hysteria2" | "cf_opt";
}

export interface ClientPrefs {
  tun_enable: boolean;
}

export interface AntiCnPrefs {
  bad_regions: string[];
  warp_domains: string[];
  warp_google_scholar: boolean;
  enable_google_gfe_sticky: boolean;
}

export interface TelemetryPrefs {
  cn_isp_targets: IspTargetPref[];
}

export interface CloudflarePrefs {
  target_colo: string;
  preferred_seeds_ct: string[];
  preferred_seeds_cmcc: string[];
  preferred_seeds_cu: string[];
}

export interface ProjectPrefs {
  brand_name: string;
  brand_emblem: string;
  sub_profile_name: string;
  region_badge: string;
  update_repo: string;
}

export interface PersonalSettings {
  routing: RoutingPrefs;
  client: ClientPrefs;
  anti_cn: AntiCnPrefs;
  telemetry: TelemetryPrefs;
  cloudflare: CloudflarePrefs;
  project: ProjectPrefs;
}

export type PartialClusterOverride = {
  routing?: Partial<RoutingPrefs> | null;
  client?: Partial<ClientPrefs> | null;
  anti_cn?: Partial<AntiCnPrefs> | null;
  telemetry?: Partial<TelemetryPrefs> | null;
  cloudflare?: Partial<CloudflarePrefs> | null;
  project?: Partial<ProjectPrefs> | null;
};

const MAX_DOMAIN_ITEMS = 200;
const MAX_LAN_SUFFIXES = 64;
const MAX_BAD_REGIONS = 20;
const MAX_ISP_TARGETS = 6;
const MAX_CF_SEEDS = 12;

export function defaultPersonalSettings(): PersonalSettings {
  return {
    routing: {
      direct_bypass_domains: [],
      proxy_force_domains: [],
      landing_locked_domains: [],
      relay_locked_domains: [],
      media_offload_domains: [],
      extra_lan_suffixes: [
        ".local",
        ".lan",
        ".internal",
        ".home.arpa",
        ".corp",
        ".intranet",
      ],
      media_apps_via_landing: true,
      solo_ai_primary: "reality",
    },
    client: {
      tun_enable: false,
    },
    anti_cn: {
      bad_regions: ["CN", "HK", "MO"],
      warp_domains: [],
      warp_google_scholar: true,
      enable_google_gfe_sticky: true,
    },
    telemetry: {
      cn_isp_targets: [
        { id: "ct", label: "广东电信", ip: "202.96.134.133" },
        { id: "cu", label: "华东联通", ip: "221.12.1.227" },
        { id: "cm", label: "广东移动", ip: "211.136.192.6" },
      ],
    },
    cloudflare: {
      target_colo: "AUTO",
      preferred_seeds_ct: [
        "172.64.229.50",
        "172.64.229.88",
        "172.64.229.156",
        "104.18.42.150",
      ],
      preferred_seeds_cmcc: [
        "104.17.213.216",
        "172.64.144.141",
        "104.18.38.98",
        "162.159.153.4",
      ],
      preferred_seeds_cu: [
        "172.64.229.97",
        "104.17.24.10",
        "172.66.44.10",
        "104.18.32.47",
      ],
    },
    project: {
      brand_name: "Kuroshio",
      brand_emblem: "KS",
      sub_profile_name: "Kuroshio-Edge",
      region_badge: "AUTO",
      update_repo: "ZiPengWei/kuroshio",
    },
  };
}

function hasCtrl(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 0x20 || c === 0x7f) return true;
  }
  return false;
}

export function normalizeDomain(raw: string): string {
  let s = raw.trim().toLowerCase();
  if (s.startsWith("https://")) s = s.slice(8);
  else if (s.startsWith("http://")) s = s.slice(7);
  for (const sep of ["/", "?", "#", ":"]) {
    const idx = s.indexOf(sep);
    if (idx !== -1) s = s.slice(0, idx);
  }
  while (s.startsWith("*.") || s.startsWith("+.")) {
    s = s.slice(2);
  }
  return s.replace(/^\.+|\.+$/g, "");
}

export function isValidIpv4(ip: string): boolean {
  const parts = ip.split(".");
  if (parts.length !== 4) return false;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return false;
    const n = Number(p);
    if (n < 0 || n > 255) return false;
    if (p.length > 1 && p.startsWith("0")) return false;
  }
  return true;
}

function ipv4ToInt(ip: string): number {
  const [a, b, c, d] = ip.split(".").map(Number);
  return (((a << 24) >>> 0) + ((b << 16) >>> 0) + ((c << 8) >>> 0) + d) >>> 0;
}

export function isPublicIpv4(ip: string): boolean {
  if (!isValidIpv4(ip)) return false;
  const [a, b, c] = ip.split(".").map(Number);
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
  if (a === 100 && b >= 64 && b <= 127) return false;
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 168) return false;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return false;
  if (a === 198 && (b === 18 || b === 19)) return false;
  if (a === 198 && b === 51 && c === 100) return false;
  if (a === 203 && b === 0 && c === 113) return false;
  return true;
}

const CF_CIDRS: Array<[string, number]> = [
  ["173.245.48.0", 20],
  ["103.21.244.0", 22],
  ["103.22.200.0", 22],
  ["103.31.4.0", 22],
  ["141.101.64.0", 18],
  ["108.162.192.0", 18],
  ["190.93.240.0", 20],
  ["188.114.96.0", 20],
  ["197.234.240.0", 22],
  ["198.41.128.0", 17],
  ["162.158.0.0", 15],
  ["104.16.0.0", 13],
  ["104.24.0.0", 14],
  ["172.64.0.0", 13],
  ["131.0.72.0", 22],
];

export function isCloudflareIpv4(ip: string): boolean {
  if (!isValidIpv4(ip)) return false;
  const val = ipv4ToInt(ip);
  for (const [base, prefix] of CF_CIDRS) {
    const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
    if ((val & mask) === (ipv4ToInt(base) & mask)) return true;
  }
  return false;
}

export function isValidDomain(dom: string, allowSingleLabel = false): boolean {
  if (!dom || dom.length > 253 || hasCtrl(dom)) return false;
  if (isValidIpv4(dom) || dom.includes(":")) return false;
  if (dom === "localhost" || dom.endsWith(".local") || dom.endsWith(".lan") || dom.endsWith(".internal") || dom.endsWith(".invalid")) {
    return false;
  }
  if (!dom.includes(".")) {
    if (!allowSingleLabel) return false;
    return /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(dom) && !/^\d+$/.test(dom) && dom.length >= 2;
  }
  const labels = dom.split(".");
  if (dom.length < 4) return false;
  return labels.every(
    (l) => l.length >= 1 && l.length <= 63 && !l.startsWith("-") && !l.endsWith("-") && /^[a-z0-9-]+$/.test(l),
  );
}

function cleanDomainList(raw: unknown, field: string, allowSingleLabel: boolean): string[] {
  if (!Array.isArray(raw)) throw new Error(`${field} 必须为数组`);
  const out: string[] = [];
  const seen = new Set<string>();
  for (const item of raw) {
    if (typeof item !== "string") continue;
    const d = normalizeDomain(item);
    if (!d) continue;
    if (!isValidDomain(d, allowSingleLabel)) {
      throw new Error(`${field} 存在非法域名: ${item}`);
    }
    if (!seen.has(d)) {
      seen.add(d);
      out.push(d);
    }
  }
  if (out.length > MAX_DOMAIN_ITEMS) {
    throw new Error(`${field} 超出数量上限 (${MAX_DOMAIN_ITEMS})`);
  }
  return out;
}

function cleanLanSuffixes(raw: unknown): string[] {
  if (!Array.isArray(raw)) throw new Error("extra_lan_suffixes 必须为数组");
  const out: string[] = [];
  const seen = new Set<string>();
  for (const item of raw) {
    if (typeof item !== "string") continue;
    let s = item.trim().toLowerCase();
    if (!s) continue;
    if (!s.startsWith(".")) s = `.${s}`;
    const body = s.slice(1);
    if (
      body.length < 2 ||
      body.length > 63 ||
      !/^[a-z0-9.-]+$/.test(body) ||
      body.startsWith(".") ||
      body.endsWith(".") ||
      body.includes("..")
    ) {
      throw new Error(`extra_lan_suffixes 存在非法后缀: ${item}`);
    }
    if (!seen.has(s)) {
      seen.add(s);
      out.push(s);
    }
  }
  if (out.length > MAX_LAN_SUFFIXES) {
    throw new Error(`extra_lan_suffixes 超出上限 (${MAX_LAN_SUFFIXES})`);
  }
  return out;
}

function cleanCfSeeds(raw: unknown, field: string): string[] {
  if (!Array.isArray(raw)) throw new Error(`${field} 必须为数组`);
  const out: string[] = [];
  const seen = new Set<string>();
  for (const item of raw) {
    if (typeof item !== "string") continue;
    const s = item.trim();
    if (!s) continue;
    if (!isCloudflareIpv4(s)) {
      throw new Error(`${field} 必须为官方 Cloudflare IPv4 段地址: ${s}`);
    }
    if (!seen.has(s)) {
      seen.add(s);
      out.push(s);
    }
  }
  if (out.length > MAX_CF_SEEDS) {
    throw new Error(`${field} 超出上限 (${MAX_CF_SEEDS})`);
  }
  return out;
}

function cleanIspTargets(raw: unknown): IspTargetPref[] {
  if (!Array.isArray(raw)) throw new Error("cn_isp_targets 必须为数组");
  const out: IspTargetPref[] = [];
  const seen = new Set<string>();
  for (const item of raw) {
    if (!item || typeof item !== "object") continue;
    const obj = item as Record<string, unknown>;
    const id = String(obj.id ?? "").trim().toLowerCase();
    const label = String(obj.label ?? "").trim();
    const ip = String(obj.ip ?? "").trim();
    if (!id && !label && !ip) continue;
    if (!/^[a-z0-9][a-z0-9_-]{0,23}$/.test(id)) {
      throw new Error(`探测锚点 ID 无效: ${id}`);
    }
    if (seen.has(id)) throw new Error(`探测锚点 ID 重复: ${id}`);
    if (!label || label.length > 32 || hasCtrl(label)) {
      throw new Error(`探测锚点名称无效: ${label}`);
    }
    if (!isPublicIpv4(ip)) {
      throw new Error(`探测锚点 IP 必须为公网 IPv4: ${ip}`);
    }
    seen.add(id);
    out.push({ id, label, ip });
  }
  if (out.length > MAX_ISP_TARGETS) {
    throw new Error(`cn_isp_targets 超出上限 (${MAX_ISP_TARGETS})`);
  }
  return out;
}

export function normalizePersonalSettings(raw: unknown): PersonalSettings {
  const base = defaultPersonalSettings();
  if (!raw || typeof raw !== "object") return base;
  const src = raw as Record<string, unknown>;

  if (src.routing && typeof src.routing === "object") {
    const r = src.routing as Record<string, unknown>;
    if (r.direct_bypass_domains !== undefined) {
      base.routing.direct_bypass_domains = cleanDomainList(r.direct_bypass_domains, "routing.direct_bypass_domains", true);
    }
    if (r.proxy_force_domains !== undefined) {
      base.routing.proxy_force_domains = cleanDomainList(r.proxy_force_domains, "routing.proxy_force_domains", false);
    }
    if (r.landing_locked_domains !== undefined) {
      base.routing.landing_locked_domains = cleanDomainList(r.landing_locked_domains, "routing.landing_locked_domains", false);
    }
    if (r.relay_locked_domains !== undefined) {
      base.routing.relay_locked_domains = cleanDomainList(r.relay_locked_domains, "routing.relay_locked_domains", false);
    }
    if (r.media_offload_domains !== undefined) {
      base.routing.media_offload_domains = cleanDomainList(r.media_offload_domains, "routing.media_offload_domains", false);
    }
    if (r.extra_lan_suffixes !== undefined) {
      base.routing.extra_lan_suffixes = cleanLanSuffixes(r.extra_lan_suffixes);
    }
    if (r.media_apps_via_landing !== undefined) {
      base.routing.media_apps_via_landing = Boolean(r.media_apps_via_landing);
    }
    if (r.solo_ai_primary !== undefined) {
      const p = String(r.solo_ai_primary).trim().toLowerCase();
      if (p !== "reality" && p !== "hysteria2" && p !== "cf_opt") {
        throw new Error(`routing.solo_ai_primary 无效: ${p}`);
      }
      base.routing.solo_ai_primary = p;
    }
  }

  // 检查直连与代理策略域名冲突
  const directSet = new Set(base.routing.direct_bypass_domains);
  const conflictChecks: Array<[string, string[]]> = [
    ["强制代理", base.routing.proxy_force_domains],
    ["锁定落地", base.routing.landing_locked_domains],
    ["锁定中转", base.routing.relay_locked_domains],
    ["大流量分流", base.routing.media_offload_domains],
  ];
  for (const [label, list] of conflictChecks) {
    for (const d of list) {
      if (directSet.has(d)) {
        throw new Error(`域名冲突: ${d} 同时出现在「直连白名单」与「${label}」`);
      }
    }
  }

  if (src.client && typeof src.client === "object") {
    const c = src.client as Record<string, unknown>;
    if (c.tun_enable !== undefined) base.client.tun_enable = Boolean(c.tun_enable);
  }

  if (src.anti_cn && typeof src.anti_cn === "object") {
    const a = src.anti_cn as Record<string, unknown>;
    if (a.bad_regions !== undefined) {
      if (!Array.isArray(a.bad_regions)) throw new Error("anti_cn.bad_regions 必须为数组");
      const regs: string[] = [];
      const seen = new Set<string>();
      for (const item of a.bad_regions) {
        if (typeof item !== "string") continue;
        const cc = item.trim().toUpperCase();
        if (!cc) continue;
        if (!/^[A-Z]{2}$/.test(cc)) throw new Error(`异常归属地区码必须为 2 位大写字母: ${cc}`);
        if (!seen.has(cc)) {
          seen.add(cc);
          regs.push(cc);
        }
      }
      if (regs.length > MAX_BAD_REGIONS) throw new Error(`anti_cn.bad_regions 超出上限 (${MAX_BAD_REGIONS})`);
      base.anti_cn.bad_regions = regs;
    }
    if (a.warp_domains !== undefined) {
      base.anti_cn.warp_domains = cleanDomainList(a.warp_domains, "anti_cn.warp_domains", false);
    }
    if (a.warp_google_scholar !== undefined) base.anti_cn.warp_google_scholar = Boolean(a.warp_google_scholar);
    if (a.enable_google_gfe_sticky !== undefined) {
      base.anti_cn.enable_google_gfe_sticky = Boolean(a.enable_google_gfe_sticky);
    }
  }

  if (src.telemetry && typeof src.telemetry === "object") {
    const t = src.telemetry as Record<string, unknown>;
    if (t.cn_isp_targets !== undefined) {
      base.telemetry.cn_isp_targets = cleanIspTargets(t.cn_isp_targets);
    }
  }

  if (src.cloudflare && typeof src.cloudflare === "object") {
    const cf = src.cloudflare as Record<string, unknown>;
    if (cf.target_colo !== undefined) {
      const colo = String(cf.target_colo).trim().toUpperCase() || "AUTO";
      if (colo !== "AUTO" && !/^[A-Z]{3}$/.test(colo)) {
        throw new Error(`目标 CF 机房必须为 AUTO 或 3 位机场码: ${colo}`);
      }
      base.cloudflare.target_colo = colo;
    }
    if (cf.preferred_seeds_ct !== undefined) {
      base.cloudflare.preferred_seeds_ct = cleanCfSeeds(cf.preferred_seeds_ct, "电信 CF 优选种子");
    }
    if (cf.preferred_seeds_cmcc !== undefined) {
      base.cloudflare.preferred_seeds_cmcc = cleanCfSeeds(cf.preferred_seeds_cmcc, "移动 CF 优选种子");
    }
    if (cf.preferred_seeds_cu !== undefined) {
      base.cloudflare.preferred_seeds_cu = cleanCfSeeds(cf.preferred_seeds_cu, "联通 CF 优选种子");
    }
  }

  if (src.project && typeof src.project === "object") {
    const p = src.project as Record<string, unknown>;
    if (p.brand_name !== undefined) {
      const v = String(p.brand_name).trim();
      if (!v || v.length > 40 || hasCtrl(v)) throw new Error("project.brand_name 须为 1..40 字符");
      base.project.brand_name = v;
    }
    if (p.brand_emblem !== undefined) {
      const v = String(p.brand_emblem).trim();
      if (!v || v.length > 6 || hasCtrl(v)) throw new Error("project.brand_emblem 须为 1..6 字符");
      base.project.brand_emblem = v;
    }
    if (p.sub_profile_name !== undefined) {
      const v = String(p.sub_profile_name).trim();
      if (!v || v.length > 48 || !/^[A-Za-z0-9._-]+$/.test(v)) {
        throw new Error("project.sub_profile_name 仅支持字母/数字/./_/-");
      }
      base.project.sub_profile_name = v;
    }
    if (p.region_badge !== undefined) {
      const v = String(p.region_badge).trim();
      if (v.length > 24 || hasCtrl(v)) throw new Error("project.region_badge 长度超限");
      base.project.region_badge = v;
    }
    if (p.update_repo !== undefined) {
      const v = String(p.update_repo).trim();
      if (v && !/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(v)) {
        throw new Error("project.update_repo 须为 owner/repo 格式");
      }
      base.project.update_repo = v || "ZiPengWei/kuroshio";
    }
  }

  return base;
}

export function normalizeClusterOverride(raw: unknown): PartialClusterOverride {
  if (!raw || typeof raw !== "object") return {};
  const src = raw as Record<string, unknown>;
  const out: PartialClusterOverride = {};

  if (src.routing && typeof src.routing === "object") {
    const r = src.routing as Record<string, unknown>;
    const part: Partial<RoutingPrefs> = {};
    if (r.direct_bypass_domains !== undefined && r.direct_bypass_domains !== null) {
      part.direct_bypass_domains = cleanDomainList(r.direct_bypass_domains, "routing.direct_bypass_domains", true);
    }
    if (r.proxy_force_domains !== undefined && r.proxy_force_domains !== null) {
      part.proxy_force_domains = cleanDomainList(r.proxy_force_domains, "routing.proxy_force_domains", false);
    }
    if (r.landing_locked_domains !== undefined && r.landing_locked_domains !== null) {
      part.landing_locked_domains = cleanDomainList(r.landing_locked_domains, "routing.landing_locked_domains", false);
    }
    if (r.relay_locked_domains !== undefined && r.relay_locked_domains !== null) {
      part.relay_locked_domains = cleanDomainList(r.relay_locked_domains, "routing.relay_locked_domains", false);
    }
    if (r.media_offload_domains !== undefined && r.media_offload_domains !== null) {
      part.media_offload_domains = cleanDomainList(r.media_offload_domains, "routing.media_offload_domains", false);
    }
    if (r.extra_lan_suffixes !== undefined && r.extra_lan_suffixes !== null) {
      part.extra_lan_suffixes = cleanLanSuffixes(r.extra_lan_suffixes);
    }
    if (r.media_apps_via_landing !== undefined && r.media_apps_via_landing !== null) {
      part.media_apps_via_landing = Boolean(r.media_apps_via_landing);
    }
    if (r.solo_ai_primary !== undefined && r.solo_ai_primary !== null) {
      const p = String(r.solo_ai_primary).trim().toLowerCase();
      if (p !== "reality" && p !== "hysteria2" && p !== "cf_opt") {
        throw new Error(`routing.solo_ai_primary 无效: ${p}`);
      }
      part.solo_ai_primary = p;
    }
    if (Object.keys(part).length > 0) out.routing = part;
  }

  if (src.client && typeof src.client === "object") {
    const c = src.client as Record<string, unknown>;
    if (c.tun_enable !== undefined && c.tun_enable !== null) {
      out.client = { tun_enable: Boolean(c.tun_enable) };
    }
  }

  if (src.anti_cn && typeof src.anti_cn === "object") {
    const a = src.anti_cn as Record<string, unknown>;
    const part: Partial<AntiCnPrefs> = {};
    if (a.bad_regions !== undefined && a.bad_regions !== null) {
      if (!Array.isArray(a.bad_regions)) throw new Error("anti_cn.bad_regions 必须为数组");
      part.bad_regions = a.bad_regions
        .filter((x): x is string => typeof x === "string")
        .map((x) => x.trim().toUpperCase())
        .filter(Boolean)
        .map((cc) => {
          if (!/^[A-Z]{2}$/.test(cc)) throw new Error(`异常归属地区码无效: ${cc}`);
          return cc;
        });
    }
    if (a.warp_domains !== undefined && a.warp_domains !== null) {
      part.warp_domains = cleanDomainList(a.warp_domains, "anti_cn.warp_domains", false);
    }
    if (a.warp_google_scholar !== undefined && a.warp_google_scholar !== null) {
      part.warp_google_scholar = Boolean(a.warp_google_scholar);
    }
    if (a.enable_google_gfe_sticky !== undefined && a.enable_google_gfe_sticky !== null) {
      part.enable_google_gfe_sticky = Boolean(a.enable_google_gfe_sticky);
    }
    if (Object.keys(part).length > 0) out.anti_cn = part;
  }

  if (src.telemetry && typeof src.telemetry === "object") {
    const t = src.telemetry as Record<string, unknown>;
    if (t.cn_isp_targets !== undefined && t.cn_isp_targets !== null) {
      out.telemetry = { cn_isp_targets: cleanIspTargets(t.cn_isp_targets) };
    }
  }

  if (src.cloudflare && typeof src.cloudflare === "object") {
    const cf = src.cloudflare as Record<string, unknown>;
    const part: Partial<CloudflarePrefs> = {};
    if (cf.target_colo !== undefined && cf.target_colo !== null) {
      const colo = String(cf.target_colo).trim().toUpperCase() || "AUTO";
      if (colo !== "AUTO" && !/^[A-Z]{3}$/.test(colo)) {
        throw new Error(`目标 CF 机房无效: ${colo}`);
      }
      part.target_colo = colo;
    }
    if (cf.preferred_seeds_ct !== undefined && cf.preferred_seeds_ct !== null) {
      part.preferred_seeds_ct = cleanCfSeeds(cf.preferred_seeds_ct, "电信 CF 优选种子");
    }
    if (cf.preferred_seeds_cmcc !== undefined && cf.preferred_seeds_cmcc !== null) {
      part.preferred_seeds_cmcc = cleanCfSeeds(cf.preferred_seeds_cmcc, "移动 CF 优选种子");
    }
    if (cf.preferred_seeds_cu !== undefined && cf.preferred_seeds_cu !== null) {
      part.preferred_seeds_cu = cleanCfSeeds(cf.preferred_seeds_cu, "联通 CF 优选种子");
    }
    if (Object.keys(part).length > 0) out.cloudflare = part;
  }

  if (src.project && typeof src.project === "object") {
    const p = src.project as Record<string, unknown>;
    const part: Partial<ProjectPrefs> = {};
    if (p.sub_profile_name !== undefined && p.sub_profile_name !== null && String(p.sub_profile_name).trim()) {
      const v = String(p.sub_profile_name).trim();
      if (!/^[A-Za-z0-9._-]+$/.test(v) || v.length > 48) {
        throw new Error("project.sub_profile_name 非法");
      }
      part.sub_profile_name = v;
    }
    if (p.region_badge !== undefined && p.region_badge !== null && String(p.region_badge).trim()) {
      const v = String(p.region_badge).trim();
      if (v.length > 24 || hasCtrl(v)) throw new Error("project.region_badge 非法");
      part.region_badge = v;
    }
    if (Object.keys(part).length > 0) out.project = part;
  }

  return out;
}

export function extractColoFromRegionBadge(badge?: string | null): string {
  const s = String(badge || "").trim().toUpperCase();
  if (!s || s === "AUTO") return "";
  const m = s.match(/(?:^|[\s/|_-])([A-Z]{3})$/);
  if (!m) return "";
  const code = m[1];
  return code === "AUTO" ? "" : code;
}

export function mergeClusterSettings(
  globalSettings: PersonalSettings,
  clusterOverride: PartialClusterOverride,
  fallbackRegionBadge?: string | null,
): PersonalSettings {
  const cfMerged = { ...globalSettings.cloudflare, ...(clusterOverride.cloudflare ?? {}) };
  const hasExplicitColo = Boolean(clusterOverride.cloudflare?.target_colo?.trim());
  if (!hasExplicitColo && globalSettings.cloudflare.target_colo !== "AUTO") {
    const badgeColo = extractColoFromRegionBadge(
      clusterOverride.project?.region_badge || fallbackRegionBadge,
    );
    if (badgeColo && badgeColo !== globalSettings.cloudflare.target_colo) {
      cfMerged.target_colo = badgeColo;
    }
  }
  const merged: PersonalSettings = {
    routing: { ...globalSettings.routing, ...(clusterOverride.routing ?? {}) },
    client: { ...globalSettings.client, ...(clusterOverride.client ?? {}) },
    anti_cn: { ...globalSettings.anti_cn, ...(clusterOverride.anti_cn ?? {}) },
    telemetry: { ...globalSettings.telemetry, ...(clusterOverride.telemetry ?? {}) },
    cloudflare: cfMerged,
    project: { ...globalSettings.project, ...(clusterOverride.project ?? {}) },
  };
  return normalizePersonalSettings(merged);
}
