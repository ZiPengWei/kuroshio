import type { ProxiesResponse } from "./tauri";

export const SKIP_GROUPS = new Set([
  "GLOBAL",
  "DIRECT",
  "REJECT",
  "REJECT-DROP",
  "COMPATIBLE",
  "PASS",
]);

export const FALLBACK_PRIMARY_ORDER = [
  "🚀 节点选择",
  "🤖 AI 服务",
  "📺 视频与大流量分流",
];

export interface ProxyGroupEntry {
  name: string;
  type: string;
  now: string;
  all: string[];
  hidden: boolean;
}

export interface SortedProxyGroups {
  primaryGroups: ProxyGroupEntry[];
  subGroups: ProxyGroupEntry[];
  hiddenGroups: ProxyGroupEntry[];
  visibleGroups: ProxyGroupEntry[];
}

/**
 * 还原订阅 YAML 声明顺序（mihomo_api.rs 中的 serde_json::Map 会按 Unicode 码点重排键名），
 * 并自动拆分为一级主策略组、被引用子组（专区 / 子组）与隐藏容灾组。
 */
export function buildSortedProxyGroups(
  proxies: ProxiesResponse | null,
): SortedProxyGroups {
  const map = proxies?.proxies;
  if (!map) {
    return {
      primaryGroups: [],
      subGroups: [],
      hiddenGroups: [],
      visibleGroups: [],
    };
  }

  const orderIndex = new Map<string, number>();
  const globalAll = map["GLOBAL"]?.all;
  if (Array.isArray(globalAll)) {
    globalAll.forEach((name, idx) => {
      if (!orderIndex.has(name)) orderIndex.set(name, idx);
    });
  }

  const compareGroups = (a: ProxyGroupEntry, b: ProxyGroupEntry) => {
    const ia = orderIndex.get(a.name);
    const ib = orderIndex.get(b.name);
    if (ia !== undefined && ib !== undefined) return ia - ib;
    if (ia !== undefined) return -1;
    if (ib !== undefined) return 1;
    const fa = FALLBACK_PRIMARY_ORDER.indexOf(a.name);
    const fb = FALLBACK_PRIMARY_ORDER.indexOf(b.name);
    const ra = fa === -1 ? Number.MAX_SAFE_INTEGER : fa;
    const rb = fb === -1 ? Number.MAX_SAFE_INTEGER : fb;
    if (ra !== rb) return ra - rb;
    return a.name.localeCompare(b.name);
  };

  const allGroups: ProxyGroupEntry[] = Object.entries(map)
    .filter(
      ([name, info]) =>
        !SKIP_GROUPS.has(name) && Array.isArray(info.all) && info.all.length > 0,
    )
    .map(([name, info]) => ({
      name,
      type: info.type || "Selector",
      now: info.now || "",
      all: info.all || [],
      hidden: Boolean(info.hidden),
    }));

  const visibleRaw = allGroups.filter((g) => !g.hidden).sort(compareGroups);
  const hiddenSorted = allGroups.filter((g) => g.hidden).sort(compareGroups);
  const visibleNames = new Set(visibleRaw.map((g) => g.name));
  const referencedByVisible = new Set<string>();
  for (const g of visibleRaw) {
    for (const target of g.all) {
      if (target !== g.name && visibleNames.has(target)) {
        referencedByVisible.add(target);
      }
    }
  }

  let primary = visibleRaw.filter((g) => !referencedByVisible.has(g.name));
  let sub = visibleRaw.filter((g) => referencedByVisible.has(g.name));
  if (primary.length === 0) {
    primary = visibleRaw;
    sub = [];
  }

  return {
    primaryGroups: primary,
    subGroups: sub,
    hiddenGroups: hiddenSorted,
    visibleGroups: [...primary, ...sub],
  };
}

/**
 * 解析当前订阅最核心的主出口策略组（兼容外部机场任意命名的顶层选择组）。
 */
export function resolvePrimaryGroup(
  proxies: ProxiesResponse | null,
): ProxyGroupEntry | null {
  const { primaryGroups, visibleGroups } = buildSortedProxyGroups(proxies);
  return (
    primaryGroups.find((g) => g.name === "🚀 节点选择") ||
    primaryGroups[0] ||
    visibleGroups[0] ||
    null
  );
}
