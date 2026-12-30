"use strict";

const SKIP_GROUPS = new Set([
  "GLOBAL",
  "DIRECT",
  "REJECT",
  "REJECT-DROP",
  "COMPATIBLE",
  "PASS",
]);

const FALLBACK_PRIMARY_ORDER = [
  "🚀 节点选择",
  "🤖 AI 服务",
  "📺 视频与大流量分流",
];

function escapeMenuLabel(text, platform = process.platform) {
  const s = String(text ?? "");
  return platform === "win32" ? s.replace(/&/g, "&&") : s;
}

function formatBytesRate(bps) {
  const v = Math.max(0, Number(bps || 0));
  if (v >= 1024 * 1024) return `${(v / (1024 * 1024)).toFixed(1)} MB/s`;
  if (v >= 1024) return `${(v / 1024).toFixed(1)} KB/s`;
  return `${Math.round(v)} B/s`;
}

function formatSubscriptionTrayLabel(sub, platform = process.platform) {
  const kindText = sub.is_hub
    ? "黑潮 Hub"
    : sub.is_kuroshio
      ? "黑潮单集群"
      : "外部订阅";
  return escapeMenuLabel(`当前：${sub.profile_name}（${kindText}）`, platform);
}

function formatProfileKindLabel(profile) {
  const kind = profile?.subscription_kind || profile?.kind || "external";
  if (profile?.is_hub || kind === "kuroshio_hub" || kind === "hub") return "黑潮 Hub";
  if (kind === "kuroshio_cluster" || kind === "kuroshio") return "黑潮单集群";
  return "外部";
}

function formatZoneTrayLabel(zone, platform = process.platform) {
  let label = String(zone || "");
  if (label.includes("日本")) label = `${label}（AI+零中转视频）`;
  else if (label.includes("香港")) label = `${label}（不断 AI）`;
  else if (label.includes("美国")) label = `${label}（全量联动）`;
  return escapeMenuLabel(label, platform);
}

function formatMemberDelay(info) {
  if (!info || !Array.isArray(info.history) || info.history.length === 0) return "";
  const last = info.history[info.history.length - 1];
  const delay = Number(last?.delay);
  if (Number.isFinite(delay) && delay > 0) return `${Math.round(delay)} ms`;
  if (delay === 0) return "超时";
  return "";
}

function isSelectableGroupType(type) {
  const t = String(type || "").toLowerCase();
  return t === "selector" || t === "select";
}

function buildSortedProxyGroups(proxiesResp) {
  const map = proxiesResp?.proxies;
  if (!map || typeof map !== "object") {
    return { primaryGroups: [], subGroups: [], hiddenGroups: [], visibleGroups: [] };
  }

  const orderIndex = new Map();
  const globalAll = map.GLOBAL?.all;
  if (Array.isArray(globalAll)) {
    globalAll.forEach((name, idx) => {
      if (!orderIndex.has(name)) orderIndex.set(name, idx);
    });
  }

  const compareGroups = (a, b) => {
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

  const allGroups = Object.entries(map)
    .filter(
      ([name, info]) =>
        !SKIP_GROUPS.has(name) && info && Array.isArray(info.all) && info.all.length > 0,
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
  const referencedByVisible = new Set();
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

function buildTerminalProxyCommand(mixedPort, platform = process.platform) {
  const port = Number(mixedPort) > 0 ? Number(mixedPort) : 7897;
  if (platform === "win32") {
    return `$env:HTTP_PROXY="http://127.0.0.1:${port}"; $env:HTTPS_PROXY="http://127.0.0.1:${port}"; $env:ALL_PROXY="socks5://127.0.0.1:${port}"`;
  }
  return `export https_proxy=http://127.0.0.1:${port} http_proxy=http://127.0.0.1:${port} all_proxy=socks5://127.0.0.1:${port}`;
}

function resolveTakeoverMode(state = {}) {
  const snap = state.snapshot || {};
  const cfg = state.config || {};
  const explicit = snap.takeover_mode;
  if (
    explicit === "off" ||
    explicit === "system_proxy" ||
    explicit === "mixed_tun" ||
    explicit === "global_tun"
  ) {
    return explicit;
  }
  const tunEnabled = Boolean(cfg.tun_enabled ?? snap.tun_enabled);
  const tunMode = String(cfg.tun_mode ?? snap.tun_mode ?? "mixed").toLowerCase();
  const sysProxy = Boolean(cfg.system_proxy ?? snap.system_proxy);
  if (tunEnabled) return tunMode === "global" ? "global_tun" : "mixed_tun";
  return sysProxy ? "system_proxy" : "off";
}

function formatTakeoverLabel(takeoverMode) {
  if (takeoverMode === "mixed_tun") return "混合 TUN";
  if (takeoverMode === "global_tun") return "全局 TUN";
  if (takeoverMode === "system_proxy") return "仅系统代理";
  return "未接管";
}

function buildTrayTooltip(state = {}) {
  const cfg = state.config || {};
  const snap = state.snapshot || {};
  const sub = state.subscription || {};
  const mode = String(snap.proxy_mode || cfg.proxy_mode || "rule").toUpperCase();
  const takeTxt = formatTakeoverLabel(resolveTakeoverMode(state));

  const lines = [`Kuroshio · ${mode} · ${takeTxt}`];
  const primary = buildSortedProxyGroups(state.proxies).visibleGroups[0];
  const mainNow =
    state.proxies?.proxies?.["🚀 节点选择"]?.now || primary?.now || sub.profile_name || "";
  if (mainNow) lines.push(`出口：${mainNow}`);

  const traffic = snap.traffic;
  if (traffic) {
    const down = formatBytesRate(traffic.down_bps);
    const up = formatBytesRate(traffic.up_bps);
    lines.push(`↓ ${down} · ↑ ${up} · ${Number(traffic.active_connections || 0)} 连接`);
  }
  return lines.join("\n");
}

function buildTrayMenuTemplate(state = {}, handlers = {}) {
  const platform = state.platform || process.platform;
  const cfg = state.config || {};
  const sub = state.subscription || {
    profile_name: "",
    subscription_kind: "external",
    is_kuroshio: false,
    is_hub: false,
    hub_zones: [],
  };
  const snap = state.snapshot || {};
  const traffic = snap.traffic || null;
  const gateway = snap.gateway || null;
  const proxiesMap = state.proxies?.proxies || {};
  const profiles = Array.isArray(cfg.profiles) ? cfg.profiles : [];
  const activeProfileId = cfg.active_profile_id || sub.profile_id || null;
  const activeProfile = profiles.find((p) => p.id === activeProfileId) || null;
  const serviceStatus = state.serviceStatus || null;
  const mode = String(snap.proxy_mode || cfg.proxy_mode || "rule").toLowerCase();
  const takeoverMode = resolveTakeoverMode(state);
  const tunReady = Boolean(serviceStatus?.reachable);

  const call = (name, ...args) => {
    const fn = handlers[name];
    if (typeof fn === "function") fn(...args);
  };

  // 1. 主窗口与状态摘要
  const template = [
    { label: "打开 Kuroshio 主窗口", click: () => call("onShowWindow") },
  ];

  if (sub.profile_name) {
    template.push({
      label: formatSubscriptionTrayLabel(sub, platform),
      enabled: false,
    });
  }

  if (traffic) {
    const base = `↓ ${formatBytesRate(traffic.down_bps)} · ↑ ${formatBytesRate(traffic.up_bps)} · ${Number(traffic.active_connections || 0)} 连接`;
    const aiSuffix =
      sub.is_kuroshio && gateway ? ` · AI热池 ${Number(gateway.ai_active || 0)}` : "";
    template.push({
      label: escapeMenuLabel(base + aiSuffix, platform),
      enabled: false,
    });
  }

  // 2. 分流模式（单选）
  template.push(
    { type: "separator" },
    {
      label: "规则模式（Rule）",
      type: "radio",
      checked: mode === "rule",
      click: () => call("onSetMode", "rule"),
    },
    {
      label: "全局模式（Global）",
      type: "radio",
      checked: mode === "global",
      click: () => call("onSetMode", "global"),
    },
    {
      label: "直连模式（Direct）",
      type: "radio",
      checked: mode === "direct",
      click: () => call("onSetMode", "direct"),
    },
  );

  // 3. Hub 一键专区联动（仅黑潮 Hub 且有可用专区）
  const mainGroup = proxiesMap["🚀 节点选择"];
  const hubZones =
    sub.is_hub && Array.isArray(sub.hub_zones)
      ? sub.hub_zones.filter((z) => {
          if (typeof z !== "string" || !z) return false;
          if (mainGroup && Array.isArray(mainGroup.all)) {
            return mainGroup.all.includes(z);
          }
          return true;
        })
      : [];
  if (hubZones.length > 0) {
    const mainNow = mainGroup?.now || "";
    template.push({ type: "separator" });
    for (const zone of hubZones) {
      template.push({
        label: formatZoneTrayLabel(zone, platform),
        type: "radio",
        checked: mainNow === zone,
        click: () => call("onSwitchZone", zone),
      });
    }
  }

  // 4. 节点选择（二级级联）
  const { visibleGroups } = buildSortedProxyGroups(state.proxies);
  const proxySubmenu =
    visibleGroups.length > 0
      ? visibleGroups.map((group) => {
          const selectable = isSelectableGroupType(group.type);
          const groupLabel = `${group.name}  [${group.now || "未选"}]`;
          const members = [
            {
              label: "⚡ 批量测速该分组",
              click: () => call("onTestGroup", group.name),
            },
            { type: "separator" },
            ...group.all.map((member) => {
              const delayText = formatMemberDelay(proxiesMap[member]);
              const label = delayText ? `${member}  ·  ${delayText}` : member;
              return {
                label: escapeMenuLabel(label, platform),
                type: "radio",
                checked: member === group.now,
                enabled: selectable,
                click: selectable ? () => call("onSelectProxy", group.name, member) : undefined,
              };
            }),
          ];
          return {
            label: escapeMenuLabel(groupLabel, platform),
            submenu: members,
          };
        })
      : [{ label: "暂无可用策略组", enabled: false }];

  // 5. 切换订阅（二级级联）
  const profileSubmenu = [];
  if (profiles.length > 0) {
    for (const p of profiles) {
      const kindTxt = formatProfileKindLabel(p);
      const countTxt = Number(p.node_count || 0) > 0 ? ` · ${Number(p.node_count)} 节点` : "";
      profileSubmenu.push({
        label: escapeMenuLabel(`${p.name}  [${kindTxt}${countTxt}]`, platform),
        type: "radio",
        checked: p.id === activeProfileId,
        click: () => call("onActivateProfile", p.id, p.name),
      });
    }
  } else {
    profileSubmenu.push({ label: "暂无已保存订阅", enabled: false });
  }
  const canRefreshActive = Boolean(activeProfile && activeProfile.url && String(activeProfile.url).trim());
  profileSubmenu.push(
    { type: "separator" },
    {
      label: "刷新当前订阅",
      enabled: canRefreshActive,
      click: () => {
        if (activeProfile?.id) call("onRefreshProfile", activeProfile.id, activeProfile.name);
      },
    },
    {
      label: "管理订阅…",
      click: () => call("onNavigate", "profiles"),
    },
  );

  template.push(
    { type: "separator" },
    { label: "节点选择", submenu: proxySubmenu },
    { label: "切换订阅", submenu: profileSubmenu },
  );

  // 6. 流量接管模式（四态单选：仅系统代理 / 混合 TUN / 全局 TUN / 关闭接管）
  const mixedTunReady = tunReady || takeoverMode === "mixed_tun";
  const globalTunReady = tunReady || takeoverMode === "global_tun";
  template.push(
    { type: "separator" },
    {
      label: `仅系统代理（:${Number(cfg.ports?.mixed_port || 7897)}）`,
      type: "radio",
      checked: takeoverMode === "system_proxy",
      click: () => call("onSetTakeoverMode", "system_proxy"),
    },
    {
      label: mixedTunReady
        ? "混合 TUN（系统代理 + TUN 兜底）"
        : "混合 TUN（需安装特权服务）",
      type: "radio",
      checked: takeoverMode === "mixed_tun",
      click: () =>
        mixedTunReady
          ? call("onSetTakeoverMode", "mixed_tun")
          : call("onNavigate", "settings"),
    },
    {
      label: globalTunReady
        ? "全局 TUN（全机强制严格接管）"
        : "全局 TUN（需安装特权服务）",
      type: "radio",
      checked: takeoverMode === "global_tun",
      click: () =>
        globalTunReady
          ? call("onSetTakeoverMode", "global_tun")
          : call("onNavigate", "settings"),
    },
    {
      label: "关闭代理接管",
      type: "radio",
      checked: takeoverMode === "off",
      click: () => call("onSetTakeoverMode", "off"),
    },
  );

  // 7. 快捷工具（二级级联）
  const toolsSubmenu = [
    {
      label: "复制终端代理命令",
      click: () => call("onCopyTerminalCmd"),
    },
    {
      label: "打断全部活跃连接",
      click: () => call("onCloseAllConnections"),
    },
    {
      label: "重启 Mihomo 内核",
      click: () => call("onRestartMihomo"),
    },
  ];

  // 黑潮专属工具：外部订阅 100% 隐藏
  if (sub.is_kuroshio) {
    toolsSubmenu.push(
      { type: "separator" },
      {
        label: "立即 CF 优选测速",
        click: () => call("onRunCfOptimize"),
      },
      {
        label: "刷新 VPS 流量账本",
        click: () => call("onFetchVpsLedger"),
      },
    );
    if (typeof snap.hub_web_url === "string" && snap.hub_web_url.startsWith("https://")) {
      toolsSubmenu.push({
        label: "打开 Hub 网页总控台",
        click: () => call("onOpenHubWeb", snap.hub_web_url),
      });
    }
  }

  toolsSubmenu.push(
    { type: "separator" },
    { label: "打开配置目录", click: () => call("onOpenConfigDir") },
    { label: "查看实时连接", click: () => call("onNavigate", "connections") },
    { label: "查看运行日志", click: () => call("onNavigate", "logs") },
    { label: "系统设置", click: () => call("onNavigate", "settings") },
  );

  template.push(
    { type: "separator" },
    { label: "快捷工具", submenu: toolsSubmenu },
    { type: "separator" },
    { label: "退出 Kuroshio", click: () => call("onQuit") },
  );

  return template;
}

function computeMenuFingerprint(template) {
  const strip = (items) =>
    items.map((it) => {
      if (it.type === "separator") return { t: "sep" };
      const node = {
        l: it.label,
        t: it.type || "normal",
        c: Boolean(it.checked),
        e: it.enabled !== false,
      };
      if (Array.isArray(it.submenu)) node.s = strip(it.submenu);
      return node;
    });
  return JSON.stringify(strip(template));
}

module.exports = {
  SKIP_GROUPS,
  FALLBACK_PRIMARY_ORDER,
  escapeMenuLabel,
  formatBytesRate,
  formatSubscriptionTrayLabel,
  formatZoneTrayLabel,
  formatMemberDelay,
  buildSortedProxyGroups,
  buildTerminalProxyCommand,
  buildTrayTooltip,
  buildTrayMenuTemplate,
  computeMenuFingerprint,
  resolveTakeoverMode,
};
