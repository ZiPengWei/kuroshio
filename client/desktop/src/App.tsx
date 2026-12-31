import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  FileCode2,
  FolderSync,
  Gauge,
  Globe,
  Moon,
  Palette,
  ScrollText,
  Settings,
  Sun,
} from "lucide-react";
import { MigrationModal } from "./components/MigrationModal";
import { resolvePrimaryGroup } from "./lib/proxyGroups";
import {
  desktopApi,
  resolveTakeoverMode,
  type BootstrapState,
  type CfOptimizeResult,
  type DashboardSnapshot,
  type LogEntry,
  type ProxiesResponse,
  type TakeoverMode,
} from "./lib/tauri";
import { ConnectionsPage } from "./pages/ConnectionsPage";
import { LogsPage } from "./pages/LogsPage";
import { OverviewPage } from "./pages/OverviewPage";
import { ProfilesPage } from "./pages/ProfilesPage";
import { ProxiesPage } from "./pages/ProxiesPage";
import { RulesPage } from "./pages/RulesPage";
import { SettingsPage } from "./pages/SettingsPage";

type PageId =
  | "overview"
  | "proxies"
  | "profiles"
  | "connections"
  | "rules"
  | "logs"
  | "settings";

const ACCENTS = ["indigo", "blue", "cyan", "emerald", "amber", "rose"] as const;
const ACCENT_LABELS: Record<string, string> = {
  indigo: "靛蓝",
  blue: "海蓝",
  cyan: "青空",
  emerald: "翠绿",
  amber: "琥珀",
  rose: "玫红",
};

const NAV_ITEMS: { id: PageId; label: string; icon: typeof Gauge }[] = [
  { id: "overview", label: "总览大盘", icon: Gauge },
  { id: "proxies", label: "代理与节点", icon: Globe },
  { id: "profiles", label: "订阅管理", icon: FolderSync },
  { id: "connections", label: "实时连接", icon: Activity },
  { id: "rules", label: "规则与编辑", icon: FileCode2 },
  { id: "logs", label: "运行日志", icon: ScrollText },
  { id: "settings", label: "系统设置", icon: Settings },
];

export function App() {
  const [boot, setBoot] = useState<BootstrapState | null>(null);
  const [snapshot, setSnapshot] = useState<DashboardSnapshot | null>(null);
  const [proxies, setProxies] = useState<ProxiesResponse | null>(null);
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [cfResult, setCfResult] = useState<CfOptimizeResult | null>(null);
  const [page, setPage] = useState<PageId>("overview");
  const [toast, setToast] = useState<{ id: number; msg: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [ledgerBusy, setLedgerBusy] = useState(false);
  const [cfBusy, setCfBusy] = useState(false);
  const [takeoverBusy, setTakeoverBusy] = useState(false);
  const [showMigration, setShowMigration] = useState(false);
  const [focusProxyGroup, setFocusProxyGroup] = useState<string>("");
  const [profilesInitialTab, setProfilesInitialTab] = useState<"url" | "hub">("url");
  const lastProxiesPidRef = useRef<number | null>(null);
  const currentPidRef = useRef<number | null>(null);

  const syncProxies = useCallback(async (knownPid?: number | null) => {
    const p = await desktopApi.getProxies().catch(() => null);
    if (p && p.proxies && Object.keys(p.proxies).length > 0) {
      setProxies(p);
      const pid = knownPid !== undefined ? knownPid : currentPidRef.current;
      if (pid) lastProxiesPidRef.current = pid;
      return true;
    }
    return false;
  }, []);

  function notify(msg: string) {
    const id = Date.now() + Math.random();
    setToast({ id, msg });
    setTimeout(() => setToast((cur) => (cur?.id === id ? null : cur)), 2800);
  }

  async function refreshAll() {
    const b = await desktopApi.bootstrap();
    setBoot(b);
    document.documentElement.setAttribute(
      "data-theme",
      b.config.theme === "dark" ? "dark" : "light",
    );
    document.documentElement.setAttribute("data-accent", b.config.accent || "indigo");
    const hasMigration =
      b.migration.items.length > 0 || b.migration.found_legacy_hub;
    if (!b.config.migration_prompted && hasMigration) {
      setShowMigration(true);
    }
    const [p, s, l] = await Promise.all([
      desktopApi.getProxies().catch(() => null),
      desktopApi.getDashboardSnapshot().catch(() => null),
      desktopApi.getRecentLogs().catch(() => []),
    ]);
    const pid = s?.mihomo.pid ?? b.mihomo.pid ?? null;
    currentPidRef.current = pid;
    if (p && p.proxies && Object.keys(p.proxies).length > 0) {
      setProxies(p);
      if (pid) lastProxiesPidRef.current = pid;
    }
    if (s) setSnapshot(s);
    setLogs(l);
  }

  useEffect(() => {
    refreshAll().catch((err) => notify(String(err)));
  }, []);

  useEffect(() => {
    const bridge = (
      window as unknown as {
        kuroshioDesktop?: {
          consumePendingNav?: () => Promise<string | null>;
          onTrayEvent?: (
            cb: (payload: { type: string; page?: string; message?: string }) => void,
          ) => () => void;
        };
      }
    ).kuroshioDesktop;
    if (!bridge) return;
    const validPages: PageId[] = [
      "overview",
      "proxies",
      "profiles",
      "connections",
      "rules",
      "logs",
      "settings",
    ];
    bridge
      .consumePendingNav?.()
      .then((target) => {
        if (target && validPages.includes(target as PageId)) {
          setPage(target as PageId);
        }
      })
      .catch(() => {});
    const unsubscribe = bridge.onTrayEvent?.((payload) => {
      if (payload?.type === "navigate" && payload.page && validPages.includes(payload.page as PageId)) {
        setPage(payload.page as PageId);
      } else if (payload?.type === "refresh") {
        refreshAll().catch(() => {});
        if (payload.message) notify(payload.message);
      }
    });
    return () => {
      unsubscribe?.();
    };
  }, []);

  useEffect(() => {
    if (page !== "overview") return;
    const timer = setInterval(() => {
      desktopApi
        .getDashboardSnapshot()
        .then((s) => setSnapshot(s))
        .catch(() => {});
    }, 2000);
    return () => clearInterval(timer);
  }, [page]);

  useEffect(() => {
    if (page !== "proxies") return;
    const timer = setInterval(() => {
      if (busy) return;
      desktopApi
        .getProxies()
        .then((p) => setProxies(p))
        .catch(() => {});
    }, 10000);
    return () => clearInterval(timer);
  }, [page, busy]);

  // 首帧抢在 Mihomo 启动前拉取失败时自动每 800ms 补拉，消除「一键专区」无选中态竞态
  const hasProxies = Boolean(proxies?.proxies && Object.keys(proxies.proxies).length > 0);
  useEffect(() => {
    if (hasProxies) return;
    let active = true;
    const tick = () => {
      if (!active) return;
      syncProxies().catch(() => {});
    };
    tick();
    const timer = setInterval(tick, 800);
    return () => {
      active = false;
      clearInterval(timer);
    };
  }, [hasProxies, syncProxies]);

  // 内核重启或 pid 变更时自动同步最新选区
  const mihomoRunning = Boolean(snapshot?.mihomo.running);
  const mihomoPid = snapshot?.mihomo.pid ?? null;
  useEffect(() => {
    currentPidRef.current = mihomoPid;
    if (mihomoRunning && mihomoPid && mihomoPid !== lastProxiesPidRef.current) {
      syncProxies(mihomoPid).catch(() => {});
    }
  }, [mihomoRunning, mihomoPid, syncProxies]);

  // 从托盘/Dock 重新唤起主窗口时自动刷新快照与当前专区
  useEffect(() => {
    const onFocusOrVisible = () => {
      if (document.visibilityState === "hidden") return;
      desktopApi
        .getDashboardSnapshot()
        .then((s) => {
          currentPidRef.current = s.mihomo.pid ?? null;
          setSnapshot(s);
          return syncProxies(s.mihomo.pid ?? null);
        })
        .catch(() => {
          syncProxies().catch(() => {});
        });
    };
    window.addEventListener("focus", onFocusOrVisible);
    document.addEventListener("visibilitychange", onFocusOrVisible);
    return () => {
      window.removeEventListener("focus", onFocusOrVisible);
      document.removeEventListener("visibilitychange", onFocusOrVisible);
    };
  }, [syncProxies]);

  const subscription = snapshot?.subscription ?? boot?.subscription ?? null;
  const subKind = subscription?.subscription_kind ?? "external";
  const isKuroshio = Boolean(subscription?.is_kuroshio);
  const isHub = Boolean(subscription?.is_hub);
  const hasActiveProfile = Boolean(subscription?.profile_id);

  const primaryGroup = useMemo(() => resolvePrimaryGroup(proxies), [proxies]);
  const mainNow = proxies?.proxies["🚀 节点选择"]?.now || primaryGroup?.now || "";
  const aiNow = proxies?.proxies["🤖 AI 服务"]?.now || "-";
  const mediaNow = proxies?.proxies["📺 视频与大流量分流"]?.now || "-";
  const zoneOptions = useMemo(() => {
    if (!isHub || !subscription?.hub_zones?.length) return [];
    const allowed = proxies?.proxies["🚀 节点选择"]?.all;
    if (!allowed) return subscription.hub_zones;
    return subscription.hub_zones.filter((z) => allowed.includes(z));
  }, [isHub, subscription, proxies]);

  const zoneBadgeText = useMemo(() => {
    if (zoneOptions.length === 0) {
      return "";
    }
    if (!mainNow) {
      return "正在同步当前专区...";
    }
    if (mainNow.includes("香港")) {
      return `香港直出 · AI 保持 ${aiNow.includes("LAX") ? "美国" : "日本"} 不断连`;
    }
    if (mainNow.includes("美国")) {
      return "常规 / AI / 视频全量联动美国 LAX";
    }
    if (mainNow.includes("日本")) {
      return "常规 + AI 联动日本 · 视频零中转";
    }
    if (mainNow === "DIRECT") {
      return "当前直连模式 (DIRECT)";
    }
    return `当前出口：${mainNow}`;
  }, [zoneOptions.length, mainNow, aiNow]);

  function openProxyGroup(groupName?: string) {
    if (groupName) setFocusProxyGroup(groupName);
    setPage("proxies");
  }

  function openHubConnect() {
    setProfilesInitialTab("hub");
    setPage("profiles");
  }

  const modeLabel = (snapshot?.proxy_mode || boot?.config.proxy_mode || "rule").toUpperCase();
  const takeoverMode = resolveTakeoverMode(boot?.config, snapshot);
  const takeoverBadgeMap: Record<TakeoverMode, { text: string; bg: string; fg: string }> = {
    off: { text: "已关闭", bg: "var(--surface-3)", fg: "var(--ink-3)" },
    system_proxy: { text: "仅系统代理", bg: "var(--ok-soft)", fg: "var(--ok)" },
    mixed_tun: { text: "混合 TUN", bg: "var(--accent-soft)", fg: "var(--accent)" },
    global_tun: { text: "全局 TUN", bg: "var(--warn-soft)", fg: "var(--warn)" },
  };
  const takeoverBadge = takeoverBadgeMap[takeoverMode];

  async function handleSwitchZone(zone: string) {
    setBusy(true);
    try {
      await desktopApi.switchHubZone(zone);
      await refreshAll();
      notify(`已切换至 ${zone}`);
    } catch (e) {
      notify(String(e));
    } finally {
      setBusy(false);
    }
  }

  async function handleToggleTheme() {
    if (!boot) return;
    const next = boot.config.theme === "dark" ? "light" : "dark";
    try {
      await desktopApi.updateAppearance(next, boot.config.accent);
      document.documentElement.setAttribute("data-theme", next);
      setBoot({ ...boot, config: { ...boot.config, theme: next } });
      notify(next === "dark" ? "已切换至暗色液态毛玻璃" : "已切换至浅色液态毛玻璃");
    } catch (e) {
      notify(String(e));
    }
  }

  async function handleCycleAccent() {
    if (!boot) return;
    const idx = ACCENTS.indexOf(boot.config.accent as (typeof ACCENTS)[number]);
    const next = ACCENTS[(idx + 1) % ACCENTS.length];
    try {
      await desktopApi.updateAppearance(boot.config.theme, next);
      document.documentElement.setAttribute("data-accent", next);
      setBoot({ ...boot, config: { ...boot.config, accent: next } });
      notify(`强调色已切换：${ACCENT_LABELS[next] || next}`);
    } catch (e) {
      notify(String(e));
    }
  }

  async function handleTakeoverModeChange(target: TakeoverMode) {
    if (!boot || takeoverBusy) return;
    setTakeoverBusy(true);
    const labelMap: Record<TakeoverMode, string> = {
      off: "已关闭代理接管",
      system_proxy: "仅系统代理（:7897）",
      mixed_tun: "混合 TUN（系统代理 + TUN 兜底）",
      global_tun: "全局 TUN（全机强制严格接管）",
    };
    try {
      await desktopApi.setTakeoverMode(target);
      await refreshAll();
      notify(`接管模式已切换：${labelMap[target]}`);
    } catch (e) {
      notify(String(e));
    } finally {
      setTakeoverBusy(false);
    }
  }

  async function handleModeChange(mode: "rule" | "global" | "direct") {
    try {
      await desktopApi.setProxyMode(mode);
      const s = await desktopApi.getDashboardSnapshot();
      setSnapshot(s);
      notify(`已切换至 ${mode.toUpperCase()} 模式`);
    } catch (e) {
      notify(String(e));
    }
  }

  async function handleRefreshLedger() {
    if (ledgerBusy) return;
    setLedgerBusy(true);
    try {
      await desktopApi.fetchVpsLedger();
      const s = await desktopApi.getDashboardSnapshot();
      setSnapshot(s);
      notify("VPS 流量账本已刷新");
    } catch (e) {
      notify(String(e));
    } finally {
      setLedgerBusy(false);
    }
  }

  async function handleRunCfOptimize() {
    if (cfBusy) return;
    setCfBusy(true);
    notify("正在并发探测 Cloudflare 优选节点...");
    try {
      const res = await desktopApi.runCfOptimize();
      setCfResult(res);
      notify(res.message);
    } catch (e) {
      notify(String(e));
    } finally {
      setCfBusy(false);
    }
  }

  async function handleOpenMigration() {
    try {
      const b = await desktopApi.bootstrap();
      setBoot(b);
      setShowMigration(true);
    } catch (e) {
      notify(String(e));
      setShowMigration(true);
    }
  }

  return (
    <div className="h-full w-full flex overflow-hidden">
      {/* Liquid Glass Sidebar */}
      <aside className="glass-sidebar w-56 shrink-0 flex flex-col justify-between p-3.5 select-none">
        <div className="space-y-4">
          <div className="drag-region flex items-center gap-2.5 px-1.5 pt-10 pb-1 cursor-default">
            <div
              className="w-8 h-8 rounded-xl flex items-center justify-center font-extrabold text-xs text-white shrink-0"
              style={{
                background: "linear-gradient(135deg, #0F2744 0%, var(--accent) 100%)",
                boxShadow: "0 6px 16px color-mix(in srgb, var(--accent) 34%, transparent)",
              }}
            >
              KS
            </div>
            <div className="min-w-0">
              <div className="text-sm font-bold tracking-tight truncate">Kuroshio</div>
              <div className="text-[11px] truncate" style={{ color: "var(--ink-3)" }}>
                {boot?.mihomo.running ? "Mihomo 运行中" : "内核待启动"}
              </div>
            </div>
          </div>

          <nav className="no-drag space-y-1">
            {NAV_ITEMS.map(({ id, label, icon: Icon }) => {
              const active = page === id;
              return (
                <button
                  key={id}
                  type="button"
                  data-nav={id}
                  data-active={active ? "true" : "false"}
                  onClick={() => setPage(id)}
                  className="ks-nav-item w-full flex items-center gap-2.5 px-3 py-2 rounded-xl text-[13px] cursor-pointer"
                >
                  <Icon size={16} />
                  <span>{label}</span>
                </button>
              );
            })}
          </nav>
        </div>

        <div className="no-drag space-y-2.5 pt-3 border-t" style={{ borderColor: "var(--border)" }}>
          <div className="glass-sub px-3 py-2 text-[11.5px] space-y-1">
            <div className="flex justify-between">
              <span style={{ color: "var(--ink-3)" }}>混合端口</span>
              <span className="font-mono font-semibold">:{boot?.config.ports.mixed_port ?? 7897}</span>
            </div>
            {isKuroshio ? (
              <div className="flex justify-between">
                <span style={{ color: "var(--ink-3)" }}>AI 热池</span>
                <span className="font-mono font-semibold" style={{ color: "var(--ok)" }}>
                  :{boot?.config.ports.ai_accel_port ?? 7899}
                </span>
              </div>
            ) : (
              <div className="flex justify-between">
                <span style={{ color: "var(--ink-3)" }}>代理模式</span>
                <span className="font-mono font-semibold" style={{ color: "var(--accent)" }}>
                  {modeLabel}
                </span>
              </div>
            )}
          </div>

          <div className="space-y-1.5 px-1">
            <div className="flex items-center justify-between text-xs">
              <span style={{ color: "var(--ink-2)" }}>接管模式</span>
              <span
                id="sidebarTakeoverBadge"
                className="px-2 py-0.5 rounded-full text-[10.5px] font-semibold"
                style={{
                  background: takeoverBadge.bg,
                  color: takeoverBadge.fg,
                }}
              >
                {takeoverBusy ? "切换中" : takeoverBadge.text}
              </span>
            </div>
            <div
              className="grid grid-cols-3 p-0.5 rounded-xl gap-0.5"
              style={{ background: "var(--surface-3)" }}
            >
              {(
                [
                  ["system_proxy", "代理"],
                  ["mixed_tun", "混合TUN"],
                  ["global_tun", "全局TUN"],
                ] as const
              ).map(([id, label]) => (
                <button
                  key={id}
                  type="button"
                  data-sidebar-takeover={id}
                  data-active={takeoverMode === id ? "true" : "false"}
                  disabled={takeoverBusy}
                  onClick={() => handleTakeoverModeChange(takeoverMode === id ? "off" : id)}
                  className="ks-seg-btn py-1 px-1 rounded-lg text-[10.5px] font-semibold cursor-pointer disabled:opacity-60 whitespace-nowrap"
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          <div className="flex items-center gap-1.5 pt-1">
            <button
              type="button"
              id="desktopAccentBtn"
              onClick={handleCycleAccent}
              className="flex-1 inline-flex items-center justify-center gap-1.5 px-2.5 py-1.5 rounded-xl text-xs font-semibold cursor-pointer"
              style={{
                background: "var(--surface-2)",
                border: "1px solid var(--border)",
                color: "var(--ink)",
              }}
            >
              <span
                className="w-2.5 h-2.5 rounded-full shrink-0"
                style={{ background: "var(--accent)" }}
              />
              <Palette size={13} style={{ color: "var(--accent)" }} />
              <span>配色</span>
            </button>
            <button
              type="button"
              id="desktopThemeBtn"
              onClick={handleToggleTheme}
              className="flex-1 inline-flex items-center justify-center gap-1.5 px-2.5 py-1.5 rounded-xl text-xs font-semibold cursor-pointer"
              style={{
                background: "var(--surface-2)",
                border: "1px solid var(--border)",
                color: "var(--ink)",
              }}
            >
              {boot?.config.theme === "dark" ? <Sun size={13} /> : <Moon size={13} />}
              <span>{boot?.config.theme === "dark" ? "浅色" : "暗色"}</span>
            </button>
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <main className="flex-1 flex flex-col min-w-0 overflow-hidden">
        <header className="drag-region px-5 pt-4 pb-2 flex items-center justify-between gap-3 cursor-default">
          {subKind === "kuroshio_hub" && zoneOptions.length > 0 ? (
            <div className="drag-region glass-card px-3 py-2 flex flex-wrap items-center gap-2 flex-1 min-w-0">
              <span className="text-xs font-semibold shrink-0" style={{ color: "var(--ink-3)" }}>
                一键专区
              </span>
              <div
                data-no-drag
                className="no-drag inline-flex gap-1 p-0.5 rounded-xl"
                style={{ background: "var(--surface-3)" }}
              >
                {zoneOptions.map((z) => {
                  const active = mainNow === z;
                  return (
                    <button
                      key={z}
                      type="button"
                      data-zone-btn={z}
                      data-active={active ? "true" : "false"}
                      disabled={busy}
                      onClick={() => handleSwitchZone(z)}
                      className="ks-seg-btn px-3 py-1 rounded-lg text-xs font-semibold cursor-pointer"
                    >
                      {z}
                    </button>
                  );
                })}
              </div>
              <span
                id="desktopZoneStatus"
                className="ml-auto px-2.5 py-0.5 rounded-full text-[11.5px] font-semibold truncate"
                style={{
                  background: "var(--ok-soft)",
                  color: "var(--ok)",
                }}
              >
                ● {zoneBadgeText}
              </span>
            </div>
          ) : subKind === "kuroshio_cluster" && hasActiveProfile ? (
            <div className="drag-region glass-card px-3 py-2 flex flex-wrap items-center gap-2.5 flex-1 min-w-0">
              <span
                id="desktopSubBadge"
                className="px-2.5 py-0.5 rounded-full text-[11px] font-semibold shrink-0"
                style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
              >
                黑潮单集群
              </span>
              <span className="text-xs font-bold truncate max-w-[200px]">
                {subscription?.profile_name}
              </span>
              {primaryGroup && (
                <span className="text-xs truncate" style={{ color: "var(--ink-2)" }}>
                  {primaryGroup.name} → <span className="font-semibold">{primaryGroup.now || "-"}</span>
                </span>
              )}
              <span
                className="ml-auto px-2.5 py-0.5 rounded-full text-[11px] font-semibold shrink-0"
                style={{ background: "var(--ok-soft)", color: "var(--ok)" }}
              >
                AI 零丢包 · 零中转视频
              </span>
              <button
                type="button"
                data-no-drag
                onClick={() => openProxyGroup(primaryGroup?.name)}
                className="no-drag px-2.5 py-1 rounded-lg text-[11px] font-semibold cursor-pointer shrink-0"
                style={{ background: "var(--surface-2)", border: "1px solid var(--border-strong)" }}
              >
                切换节点
              </button>
            </div>
          ) : hasActiveProfile ? (
            <div className="drag-region glass-card px-3 py-2 flex flex-wrap items-center gap-2.5 flex-1 min-w-0">
              <span
                id="desktopSubBadge"
                className="px-2.5 py-0.5 rounded-full text-[11px] font-semibold shrink-0"
                style={{ background: "var(--surface-3)", color: "var(--ink-2)" }}
              >
                外部订阅
              </span>
              <span className="text-xs font-bold truncate max-w-[220px]">
                {subscription?.profile_name}
              </span>
              <span className="text-[11px] font-mono shrink-0" style={{ color: "var(--ink-3)" }}>
                {subscription?.node_count ?? 0} 节点
              </span>
              {primaryGroup && (
                <span className="text-xs truncate" style={{ color: "var(--ink-2)" }}>
                  {primaryGroup.name} → <span className="font-semibold">{primaryGroup.now || "-"}</span>
                </span>
              )}
              <button
                type="button"
                data-no-drag
                onClick={() => openProxyGroup(primaryGroup?.name)}
                className="no-drag ml-auto px-2.5 py-1 rounded-lg text-[11px] font-semibold cursor-pointer shrink-0"
                style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
              >
                切换节点
              </button>
            </div>
          ) : (
            <div className="drag-region glass-card px-3 py-2 flex flex-wrap items-center gap-2.5 flex-1 min-w-0">
              <span className="text-xs" style={{ color: "var(--ink-3)" }}>
                尚未启用任何订阅配置
              </span>
              <button
                type="button"
                data-no-drag
                onClick={() => setPage("profiles")}
                className="no-drag ml-auto px-2.5 py-1 rounded-lg text-[11px] font-semibold cursor-pointer shrink-0"
                style={{ background: "var(--accent)", color: "#fff" }}
              >
                前往订阅管理
              </button>
            </div>
          )}
        </header>

        <section className="flex-1 overflow-y-auto px-5 py-3 space-y-4">
          {page === "overview" && (
            <OverviewPage
              snapshot={snapshot}
              proxies={proxies}
              aiNow={aiNow}
              mediaNow={mediaNow}
              activeZone={mainNow}
              cfResult={cfResult}
              busy={busy}
              takeoverMode={takeoverMode}
              takeoverBusy={takeoverBusy}
              ledgerBusy={ledgerBusy}
              cfBusy={cfBusy}
              onModeChange={handleModeChange}
              onTakeoverModeChange={handleTakeoverModeChange}
              onRefreshLedger={handleRefreshLedger}
              onRunCfOptimize={handleRunCfOptimize}
              onOpenMigration={handleOpenMigration}
              onGoProfiles={() => {
                setProfilesInitialTab("url");
                setPage("profiles");
              }}
              onGoHubConnect={openHubConnect}
              onOpenProxyGroup={openProxyGroup}
            />
          )}

          {page === "proxies" && (
            <ProxiesPage
              proxies={proxies}
              activeProfileId={subscription?.profile_id ?? null}
              preferredGroup={focusProxyGroup}
              busy={busy}
              onSelect={async (group, target) => {
                try {
                  await desktopApi.selectProxy(group, target);
                  await refreshAll();
                  notify(`已切换 ${group} → ${target}`);
                } catch (e) {
                  notify(String(e));
                }
              }}
              onTestGroup={async (group) => {
                setBusy(true);
                notify(`正在测速 ${group}...`);
                try {
                  const map = await desktopApi.testGroupDelay(group);
                  setProxies(await desktopApi.getProxies());
                  notify(`已完成 ${group} 批量测速`);
                  return map ?? {};
                } catch (e) {
                  notify(String(e));
                  return null;
                } finally {
                  setBusy(false);
                }
              }}
              onTestSingle={async (name) => {
                let ms = 0;
                try {
                  ms = await desktopApi.testSingleProxyDelay(name);
                  notify(`${name}: ${ms > 0 ? `${ms} ms` : "超时"}`);
                } catch {
                  ms = 0;
                  notify(`${name}: 超时`);
                } finally {
                  await desktopApi.getProxies().then(setProxies).catch(() => {});
                }
                return ms;
              }}
            />
          )}

          {page === "profiles" && (
            <ProfilesPage
              profiles={boot?.config.profiles || []}
              activeId={boot?.config.active_profile_id ?? null}
              initialTab={profilesInitialTab}
              busy={busy}
              onImportUrl={async (name, url) => {
                setBusy(true);
                try {
                  await desktopApi.importProfileUrl(name, url);
                  setCfResult(null);
                  setFocusProxyGroup("");
                  await refreshAll();
                  notify("订阅已导入并设为当前活跃配置");
                  return true;
                } catch (e) {
                  notify(String(e));
                  return false;
                } finally {
                  setBusy(false);
                }
              }}
              onImportHubJson={async (rawJson) => {
                setBusy(true);
                try {
                  const msg = await desktopApi.importHubConfigJson(rawJson);
                  setCfResult(null);
                  setFocusProxyGroup("");
                  await refreshAll();
                  notify(msg);
                  return true;
                } catch (e) {
                  notify(String(e));
                  return false;
                } finally {
                  setBusy(false);
                }
              }}
              onRefresh={async (id) => {
                setBusy(true);
                try {
                  await desktopApi.refreshProfile(id);
                  await refreshAll();
                  notify("订阅已刷新");
                } catch (e) {
                  notify(String(e));
                } finally {
                  setBusy(false);
                }
              }}
              onActivate={async (id) => {
                setBusy(true);
                try {
                  await desktopApi.activateProfile(id);
                  setCfResult(null);
                  setFocusProxyGroup("");
                  await refreshAll();
                  notify("已启用所选订阅并完成热重载");
                } catch (e) {
                  notify(String(e));
                } finally {
                  setBusy(false);
                }
              }}
              onDelete={async (id) => {
                setBusy(true);
                try {
                  await desktopApi.deleteProfile(id);
                  setCfResult(null);
                  setFocusProxyGroup("");
                  await refreshAll();
                  notify("已移除订阅");
                } catch (e) {
                  notify(String(e));
                } finally {
                  setBusy(false);
                }
              }}
              onOpenMigration={handleOpenMigration}
            />
          )}

          {page === "connections" && (
            <ConnectionsPage isKuroshio={isKuroshio} onNotify={notify} />
          )}

          {page === "rules" && (
            <RulesPage
              config={boot?.config ?? null}
              dark={boot?.config.theme === "dark"}
              isKuroshio={isKuroshio}
              isHub={isHub}
              primaryGroupName={primaryGroup?.name || "DIRECT"}
              hubWebUrl={snapshot?.hub_web_url || ""}
              onConfigSaved={refreshAll}
              onNotify={notify}
            />
          )}

          {page === "logs" && (
            <LogsPage initialLogs={logs} onNotify={notify} />
          )}

          {page === "settings" && (
            <SettingsPage
              config={boot?.config ?? null}
              mihomo={boot?.mihomo ?? null}
              subscription={subscription}
              hubWebUrl={snapshot?.hub_web_url || ""}
              takeoverBusy={takeoverBusy}
              onRefreshAll={refreshAll}
              onOpenMigration={handleOpenMigration}
              onTakeoverModeChange={handleTakeoverModeChange}
              onNotify={notify}
            />
          )}
        </section>
      </main>

      {showMigration && boot && (
        <MigrationModal
          detection={boot.migration}
          busy={busy}
          onImport={async () => {
            setBusy(true);
            try {
              const cnt = await desktopApi.runMigration();
              setShowMigration(false);
              await refreshAll();
              notify(`已无损导入 ${cnt} 份本地配置`);
            } catch (e) {
              notify(String(e));
            } finally {
              setBusy(false);
            }
          }}
          onDismiss={async () => {
            await desktopApi.dismissMigration();
            setShowMigration(false);
            setBoot({ ...boot, config: { ...boot.config, migration_prompted: true } });
          }}
        />
      )}

      {toast && (
        <div
          key={toast.id}
          id="desktopToast"
          className="ks-toast-in fixed right-5 bottom-5 z-50 px-4 py-2.5 rounded-xl text-xs font-semibold flex items-center gap-2"
          style={{
            background: "var(--surface)",
            color: "var(--ink)",
            border: "1px solid var(--border-strong)",
            boxShadow: "var(--shadow-md)",
            backdropFilter: "blur(18px) saturate(180%)",
            WebkitBackdropFilter: "blur(18px) saturate(180%)",
          }}
        >
          <span
            className="w-2 h-2 rounded-full shrink-0"
            style={{ background: "var(--accent)" }}
          />
          <span>{toast.msg}</span>
        </div>
      )}
    </div>
  );
}
