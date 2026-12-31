import { useMemo, useState } from "react";
import { RefreshCw, ShieldCheck, Zap } from "lucide-react";
import { buildSortedProxyGroups, resolvePrimaryGroup } from "../lib/proxyGroups";
import { filterLedgerGroups, groupVpsLedgerByCluster } from "../lib/vpsLedger";
import {
  resolveTakeoverMode,
  type CfOptimizeResult,
  type DashboardSnapshot,
  type ProxiesResponse,
  type TakeoverMode,
} from "../lib/tauri";

function fmtRate(bps: number): string {
  if (bps >= 1_048_576) return `${(bps / 1_048_576).toFixed(1)} MB/s`;
  if (bps >= 1024) return `${(bps / 1024).toFixed(0)} KB/s`;
  return `${bps} B/s`;
}

function fmtBytes(bytes: number): string {
  if (bytes >= 1_073_741_824) return `${(bytes / 1_073_741_824).toFixed(2)} GB`;
  if (bytes >= 1_048_576) return `${(bytes / 1_048_576).toFixed(1)} MB`;
  return `${(bytes / 1024).toFixed(0)} KB`;
}

interface Props {
  snapshot: DashboardSnapshot | null;
  proxies: ProxiesResponse | null;
  aiNow: string;
  mediaNow: string;
  activeZone?: string;
  cfResult: CfOptimizeResult | null;
  busy: boolean;
  takeoverMode?: TakeoverMode;
  takeoverBusy?: boolean;
  ledgerBusy?: boolean;
  cfBusy?: boolean;
  onModeChange: (mode: "rule" | "global" | "direct") => void;
  onTakeoverModeChange: (mode: TakeoverMode) => void;
  onRefreshLedger: () => void;
  onRunCfOptimize: () => void;
  onOpenMigration: () => void;
  onGoProfiles: () => void;
  onGoHubConnect?: () => void;
  onOpenProxyGroup: (groupName?: string) => void;
}

export function OverviewPage({
  snapshot,
  proxies,
  aiNow,
  mediaNow,
  activeZone = "",
  cfResult,
  busy,
  takeoverMode: takeoverModeProp,
  takeoverBusy = false,
  ledgerBusy = false,
  cfBusy = false,
  onModeChange,
  onTakeoverModeChange,
  onRefreshLedger,
  onRunCfOptimize,
  onOpenMigration,
  onGoProfiles,
  onGoHubConnect,
  onOpenProxyGroup,
}: Props) {
  const [ledgerScope, setLedgerScope] = useState<"all" | "active">("all");
  const isKuroshio = Boolean(snapshot?.subscription?.is_kuroshio);
  const clusterGroups = useMemo(
    () => groupVpsLedgerByCluster(snapshot?.vps_ledger || [], activeZone),
    [snapshot?.vps_ledger, activeZone],
  );
  const visibleLedgerGroups = useMemo(
    () => filterLedgerGroups(clusterGroups, ledgerScope),
    [clusterGroups, ledgerScope],
  );
  const isSingleClusterOnHub = Boolean(
    snapshot?.subscription?.is_hub &&
      snapshot?.hub_configured &&
      snapshot?.hub_is_hub === false,
  );
  const subName = snapshot?.subscription?.profile_name || "未启用订阅";
  const nodeCount = snapshot?.subscription?.node_count ?? 0;
  const sortedGroups = useMemo(() => buildSortedProxyGroups(proxies), [proxies]);
  const primaryGroup = useMemo(() => resolvePrimaryGroup(proxies), [proxies]);
  const visibleGroupCount = sortedGroups.visibleGroups.length;
  const previewGroups = sortedGroups.visibleGroups.slice(0, 6);

  const history = snapshot?.traffic.history || [];
  const maxBps = Math.max(
    1024,
    ...history.map((p) => Math.max(p.down_bps, p.up_bps)),
  );
  const w = 420;
  const h = 110;
  const pointsDown = history.map((p, i) => {
    const x = history.length > 1 ? (i / (history.length - 1)) * w : 0;
    const y = h - 8 - (p.down_bps / maxBps) * (h - 18);
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  });
  const pointsUp = history.map((p, i) => {
    const x = history.length > 1 ? (i / (history.length - 1)) * w : 0;
    const y = h - 8 - (p.up_bps / maxBps) * (h - 18);
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  });
  const lineDown = pointsDown.length ? `M${pointsDown.join(" L")}` : "";
  const areaDown = pointsDown.length
    ? `${lineDown} L${w},${h} L0,${h} Z`
    : "";
  const lineUp = pointsUp.length ? `M${pointsUp.join(" L")}` : "";
  const mode = snapshot?.proxy_mode || "rule";
  const takeoverMode = takeoverModeProp ?? resolveTakeoverMode(null, snapshot);

  return (
    <div className="space-y-3.5">
      {/* 4 Core KPI Glass Cards */}
      {isKuroshio ? (
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
          <div className="glass-card p-4">
            <div className="text-xs" style={{ color: "var(--ink-3)" }}>
              AI 热池 :{snapshot?.gateway.ai_accel_port ?? 7899}
            </div>
            <div className="text-lg font-bold mt-1" style={{ color: "var(--ok)" }}>
              {snapshot?.gateway.ai_active ?? 0} 活跃
            </div>
            <div className="text-[11px] font-mono mt-0.5 truncate" style={{ color: "var(--ink-3)" }}>
              累计 {snapshot?.gateway.ai_total ?? 0} · 逃生胜出 {snapshot?.gateway.hedge_wins ?? 0}
            </div>
          </div>

          <div className="glass-card p-4">
            <div className="text-xs" style={{ color: "var(--ink-3)" }}>
              实时速率 & 连接
            </div>
            <div className="text-lg font-bold mt-1 font-mono" style={{ color: "var(--accent)" }}>
              ↓ {fmtRate(snapshot?.traffic.down_bps ?? 0)}
            </div>
            <div className="text-[11px] font-mono mt-0.5 truncate" style={{ color: "var(--ink-3)" }}>
              ↑ {fmtRate(snapshot?.traffic.up_bps ?? 0)} · {snapshot?.traffic.active_connections ?? 0} 连接
            </div>
          </div>

          <div className="glass-card p-4">
            <div className="text-xs" style={{ color: "var(--ink-3)" }}>
              AI 路由策略
            </div>
            <div className="text-xs font-bold mt-2 truncate">{aiNow}</div>
            <div className="text-[11px] mt-1" style={{ color: "var(--ok)" }}>
              100% 禁用 CF WS
            </div>
          </div>

          <div className="glass-card p-4">
            <div className="text-xs" style={{ color: "var(--ink-3)" }}>
              视频与大流量
            </div>
            <div className="text-xs font-bold mt-2 truncate">{mediaNow}</div>
            <div className="text-[11px] mt-1" style={{ color: "var(--ink-3)" }}>
              CF优选 → 落地直连（零中转）
            </div>
          </div>
        </div>
      ) : (
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
          <div className="glass-card p-4">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs" style={{ color: "var(--ink-3)" }}>当前订阅</span>
              <span
                className="px-2 py-0.5 rounded-full text-[10.5px] font-semibold"
                style={{ background: "var(--surface-3)", color: "var(--ink-2)" }}
              >
                外部订阅
              </span>
            </div>
            <div className="text-sm font-bold mt-1.5 truncate" title={subName}>
              {subName}
            </div>
            <div className="text-[11px] font-mono mt-0.5 truncate" style={{ color: "var(--ink-3)" }}>
              {nodeCount} 节点 · {visibleGroupCount} 策略组
            </div>
          </div>

          <div className="glass-card p-4">
            <div className="text-xs" style={{ color: "var(--ink-3)" }}>
              实时速率 & 连接
            </div>
            <div className="text-lg font-bold mt-1 font-mono" style={{ color: "var(--accent)" }}>
              ↓ {fmtRate(snapshot?.traffic.down_bps ?? 0)}
            </div>
            <div className="text-[11px] font-mono mt-0.5 truncate" style={{ color: "var(--ink-3)" }}>
              ↑ {fmtRate(snapshot?.traffic.up_bps ?? 0)} · {snapshot?.traffic.active_connections ?? 0} 连接
            </div>
          </div>

          <button
            type="button"
            onClick={() => onOpenProxyGroup(primaryGroup?.name)}
            className="glass-card ks-card-interactive p-4 text-left cursor-pointer"
          >
            <div className="text-xs" style={{ color: "var(--ink-3)" }}>
              当前默认出口
            </div>
            <div className="text-xs font-bold mt-2 truncate">
              {primaryGroup?.now || "未选择"}
            </div>
            <div className="text-[11px] mt-1 truncate" style={{ color: "var(--accent)" }}>
              {primaryGroup ? `${primaryGroup.name} · 点击切换` : "前往代理页查看"}
            </div>
          </button>

          <div className="glass-card p-4">
            <div className="text-xs" style={{ color: "var(--ink-3)" }}>
              运行模式 & 端口
            </div>
            <div className="text-lg font-bold mt-1 font-mono">
              :{snapshot?.mihomo.mixed_port ?? 7897}
            </div>
            <div className="text-[11px] font-mono mt-0.5 truncate" style={{ color: "var(--ink-3)" }}>
              {snapshot?.mihomo.service_managed ? "TUN 特权托管" : "用户态侧车"} · {snapshot?.mihomo.version || "-"}
            </div>
          </div>
        </div>
      )}

      {/* Live Throughput Chart + Hub VPS Ledger / External Group Overview */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
        <div className="glass-card p-4 space-y-2.5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-bold">实时吞吐趋势（峰值 {fmtRate(maxBps)}）</span>
            <span className="text-[11px] font-mono" style={{ color: "var(--ink-3)" }}>
              累计 ↓ {fmtBytes(snapshot?.traffic.download_total ?? 0)}
            </span>
          </div>
          <svg viewBox={`0 0 ${w} ${h}`} className="w-full h-28" id="overviewTrafficSvg">
            <defs>
              <linearGradient id="ksAreaGrad" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="var(--accent)" stopOpacity="0.34" />
                <stop offset="100%" stopColor="var(--accent)" stopOpacity="0.02" />
              </linearGradient>
            </defs>
            <line x1="0" y1={h * 0.3} x2={w} y2={h * 0.3} stroke="var(--border-strong)" strokeDasharray="3 4" strokeOpacity="0.45" />
            <line x1="0" y1={h * 0.65} x2={w} y2={h * 0.65} stroke="var(--border-strong)" strokeDasharray="3 4" strokeOpacity="0.45" />
            {areaDown && <path d={areaDown} fill="url(#ksAreaGrad)" />}
            {lineDown && (
              <path d={lineDown} fill="none" stroke="var(--accent)" strokeWidth="2.2" strokeLinejoin="round" />
            )}
            {lineUp && (
              <path d={lineUp} fill="none" stroke="var(--ok)" strokeWidth="1.5" strokeDasharray="4 3" />
            )}
          </svg>
          <div className="flex items-center justify-between text-[11px]" style={{ color: "var(--ink-3)" }}>
            <span>实线：下行 · 虚线：上行（近 60s）</span>
            {isKuroshio ? (
              <span className="font-mono">AI 活跃连接：{snapshot?.traffic.ai_connections ?? 0}</span>
            ) : (
              <span className="font-mono">
                累计 ↑ {fmtBytes(snapshot?.traffic.upload_total ?? 0)} · 活跃 {snapshot?.traffic.active_connections ?? 0} 连接
              </span>
            )}
          </div>
        </div>

        {isKuroshio ? (
          <div className="glass-card p-4 space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs font-bold">
                {isSingleClusterOnHub ? "VPS 流量账本（仅单集群）" : "Hub 聚合 VPS 流量账本"}
              </span>
              <div className="flex items-center gap-1.5">
                {clusterGroups.length > 1 && (
                  <div
                    className="inline-flex p-0.5 rounded-lg gap-0.5"
                    style={{ background: "var(--surface-3)" }}
                  >
                    {(
                      [
                        ["all", "全部"],
                        ["active", "当前专区"],
                      ] as const
                    ).map(([id, label]) => (
                      <button
                        key={id}
                        type="button"
                        data-ledger-scope={id}
                        data-active={ledgerScope === id ? "true" : "false"}
                        onClick={() => setLedgerScope(id)}
                        className="ks-seg-btn px-2 py-0.5 rounded-md text-[10.5px] font-semibold cursor-pointer"
                      >
                        {label}
                      </button>
                    ))}
                  </div>
                )}
                <button
                  type="button"
                  id="refreshLedgerBtn"
                  disabled={ledgerBusy}
                  onClick={
                    snapshot?.hub_configured
                      ? onRefreshLedger
                      : onGoHubConnect || onGoProfiles
                  }
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-[11px] font-semibold cursor-pointer"
                  style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
                >
                  <RefreshCw size={11} className={ledgerBusy ? "ks-spin" : ""} />
                  {snapshot?.hub_configured ? (ledgerBusy ? "刷新中..." : "刷新账本") : "接入 Hub"}
                </button>
              </div>
            </div>
            {isSingleClusterOnHub && (
              <div
                id="singleClusterLedgerHint"
                className="flex flex-wrap items-center justify-between gap-2 px-2.5 py-1.5 rounded-lg text-[11px]"
                style={{ background: "var(--warn-soft)", color: "var(--warn)" }}
              >
                <span className="min-w-0">
                  当前账本仅连单集群（{snapshot?.hub_source_host || "旧版控制台"}），切换专区不会显示其它集群
                </span>
                <button
                  type="button"
                  onClick={onGoHubConnect || onGoProfiles}
                  className="px-2 py-0.5 rounded-md text-[10.5px] font-semibold shrink-0 cursor-pointer"
                  style={{ background: "var(--surface-2)", color: "var(--warn)", border: "1px solid currentColor" }}
                >
                  接入 Hub
                </button>
              </div>
            )}
            {visibleLedgerGroups.length > 0 ? (
              <div className="space-y-3 max-h-[300px] overflow-y-auto pr-0.5" id="vpsLedgerList">
                {visibleLedgerGroups.map((g) => (
                  <div key={g.clusterId} className="space-y-2" data-ledger-cluster={g.clusterId}>
                    {clusterGroups.length > 1 && (
                      <div className="flex items-center justify-between gap-2 text-[11px]">
                        <div className="flex items-center gap-1.5 min-w-0">
                          <span className="font-semibold truncate" style={{ color: "var(--ink)" }}>
                            {g.title}
                          </span>
                          <span className="font-mono" style={{ color: "var(--ink-3)" }}>
                            {g.nodes.length}
                          </span>
                        </div>
                        {g.isActiveZone && (
                          <span
                            data-active-zone-cluster="true"
                            className="px-1.5 py-0.5 rounded-full text-[10px] font-semibold shrink-0"
                            style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
                          >
                            当前专区
                          </span>
                        )}
                      </div>
                    )}
                    <div className="space-y-2">
                      {g.nodes.map((n) => {
                        const isUnlimited = n.mode === "unlimited" || n.quota_gb <= 0;
                        const barColor =
                          n.pct >= 85 ? "var(--err)" : n.pct >= 65 ? "var(--warn)" : "var(--accent)";
                        return (
                          <div key={n.id} className="space-y-1">
                            <div className="flex justify-between text-xs gap-2">
                              <span className="truncate font-medium" style={{ color: "var(--ink-2)" }}>
                                {n.displayLabel}
                              </span>
                              <span className="font-mono shrink-0">
                                {isUnlimited
                                  ? `${n.used_gb.toFixed(2)} GB · 不限`
                                  : `${n.used_gb.toFixed(2)} / ${n.quota_gb.toFixed(n.quota_gb < 1 ? 2 : 0)} GB (${n.pct.toFixed(0)}%)`}
                              </span>
                            </div>
                            <div className="h-1.5 rounded-full overflow-hidden" style={{ background: "var(--surface-3)" }}>
                              <div
                                className="h-full rounded-full transition-all"
                                style={{
                                  width: `${isUnlimited ? 16 : Math.min(100, Math.max(2, n.pct))}%`,
                                  background: isUnlimited ? "var(--ok)" : barColor,
                                }}
                              />
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <div className="text-xs py-6 text-center" style={{ color: "var(--ink-3)" }}>
                尚未拉取到 VPS 流量账本，请在「订阅管理」中粘贴 Hub 网关 JSON 一键接入。
              </div>
            )}
          </div>
        ) : (
          <div className="glass-card p-4 space-y-2.5">
            <div className="flex items-center justify-between">
              <span className="text-xs font-bold">当前订阅策略概览</span>
              <button
                type="button"
                id="manageProfilesQuickBtn"
                onClick={() => onOpenProxyGroup(primaryGroup?.name)}
                className="px-2.5 py-1 rounded-lg text-[11px] font-semibold cursor-pointer"
                style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
              >
                全部策略组
              </button>
            </div>
            {previewGroups.length > 0 ? (
              <div className="space-y-1.5" id="externalGroupOverviewList">
                {previewGroups.map((g) => (
                  <button
                    key={g.name}
                    type="button"
                    onClick={() => onOpenProxyGroup(g.name)}
                    className="w-full glass-sub ks-list-row px-3 py-1.5 flex items-center justify-between gap-2 text-xs cursor-pointer text-left"
                  >
                    <span className="font-semibold truncate">{g.name}</span>
                    <span className="font-mono text-[11px] truncate max-w-[55%]" style={{ color: "var(--accent)" }}>
                      {g.now || "-"}
                    </span>
                  </button>
                ))}
              </div>
            ) : (
              <div className="text-xs py-6 text-center" style={{ color: "var(--ink-3)" }}>
                尚未加载到策略组，请先在「订阅管理」导入并启用订阅。
              </div>
            )}
          </div>
        )}
      </div>

      {/* Mode Switch + Takeover Mode + Actions */}
      <div className="glass-card p-3.5 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3 flex-wrap">
          <div className="flex items-center gap-2">
            <span className="text-xs font-semibold" style={{ color: "var(--ink-3)" }}>
              分流
            </span>
            <div className="inline-flex p-0.5 rounded-xl gap-0.5" style={{ background: "var(--surface-3)" }}>
              {(["rule", "global", "direct"] as const).map((m) => (
                <button
                  key={m}
                  type="button"
                  data-mode-btn={m}
                  data-active={mode === m ? "true" : "false"}
                  onClick={() => onModeChange(m)}
                  className="ks-seg-btn px-2.5 py-1 rounded-lg text-xs font-semibold cursor-pointer"
                >
                  {m === "rule" ? "Rule 规则" : m === "global" ? "Global 全局" : "Direct 直连"}
                </button>
              ))}
            </div>
          </div>

          <div className="flex items-center gap-2">
            <span className="text-xs font-semibold" style={{ color: "var(--ink-3)" }}>
              接管
            </span>
            <div className="inline-flex p-0.5 rounded-xl gap-0.5" style={{ background: "var(--surface-3)" }}>
              {(
                [
                  ["system_proxy", "仅系统代理"],
                  ["mixed_tun", "混合 TUN"],
                  ["global_tun", "全局 TUN"],
                ] as const
              ).map(([id, label]) => (
                <button
                  key={id}
                  type="button"
                  data-overview-takeover={id}
                  data-active={takeoverMode === id ? "true" : "false"}
                  disabled={takeoverBusy}
                  onClick={() => onTakeoverModeChange(takeoverMode === id ? "off" : id)}
                  className="ks-seg-btn px-2.5 py-1 rounded-lg text-xs font-semibold cursor-pointer disabled:opacity-60"
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          <span className="text-[11px] font-mono hidden xl:inline" style={{ color: "var(--ink-3)" }}>
            <ShieldCheck size={12} className="inline mr-1" style={{ color: "var(--ok)" }} />
            {isKuroshio
              ? `:${snapshot?.mihomo.mixed_port ?? 7897} / :${snapshot?.gateway.smart_port ?? 7898} / :${snapshot?.gateway.ai_accel_port ?? 7899} / :${snapshot?.gateway.hedge_port ?? 7895}`
              : `混合端口 :${snapshot?.mihomo.mixed_port ?? 7897}`}
          </span>
        </div>

        <div className="flex items-center gap-2 flex-wrap">
          {isKuroshio && cfResult && (
            <span
              id="cfOptResultBadge"
              className="px-2.5 py-1 rounded-full text-[11px] font-mono font-semibold"
              style={{ background: "var(--ok-soft)", color: "var(--ok)" }}
            >
              {cfResult.best_ip ? `${cfResult.best_ip} (${cfResult.best_rtt_ms?.toFixed(1)} ms)` : cfResult.message}
            </span>
          )}
          <button
            type="button"
            onClick={onOpenMigration}
            className="px-3 py-1.5 rounded-xl text-xs font-semibold cursor-pointer"
            style={{ background: "var(--surface-2)", border: "1px solid var(--border-strong)" }}
          >
            本地迁移
          </button>
          {isKuroshio ? (
            <button
              type="button"
              id="cfOptimizeBtn"
              disabled={busy || cfBusy}
              onClick={onRunCfOptimize}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-semibold text-white cursor-pointer"
              style={{ background: "var(--accent)" }}
            >
              {cfBusy ? <RefreshCw size={13} className="ks-spin" /> : <Zap size={13} />}
              {cfBusy ? "测速中..." : "CF 优选测速"}
            </button>
          ) : (
            <button
              type="button"
              id="manageProfilesBtn"
              onClick={onGoProfiles}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-semibold text-white cursor-pointer"
              style={{ background: "var(--accent)" }}
            >
              管理订阅
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
