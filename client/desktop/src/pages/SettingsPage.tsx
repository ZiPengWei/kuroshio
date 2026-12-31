import { useEffect, useState } from "react";
import {
  Cpu,
  Database,
  ExternalLink,
  RefreshCw,
  RotateCcw,
  Shield,
  ShieldCheck,
  ShieldOff,
  Download,
} from "lucide-react";
import {
  desktopApi,
  resolveTakeoverMode,
  type ActiveSubscriptionInfo,
  type DesktopConfig,
  type KernelGeoStatus,
  type MihomoStatus,
  type ServiceStatus,
  type TakeoverMode,
} from "../lib/tauri";

function fmtSize(bytes: number): string {
  if (bytes >= 1_048_576) return `${(bytes / 1_048_576).toFixed(1)} MB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(0)} KB`;
  return `${bytes} B`;
}

function fmtSourceLabel(src: string): string {
  if (src === "updated") return "在线更新";
  if (src === "env") return "环境变量覆盖";
  if (src === "bundled") return "内置离线";
  return src || "未知";
}

interface Props {
  config: DesktopConfig | null;
  mihomo: MihomoStatus | null;
  subscription: ActiveSubscriptionInfo | null;
  hubWebUrl: string;
  takeoverBusy?: boolean;
  onRefreshAll: () => Promise<void>;
  onOpenMigration: () => void;
  onTakeoverModeChange: (mode: TakeoverMode) => Promise<void> | void;
  onNotify: (msg: string) => void;
}

const TAKEOVER_CARDS: {
  id: Exclude<TakeoverMode, "off">;
  title: string;
  badge: string;
  desc: string;
  needsService: boolean;
}[] = [
  {
    id: "system_proxy",
    title: "仅系统代理",
    badge: "轻量默认",
    desc: "常规浏览器与桌面 App 走 :7897，不创建虚拟网卡，零特权开销。",
    needsService: false,
  },
  {
    id: "mixed_tun",
    title: "混合 TUN",
    badge: "推荐",
    desc: "系统代理 + 混合 TUN 兜底（strict-route: false），兼顾终端/UDP、局域网、AirDrop 与企业 VPN。",
    needsService: true,
  },
  {
    id: "global_tun",
    title: "全局 TUN",
    badge: "严格",
    desc: "自动关系统代理，全机流量强制收口至虚拟网卡（strict-route: true），仍遵守 Rule/Global 分流。",
    needsService: true,
  },
];

const TAKEOVER_LABELS: Record<TakeoverMode, string> = {
  off: "已关闭接管",
  system_proxy: "仅系统代理",
  mixed_tun: "混合 TUN",
  global_tun: "全局 TUN",
};

export function SettingsPage({
  config,
  mihomo,
  subscription,
  hubWebUrl,
  takeoverBusy = false,
  onRefreshAll,
  onOpenMigration,
  onTakeoverModeChange,
  onNotify,
}: Props) {
  const [svc, setSvc] = useState<ServiceStatus | null>(null);
  const [kernel, setKernel] = useState<KernelGeoStatus | null>(null);
  const [working, setWorking] = useState<string>("");
  const [delayUrlInput, setDelayUrlInput] = useState<string>(
    config?.delay_test_url || "https://www.gstatic.com/generate_204",
  );

  useEffect(() => {
    setDelayUrlInput(config?.delay_test_url || "https://www.gstatic.com/generate_204");
  }, [config?.delay_test_url]);

  async function refreshStatus() {
    const [s, k] = await Promise.all([
      desktopApi.getServiceStatus().catch(() => null),
      desktopApi.getKernelGeoStatus().catch(() => null),
    ]);
    if (s) setSvc(s);
    if (k) setKernel(k);
  }

  useEffect(() => {
    refreshStatus();
  }, []);

  async function runAction(tag: string, fn: () => Promise<string | void>) {
    setWorking(tag);
    try {
      const msg = await fn();
      await Promise.all([refreshStatus(), onRefreshAll()]);
      if (msg) onNotify(msg);
    } catch (e) {
      onNotify(String(e));
    } finally {
      setWorking("");
    }
  }

  const channel = kernel?.channel || config?.mihomo_channel || "stable";
  const takeoverMode = resolveTakeoverMode(config);
  const serviceInstalled = Boolean(svc?.installed || svc?.reachable);
  const serviceReachable = Boolean(svc?.reachable);
  const isKuroshio = Boolean(subscription?.is_kuroshio);
  const isHub = Boolean(subscription?.is_hub);
  const subTypeLabel = isHub ? "黑潮 Hub 融合订阅" : isKuroshio ? "黑潮单集群订阅" : "外部第三方订阅";

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-3.5 text-xs">
      {/* 卡片 1：流量接管模式与特权守护服务 */}
      <div className="glass-card p-4 space-y-3">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-sm font-bold">
            {serviceReachable ? (
              <ShieldCheck size={16} style={{ color: "var(--ok)" }} />
            ) : (
              <Shield size={16} style={{ color: "var(--ink-3)" }} />
            )}
            流量接管模式与特权守护服务
          </div>
          <span
            id="serviceStatusBadge"
            className="px-2.5 py-0.5 rounded-full text-[11px] font-semibold"
            style={{
              background: serviceReachable ? "var(--ok-soft)" : svc?.installed ? "var(--warn-soft)" : "var(--surface-3)",
              color: serviceReachable ? "var(--ok)" : svc?.installed ? "var(--warn)" : "var(--ink-3)",
            }}
          >
            {serviceReachable ? "服务运行中" : svc?.installed ? "服务未响应" : "服务未安装"}
          </span>
        </div>

        <div className="space-y-2">
          <div className="flex items-center justify-between gap-2">
            <span className="font-semibold" style={{ color: "var(--ink-2)" }}>
              当前接管：
              <span
                id="settingsTakeoverLabel"
                style={{ color: takeoverMode === "off" ? "var(--ink-3)" : "var(--accent)" }}
              >
                {TAKEOVER_LABELS[takeoverMode]}
              </span>
            </span>
            {takeoverMode !== "off" && (
              <button
                type="button"
                id="takeoverOffBtn"
                disabled={working !== "" || takeoverBusy}
                onClick={() => onTakeoverModeChange("off")}
                className="px-2.5 py-0.5 rounded-lg text-[11px] font-semibold cursor-pointer"
                style={{ background: "var(--surface-2)", border: "1px solid var(--border-strong)", color: "var(--ink-2)" }}
              >
                关闭接管
              </button>
            )}
          </div>

          <div className="grid grid-cols-1 gap-2">
            {TAKEOVER_CARDS.map((card) => {
              const active = takeoverMode === card.id;
              const locked = card.needsService && !serviceReachable;
              return (
                <button
                  key={card.id}
                  type="button"
                  data-takeover-card={card.id}
                  data-selected={active ? "true" : "false"}
                  disabled={working !== "" || takeoverBusy}
                  onClick={() => onTakeoverModeChange(card.id)}
                  className="ks-node-card w-full text-left p-2.5 rounded-xl cursor-pointer disabled:opacity-65"
                  style={{
                    background: active ? "var(--accent-soft)" : "var(--surface-2)",
                    border: active ? "1px solid var(--accent)" : "1px solid var(--border)",
                  }}
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-1.5 font-semibold" style={{ color: active ? "var(--accent)" : "var(--ink)" }}>
                      <span>{card.title}</span>
                      <span
                        className="px-1.5 py-0.5 rounded-full text-[10px] font-semibold"
                        style={{
                          background: active ? "var(--accent)" : "var(--surface-3)",
                          color: active ? "#fff" : "var(--ink-3)",
                        }}
                      >
                        {active ? "当前使用" : card.badge}
                      </span>
                    </div>
                    {locked && (
                      <span className="text-[10.5px] font-semibold" style={{ color: "var(--warn)" }}>
                        需安装特权服务
                      </span>
                    )}
                  </div>
                  <div className="text-[11px] mt-1 leading-relaxed" style={{ color: "var(--ink-3)" }}>
                    {card.desc}
                  </div>
                </button>
              );
            })}
          </div>
          <div className="text-[10.5px] leading-relaxed" style={{ color: "var(--ink-3)" }}>
            说明：「接管模式」只决定流量怎么进入内核；进入内核后是否走代理仍由「分流模式（Rule / Global / Direct）」决定，局域网与 VPS IP 始终自动放行防回环。
          </div>
        </div>

        <div className="glass-sub p-2.5 space-y-1">
          <div className="flex justify-between gap-2 text-[11px]">
            <span style={{ color: "var(--ink-3)" }}>IPC 端点</span>
            <span className="font-mono truncate">{svc?.endpoint || "-"}</span>
          </div>
          <div className="flex justify-between gap-2 text-[11px]">
            <span style={{ color: "var(--ink-3)" }}>守护版本</span>
            <span className="font-mono">{svc?.version || "-"}</span>
          </div>
          <div className="leading-relaxed text-[11px] pt-0.5" style={{ color: "var(--ink-2)" }}>
            {svc?.detail || "正在检测系统级特权服务..."}
          </div>
        </div>

        <div className="flex flex-wrap gap-2 pt-1">
          {svc !== null && !serviceInstalled && (
            <button
              type="button"
              id="installServiceBtn"
              disabled={working !== ""}
              onClick={() =>
                runAction("install", async () => {
                  const st = await desktopApi.installPrivilegedService();
                  return st.reachable ? "特权守护服务已安装并就绪" : st.detail;
                })
              }
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl font-semibold text-white cursor-pointer"
              style={{ background: "var(--accent)" }}
            >
              <ShieldCheck size={13} />
              {working === "install" ? "安装中..." : "安装特权服务"}
            </button>
          )}

          {svc !== null && serviceInstalled && (
            <button
              type="button"
              id="uninstallServiceBtn"
              disabled={working !== ""}
              onClick={() =>
                runAction("uninstall", async () => {
                  await desktopApi.uninstallPrivilegedService();
                  return "已卸载特权守护服务";
                })
              }
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl font-semibold cursor-pointer"
              style={{
                background: "var(--err-soft)",
                color: "var(--err)",
              }}
            >
              <ShieldOff size={13} />
              {working === "uninstall" ? "卸载中..." : "卸载特权服务"}
            </button>
          )}

          <button
            type="button"
            id="refreshServiceBtn"
            disabled={working !== ""}
            onClick={() =>
              runAction("refresh", async () => {
                await refreshStatus();
                return "服务与内核状态已刷新";
              })
            }
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl font-semibold cursor-pointer"
            style={{ background: "var(--surface-2)", border: "1px solid var(--border-strong)" }}
          >
            <RefreshCw size={12} className={working === "refresh" ? "ks-spin" : ""} />{" "}
            {working === "refresh" ? "刷新中..." : "刷新状态"}
          </button>
        </div>
      </div>

      {/* 卡片 2：Mihomo 内核更新、渠道与 Geo DB */}
      <div className="glass-card p-4 space-y-3">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-sm font-bold">
            <Cpu size={16} style={{ color: "var(--accent)" }} />
            内置 Mihomo 内核与 Geo 数据库
          </div>
          <span
            id="kernelVersionBadge"
            className="px-2.5 py-0.5 rounded-full text-[11px] font-mono font-semibold"
            style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
          >
            {kernel?.current_version || mihomo?.version || "未知"}
          </span>
        </div>

        <div className="flex items-center justify-between gap-2 flex-wrap">
          <div className="inline-flex p-0.5 rounded-xl gap-0.5" style={{ background: "var(--surface-3)" }}>
            {(["stable", "alpha"] as const).map((ch) => (
              <button
                key={ch}
                type="button"
                data-channel-btn={ch}
                data-active={channel === ch ? "true" : "false"}
                disabled={working !== ""}
                onClick={() =>
                  runAction(`ch-${ch}`, async () => {
                    await desktopApi.setMihomoChannel(ch);
                    return `已切换至 ${ch === "stable" ? "Stable 稳定版" : "Alpha 尝鲜版"}`;
                  })
                }
                className="ks-seg-btn px-3 py-1 rounded-lg font-semibold cursor-pointer"
              >
                {ch === "stable" ? "Stable" : "Alpha"}
              </button>
            ))}
          </div>
          <span className="text-[11px]" style={{ color: "var(--ink-3)" }}>
            来源：{fmtSourceLabel(kernel?.binary_source || mihomo?.binary_source || "")}
          </span>
        </div>

        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            id="updateKernelBtn"
            disabled={working !== ""}
            onClick={() =>
              runAction("update-kernel", async () => {
                const res = await desktopApi.updateMihomoKernel();
                return res.message;
              })
            }
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl font-semibold text-white cursor-pointer"
            style={{ background: "var(--accent)" }}
          >
            <Download size={13} />
            {working === "update-kernel" ? "校验更新中..." : "更新内核 (SHA-256)"}
          </button>

          <button
            type="button"
            id="rollbackKernelBtn"
            disabled={working !== "" || !kernel?.has_rollback}
            onClick={() =>
              runAction("rollback", async () => {
                const res = await desktopApi.rollbackMihomoKernel();
                return res.message;
              })
            }
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl font-semibold cursor-pointer"
            style={{
              background: "var(--surface-2)",
              border: "1px solid var(--border-strong)",
              opacity: !kernel?.has_rollback ? 0.5 : 1,
            }}
          >
            <RotateCcw size={13} />
            {kernel?.rollback_version ? `回滚 (${kernel.rollback_version})` : "回滚上一版本"}
          </button>

          <button
            type="button"
            id="restartKernelBtn"
            disabled={working !== ""}
            onClick={() =>
              runAction("restart", async () => {
                await desktopApi.restartMihomo();
                return "内置 Mihomo 已重启";
              })
            }
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl font-semibold cursor-pointer"
            style={{ background: "var(--surface-2)", border: "1px solid var(--border-strong)" }}
          >
            <RefreshCw size={12} className={working === "restart" ? "ks-spin" : ""} />{" "}
            {working === "restart" ? "重启中..." : "重启内核"}
          </button>
        </div>

        <div className="glass-sub p-3 space-y-2">
          <div className="flex items-center justify-between">
            <span className="inline-flex items-center gap-1.5 font-semibold">
              <Database size={12} style={{ color: "var(--accent)" }} /> Geo 规则数据库
            </span>
            <button
              type="button"
              id="updateGeoBtn"
              disabled={working !== ""}
              onClick={() =>
                runAction("geo", async () => {
                  const list = await desktopApi.updateGeoDatabases();
                  return `已校验并更新 ${list.length} 个 Geo 文件`;
                })
              }
              className="px-2.5 py-1 rounded-lg text-[11px] font-semibold cursor-pointer"
              style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
            >
              {working === "geo" ? "更新中..." : "更新 Geo DB"}
            </button>
          </div>
          <div className="grid grid-cols-2 gap-1.5 text-[11px] font-mono">
            {(kernel?.geo_files || []).map((g) => (
              <div key={g.name} className="flex justify-between px-2 py-1 rounded-lg" style={{ background: "var(--surface-3)" }}>
                <span className="truncate">{g.name}</span>
                <span style={{ color: g.exists ? "var(--ok)" : "var(--warn)" }}>
                  {g.exists ? fmtSize(g.size_bytes) : "缺失"}
                </span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* 卡片 3：端口编排与常规开关 */}
      <div className="glass-card p-4 space-y-2">
        <div className="text-sm font-bold mb-1">端口编排与运行状态</div>
        {(isKuroshio
          ? [
              ["当前订阅类型", subTypeLabel],
              ["内置 Mihomo 混合端口", `:${config?.ports.mixed_port ?? 7897}`],
              ["智能路由端口", `:${config?.ports.smart_port ?? 7898}`],
              ["AI 热连接池端口", `:${config?.ports.ai_accel_port ?? 7899}`],
              ["异构逃生监听端口", `:${config?.ports.hedge_port ?? 7895}`],
              ["本地控制器（仅回环）", `127.0.0.1:${config?.ports.controller_port ?? 19090}`],
              ["内核托管方式", mihomo?.service_managed ? "TUN 特权服务" : "用户态侧车"],
              ["局域网共享 / IPv6", `${config?.allow_lan ? "允许" : "关闭"} / ${config?.ipv6 ? "开启" : "关闭"}`],
            ]
          : [
              ["当前订阅类型", subTypeLabel],
              ["内置 Mihomo 混合端口", `:${config?.ports.mixed_port ?? 7897}`],
              ["本地控制器（仅回环）", `127.0.0.1:${config?.ports.controller_port ?? 19090}`],
              ["内核托管方式", mihomo?.service_managed ? "TUN 特权服务" : "用户态侧车"],
              ["局域网共享 / IPv6", `${config?.allow_lan ? "允许" : "关闭"} / ${config?.ipv6 ? "开启" : "关闭"}`],
            ]
        ).map(([label, val]) => (
          <div key={label} className="flex justify-between py-1 border-b last:border-b-0" style={{ borderColor: "var(--border)" }}>
            <span style={{ color: "var(--ink-3)" }}>{label}</span>
            <span className="font-mono font-semibold">{val}</span>
          </div>
        ))}
        <div className="glass-sub p-3 space-y-2 mt-1">
          <div className="flex items-center justify-between gap-2">
            <span className="font-semibold">测速目标 URL</span>
            <div className="flex flex-wrap gap-1">
              {(
                [
                  ["Google 204", "https://www.gstatic.com/generate_204"],
                  ["Cloudflare 204", "http://cp.cloudflare.com/generate_204"],
                  ["Google HTTP", "http://www.gstatic.com/generate_204"],
                ] as const
              ).map(([label, presetUrl]) => {
                const active = delayUrlInput.trim() === presetUrl;
                return (
                  <button
                    key={label}
                    type="button"
                    data-delay-preset={label}
                    data-active={active ? "true" : "false"}
                    disabled={working !== ""}
                    onClick={() =>
                      runAction("delayUrl", async () => {
                        const saved = await desktopApi.updateDelayTestUrl(presetUrl);
                        setDelayUrlInput(saved);
                        return `测速源已切换：${label}`;
                      })
                    }
                    className="ks-seg-btn px-2 py-0.5 rounded-lg text-[10.5px] font-semibold cursor-pointer"
                  >
                    {label}
                  </button>
                );
              })}
            </div>
          </div>
          <div className="flex gap-1.5">
            <input
              id="delayTestUrlInput"
              value={delayUrlInput}
              onChange={(e) => setDelayUrlInput(e.target.value)}
              placeholder="https://www.gstatic.com/generate_204"
              className="flex-1 min-w-0 px-2.5 py-1 rounded-lg text-[11px] font-mono outline-none"
              style={{ background: "var(--surface)", border: "1px solid var(--border-strong)", color: "var(--ink)" }}
            />
            <button
              type="button"
              id="saveDelayUrlBtn"
              disabled={working !== ""}
              onClick={() =>
                runAction("delayUrl", async () => {
                  const saved = await desktopApi.updateDelayTestUrl(delayUrlInput);
                  setDelayUrlInput(saved);
                  return "测速目标 URL 已保存";
                })
              }
              className="px-3 py-1 rounded-lg text-[11px] font-semibold cursor-pointer shrink-0"
              style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
            >
              {working === "delayUrl" ? "保存中..." : "保存"}
            </button>
          </div>
          <div className="text-[10.5px] leading-relaxed" style={{ color: "var(--ink-3)" }}>
            已启用 unified-delay + 204 校验；首测 ≥260ms 自动二次热测去尖刺（反映 HTTP RTT，非下载带宽）。
          </div>
        </div>

        <div className="flex items-center justify-between gap-2 pt-2">
          <span className="text-[11px]" style={{ color: "var(--ink-3)" }}>
            当前接管：<strong style={{ color: "var(--ink)" }}>{TAKEOVER_LABELS[takeoverMode]}</strong>
          </span>
          <button
            type="button"
            disabled={takeoverBusy}
            onClick={() => onTakeoverModeChange(takeoverMode === "off" ? "system_proxy" : "off")}
            className="px-3 py-1.5 rounded-xl font-semibold cursor-pointer disabled:opacity-70"
            style={{
              background: takeoverMode !== "off" ? "var(--ok-soft)" : "var(--surface-2)",
              color: takeoverMode !== "off" ? "var(--ok)" : "var(--ink)",
              border: "1px solid var(--border-strong)",
            }}
          >
            {takeoverBusy ? "切换中..." : takeoverMode !== "off" ? "关闭全部接管" : "开启仅系统代理"}
          </button>
        </div>
      </div>

      {/* 卡片 4：本地迁移、Hub 区域分流与合规说明 */}
      <div className="glass-card p-4 space-y-3 flex flex-col justify-between">
        <div className="space-y-2.5">
          <div className="text-sm font-bold">迁移、Hub 联动与开源合规</div>
          <div className="leading-relaxed" style={{ color: "var(--ink-2)" }}>
            支持从 Clash Verge Rev、Clash Party 及旧版 Kuroshio Gateway 无损复制订阅配置；
            区域固定域名规则仍统一托管在 Hub 云端，确保多终端配置一致。
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={onOpenMigration}
              className="px-3 py-1.5 rounded-xl font-semibold cursor-pointer"
              style={{ background: "var(--surface-2)", border: "1px solid var(--border-strong)" }}
            >
              重新检测本地迁移
            </button>
            {isHub && hubWebUrl && hubWebUrl.startsWith("https://") && (
              <a
                href={hubWebUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="ks-link-btn inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl font-semibold"
                style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
              >
                <ExternalLink size={12} /> 打开 Hub 区域分流后台
              </a>
            )}
          </div>
        </div>
        <div className="p-2.5 rounded-xl text-[11px] leading-relaxed" style={{ background: "var(--surface-3)", color: "var(--ink-3)" }}>
          开源许可说明：本应用以外部独立 sidecar 进程方式调用 Mihomo（GPL-3.0），
          所有在线更新均强制走 HTTPS 白名单与 SHA-256 摘要校验，支持一键原子回滚。
        </div>
      </div>
    </div>
  );
}
