import { Download, X } from "lucide-react";
import type { MigrationDetection } from "../lib/tauri";

interface Props {
  detection: MigrationDetection;
  busy: boolean;
  onImport: () => void;
  onDismiss: () => void;
}

export function MigrationModal({ detection, busy, onImport, onDismiss }: Props) {
  const hasAny = detection.items.length > 0 || detection.found_legacy_hub;
  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      style={{ background: "rgba(9, 14, 26, 0.42)", backdropFilter: "blur(10px)" }}
    >
      <div className="glass-card w-full max-w-lg p-6 space-y-4">
        <div className="flex items-start justify-between gap-3">
          <div>
            <h2 className="text-base font-bold" style={{ color: "var(--ink)" }}>
              检测到本机已有代理配置
            </h2>
            <p className="text-xs mt-1" style={{ color: "var(--ink-2)" }}>
              Kuroshio 可无损复制以下订阅与 Hub 接入配置到独立目录，绝不改动或删除原客户端文件。
            </p>
          </div>
          <button
            type="button"
            onClick={onDismiss}
            className="ks-ghost-btn p-1.5 rounded-lg cursor-pointer"
            style={{ color: "var(--ink-3)" }}
            aria-label="关闭"
          >
            <X size={16} />
          </button>
        </div>

        <div className="space-y-2 max-h-52 overflow-y-auto">
          {detection.items.map((item, idx) => {
            const sk = item.subscription_kind ?? (item.is_hub ? "kuroshio_hub" : "external");
            const badgeText =
              sk === "kuroshio_hub"
                ? "黑潮 Hub"
                : sk === "kuroshio_cluster"
                  ? "黑潮单集群"
                  : item.kind === "local"
                    ? "本地订阅"
                    : "外部订阅";
            const badgeBg =
              sk === "kuroshio_hub"
                ? "var(--accent-soft)"
                : sk === "kuroshio_cluster"
                  ? "var(--ok-soft)"
                  : "var(--surface-3)";
            const badgeColor =
              sk === "kuroshio_hub"
                ? "var(--accent)"
                : sk === "kuroshio_cluster"
                  ? "var(--ok)"
                  : "var(--ink-2)";
            return (
              <div
                key={`${item.source}-${idx}`}
                className="glass-sub px-3 py-2.5 flex items-center justify-between gap-3 text-xs"
              >
                <div className="min-w-0">
                  <div className="font-semibold truncate" style={{ color: "var(--ink)" }}>
                    {item.label}
                  </div>
                  <div className="mt-0.5 opacity-75 truncate font-mono" style={{ color: "var(--ink-3)" }}>
                    来源：{item.source} · 类型：{badgeText}
                  </div>
                </div>
                <span
                  className="px-2 py-0.5 rounded-full font-semibold shrink-0"
                  style={{ background: badgeBg, color: badgeColor }}
                >
                  {badgeText}
                </span>
              </div>
            );
          })}
          {detection.found_legacy_hub && (
            <div className="glass-sub px-3 py-2.5 text-xs flex items-center justify-between">
              <span className="font-semibold" style={{ color: "var(--ink)" }}>
                旧版 Kuroshio Gateway Hub 配置
              </span>
              <span
                className="px-2 py-0.5 rounded-full font-semibold"
                style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
              >
                ~/.config/kuroshio-client
              </span>
            </div>
          )}
          {!hasAny && (
            <div className="glass-sub px-4 py-6 text-center text-xs" style={{ color: "var(--ink-3)" }}>
              未检测到本机 Clash Verge Rev、Clash Party 或旧版 Kuroshio Gateway 配置。
              可直接前往「订阅管理」粘贴订阅链接或 Hub 网关 JSON。
            </div>
          )}
        </div>

        <div className="flex items-center justify-end gap-2 pt-1">
          <button
            type="button"
            disabled={busy}
            onClick={onDismiss}
            className="px-3.5 py-2 rounded-xl text-xs font-semibold cursor-pointer"
            style={{
              background: "var(--surface-2)",
              color: "var(--ink-2)",
              border: "1px solid var(--border-strong)",
            }}
          >
            {hasAny ? "暂不导入" : "关闭"}
          </button>
          <button
            type="button"
            disabled={busy || !hasAny}
            onClick={onImport}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl text-xs font-semibold text-white cursor-pointer"
            style={{ background: "var(--accent)" }}
          >
            <Download size={14} />
            {busy ? "导入中..." : "一键无损导入"}
          </button>
        </div>
      </div>
    </div>
  );
}
