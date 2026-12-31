import { useEffect, useState } from "react";
import { RefreshCw, Trash2 } from "lucide-react";
import type { ProfileItem } from "../lib/tauri";

interface Props {
  profiles: ProfileItem[];
  activeId: string | null;
  initialTab?: "url" | "hub";
  busy: boolean;
  onImportUrl: (name: string, url: string) => Promise<boolean>;
  onImportHubJson: (rawJson: string) => Promise<boolean>;
  onRefresh: (id: string) => Promise<void> | void;
  onActivate: (id: string) => Promise<void> | void;
  onDelete: (id: string) => Promise<void> | void;
  onOpenMigration: () => void;
}

function profileSourceBadge(p: ProfileItem): { label: string; bg: string; color: string } {
  const sk = p.subscription_kind ?? (p.is_hub ? "kuroshio_hub" : p.kind === "kuroshio" ? "kuroshio_cluster" : "external");
  if (sk === "kuroshio_hub") {
    return { label: "黑潮 Hub", bg: "var(--accent-soft)", color: "var(--accent)" };
  }
  if (sk === "kuroshio_cluster") {
    return { label: "黑潮单集群", bg: "var(--ok-soft)", color: "var(--ok)" };
  }
  if (p.kind === "local") {
    return { label: "本地订阅", bg: "var(--surface-3)", color: "var(--ink-2)" };
  }
  return { label: "外部订阅", bg: "var(--surface-3)", color: "var(--ink-2)" };
}

export function ProfilesPage({
  profiles,
  activeId,
  initialTab = "url",
  busy,
  onImportUrl,
  onImportHubJson,
  onRefresh,
  onActivate,
  onDelete,
  onOpenMigration,
}: Props) {
  const [tab, setTab] = useState<"url" | "hub">(initialTab);
  useEffect(() => {
    setTab(initialTab);
  }, [initialTab]);
  const [name, setName] = useState("");
  const [url, setUrl] = useState("");
  const [hubJson, setHubJson] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [pendingAction, setPendingAction] = useState<{ id: string; kind: "refresh" | "activate" | "delete" } | null>(null);

  async function submitUrl(e: React.FormEvent) {
    e.preventDefault();
    if (!url.trim() || submitting) return;
    setSubmitting(true);
    try {
      const ok = await onImportUrl(name.trim(), url.trim());
      if (ok) {
        setName("");
        setUrl("");
      }
    } finally {
      setSubmitting(false);
    }
  }

  async function submitHub(e: React.FormEvent) {
    e.preventDefault();
    if (!hubJson.trim() || submitting) return;
    setSubmitting(true);
    try {
      const ok = await onImportHubJson(hubJson.trim());
      if (ok) {
        setHubJson("");
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="space-y-3.5">
      <div className="glass-card p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="inline-flex p-0.5 rounded-xl gap-1" style={{ background: "var(--surface-3)" }}>
            <button
              type="button"
              data-import-tab="url"
              data-active={tab === "url" ? "true" : "false"}
              onClick={() => setTab("url")}
              className="ks-seg-btn px-3 py-1 rounded-lg text-xs font-semibold cursor-pointer"
            >
              订阅链接导入
            </button>
            <button
              type="button"
              data-import-tab="hub"
              data-active={tab === "hub" ? "true" : "false"}
              onClick={() => setTab("hub")}
              className="ks-seg-btn px-3 py-1 rounded-lg text-xs font-semibold cursor-pointer"
            >
              Hub 网关 JSON 一键接入
            </button>
          </div>
          <button
            type="button"
            onClick={onOpenMigration}
            className="px-3 py-1.5 rounded-xl text-xs font-semibold cursor-pointer"
            style={{ background: "var(--surface-2)", border: "1px solid var(--border-strong)" }}
          >
            检测本机 Clash Verge / Party
          </button>
        </div>

        {tab === "url" ? (
          <form onSubmit={submitUrl} className="flex flex-wrap items-center gap-2.5">
            <input
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="订阅名称（如 Kuroshio Hub）"
              className="glass-sub px-3 py-2 text-xs outline-none w-48"
            />
            <input
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="粘贴 Clash / Hub 订阅 URL..."
              className="glass-sub px-3 py-2 text-xs font-mono outline-none flex-1 min-w-[220px]"
              required
            />
            <button
              type="submit"
              disabled={busy || submitting}
              className="px-4 py-2 rounded-xl text-xs font-semibold text-white cursor-pointer"
              style={{ background: "var(--accent)" }}
            >
              {submitting ? "导入中..." : "导入订阅"}
            </button>
          </form>
        ) : (
          <form onSubmit={submitHub} className="space-y-2.5">
            <textarea
              id="hubJsonInput"
              value={hubJson}
              onChange={(e) => setHubJson(e.target.value)}
              placeholder='粘贴 CF Hub「融合订阅 → 复制网关配置 JSON」内容...'
              className="glass-sub w-full h-28 px-3 py-2 text-xs font-mono outline-none resize-y"
              required
            />
            <div className="flex justify-between items-center text-[11px]" style={{ color: "var(--ink-3)" }}>
              <span>自动校验证书与 HTTPS 协议，保存账本凭据并拉取融合订阅</span>
              <button
                type="submit"
                id="hubJsonSubmitBtn"
                disabled={busy || submitting}
                className="px-4 py-1.5 rounded-xl text-xs font-semibold text-white cursor-pointer"
                style={{ background: "var(--accent)" }}
              >
                {submitting ? "接入中..." : "接入 Hub 融合订阅"}
              </button>
            </div>
          </form>
        )}
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
        {profiles.map((p) => {
          const active = activeId === p.id;
          const badge = profileSourceBadge(p);
          return (
            <div
              key={p.id}
              data-profile-card={p.id}
              className="glass-card p-4 space-y-2"
              style={active ? { borderColor: "var(--accent)" } : undefined}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-sm font-bold truncate">{p.name}</span>
                <div className="flex items-center gap-1.5 shrink-0">
                  <span
                    className="px-2 py-0.5 rounded-full text-[11px] font-semibold"
                    style={{ background: badge.bg, color: badge.color }}
                  >
                    {badge.label}
                  </span>
                  {active && (
                    <span
                      className="px-2 py-0.5 rounded-full text-[11px] font-semibold"
                      style={{ background: "var(--ok-soft)", color: "var(--ok)" }}
                    >
                      使用中
                    </span>
                  )}
                </div>
              </div>
              <div className="text-xs font-mono truncate" style={{ color: "var(--ink-3)" }}>
                节点数：{p.node_count} · 更新：{p.updated_at ? new Date(p.updated_at * 1000).toLocaleString("zh-CN", { hour12: false }) : "-"}
              </div>
              <div className="flex items-center gap-2 pt-1 flex-wrap">
                {!active && (
                  <button
                    type="button"
                    disabled={busy || pendingAction !== null}
                    onClick={async () => {
                      setPendingAction({ id: p.id, kind: "activate" });
                      try {
                        await onActivate(p.id);
                      } finally {
                        setPendingAction(null);
                      }
                    }}
                    className="px-3 py-1 rounded-lg text-xs font-semibold cursor-pointer"
                    style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
                  >
                    {pendingAction?.id === p.id && pendingAction.kind === "activate" ? "启用中..." : "启用"}
                  </button>
                )}
                {p.url && (
                  <button
                    type="button"
                    data-refresh-profile={p.id}
                    disabled={busy || pendingAction !== null}
                    onClick={async () => {
                      setPendingAction({ id: p.id, kind: "refresh" });
                      try {
                        await onRefresh(p.id);
                      } finally {
                        setPendingAction(null);
                      }
                    }}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-xs font-semibold cursor-pointer"
                    style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
                  >
                    <RefreshCw
                      size={12}
                      className={pendingAction?.id === p.id && pendingAction.kind === "refresh" ? "ks-spin" : ""}
                    />{" "}
                    {pendingAction?.id === p.id && pendingAction.kind === "refresh" ? "更新中..." : "立即更新"}
                  </button>
                )}
                <button
                  type="button"
                  disabled={busy || pendingAction !== null}
                  onClick={async () => {
                    setPendingAction({ id: p.id, kind: "delete" });
                    try {
                      await onDelete(p.id);
                    } finally {
                      setPendingAction(null);
                    }
                  }}
                  className="ks-ghost-btn ks-ghost-danger inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-xs font-semibold cursor-pointer"
                  style={{ color: "var(--err)" }}
                >
                  <Trash2 size={12} />{" "}
                  {pendingAction?.id === p.id && pendingAction.kind === "delete" ? "移除中..." : "移除"}
                </button>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
