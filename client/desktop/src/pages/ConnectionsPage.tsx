import { useEffect, useMemo, useState } from "react";
import { Pause, Play, Search, Trash2, XCircle } from "lucide-react";
import { desktopApi, type ConnectionItem } from "../lib/tauri";

type FilterKind = "all" | "ai" | "media" | "proxy" | "direct" | "other";
type SortKind = "traffic" | "duration" | "latest";

function fmtBytes(n: number): string {
  if (n >= 1_073_741_824) return `${(n / 1_073_741_824).toFixed(2)} GB`;
  if (n >= 1_048_576) return `${(n / 1_048_576).toFixed(1)} MB`;
  if (n >= 1024) return `${(n / 1024).toFixed(0)} KB`;
  return `${n} B`;
}

function fmtElapsed(iso: string): string {
  const start = Date.parse(iso);
  if (Number.isNaN(start)) return "-";
  const sec = Math.max(0, Math.floor((Date.now() - start) / 1000));
  if (sec >= 3600) return `${Math.floor(sec / 3600)}h${Math.floor((sec % 3600) / 60)}m`;
  if (sec >= 60) return `${Math.floor(sec / 60)}m${sec % 60}s`;
  return `${sec}s`;
}

function classifyConn(c: ConnectionItem, isKuroshio: boolean): FilterKind {
  const chainText = (c.chains || []).join(" ");
  if (chainText.includes("DIRECT")) return "direct";
  if (!isKuroshio) return "proxy";
  if (chainText.includes("AI") || chainText.includes("🤖") || chainText.includes("🛡️")) return "ai";
  if (chainText.includes("视频") || chainText.includes("📺")) return "media";
  return "other";
}

interface Props {
  isKuroshio?: boolean;
  onNotify: (msg: string) => void;
}

export function ConnectionsPage({ isKuroshio = true, onNotify }: Props) {
  const [items, setItems] = useState<ConnectionItem[]>([]);
  const [uploadTotal, setUploadTotal] = useState(0);
  const [downloadTotal, setDownloadTotal] = useState(0);
  const [paused, setPaused] = useState(false);
  const [closingAll, setClosingAll] = useState(false);
  const [filter, setFilter] = useState<FilterKind>("all");
  const [sortBy, setSortBy] = useState<SortKind>("traffic");
  const [query, setQuery] = useState("");
  const [limit, setLimit] = useState(120);

  async function pull() {
    try {
      const res = await desktopApi.getConnections();
      setItems(res.connections || []);
      setUploadTotal(res.uploadTotal || 0);
      setDownloadTotal(res.downloadTotal || 0);
    } catch {
      // 内核未就绪时静默等待下轮轮询
    }
  }

  useEffect(() => {
    pull();
    if (paused) return;
    const t = setInterval(pull, 2000);
    return () => clearInterval(t);
  }, [paused]);

  useEffect(() => {
    setFilter("all");
  }, [isKuroshio]);

  const counts = useMemo(() => {
    const map = { all: items.length, ai: 0, media: 0, proxy: 0, direct: 0, other: 0 };
    for (const c of items) map[classifyConn(c, isKuroshio)] += 1;
    return map;
  }, [items, isKuroshio]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    const list = items.filter((c) => {
      if (filter !== "all" && classifyConn(c, isKuroshio) !== filter) return false;
      if (!q) return true;
      const hay = [
        c.metadata?.host,
        c.metadata?.destinationIP,
        c.metadata?.process,
        c.rule,
        c.rulePayload,
        ...(c.chains || []),
      ]
        .filter(Boolean)
        .join(" ")
        .toLowerCase();
      return hay.includes(q);
    });
    list.sort((a, b) => {
      if (sortBy === "traffic") return b.download + b.upload - (a.download + a.upload);
      if (sortBy === "duration") return Date.parse(a.start) - Date.parse(b.start);
      return Date.parse(b.start) - Date.parse(a.start);
    });
    return list;
  }, [items, filter, query, sortBy, isKuroshio]);

  async function handleCloseOne(id: string) {
    try {
      await desktopApi.closeConnection(id);
      setItems((cur) => cur.filter((x) => x.id !== id));
      onNotify("连接已断开");
    } catch (e) {
      onNotify(String(e));
    }
  }

  async function handleCloseAll() {
    if (closingAll) return;
    setClosingAll(true);
    try {
      await desktopApi.closeAllConnections();
      setItems([]);
      onNotify("已断开全部活跃连接");
    } catch (e) {
      onNotify(String(e));
    } finally {
      setClosingAll(false);
    }
  }

  return (
    <div className="space-y-3">
      {/* 汇总条 */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
        <div className="glass-card p-3">
          <div className="text-[11px]" style={{ color: "var(--ink-3)" }}>活跃连接</div>
          <div className="text-lg font-bold font-mono" id="connActiveCount">{counts.all}</div>
        </div>
        <div className="glass-card p-3">
          <div className="text-[11px]" style={{ color: "var(--ink-3)" }}>
            {isKuroshio ? "AI 链路" : "代理连接"}
          </div>
          <div className="text-lg font-bold font-mono" style={{ color: "var(--ok)" }}>
            {isKuroshio ? counts.ai : counts.proxy}
          </div>
        </div>
        <div className="glass-card p-3">
          <div className="text-[11px]" style={{ color: "var(--ink-3)" }}>累计上传</div>
          <div className="text-lg font-bold font-mono">{fmtBytes(uploadTotal)}</div>
        </div>
        <div className="glass-card p-3">
          <div className="text-[11px]" style={{ color: "var(--ink-3)" }}>累计下载</div>
          <div className="text-lg font-bold font-mono" style={{ color: "var(--accent)" }}>{fmtBytes(downloadTotal)}</div>
        </div>
      </div>

      {/* 筛选与操作栏 */}
      <div className="glass-card p-3 flex flex-wrap items-center gap-2">
        <div className="inline-flex p-0.5 rounded-xl gap-0.5" style={{ background: "var(--surface-3)" }}>
          {(isKuroshio
            ? ([
                ["all", "全部"],
                ["ai", "AI"],
                ["media", "视频"],
                ["direct", "直连"],
                ["other", "其他"],
              ] as [FilterKind, string][])
            : ([
                ["all", "全部"],
                ["proxy", "代理"],
                ["direct", "直连"],
              ] as [FilterKind, string][])
          ).map(([k, label]) => (
            <button
              key={k}
              type="button"
              data-conn-filter={k}
              data-active={filter === k ? "true" : "false"}
              onClick={() => setFilter(k)}
              className="ks-seg-btn px-2.5 py-1 rounded-lg text-xs font-semibold cursor-pointer"
            >
              {label} ({counts[k]})
            </button>
          ))}
        </div>

        <div className="relative flex-1 min-w-[180px]">
          <Search size={13} className="absolute left-2.5 top-1/2 -translate-y-1/2" style={{ color: "var(--ink-3)" }} />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="搜索域名 / 进程 / 节点链 / 规则"
            className="w-full pl-8 pr-3 py-1.5 rounded-xl text-xs outline-none"
            style={{ background: "var(--surface-2)", border: "1px solid var(--border-strong)", color: "var(--ink)" }}
          />
        </div>

        <select
          value={sortBy}
          onChange={(e) => setSortBy(e.target.value as SortKind)}
          className="px-2.5 py-1.5 rounded-xl text-xs font-semibold outline-none cursor-pointer"
          style={{ background: "var(--surface-2)", border: "1px solid var(--border-strong)", color: "var(--ink)" }}
        >
          <option value="traffic">按流量排序</option>
          <option value="duration">按时长排序</option>
          <option value="latest">按最新排序</option>
        </select>

        <button
          type="button"
          id="connPauseBtn"
          onClick={() => {
            const next = !paused;
            setPaused(next);
            onNotify(next ? "已暂停连接刷新" : "已恢复连接实时刷新");
          }}
          className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-xl text-xs font-semibold cursor-pointer"
          style={{
            background: paused ? "var(--warn-soft)" : "var(--surface-2)",
            border: `1px solid ${paused ? "transparent" : "var(--border-strong)"}`,
            color: paused ? "var(--warn)" : "var(--ink)",
          }}
        >
          {paused ? <Play size={12} /> : <Pause size={12} />}
          {paused ? "恢复" : "暂停"}
        </button>

        <button
          type="button"
          id="closeAllConnBtn"
          disabled={closingAll}
          onClick={handleCloseAll}
          className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-xl text-xs font-semibold cursor-pointer"
          style={{ background: "var(--err-soft)", color: "var(--err)" }}
        >
          <Trash2 size={12} /> {closingAll ? "断开中..." : "全部断开"}
        </button>
      </div>

      {/* 连接表 */}
      <div className="glass-card overflow-hidden">
        <div className="overflow-x-auto max-h-[460px] overflow-y-auto">
          <table className="w-full text-xs border-collapse">
            <thead className="sticky top-0" style={{ background: "var(--surface)", borderBottom: "1px solid var(--border-strong)" }}>
              <tr style={{ color: "var(--ink-3)" }}>
                <th className="text-left px-3 py-2 font-semibold">目标主机 / 进程</th>
                <th className="text-left px-3 py-2 font-semibold">命中规则</th>
                <th className="text-left px-3 py-2 font-semibold">代理链路</th>
                <th className="text-right px-3 py-2 font-semibold">↑ / ↓</th>
                <th className="text-right px-3 py-2 font-semibold">时长</th>
                <th className="text-right px-3 py-2 font-semibold">操作</th>
              </tr>
            </thead>
            <tbody>
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={6} className="text-center py-8" style={{ color: "var(--ink-3)" }}>
                    当前无匹配连接
                  </td>
                </tr>
              ) : (
                filtered.slice(0, limit).map((c) => {
                  const host = c.metadata?.host || c.metadata?.destinationIP || "-";
                  const port = c.metadata?.destinationPort ? `:${c.metadata.destinationPort}` : "";
                  const chain = (c.chains || [])[0] || "-";
                  const kind = classifyConn(c, isKuroshio);
                  return (
                    <tr key={c.id} className="ks-table-row border-b" style={{ borderColor: "var(--border)" }}>
                      <td className="px-3 py-2 max-w-[230px]">
                        <div className="font-mono font-semibold truncate">{host}{port}</div>
                        <div className="text-[11px] truncate" style={{ color: "var(--ink-3)" }}>
                          {c.metadata?.process || "unknown"} · {c.metadata?.network?.toUpperCase() || "TCP"}
                        </div>
                      </td>
                      <td className="px-3 py-2 max-w-[160px]">
                        <span
                          className="inline-block px-2 py-0.5 rounded-full text-[10.5px] font-semibold truncate max-w-full"
                          style={{
                            background: kind === "ai" ? "var(--ok-soft)" : kind === "media" ? "var(--accent-soft)" : "var(--surface-3)",
                            color: kind === "ai" ? "var(--ok)" : kind === "media" ? "var(--accent)" : "var(--ink-2)",
                          }}
                        >
                          {c.rule}{c.rulePayload ? ` · ${c.rulePayload}` : ""}
                        </span>
                      </td>
                      <td className="px-3 py-2 max-w-[240px] truncate" style={{ color: "var(--ink-2)" }} title={(c.chains || []).join(" → ")}>
                        {chain}
                      </td>
                      <td className="px-3 py-2 text-right font-mono whitespace-nowrap">
                        <span style={{ color: "var(--ink-3)" }}>{fmtBytes(c.upload)}</span> / {fmtBytes(c.download)}
                      </td>
                      <td className="px-3 py-2 text-right font-mono whitespace-nowrap" style={{ color: "var(--ink-3)" }}>
                        {fmtElapsed(c.start)}
                      </td>
                      <td className="px-3 py-2 text-right">
                        <button
                          type="button"
                          data-close-conn={c.id}
                          onClick={() => handleCloseOne(c.id)}
                          className="inline-flex items-center gap-1 px-2 py-1 rounded-lg text-[11px] font-semibold cursor-pointer"
                          style={{ background: "var(--err-soft)", color: "var(--err)" }}
                        >
                          <XCircle size={11} /> 断开
                        </button>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
        {filtered.length > limit && (
          <div className="p-2.5 text-center border-t" style={{ borderColor: "var(--border)" }}>
            <button
              type="button"
              onClick={() => setLimit((n) => n + 120)}
              className="px-4 py-1 rounded-xl text-xs font-semibold cursor-pointer"
              style={{ background: "var(--surface-2)", border: "1px solid var(--border-strong)" }}
            >
              加载更多（剩余 {filtered.length - limit} 条）
            </button>
          </div>
        )}
      </div>
    </div>
  );
}
