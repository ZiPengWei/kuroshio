import { useEffect, useMemo, useRef, useState } from "react";
import { Pause, Play, Search, Trash2 } from "lucide-react";
import { desktopApi, type LogEntry } from "../lib/tauri";

type LevelFilter = "all" | "info" | "warn" | "error";

interface Props {
  initialLogs: LogEntry[];
  onNotify: (msg: string) => void;
}

export function LogsPage({ initialLogs, onNotify }: Props) {
  const [logs, setLogs] = useState<LogEntry[]>(initialLogs);
  const [level, setLevel] = useState<LevelFilter>("all");
  const [keyword, setKeyword] = useState("");
  const [paused, setPaused] = useState(false);
  const listRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    setLogs(initialLogs);
  }, [initialLogs]);

  useEffect(() => {
    if (paused) return;
    const t = setInterval(() => {
      desktopApi
        .getRecentLogs()
        .then((next) => setLogs(next))
        .catch(() => {});
    }, 1500);
    return () => clearInterval(t);
  }, [paused]);

  const filtered = useMemo(() => {
    const q = keyword.trim().toLowerCase();
    return logs.filter((l) => {
      if (level !== "all" && l.level.toLowerCase() !== level) return false;
      if (!q) return true;
      return `${l.scope} ${l.message} ${l.level}`.toLowerCase().includes(q);
    });
  }, [logs, level, keyword]);

  useEffect(() => {
    if (!paused && listRef.current) {
      listRef.current.scrollTop = listRef.current.scrollHeight;
    }
  }, [filtered.length, paused]);

  async function handleClear() {
    await desktopApi.clearLogs();
    setLogs([]);
    onNotify("运行日志已清空");
  }

  return (
    <div className="space-y-3">
      <div className="glass-card p-3 flex flex-wrap items-center gap-2">
        <div className="inline-flex p-0.5 rounded-xl gap-0.5" style={{ background: "var(--surface-3)" }}>
          {(["all", "info", "warn", "error"] as LevelFilter[]).map((lv) => (
            <button
              key={lv}
              type="button"
              data-log-level={lv}
              data-active={level === lv ? "true" : "false"}
              onClick={() => setLevel(lv)}
              className="ks-seg-btn px-2.5 py-1 rounded-lg text-xs font-semibold cursor-pointer uppercase"
            >
              {lv === "all" ? "全部" : lv}
            </button>
          ))}
        </div>

        <div className="relative flex-1 min-w-[180px]">
          <Search size={13} className="absolute left-2.5 top-1/2 -translate-y-1/2" style={{ color: "var(--ink-3)" }} />
          <input
            id="logSearchInput"
            value={keyword}
            onChange={(e) => setKeyword(e.target.value)}
            placeholder="过滤日志模块或关键词"
            className="w-full pl-8 pr-3 py-1.5 rounded-xl text-xs outline-none"
            style={{ background: "var(--surface-2)", border: "1px solid var(--border-strong)", color: "var(--ink)" }}
          />
        </div>

        <button
          type="button"
          id="logsPauseBtn"
          onClick={() => {
            const next = !paused;
            setPaused(next);
            onNotify(next ? "已暂停日志自动刷新" : "已恢复日志自动刷新");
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
          id="clearLogsBtn"
          onClick={handleClear}
          className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-xl text-xs font-semibold cursor-pointer"
          style={{ background: "var(--err-soft)", color: "var(--err)" }}
        >
          <Trash2 size={12} /> 清空
        </button>
      </div>

      <div
        ref={listRef}
        id="logsContainer"
        className="glass-card p-4 space-y-1.5 font-mono text-xs h-[480px] overflow-y-auto"
      >
        {filtered.length === 0 ? (
          <div className="text-center py-10" style={{ color: "var(--ink-3)" }}>
            暂无匹配的运行日志
          </div>
        ) : (
          filtered.map((l, i) => {
            const color =
              l.level === "error"
                ? "var(--err)"
                : l.level === "warn"
                  ? "var(--warn)"
                  : "var(--accent)";
            return (
              <div key={`${l.ts}-${i}`} data-log-row={l.level} className="flex gap-2.5 leading-relaxed">
                <span className="shrink-0" style={{ color: "var(--ink-3)" }}>{l.ts}</span>
                <span className="shrink-0 uppercase w-12 font-semibold" style={{ color }}>
                  {l.level}
                </span>
                <span className="shrink-0 font-semibold" style={{ color: "var(--ink-2)" }}>
                  [{l.scope}]
                </span>
                <span className="break-all">{l.message}</span>
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}
