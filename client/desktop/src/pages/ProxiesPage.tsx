import { useEffect, useMemo, useState } from "react";
import { RefreshCw, Search, X } from "lucide-react";
import { resolveProxyDelay } from "../lib/proxyDelay";
import { buildSortedProxyGroups, type ProxyGroupEntry } from "../lib/proxyGroups";
import type { ProxiesResponse } from "../lib/tauri";

type NodeSortMode = "default" | "delay" | "name" | "type";

const SORT_STORAGE_KEY = "kuroshio.proxies.nodeSort";
const SORT_OPTIONS: { key: NodeSortMode; label: string }[] = [
  { key: "default", label: "默认" },
  { key: "delay", label: "延迟" },
  { key: "name", label: "名称" },
  { key: "type", label: "协议" },
];
const GROUP_TYPES = new Set([
  "Group",
  "Selector",
  "Fallback",
  "URLTest",
  "LoadBalance",
  "Direct",
  "Reject",
  "RejectDrop",
  "Compatible",
  "Pass",
]);
const BUILTIN_TARGETS = new Set([
  "DIRECT",
  "REJECT",
  "REJECT-DROP",
  "COMPATIBLE",
  "PASS",
]);
const nameCollator = new Intl.Collator("zh-Hans-CN", { numeric: true, sensitivity: "base" });

function isGroupLike(
  name: string,
  info: { type?: string; all?: string[] } | undefined,
): boolean {
  if (BUILTIN_TARGETS.has(name)) return true;
  if (Array.isArray(info?.all)) return true;
  return GROUP_TYPES.has(info?.type || "Group");
}

function readSavedSortMode(): NodeSortMode {
  try {
    const raw = window.localStorage.getItem(SORT_STORAGE_KEY);
    if (raw === "default" || raw === "delay" || raw === "name" || raw === "type") {
      return raw;
    }
  } catch {
    // 忽略受限环境 localStorage 报错
  }
  return "default";
}

function stripLeadingDecorations(name: string): string {
  const cleaned = name
    .replace(/^[\p{Extended_Pictographic}\p{Regional_Indicator}\u200d\ufe0f\s·\-]+/gu, "")
    .trim();
  return cleaned || name;
}

function tokenizeSearch(raw: string): string[] {
  return raw
    .trim()
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean);
}

function matchesTokens(name: string, type: string, tokens: string[]): boolean {
  if (tokens.length === 0) return true;
  const hay = `${name} ${type}`.toLowerCase();
  return tokens.every((t) => hay.includes(t));
}

interface Props {
  proxies: ProxiesResponse | null;
  activeProfileId?: string | null;
  preferredGroup?: string;
  busy: boolean;
  onSelect: (group: string, target: string) => Promise<void> | void;
  onTestGroup: (group: string) => Promise<Record<string, number> | null>;
  onTestSingle: (name: string) => Promise<number>;
}

function delayColor(ms: number, isTimedOut: boolean): string {
  if (isTimedOut) return "var(--err)";
  if (ms <= 0) return "var(--ink-3)";
  if (ms < 80) return "var(--ok)";
  if (ms < 180) return "var(--warn)";
  return "var(--err)";
}

export function ProxiesPage({
  proxies,
  activeProfileId = null,
  preferredGroup = "",
  busy,
  onSelect,
  onTestGroup,
  onTestSingle,
}: Props) {
  const [showHidden, setShowHidden] = useState(false);
  const [selectedGroup, setSelectedGroup] = useState<string>("");
  const [search, setSearch] = useState("");
  const [sortMode, setSortMode] = useState<NodeSortMode>(readSavedSortMode);
  const [timedOutSet, setTimedOutSet] = useState<Set<string>>(() => new Set());
  const [testingNode, setTestingNode] = useState<string>("");
  const [selectingNode, setSelectingNode] = useState<string>("");

  useEffect(() => {
    try {
      window.localStorage.setItem(SORT_STORAGE_KEY, sortMode);
    } catch {
      // 忽略写入失败
    }
  }, [sortMode]);

  useEffect(() => {
    setShowHidden(false);
    setSearch("");
    setSelectedGroup(preferredGroup || "");
    setTimedOutSet(new Set());
  }, [activeProfileId]);

  useEffect(() => {
    if (preferredGroup) {
      setSelectedGroup(preferredGroup);
    }
  }, [preferredGroup]);

  const { primaryGroups, subGroups, hiddenGroups, visibleGroups, groups } = useMemo(() => {
    const sorted = buildSortedProxyGroups(proxies);
    return {
      ...sorted,
      groups: [
        ...sorted.primaryGroups,
        ...sorted.subGroups,
        ...(showHidden ? sorted.hiddenGroups : []),
      ],
    };
  }, [proxies, showHidden]);

  const subGroupLabel = subGroups.some((g) => g.name.includes("专区")) ? "专区" : "子组";

  const activeGroup = useMemo(() => {
    if (selectedGroup && groups.some((g) => g.name === selectedGroup)) {
      return groups.find((g) => g.name === selectedGroup)!;
    }
    return groups.find((g) => g.name === "🚀 节点选择") || groups[0] || null;
  }, [groups, selectedGroup]);

  const searchTokens = useMemo(() => tokenizeSearch(search), [search]);

  const activeGroupTotal = activeGroup?.all.length ?? 0;

  const filteredNodes = useMemo(() => {
    if (!activeGroup || !proxies?.proxies) return [];
    const entries = activeGroup.all
      .map((name, origIndex) => {
        const info = proxies.proxies[name];
        const type = info?.type || (BUILTIN_TARGETS.has(name) ? "Direct" : "Group");
        const isGroup = isGroupLike(name, info);
        const resolved = resolveProxyDelay(name, proxies.proxies, timedOutSet);
        const delay = resolved.delay;
        const isTimedOut = resolved.isTimedOut;
        return {
          name,
          type,
          isGroup,
          delay,
          isTimedOut,
          resolvedLeaf: resolved.resolvedLeaf,
          origIndex,
          selected: activeGroup.now === name,
        };
      })
      .filter((n) => matchesTokens(n.name, n.type, searchTokens));

    const liveItems = entries.filter((n) => !n.isTimedOut);
    const hasMixed =
      liveItems.some((n) => n.isGroup) && liveItems.some((n) => !n.isGroup);

    const compareDelay = (a: (typeof entries)[number], b: (typeof entries)[number]) => {
      if (a.delay > 0 && b.delay > 0) return a.delay - b.delay;
      if (a.delay > 0) return -1;
      if (b.delay > 0) return 1;
      return a.origIndex - b.origIndex;
    };

    entries.sort((a, b) => {
      if (a.isTimedOut !== b.isTimedOut) {
        return a.isTimedOut ? 1 : -1;
      }
      if (a.isTimedOut && b.isTimedOut) {
        return a.origIndex - b.origIndex;
      }
      if (sortMode === "default") {
        return a.origIndex - b.origIndex;
      }
      if (sortMode === "delay") {
        if (hasMixed && a.isGroup !== b.isGroup) {
          return a.isGroup ? -1 : 1;
        }
        return compareDelay(a, b);
      }
      if (sortMode === "name") {
        if (hasMixed && a.isGroup !== b.isGroup) {
          return a.isGroup ? -1 : 1;
        }
        return (
          nameCollator.compare(
            stripLeadingDecorations(a.name),
            stripLeadingDecorations(b.name),
          ) || a.origIndex - b.origIndex
        );
      }
      // type（协议类型排序）
      if (a.isGroup !== b.isGroup) {
        return a.isGroup ? -1 : 1;
      }
      const typeCmp = a.type.toLowerCase().localeCompare(b.type.toLowerCase());
      if (typeCmp !== 0) return typeCmp;
      const delayCmp = compareDelay(a, b);
      if (delayCmp !== 0) return delayCmp;
      return nameCollator.compare(
        stripLeadingDecorations(a.name),
        stripLeadingDecorations(b.name),
      );
    });

    return entries;
  }, [activeGroup, proxies, searchTokens, sortMode, timedOutSet]);

  const crossGroupMatches = useMemo(() => {
    if (searchTokens.length === 0 || !proxies?.proxies) return [];
    const out: { name: string; count: number }[] = [];
    for (const g of visibleGroups) {
      if (g.name === activeGroup?.name) continue;
      let count = 0;
      for (const nodeName of g.all) {
        const info = proxies.proxies[nodeName];
        const type = info?.type || "Group";
        if (matchesTokens(nodeName, type, searchTokens)) {
          count += 1;
        }
      }
      if (count > 0) {
        out.push({ name: g.name, count });
      }
    }
    return out;
  }, [visibleGroups, activeGroup, proxies, searchTokens]);

  async function handleBatchDelay() {
    if (!activeGroup || !proxies?.proxies) return;
    const result = await onTestGroup(activeGroup.name);
    if (!result) return;
    setTimedOutSet((prev) => {
      const next = new Set(prev);
      for (const [nodeName, ms] of Object.entries(result)) {
        const info = proxies.proxies[nodeName];
        if (isGroupLike(nodeName, info)) continue;
        if (Number(ms) > 0) {
          next.delete(nodeName);
        } else {
          next.add(nodeName);
        }
      }
      for (const nodeName of activeGroup.all) {
        const info = proxies.proxies[nodeName];
        if (isGroupLike(nodeName, info)) continue;
        const ms = Number(result[nodeName] ?? 0);
        if (ms > 0) {
          next.delete(nodeName);
        } else {
          next.add(nodeName);
        }
      }
      return next;
    });
  }

  const renderGroupChip = (g: ProxyGroupEntry) => {
    const isAct = activeGroup?.name === g.name;
    return (
      <button
        key={g.name}
        type="button"
        data-group-chip={g.name}
        onClick={() => setSelectedGroup(g.name)}
        className="ks-chip px-3 py-1 rounded-xl text-xs font-semibold cursor-pointer"
        style={{
          background: isAct ? "var(--accent)" : "var(--surface-2)",
          color: isAct ? "#fff" : "var(--ink-2)",
          border: `1px solid ${isAct ? "transparent" : "var(--border)"}`,
        }}
      >
        {g.name}
        {g.hidden && " · 隐"}
      </button>
    );
  };

  return (
    <div className="space-y-3">
      {/* Group chips + controls */}
      <div className="glass-card p-3.5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-1.5" id="proxyGroupChips">
            {primaryGroups.map(renderGroupChip)}
            {subGroups.length > 0 && (
              <>
                <span
                  aria-hidden="true"
                  className="mx-1 h-4 w-px shrink-0"
                  style={{ background: "var(--border-strong)" }}
                />
                <span
                  className="text-[11px] font-semibold px-1 shrink-0"
                  style={{ color: "var(--ink-3)" }}
                >
                  {subGroupLabel}
                </span>
                {subGroups.map(renderGroupChip)}
              </>
            )}
            {showHidden && hiddenGroups.length > 0 && (
              <>
                <span
                  aria-hidden="true"
                  className="mx-1 h-4 w-px shrink-0"
                  style={{ background: "var(--border-strong)" }}
                />
                <span
                  className="text-[11px] font-semibold px-1 shrink-0"
                  style={{ color: "var(--ink-3)" }}
                >
                  隐藏容灾
                </span>
                {hiddenGroups.map(renderGroupChip)}
              </>
            )}
          </div>
          {hiddenGroups.length > 0 && (
            <label className="inline-flex items-center gap-1.5 text-xs cursor-pointer shrink-0" style={{ color: "var(--ink-2)" }}>
              <input
                id="showHiddenGroupsChk"
                type="checkbox"
                checked={showHidden}
                onChange={(e) => setShowHidden(e.target.checked)}
              />
              显示隐藏容灾组 ({hiddenGroups.length})
            </label>
          )}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2">
          <div
            className="px-3 py-1.5 rounded-xl flex items-center gap-2 flex-1 min-w-[240px] max-w-md"
            style={{
              background: "var(--surface)",
              border: "1px solid var(--border-strong)",
            }}
          >
            <Search size={13} className="shrink-0" style={{ color: "var(--ink-3)" }} />
            <input
              id="proxySearchInput"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="搜索节点名或协议（支持空格多词）..."
              className="bg-transparent outline-none text-xs w-full"
              style={{ color: "var(--ink)" }}
            />
            {search.length > 0 && (
              <div className="flex items-center gap-1.5 shrink-0">
                <span
                  id="proxySearchCount"
                  className="text-[11px] font-mono"
                  style={{ color: "var(--ink-3)" }}
                >
                  {filteredNodes.length} / {activeGroupTotal}
                </span>
                <button
                  type="button"
                  id="proxySearchClearBtn"
                  aria-label="清空搜索"
                  onClick={() => setSearch("")}
                  className="ks-ghost-btn p-0.5 rounded-md cursor-pointer"
                  style={{ color: "var(--ink-3)" }}
                >
                  <X size={12} />
                </button>
              </div>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div
              className="inline-flex p-0.5 rounded-xl gap-0.5"
              style={{ background: "var(--surface-3)" }}
              role="group"
              aria-label="节点排序方式"
            >
              {SORT_OPTIONS.map((opt) => {
                const isAct = sortMode === opt.key;
                return (
                  <button
                    key={opt.key}
                    type="button"
                    data-node-sort={opt.key}
                    data-active={isAct ? "true" : "false"}
                    onClick={() => setSortMode(opt.key)}
                    className="ks-seg-btn px-2.5 py-1 rounded-lg text-[11.5px] font-semibold cursor-pointer"
                  >
                    {opt.label}
                  </button>
                );
              })}
            </div>

            {activeGroup && (
              <button
                type="button"
                id="batchDelayBtn"
                disabled={busy}
                onClick={handleBatchDelay}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-semibold cursor-pointer"
                style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
              >
                <RefreshCw size={13} className={busy ? "ks-spin" : ""} />
                {busy ? "测速中..." : `批量测速（${activeGroup.name}）`}
              </button>
            )}
          </div>
        </div>

        {searchTokens.length > 0 && crossGroupMatches.length > 0 && (
          <div className="flex flex-wrap items-center gap-1.5 pt-0.5 text-[11px]">
            <span className="font-semibold shrink-0" style={{ color: "var(--ink-3)" }}>
              其他分组匹配
            </span>
            {crossGroupMatches.map((m) => (
              <button
                key={m.name}
                type="button"
                data-cross-group-match={m.name}
                onClick={() => setSelectedGroup(m.name)}
                className="ks-chip px-2.5 py-0.5 rounded-full font-semibold cursor-pointer"
                style={{
                  background: "var(--accent-soft)",
                  color: "var(--accent)",
                  border: "1px solid transparent",
                }}
              >
                {m.name} ({m.count})
              </button>
            ))}
          </div>
        )}
      </div>

      {/* Node cards */}
      {filteredNodes.length === 0 ? (
        <div className="glass-card p-8 text-center text-xs" style={{ color: "var(--ink-3)" }}>
          {groups.length === 0 ? "尚未加载到策略组与节点，请先在「订阅管理」导入或迁移订阅" : "当前分组无匹配节点，可切换上方「其他分组匹配」查看"}
        </div>
      ) : (
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5" id="proxyNodeGrid">
          {filteredNodes.map((n) => (
            <div
              key={n.name}
              data-node-card={n.name}
              data-selected={n.selected ? "true" : "false"}
              className="glass-card ks-node-card p-3.5 flex items-center justify-between gap-2.5"
            >
              <button
                type="button"
                disabled={selectingNode === n.name}
                onClick={async () => {
                  if (!activeGroup) return;
                  setSelectingNode(n.name);
                  try {
                    await onSelect(activeGroup.name, n.name);
                  } finally {
                    setSelectingNode("");
                  }
                }}
                className="ks-btn-plain text-left min-w-0 flex-1 cursor-pointer rounded-lg py-0.5"
              >
                <div className="text-xs font-semibold truncate">{n.name}</div>
                <div className="flex items-center gap-1.5 mt-1 text-[11px] font-mono min-w-0" style={{ color: "var(--ink-3)" }}>
                  <span className="shrink-0">{n.name === "DIRECT" ? "直连" : n.type}</span>
                  {n.isGroup && n.resolvedLeaf && (
                    <span
                      className="truncate max-w-[140px]"
                      title={`当前生效节点：${n.resolvedLeaf}`}
                    >
                      · → {n.resolvedLeaf}
                    </span>
                  )}
                  {selectingNode === n.name ? (
                    <span className="shrink-0" style={{ color: "var(--accent)" }}>· 切换中...</span>
                  ) : n.selected ? (
                    <span className="shrink-0" style={{ color: "var(--accent)" }}>· 当前使用</span>
                  ) : null}
                </div>
              </button>
              <button
                type="button"
                title="点击单独测速"
                disabled={testingNode === n.name}
                onClick={async () => {
                  setTestingNode(n.name);
                  const targetKey = n.isGroup && n.resolvedLeaf && n.resolvedLeaf !== "DIRECT"
                    ? n.resolvedLeaf
                    : n.name;
                  try {
                    const ms = await onTestSingle(n.name);
                    setTimedOutSet((prev) => {
                      const next = new Set(prev);
                      if (ms > 0) next.delete(targetKey);
                      else next.add(targetKey);
                      return next;
                    });
                  } finally {
                    setTestingNode("");
                  }
                }}
                className="px-2 py-1 rounded-lg text-xs font-mono font-bold shrink-0 cursor-pointer"
                style={{
                  background: n.isTimedOut ? "var(--err-soft)" : "var(--surface-2)",
                  color: delayColor(n.delay, n.isTimedOut),
                  border: `1px solid ${n.isTimedOut ? "transparent" : "var(--border)"}`,
                }}
              >
                {testingNode === n.name
                  ? "测速中..."
                  : n.delay > 0
                    ? `${n.delay}ms`
                    : n.isTimedOut
                      ? "超时"
                      : "测速"}
              </button>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
