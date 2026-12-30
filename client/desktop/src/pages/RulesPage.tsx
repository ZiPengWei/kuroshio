import { useEffect, useMemo, useState } from "react";
import { CheckCircle2, Code2, ExternalLink, Play, Search, ShieldAlert, SlidersHorizontal } from "lucide-react";
import { CodeEditor } from "../components/CodeEditor";
import {
  desktopApi,
  type DesktopConfig,
  type OverridesBundle,
  type RuleEntry,
  type RuleTestResult,
} from "../lib/tauri";

type SubTab = "rules" | "editor" | "tuning";
type EditorScope = "global" | "profile" | "raw" | "compiled";
type EditorLangMode = "yaml" | "js";

const MERGE_TEMPLATE = `# YAML Merge 模板（支持 prepend-rules / append-rules / prepend-proxies）
prepend-rules:
  - DOMAIN-SUFFIX,internal.example.invalid,DIRECT
  - DOMAIN-SUFFIX,api.openai.com,🤖 AI 服务
`;

const JS_TEMPLATE = `// 纯 Rust boa_engine 沙箱覆写模板（支持 function main(config) 与 export function main(config)）
function main(config) {
  config.rules = config.rules || [];
  config.rules.unshift("DOMAIN-SUFFIX,demo.example.invalid,DIRECT");
  config["unified-delay"] = true;
  return config;
}
`;

interface Props {
  config: DesktopConfig | null;
  dark: boolean;
  isKuroshio?: boolean;
  isHub?: boolean;
  primaryGroupName?: string;
  hubWebUrl?: string;
  onConfigSaved: () => Promise<void>;
  onNotify: (msg: string) => void;
}

export function RulesPage({
  config,
  dark,
  isKuroshio = true,
  isHub = false,
  primaryGroupName = "DIRECT",
  hubWebUrl,
  onConfigSaved,
  onNotify,
}: Props) {
  const [tab, setTab] = useState<SubTab>("rules");
  const [rules, setRules] = useState<RuleEntry[]>([]);
  const [ruleQuery, setRuleQuery] = useState("");
  const [ruleLimit, setRuleLimit] = useState(200);
  const [testDomain, setTestDomain] = useState("claude.ai");
  const [testResult, setTestResult] = useState<RuleTestResult | null>(null);
  const [testing, setTesting] = useState(false);

  const [bundle, setBundle] = useState<OverridesBundle | null>(null);
  const [scope, setScope] = useState<EditorScope>("global");
  const [langMode, setLangMode] = useState<EditorLangMode>("yaml");
  const [globalMerge, setGlobalMerge] = useState("");
  const [globalJs, setGlobalJs] = useState("");
  const [profileMerge, setProfileMerge] = useState("");
  const [profileJs, setProfileJs] = useState("");
  const [editorErr, setEditorErr] = useState("");
  const [saving, setSaving] = useState(false);

  const [dnsEnable, setDnsEnable] = useState(true);
  const [dnsIpv6, setDnsIpv6] = useState(false);
  const [enhancedMode, setEnhancedMode] = useState<"fake-ip" | "redir-host">("fake-ip");
  const [fakeIpText, setFakeIpText] = useState("");
  const [snifferEnable, setSnifferEnable] = useState(true);
  const [skipDomainsText, setSkipDomainsText] = useState("");
  const [allowLan, setAllowLan] = useState(false);
  const [coreIpv6, setCoreIpv6] = useState(true);

  useEffect(() => {
    setTestResult(null);
    setEditorErr("");
    desktopApi.getRules().then(setRules).catch(() => {});
    desktopApi.getOverrides().then((b) => {
      setBundle(b);
      setGlobalMerge(b.global_merge_yaml);
      setGlobalJs(b.global_script_js);
      setProfileMerge(b.profile_merge_yaml);
      setProfileJs(b.profile_script_js);
    }).catch(() => {});
  }, [config?.active_profile_id]);

  useEffect(() => {
    if (!config) return;
    setDnsEnable(config.dns_override?.enable ?? true);
    setDnsIpv6(config.dns_override?.ipv6 ?? false);
    setEnhancedMode(config.dns_override?.enhanced_mode === "redir-host" ? "redir-host" : "fake-ip");
    setFakeIpText((config.dns_override?.extra_fake_ip_filter ?? []).join("\n"));
    setSnifferEnable(config.sniffer_override?.enable ?? true);
    setSkipDomainsText((config.sniffer_override?.extra_skip_domains ?? []).join("\n"));
    setAllowLan(config.allow_lan ?? false);
    setCoreIpv6(config.ipv6 ?? true);
  }, [config]);

  const filteredRules = useMemo(() => {
    const q = ruleQuery.trim().toLowerCase();
    if (!q) return rules;
    return rules.filter(
      (r) =>
        r.rule_type.toLowerCase().includes(q) ||
        r.payload.toLowerCase().includes(q) ||
        r.proxy.toLowerCase().includes(q),
    );
  }, [rules, ruleQuery]);

  async function runHitTest(domainArg?: string) {
    const d = (domainArg ?? testDomain).trim();
    setTestDomain(d);
    if (testing) return;
    setTesting(true);
    try {
      const res = await desktopApi.testRuleMatch(d);
      setTestResult(res);
    } catch (e) {
      onNotify(String(e));
    } finally {
      setTesting(false);
    }
  }

  async function handleSaveOverrides() {
    setSaving(true);
    setEditorErr("");
    try {
      await desktopApi.saveOverrides(globalMerge, globalJs, profileMerge, profileJs);
      const [nextBundle, nextRules] = await Promise.all([
        desktopApi.getOverrides(),
        desktopApi.getRules(),
      ]);
      setBundle(nextBundle);
      setRules(nextRules);
      onNotify("Merge / JS 覆写已校验并热重载应用");
    } catch (e) {
      setEditorErr(String(e));
      onNotify(`校验失败：${String(e)}`);
    } finally {
      setSaving(false);
    }
  }

  async function handleSaveTuning() {
    setSaving(true);
    try {
      const parseLines = (txt: string) =>
        txt
          .split(/[\n,]/)
          .map((s) => s.trim())
          .filter(Boolean);
      await desktopApi.saveAdvancedSettings(
        {
          enable: dnsEnable,
          ipv6: dnsIpv6,
          enhanced_mode: enhancedMode,
          extra_fake_ip_filter: parseLines(fakeIpText),
        },
        {
          enable: snifferEnable,
          extra_skip_domains: parseLines(skipDomainsText),
        },
        allowLan,
        coreIpv6,
      );
      await onConfigSaved();
      const nextBundle = await desktopApi.getOverrides();
      setBundle(nextBundle);
      onNotify("DNS / Sniffer 高级参数已校验并应用");
    } catch (e) {
      onNotify(`保存失败：${String(e)}`);
    } finally {
      setSaving(false);
    }
  }

  const activeEditorValue =
    scope === "raw"
      ? bundle?.raw_profile_yaml || ""
      : scope === "compiled"
        ? bundle?.compiled_preview_yaml || ""
        : scope === "global"
          ? langMode === "yaml"
            ? globalMerge
            : globalJs
          : langMode === "yaml"
            ? profileMerge
            : profileJs;

  const isReadOnly = scope === "raw" || scope === "compiled";
  const editorLanguage = isReadOnly ? "yaml" : langMode === "yaml" ? "yaml" : "javascript";

  function handleEditorChange(val: string) {
    if (scope === "global") {
      if (langMode === "yaml") setGlobalMerge(val);
      else setGlobalJs(val);
    } else if (scope === "profile") {
      if (langMode === "yaml") setProfileMerge(val);
      else setProfileJs(val);
    }
  }

  return (
    <div className="space-y-3">
      {/* 顶部子页签 */}
      <div className="glass-card p-2 flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1.5">
          {(
            [
              ["rules", "规则列表与命中测试", Search],
              ["editor", "Merge / JS 覆写编辑器", Code2],
              ["tuning", "DNS 与 Sniffer 调优", SlidersHorizontal],
            ] as [SubTab, string, typeof Search][]
          ).map(([k, label, Icon]) => (
            <button
              key={k}
              type="button"
              data-rules-tab={k}
              data-active={tab === k ? "true" : "false"}
              onClick={() => setTab(k)}
              className="ks-seg-btn inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-semibold cursor-pointer"
            >
              <Icon size={13} />
              {label}
            </button>
          ))}
        </div>
        {isHub && hubWebUrl && hubWebUrl.startsWith("https://") && (
          <a
            href={hubWebUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="ks-link-btn inline-flex items-center gap-1 px-2.5 py-1.5 rounded-xl text-[11px] font-semibold"
            style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
          >
            <ExternalLink size={12} /> Hub 区域固定域名
          </a>
        )}
      </div>

      {/* 子页签 1：规则列表 & 域名命中测试 */}
      {tab === "rules" && (
        <div className="space-y-3">
          <div className="glass-card p-4 space-y-3">
            <div className="text-xs font-bold">域名命中测试器</div>
            <div className="flex flex-wrap gap-2">
              <input
                id="ruleTestInput"
                value={testDomain}
                onChange={(e) => setTestDomain(e.target.value)}
                onKeyDown={(e) => e.key === "Enter" && runHitTest()}
                placeholder="输入域名，例如 claude.ai 或 youtube.com"
                className="flex-1 min-w-[200px] px-3 py-1.5 rounded-xl text-xs font-mono outline-none"
                style={{ background: "var(--surface-2)", border: "1px solid var(--border-strong)", color: "var(--ink)" }}
              />
              <button
                type="button"
                id="ruleTestBtn"
                disabled={testing}
                onClick={() => runHitTest()}
                className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-xl text-xs font-semibold text-white cursor-pointer"
                style={{ background: "var(--accent)" }}
              >
                <Play size={12} /> {testing ? "测试中..." : "立即测试"}
              </button>
            </div>
            <div className="flex flex-wrap gap-1.5 text-[11px]">
              {["claude.ai", "api.openai.com", "youtube.com", "direct.example.invalid"].map((d) => (
                <button
                  key={d}
                  type="button"
                  onClick={() => runHitTest(d)}
                  className="ks-chip px-2.5 py-0.5 rounded-full font-mono cursor-pointer"
                  style={{ background: "var(--surface-3)", color: "var(--ink-2)", border: "1px solid transparent" }}
                >
                  {d}
                </button>
              ))}
            </div>
            {testResult && (
              <div
                id="ruleTestResult"
                className="glass-sub p-3 flex flex-wrap items-center justify-between gap-2 text-xs"
              >
                <div className="flex items-center gap-2 min-w-0">
                  <CheckCircle2 size={14} style={{ color: testResult.matched ? "var(--ok)" : "var(--warn)" }} />
                  <span className="font-mono font-semibold">{testResult.domain}</span>
                  <span style={{ color: "var(--ink-3)" }}>{testResult.note}</span>
                </div>
                <span
                  className="px-2.5 py-0.5 rounded-full text-[11px] font-semibold"
                  style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
                >
                  → {testResult.proxy || "未匹配"}
                </span>
              </div>
            )}
          </div>

          <div className="glass-card p-3 space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <div className="text-xs font-bold">生效规则列表（共 {rules.length} 条）</div>
              <div className="relative w-60">
                <Search size={12} className="absolute left-2.5 top-1/2 -translate-y-1/2" style={{ color: "var(--ink-3)" }} />
                <input
                  value={ruleQuery}
                  onChange={(e) => setRuleQuery(e.target.value)}
                  placeholder="过滤规则类型 / 内容 / 策略"
                  className="w-full pl-7 pr-2.5 py-1 rounded-xl text-xs outline-none"
                  style={{ background: "var(--surface-2)", border: "1px solid var(--border-strong)", color: "var(--ink)" }}
                />
              </div>
            </div>
            <div className="max-h-[360px] overflow-y-auto divide-y" style={{ borderColor: "var(--border)" }}>
              {filteredRules.slice(0, ruleLimit).map((r) => (
                <div key={r.index} className="ks-table-row py-1.5 px-1.5 rounded-lg flex items-center gap-2 text-xs">
                  <span className="w-8 font-mono text-[11px] shrink-0" style={{ color: "var(--ink-3)" }}>
                    #{r.index + 1}
                  </span>
                  <span
                    className="px-2 py-0.5 rounded-md font-mono text-[10.5px] font-semibold shrink-0"
                    style={{ background: "var(--surface-3)", color: "var(--ink-2)" }}
                  >
                    {r.rule_type}
                  </span>
                  <span className="font-mono truncate flex-1">{r.payload || "*"}</span>
                  <span
                    className="px-2 py-0.5 rounded-full text-[11px] font-semibold shrink-0"
                    style={{
                      background: r.proxy.includes("AI") ? "var(--ok-soft)" : "var(--accent-soft)",
                      color: r.proxy.includes("AI") ? "var(--ok)" : "var(--accent)",
                    }}
                  >
                    {r.proxy}
                  </span>
                </div>
              ))}
            </div>
            {filteredRules.length > ruleLimit && (
              <div className="text-center pt-1">
                <button
                  type="button"
                  onClick={() => setRuleLimit((n) => n + 200)}
                  className="px-3 py-1 rounded-xl text-xs font-semibold cursor-pointer"
                  style={{ background: "var(--surface-2)", border: "1px solid var(--border-strong)" }}
                >
                  显示更多规则（剩余 {filteredRules.length - ruleLimit} 条）
                </button>
              </div>
            )}
          </div>
        </div>
      )}

      {/* 子页签 2：CodeMirror 6 Merge YAML / JS 覆写编辑器 */}
      {tab === "editor" && (
        <div className="glass-card p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="inline-flex p-0.5 rounded-xl gap-0.5" style={{ background: "var(--surface-3)" }}>
              {(
                [
                  ["global", "全局覆写"],
                  ["profile", `单订阅 · ${bundle?.profile_name || "无"}`],
                  ["raw", "原始 YAML"],
                  ["compiled", "预编译预览"],
                ] as [EditorScope, string][]
              ).map(([k, label]) => (
                <button
                  key={k}
                  type="button"
                  data-editor-scope={k}
                  data-active={scope === k ? "true" : "false"}
                  onClick={() => setScope(k)}
                  className="ks-seg-btn px-2.5 py-1 rounded-lg text-xs font-semibold cursor-pointer max-w-[180px] truncate"
                >
                  {label}
                </button>
              ))}
            </div>

            {!isReadOnly && (
              <div className="flex items-center gap-2 flex-wrap">
                <div className="inline-flex p-0.5 rounded-xl gap-0.5" style={{ background: "var(--surface-3)" }}>
                  <button
                    type="button"
                    data-editor-lang="yaml"
                    data-active={langMode === "yaml" ? "true" : "false"}
                    data-seg-surface="true"
                    onClick={() => setLangMode("yaml")}
                    className="ks-seg-btn px-2.5 py-1 rounded-lg text-xs font-semibold cursor-pointer"
                  >
                    YAML Merge
                  </button>
                  <button
                    type="button"
                    data-editor-lang="js"
                    data-active={langMode === "js" ? "true" : "false"}
                    data-seg-surface="true"
                    onClick={() => setLangMode("js")}
                    className="ks-seg-btn px-2.5 py-1 rounded-lg text-xs font-semibold cursor-pointer"
                  >
                    JS 沙箱
                  </button>
                </div>

                <button
                  type="button"
                  id="insertTemplateBtn"
                  onClick={() => {
                    const tpl =
                      langMode === "yaml"
                        ? isKuroshio
                          ? MERGE_TEMPLATE
                          : `# YAML Merge 模板（支持 prepend-rules / append-rules / prepend-proxies）\nprepend-rules:\n  - DOMAIN-SUFFIX,internal.example.invalid,DIRECT\n  - DOMAIN-SUFFIX,api.example.invalid,${primaryGroupName}\n`
                        : JS_TEMPLATE;
                    handleEditorChange(tpl);
                    onNotify("已插入模板，请点击「校验并应用」生效");
                  }}
                  className="px-2.5 py-1.5 rounded-xl text-xs font-semibold cursor-pointer"
                  style={{ background: "var(--surface-2)", border: "1px solid var(--border-strong)" }}
                >
                  插入模板
                </button>

                <button
                  type="button"
                  id="saveOverridesBtn"
                  disabled={saving}
                  onClick={handleSaveOverrides}
                  className="px-3.5 py-1.5 rounded-xl text-xs font-semibold text-white cursor-pointer"
                  style={{ background: "var(--accent)" }}
                >
                  {saving ? "校验中..." : "校验并应用"}
                </button>
              </div>
            )}
          </div>

          <div className="text-[11px] flex items-center gap-1.5 leading-relaxed" style={{ color: "var(--ink-3)" }}>
            <ShieldAlert size={13} className="shrink-0" style={{ color: "var(--ok)" }} />
            <span>
              执行顺序：原始订阅 → 全局/单订阅 Merge → boa_engine 沙箱 JS（限 50k 次循环 / 128 层递归）→ Kuroshio 安全护栏（强锁回环控制器、清洗{" "}
              <code className="font-mono">edge.*</code> / <code className="font-mono">hub.*</code> skip-domain）→{" "}
              <code className="font-mono">mihomo -t</code> 预检。
            </span>
          </div>

          {editorErr && (
            <div className="p-2.5 rounded-xl text-xs font-mono" style={{ background: "var(--err-soft)", color: "var(--err)" }}>
              {editorErr}
            </div>
          )}

          <CodeEditor
            value={activeEditorValue}
            language={editorLanguage}
            dark={dark}
            readOnly={isReadOnly}
            minHeight="340px"
            onChange={handleEditorChange}
          />
        </div>
      )}

      {/* 子页签 3：DNS 与 Sniffer 调优 */}
      {tab === "tuning" && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          <div className="glass-card p-4 space-y-3 text-xs">
            <div className="text-sm font-bold">DNS 与网络参数</div>
            <label className="flex items-center justify-between py-1">
              <span>启用内置 DNS</span>
              <input type="checkbox" checked={dnsEnable} onChange={(e) => setDnsEnable(e.target.checked)} />
            </label>
            <label className="flex items-center justify-between py-1">
              <span>DNS IPv6 解析</span>
              <input type="checkbox" checked={dnsIpv6} onChange={(e) => setDnsIpv6(e.target.checked)} />
            </label>
            <label className="flex items-center justify-between py-1">
              <span>内核允许局域网 (allow-lan)</span>
              <input type="checkbox" checked={allowLan} onChange={(e) => setAllowLan(e.target.checked)} />
            </label>
            <label className="flex items-center justify-between py-1">
              <span>内核 IPv6 总开关</span>
              <input type="checkbox" checked={coreIpv6} onChange={(e) => setCoreIpv6(e.target.checked)} />
            </label>
            <div className="space-y-1">
              <div style={{ color: "var(--ink-3)" }}>Enhanced Mode</div>
              <select
                value={enhancedMode}
                onChange={(e) => setEnhancedMode(e.target.value as "fake-ip" | "redir-host")}
                className="w-full px-3 py-1.5 rounded-xl font-semibold outline-none"
                style={{ background: "var(--surface-2)", border: "1px solid var(--border-strong)", color: "var(--ink)" }}
              >
                <option value="fake-ip">fake-ip（推荐，低首包延迟）</option>
                <option value="redir-host">redir-host</option>
              </select>
            </div>
            <div className="space-y-1">
              <div style={{ color: "var(--ink-3)" }}>追加 fake-ip-filter（每行一个）</div>
              <textarea
                rows={4}
                value={fakeIpText}
                onChange={(e) => setFakeIpText(e.target.value)}
                placeholder="例如：local.example.invalid"
                className="w-full p-2.5 rounded-xl font-mono text-xs outline-none"
                style={{ background: "var(--surface-2)", border: "1px solid var(--border-strong)", color: "var(--ink)" }}
              />
            </div>
          </div>

          <div className="glass-card p-4 space-y-3 text-xs flex flex-col justify-between">
            <div className="space-y-3">
              <div className="text-sm font-bold">Sniffer 嗅探防护</div>
              <label className="flex items-center justify-between py-1">
                <span>启用域名嗅探（TUN 必备）</span>
                <input type="checkbox" checked={snifferEnable} onChange={(e) => setSnifferEnable(e.target.checked)} />
              </label>
              <div className="p-2.5 rounded-xl leading-relaxed" style={{ background: "var(--ok-soft)", color: "var(--ok)" }}>
                安全红线：即使在此处填入 <code className="font-mono">edge.*</code> 或 <code className="font-mono">hub.*</code>，编译管线也会自动剔除，防止 TUN 回环与 ISP 识别退化。
              </div>
              <div className="space-y-1">
                <div style={{ color: "var(--ink-3)" }}>追加 sniffer.skip-domain（每行一个）</div>
                <textarea
                  rows={5}
                  value={skipDomainsText}
                  onChange={(e) => setSkipDomainsText(e.target.value)}
                  placeholder="仅填写直连节点服务器域名，严禁填 CF 代理域"
                  className="w-full p-2.5 rounded-xl font-mono text-xs outline-none"
                  style={{ background: "var(--surface-2)", border: "1px solid var(--border-strong)", color: "var(--ink)" }}
                />
              </div>
            </div>
            <div className="pt-2 flex justify-end">
              <button
                type="button"
                id="saveTuningBtn"
                disabled={saving}
                onClick={handleSaveTuning}
                className="px-4 py-2 rounded-xl text-xs font-semibold text-white cursor-pointer"
                style={{ background: "var(--accent)" }}
              >
                {saving ? "校验中..." : "校验并应用参数"}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
