export interface PortConfig {
  mixed_port: number;
  smart_port: number;
  ai_accel_port: number;
  hedge_port: number;
  controller_port: number;
}

export type SubscriptionKind = "kuroshio_hub" | "kuroshio_cluster" | "external";

export type TunMode = "mixed" | "global";

export type TakeoverMode = "off" | "system_proxy" | "mixed_tun" | "global_tun";

export function resolveTakeoverMode(
  config?: { system_proxy?: boolean; tun_enabled?: boolean; tun_mode?: string } | null,
  snapshot?: {
    takeover_mode?: string;
    system_proxy?: boolean;
    tun_enabled?: boolean;
    tun_mode?: string;
  } | null,
): TakeoverMode {
  const explicit = snapshot?.takeover_mode;
  if (
    explicit === "off" ||
    explicit === "system_proxy" ||
    explicit === "mixed_tun" ||
    explicit === "global_tun"
  ) {
    return explicit;
  }
  const tunEnabled = Boolean(config?.tun_enabled ?? snapshot?.tun_enabled);
  const tunMode = String(config?.tun_mode ?? snapshot?.tun_mode ?? "mixed").toLowerCase();
  const sysProxy = Boolean(config?.system_proxy ?? snapshot?.system_proxy);
  if (tunEnabled) return tunMode === "global" ? "global_tun" : "mixed_tun";
  return sysProxy ? "system_proxy" : "off";
}

export interface ActiveSubscriptionInfo {
  profile_id: string | null;
  profile_name: string;
  subscription_kind: SubscriptionKind;
  is_kuroshio: boolean;
  is_hub: boolean;
  node_count: number;
  hub_zones: string[];
}

export interface ProfileItem {
  id: string;
  name: string;
  kind: "hub" | "kuroshio" | "remote" | "local" | string;
  url: string;
  file_name: string;
  updated_at: number;
  update_interval_hours: number;
  is_hub: boolean;
  subscription_kind?: SubscriptionKind;
  merge_yaml: string;
  script_js: string;
  node_count: number;
}

export interface DnsOverrideConfig {
  enable: boolean;
  ipv6: boolean;
  enhanced_mode: "fake-ip" | "redir-host" | string;
  extra_fake_ip_filter: string[];
}

export interface SnifferOverrideConfig {
  enable: boolean;
  extra_skip_domains: string[];
}

export interface DesktopConfig {
  ports: PortConfig;
  theme: "light" | "dark" | "system" | string;
  accent: string;
  proxy_mode: string;
  allow_lan: boolean;
  ipv6: boolean;
  system_proxy: boolean;
  tun_enabled: boolean;
  tun_mode?: TunMode | string;
  auto_launch: boolean;
  mihomo_channel: string;
  active_profile_id: string | null;
  profiles: ProfileItem[];
  dns_override: DnsOverrideConfig;
  sniffer_override: SnifferOverrideConfig;
  migration_prompted: boolean;
  delay_test_url?: string;
}

export interface MihomoStatus {
  running: boolean;
  pid: number | null;
  version: string;
  channel: string;
  controller_port: number;
  mixed_port: number;
  binary_path: string;
  binary_source?: string;
  service_managed?: boolean;
  last_error: string | null;
}

export interface ServiceStatus {
  installed: boolean;
  reachable: boolean;
  version: string;
  running_mihomo: boolean;
  mihomo_pid: number | null;
  platform: string;
  endpoint: string;
  detail: string;
}

export interface GeoFileStatus {
  name: string;
  exists: boolean;
  size_bytes: number;
  updated_at: number;
}

export interface KernelGeoStatus {
  channel: string;
  current_version: string;
  binary_source: string;
  has_rollback: boolean;
  rollback_version: string | null;
  last_updated_at: number;
  geo_files: GeoFileStatus[];
}

export interface UpdateResult {
  component: string;
  version: string;
  sha256: string;
  message: string;
}

export interface MigrationItem {
  source: string;
  label: string;
  kind: string;
  url: string;
  path: string;
  is_hub: boolean;
  subscription_kind?: SubscriptionKind;
}

export interface MigrationDetection {
  found_verge_count: number;
  found_party_count: number;
  found_legacy_hub: boolean;
  items: MigrationItem[];
}

export interface BootstrapState {
  config: DesktopConfig;
  mihomo: MihomoStatus;
  migration: MigrationDetection;
  subscription: ActiveSubscriptionInfo;
}

export interface LogEntry {
  ts: string;
  level: string;
  scope: string;
  message: string;
}

export interface ZoneSwitchResult {
  zone: string;
  linked_tag: string | null;
  applied: [string, string][];
}

export interface GatewayStatsSnapshot {
  running: boolean;
  smart_port: number;
  ai_accel_port: number;
  hedge_port: number;
  smart_active: number;
  smart_total: number;
  ai_active: number;
  ai_total: number;
  hedge_wins: number;
  errors: number;
  uptime_sec: number;
}

export interface TrafficPoint {
  ts: number;
  up_bps: number;
  down_bps: number;
}

export interface TrafficSnapshot {
  active_connections: number;
  ai_connections: number;
  upload_total: number;
  download_total: number;
  up_bps: number;
  down_bps: number;
  history: TrafficPoint[];
}

export interface VpsTrafficNode {
  id: string;
  label: string;
  cluster_id: string;
  cluster_label?: string;
  mode: string;
  quota_gb: number;
  used_gb: number;
  day_used_gb: number;
  month_used_gb: number;
  pct: number;
  next_reset_cst: string;
}

export interface CfOptimizeResult {
  samples: { ip: string; rtt_ms: number }[];
  best_ip: string | null;
  best_rtt_ms: number | null;
  reported_to_hub: boolean;
  message: string;
}

export interface DashboardSnapshot {
  mihomo: MihomoStatus;
  gateway: GatewayStatsSnapshot;
  traffic: TrafficSnapshot;
  vps_ledger: VpsTrafficNode[];
  hub_configured: boolean;
  hub_is_hub?: boolean;
  hub_source_host?: string;
  hub_web_url: string;
  proxy_mode: string;
  takeover_mode?: TakeoverMode | string;
  tun_mode?: TunMode | string;
  system_proxy?: boolean;
  tun_enabled?: boolean;
  subscription: ActiveSubscriptionInfo;
}

export interface ProxiesResponse {
  proxies: Record<
    string,
    {
      name?: string;
      type?: string;
      now?: string;
      all?: string[];
      hidden?: boolean;
      history?: { delay: number }[];
    }
  >;
}

export interface ConnectionMetadata {
  network?: string;
  type?: string;
  sourceIP?: string;
  sourcePort?: string;
  destinationIP?: string;
  destinationPort?: string;
  host?: string;
  process?: string;
  processPath?: string;
}

export interface ConnectionItem {
  id: string;
  metadata: ConnectionMetadata;
  upload: number;
  download: number;
  start: string;
  chains: string[];
  rule: string;
  rulePayload: string;
}

export interface ConnectionsResponse {
  downloadTotal: number;
  uploadTotal: number;
  connections: ConnectionItem[];
}

export interface RuleEntry {
  index: number;
  rule_type: string;
  payload: string;
  proxy: string;
}

export interface RuleTestResult {
  domain: string;
  matched: boolean;
  rule: RuleEntry | null;
  proxy: string;
  note: string;
}

export interface OverridesBundle {
  global_merge_yaml: string;
  global_script_js: string;
  profile_id: string | null;
  profile_name: string;
  profile_merge_yaml: string;
  profile_script_js: string;
  raw_profile_yaml: string;
  compiled_preview_yaml: string;
}

export interface TrayEventPayload {
  type: "navigate" | "refresh";
  page?: string;
  message?: string;
}

interface KuroshioElectronBridge {
  invoke: <T>(cmd: string, args?: Record<string, unknown>) => Promise<T>;
  openExternal: (url: string) => Promise<void>;
  consumePendingNav?: () => Promise<string | null>;
  onTrayEvent?: (cb: (payload: TrayEventPayload) => void) => () => void;
  platform: string;
}

const getElectronBridge = (): KuroshioElectronBridge | null => {
  if (typeof window === "undefined") return null;
  const bridge = (window as unknown as { kuroshioDesktop?: KuroshioElectronBridge })
    .kuroshioDesktop;
  return bridge && typeof bridge.invoke === "function" ? bridge : null;
};

const isTauri = Boolean(getElectronBridge());

async function tauriInvoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  const bridge = getElectronBridge();
  if (!bridge) {
    throw new Error("未检测到 Electron 桌面桥接");
  }
  return bridge.invoke<T>(cmd, args);
}

// 浏览器预览模式（非 Tauri）下使用无敏感合成 Mock，确保 UI/UX 与交互可完整验收
const mockState: BootstrapState = {
  config: {
    ports: {
      mixed_port: 17897,
      smart_port: 17898,
      ai_accel_port: 17899,
      hedge_port: 17895,
      controller_port: 19090,
    },
    theme: "light",
    accent: "indigo",
    proxy_mode: "rule",
    allow_lan: false,
    ipv6: true,
    system_proxy: true,
    tun_enabled: false,
    tun_mode: "mixed",
    auto_launch: false,
    mihomo_channel: "stable",
    active_profile_id: "mock-hub",
    profiles: [
      {
        id: "mock-hub",
        name: "Kuroshio Hub · 融合订阅",
        kind: "hub",
        url: "https://hub.example.invalid/sub/synthetic/clash.yaml",
        file_name: "mock-hub.yaml",
        updated_at: Math.floor(Date.now() / 1000) - 600,
        update_interval_hours: 4,
        is_hub: true,
        subscription_kind: "kuroshio_hub",
        merge_yaml: "",
        script_js: "",
        node_count: 19,
      },
      {
        id: "mock-cluster",
        name: "日本原生单集群",
        kind: "kuroshio",
        url: "https://jp.example.invalid/sub/synthetic/clash.yaml",
        file_name: "mock-cluster.yaml",
        updated_at: Math.floor(Date.now() / 1000) - 1800,
        update_interval_hours: 4,
        is_hub: false,
        subscription_kind: "kuroshio_cluster",
        merge_yaml: "",
        script_js: "",
        node_count: 8,
      },
      {
        id: "mock-ext",
        name: "CordCloud 外部机场",
        kind: "remote",
        url: "https://provider.example.invalid/sub/synthetic",
        file_name: "mock-ext.yaml",
        updated_at: Math.floor(Date.now() / 1000) - 3600,
        update_interval_hours: 12,
        is_hub: false,
        subscription_kind: "external",
        merge_yaml: "",
        script_js: "",
        node_count: 109,
      },
    ],
    dns_override: {
      enable: true,
      ipv6: false,
      enhanced_mode: "fake-ip",
      extra_fake_ip_filter: ["local.example.invalid"],
    },
    sniffer_override: {
      enable: true,
      extra_skip_domains: [],
    },
    migration_prompted: false,
    delay_test_url: "https://www.gstatic.com/generate_204",
  },
  mihomo: {
    running: true,
    pid: 42010,
    version: "v1.19.x-preview",
    channel: "stable",
    controller_port: 19090,
    mixed_port: 17897,
    binary_path: "sidecar/mihomo",
    binary_source: "bundled",
    service_managed: false,
    last_error: null,
  },
  migration: {
    found_verge_count: 2,
    found_party_count: 0,
    found_legacy_hub: true,
    items: [
      {
        source: "clash-verge",
        label: "Kuroshio-Hub",
        kind: "hub",
        url: "https://hub.example.invalid/sub/synthetic/clash.yaml",
        path: "mock://clash-verge/hub.yaml",
        is_hub: true,
        subscription_kind: "kuroshio_hub",
      },
      {
        source: "clash-verge",
        label: "JP-Solo",
        kind: "kuroshio",
        url: "https://node.example.invalid/sub/synthetic/clash.yaml",
        path: "mock://clash-verge/jp.yaml",
        is_hub: false,
        subscription_kind: "kuroshio_cluster",
      },
    ],
  },
  subscription: {
    profile_id: "mock-hub",
    profile_name: "Kuroshio Hub · 融合订阅",
    subscription_kind: "kuroshio_hub",
    is_kuroshio: true,
    is_hub: true,
    node_count: 19,
    hub_zones: ["🇯🇵 日本专区", "🇭🇰 香港专区", "🇺🇸 美国专区"],
  },
};

const mockProxies: ProxiesResponse = {
  proxies: {
    // 故意乱序存放键名以验证 ProxiesPage 会按 GLOBAL.all 还原主次顺序
    "🇭🇰 香港专区": {
      type: "Selector",
      now: "[HK] 自动最优",
      all: [
        "[HK] 自动最优",
        "[HK] 🇭🇰 香港精品 · Reality 极稳直出",
        "[HK] 🇭🇰 香港精品 · Hysteria2 极速直出",
      ],
    },
    "🇯🇵 日本专区": {
      type: "Selector",
      now: "[JP] 自动最优",
      all: [
        "[JP] 自动最优",
        "🛡️ [JP] AI 零丢包容灾",
        "📺 [JP] 视频与大流量",
        "[JP] 🇯🇵 落地原生 · 中转GIA主力 (TCP:443)",
        "[JP] 🚅 落地原生 · 中转GIA高速 (Hysteria2)",
        "[JP] 🇯🇵 落地原生 · 中转GIA备线 (TCP:11443)",
        "[JP] 🇯🇵 落地原生 · Reality 极稳 (TCP直连)",
        "[JP] 🇯🇵 落地原生 · Hysteria2 极速 (UDP直连)",
      ],
    },
    "🇺🇸 美国专区": {
      type: "Selector",
      now: "[LAX] 自动最优",
      all: [
        "[LAX] 自动最优",
        "🛡️ [LAX] AI 零丢包容灾",
        "📺 [LAX] 视频与大流量",
        "[LAX] 🇺🇸 落地原生 · Reality 极稳 (TCP直连)",
        "[LAX] 🇺🇸 落地原生 · Hysteria2 极速 (UDP直连)",
      ],
    },
    "📺 视频与大流量分流": {
      type: "Selector",
      now: "📺 [JP] 视频与大流量",
      all: ["📺 [JP] 视频与大流量", "📺 [LAX] 视频与大流量", "🇭🇰 香港专区", "DIRECT"],
    },
    "🛡️ AI 异构逃生专组": {
      type: "Selector",
      hidden: true,
      now: "🛡️ [JP] AI 异构逃生",
      all: ["🤖 AI 服务", "🛡️ [JP] AI 异构逃生", "🛡️ [LAX] AI 异构逃生"],
    },
    "🚀 节点选择": {
      type: "Selector",
      now: "🇯🇵 日本专区",
      all: ["🇯🇵 日本专区", "🇭🇰 香港专区", "🇺🇸 美国专区", "DIRECT"],
    },
    "🤖 AI 服务": {
      type: "Selector",
      now: "🛡️ [JP] AI 零丢包容灾",
      all: ["🛡️ [JP] AI 零丢包容灾", "🛡️ [LAX] AI 零丢包容灾"],
    },
    GLOBAL: {
      type: "Selector",
      now: "🚀 节点选择",
      all: [
        "🚀 节点选择",
        "🤖 AI 服务",
        "📺 视频与大流量分流",
        "🛡️ AI 异构逃生专组",
        "🇯🇵 日本专区",
        "🇭🇰 香港专区",
        "🇺🇸 美国专区",
        "DIRECT",
      ],
    },
    "[JP] 自动最优": {
      type: "Fallback",
      hidden: true,
      now: "[JP] 🇯🇵 落地原生 · 中转GIA主力 (TCP:443)",
      all: [
        "[JP] 🇯🇵 落地原生 · 中转GIA主力 (TCP:443)",
        "[JP] 🚅 落地原生 · 中转GIA高速 (Hysteria2)",
      ],
    },
    "[HK] 自动最优": {
      type: "Fallback",
      hidden: true,
      now: "[HK] 🇭🇰 香港精品 · Reality 极稳直出",
      all: [
        "[HK] 🇭🇰 香港精品 · Reality 极稳直出",
        "[HK] 🇭🇰 香港精品 · Hysteria2 极速直出",
      ],
    },
    "[LAX] 自动最优": {
      type: "Fallback",
      hidden: true,
      now: "[LAX] 🇺🇸 落地原生 · Hysteria2 极速 (UDP直连)",
      all: [
        "[LAX] 🇺🇸 落地原生 · Hysteria2 极速 (UDP直连)",
        "[LAX] 🇺🇸 落地原生 · Reality 极稳 (TCP直连)",
      ],
    },
    "[JP] 🇯🇵 落地原生 · 中转GIA主力 (TCP:443)": { type: "Vless", history: [{ delay: 42 }] },
    "[JP] 🚅 落地原生 · 中转GIA高速 (Hysteria2)": { type: "Hysteria2", history: [{ delay: 39 }] },
    "[JP] 🇯🇵 落地原生 · 中转GIA备线 (TCP:11443)": { type: "Vless", history: [{ delay: 46 }] },
    "[JP] 🇯🇵 落地原生 · Reality 极稳 (TCP直连)": { type: "Vless", history: [{ delay: 68 }] },
    "[JP] 🇯🇵 落地原生 · Hysteria2 极速 (UDP直连)": { type: "Hysteria2", history: [{ delay: 61 }] },
    "[HK] 🇭🇰 香港精品 · Reality 极稳直出": { type: "Vless", history: [{ delay: 18 }] },
    "[HK] 🇭🇰 香港精品 · Hysteria2 极速直出": { type: "Hysteria2", history: [{ delay: 16 }] },
    "[LAX] 🇺🇸 落地原生 · Reality 极稳 (TCP直连)": { type: "Vless", history: [{ delay: 138 }] },
    "[LAX] 🇺🇸 落地原生 · Hysteria2 极速 (UDP直连)": { type: "Hysteria2", history: [{ delay: 129 }] },
  },
};

const mockLogs: LogEntry[] = [
  { ts: "16:28:01", level: "info", scope: "mihomo", message: "内置 Mihomo 内核已通过 -t 预检并启动" },
  { ts: "16:28:02", level: "info", scope: "zone", message: "当前专区：🇯🇵 日本专区（AI 零丢包 + 视频零中转）" },
  { ts: "16:28:05", level: "info", scope: "gateway", message: "本地网关已就绪（智能=:17898, AI热池=:17899, 逃生=:17895）" },
  { ts: "16:28:18", level: "warn", scope: "override", message: "已自动剔除 sniffer.skip-domain 中的边缘域 edge.example.invalid" },
  { ts: "16:28:24", level: "error", scope: "conn", message: "示例：目标 timedout.example.invalid 连接握手超时，已自动切换备线" },
];

let mockConnections: ConnectionItem[] = [
  {
    id: "conn-ai-1",
    metadata: { network: "tcp", type: "HTTP", host: "api.anthropic.com", destinationPort: "443", process: "Claude" },
    upload: 128_400,
    download: 2_480_200,
    start: new Date(Date.now() - 48_000).toISOString(),
    chains: ["[JP] 🇯🇵 落地原生 · 中转GIA主力 (TCP:443)", "🛡️ [JP] AI 零丢包容灾", "🤖 AI 服务"],
    rule: "DomainSuffix",
    rulePayload: "anthropic.com",
  },
  {
    id: "conn-ai-2",
    metadata: { network: "tcp", type: "HTTPS", host: "claude.ai", destinationPort: "443", process: "Antigravity" },
    upload: 342_000,
    download: 5_120_000,
    start: new Date(Date.now() - 125_000).toISOString(),
    chains: ["[JP] 🇯🇵 落地原生 · 中转GIA主力 (TCP:443)", "🛡️ [JP] AI 零丢包容灾", "🤖 AI 服务"],
    rule: "DomainSuffix",
    rulePayload: "claude.ai",
  },
  {
    id: "conn-media-1",
    metadata: { network: "tcp", type: "HTTPS", host: "rr3---sn-synthetic.googlevideo.com", destinationPort: "443", process: "Chrome" },
    upload: 84_000,
    download: 86_420_000,
    start: new Date(Date.now() - 95_000).toISOString(),
    chains: ["[JP] 🇯🇵 落地原生 · Hysteria2 极速 (UDP直连)", "📺 [JP] 视频与大流量", "📺 视频与大流量分流"],
    rule: "DomainSuffix",
    rulePayload: "googlevideo.com",
  },
  {
    id: "conn-direct-1",
    metadata: { network: "tcp", type: "HTTPS", host: "direct.example.invalid", destinationPort: "443", process: "curl" },
    upload: 12_300,
    download: 98_200,
    start: new Date(Date.now() - 12_000).toISOString(),
    chains: ["DIRECT"],
    rule: "DomainSuffix",
    rulePayload: "direct.example.invalid",
  },
  {
    id: "conn-general-1",
    metadata: { network: "tcp", type: "HTTPS", host: "github.com", destinationPort: "443", process: "git" },
    upload: 640_000,
    download: 3_400_000,
    start: new Date(Date.now() - 28_000).toISOString(),
    chains: ["[JP] 自动最优", "🇯🇵 日本专区", "🚀 节点选择"],
    rule: "DomainSuffix",
    rulePayload: "github.com",
  },
];

const mockRules: RuleEntry[] = [
  { index: 0, rule_type: "AND", payload: "((IN-TYPE,TUN),(PROCESS-NAME,kuroshio-desktop))", proxy: "DIRECT" },
  { index: 1, rule_type: "AND", payload: "((IN-TYPE,TUN),(PROCESS-NAME,kuroshio-service))", proxy: "DIRECT" },
  { index: 2, rule_type: "AND", payload: "((IN-TYPE,TUN),(PROCESS-NAME,mihomo))", proxy: "DIRECT" },
  { index: 3, rule_type: "DOMAIN-SUFFIX", payload: "claude.ai", proxy: "🤖 AI 服务" },
  { index: 4, rule_type: "DOMAIN-SUFFIX", payload: "anthropic.com", proxy: "🤖 AI 服务" },
  { index: 5, rule_type: "DOMAIN-SUFFIX", payload: "openai.com", proxy: "🤖 AI 服务" },
  { index: 6, rule_type: "DOMAIN-SUFFIX", payload: "chatgpt.com", proxy: "🤖 AI 服务" },
  { index: 7, rule_type: "DOMAIN-SUFFIX", payload: "googleapis.com", proxy: "🤖 AI 服务" },
  { index: 8, rule_type: "DOMAIN-SUFFIX", payload: "youtube.com", proxy: "📺 视频与大流量分流" },
  { index: 9, rule_type: "DOMAIN-SUFFIX", payload: "googlevideo.com", proxy: "📺 视频与大流量分流" },
  { index: 10, rule_type: "DOMAIN-SUFFIX", payload: "netflix.com", proxy: "📺 视频与大流量分流" },
  { index: 11, rule_type: "DOMAIN-SUFFIX", payload: "direct.example.invalid", proxy: "DIRECT" },
  { index: 12, rule_type: "RULE-SET", payload: "cn_domains", proxy: "DIRECT" },
  { index: 13, rule_type: "MATCH", payload: "", proxy: "🚀 节点选择" },
];

let mockGlobalMergeYaml = "# 全局 YAML Merge（支持 prepend-rules / append-rules）\nprepend-rules:\n  - DOMAIN-SUFFIX,internal.example.invalid,DIRECT\n";
let mockGlobalScriptJs = `// 纯 Rust boa_engine 沙箱覆写脚本\nfunction main(config) {\n  config["unified-delay"] = true;\n  return config;\n}\n`;
const mockRawYaml = `mode: rule\nmixed-port: 17897\nsniffer:\n  enable: true\n  skip-domain:\n    - node.example.invalid\nproxies:\n  - name: "[JP] synthetic-reality"\n    type: vless\n    server: 198.51.100.10\n    port: 443\nrules:\n  - DOMAIN-SUFFIX,claude.ai,🤖 AI 服务\n  - DOMAIN-SUFFIX,youtube.com,📺 视频与大流量分流\n  - MATCH,🚀 节点选择\n`;

const mockLedger: VpsTrafficNode[] = [
  { id: "jp:jp", label: "[JP] 日本原生主力", cluster_id: "jp", cluster_label: "日本原生主力", mode: "monthly", quota_gb: 2048, used_gb: 1751.22, day_used_gb: 12.4, month_used_gb: 1751.22, pct: 85.5, next_reset_cst: "2027-01-01 00:00" },
  { id: "jp:hk1", label: "[JP] 香港中转主力节点(1G·月流量包)", cluster_id: "jp", cluster_label: "日本原生主力", mode: "monthly", quota_gb: 600, used_gb: 602.52, day_used_gb: 0, month_used_gb: 602.52, pct: 100.4, next_reset_cst: "2027-01-01 00:00" },
  { id: "jp:hk2", label: "[JP] 香港中转次主力节点(200M·每日刷新)", cluster_id: "jp", cluster_label: "日本原生主力", mode: "daily", quota_gb: 60, used_gb: 4.96, day_used_gb: 4.96, month_used_gb: 120.4, pct: 8.3, next_reset_cst: "2027-01-01 00:00" },
  { id: "jp:hk3", label: "[JP] 香港中转保底节点(30M·不限流量)", cluster_id: "jp", cluster_label: "日本原生主力", mode: "unlimited", quota_gb: 0, used_gb: 97.14, day_used_gb: 2.1, month_used_gb: 97.14, pct: 0, next_reset_cst: "" },
  { id: "lax:lax", label: "[LAX] 美国洛杉矶 CN2 GIA", cluster_id: "lax", cluster_label: "美国洛杉矶 CN2 GIA", mode: "monthly", quota_gb: 1024, used_gb: 1.0, day_used_gb: 0.2, month_used_gb: 1.0, pct: 0.1, next_reset_cst: "2027-01-01 00:00" },
];

const mockHistory: TrafficPoint[] = Array.from({ length: 36 }, (_, i) => ({
  ts: Math.floor(Date.now() / 1000) - (36 - i),
  up_bps: 180_000 + Math.round(Math.sin(i * 0.45) * 90_000 + 80_000),
  down_bps: 1_800_000 + Math.round(Math.sin(i * 0.35) * 950_000 + 600_000),
}));

let mockHubConfigured = true;
let mockServiceStatus: ServiceStatus = {
  installed: false,
  reachable: false,
  version: "",
  running_mihomo: false,
  mihomo_pid: null,
  platform: "macos",
  endpoint: "/var/run/kuroshio-service.sock",
  detail: "尚未安装特权守护服务；安装一次后即可无感开关 TUN",
};
let mockKernelStatus: KernelGeoStatus = {
  channel: "stable",
  current_version: "v1.19.35",
  binary_source: "bundled",
  has_rollback: false,
  rollback_version: null,
  last_updated_at: Math.floor(Date.now() / 1000) - 86400,
  geo_files: [
    { name: "geoip.dat", exists: true, size_bytes: 16_840_000, updated_at: Math.floor(Date.now() / 1000) - 86400 },
    { name: "geosite.dat", exists: true, size_bytes: 4_120_000, updated_at: Math.floor(Date.now() / 1000) - 86400 },
    { name: "ASN.mmdb", exists: true, size_bytes: 10_420_000, updated_at: Math.floor(Date.now() / 1000) - 86400 },
    { name: "Country.mmdb", exists: true, size_bytes: 7_250_000, updated_at: Math.floor(Date.now() / 1000) - 86400 },
  ],
};

const mockClusterProxies: ProxiesResponse = {
  proxies: {
    "🚀 节点选择": {
      type: "Selector",
      now: "⚡ 自动最优",
      all: ["⚡ 自动最优", "🇯🇵 落地原生 · Reality 极稳 (TCP直连)", "🇯🇵 落地原生 · Hysteria2 极速 (UDP直连)", "DIRECT"],
    },
    "🤖 AI 服务": {
      type: "Selector",
      now: "🛡️ AI 零丢包自动容灾",
      all: ["🛡️ AI 零丢包自动容灾", "🇯🇵 落地原生 · 中转GIA主力 (TCP:443)"],
    },
    "📺 视频与大流量分流": {
      type: "Selector",
      now: "🇯🇵 落地原生 · Hysteria2 极速 (UDP直连)",
      all: ["🇯🇵 落地原生 · Hysteria2 极速 (UDP直连)", "DIRECT"],
    },
    "🛡️ AI 零丢包自动容灾": {
      type: "Fallback",
      hidden: true,
      now: "🇯🇵 落地原生 · 中转GIA主力 (TCP:443)",
      all: ["🇯🇵 落地原生 · 中转GIA主力 (TCP:443)", "🇯🇵 落地原生 · Reality 极稳 (TCP直连)"],
    },
    "⚡ 自动最优": { type: "Fallback", hidden: true, now: "🇯🇵 落地原生 · 中转GIA主力 (TCP:443)", all: ["🇯🇵 落地原生 · 中转GIA主力 (TCP:443)"] },
    "🇯🇵 落地原生 · 中转GIA主力 (TCP:443)": { type: "Vless", history: [{ delay: 41 }] },
    "🇯🇵 落地原生 · Reality 极稳 (TCP直连)": { type: "Vless", history: [{ delay: 67 }] },
    "🇯🇵 落地原生 · Hysteria2 极速 (UDP直连)": { type: "Hysteria2", history: [{ delay: 59 }] },
    GLOBAL: {
      type: "Selector",
      now: "🚀 节点选择",
      all: ["🚀 节点选择", "🤖 AI 服务", "📺 视频与大流量分流", "⚡ 自动最优", "🛡️ AI 零丢包自动容灾", "DIRECT"],
    },
  },
};

const mockExternalProxies: ProxiesResponse = {
  proxies: {
    "🚀 节点选择": {
      type: "Selector",
      now: "香港 01 · BGP",
      all: ["香港 01 · BGP", "美国 02 · 超时示例", "日本 02 · IEPL", "新加坡 01 · 专线", "美国 01 · CN2", "🤖 AI服务", "📲 电报消息", "DIRECT"],
    },
    "🤖 AI服务": {
      type: "Selector",
      now: "日本 02 · IEPL",
      all: ["日本 02 · IEPL", "美国 01 · CN2", "新加坡 01 · 专线"],
    },
    "📲 电报消息": {
      type: "Selector",
      now: "新加坡 01 · 专线",
      all: ["新加坡 01 · 专线", "香港 01 · BGP"],
    },
    "香港 01 · BGP": { type: "Shadowsocks", history: [{ delay: 24 }] },
    "美国 02 · 超时示例": { type: "Vmess", history: [{ delay: 0 }] },
    "日本 02 · IEPL": { type: "Trojan", history: [{ delay: 48 }] },
    "新加坡 01 · 专线": { type: "Vmess", history: [{ delay: 55 }] },
    "美国 01 · CN2": { type: "Trojan", history: [{ delay: 142 }] },
    GLOBAL: {
      type: "Selector",
      now: "🚀 节点选择",
      all: ["🚀 节点选择", "🤖 AI服务", "📲 电报消息", "DIRECT"],
    },
  },
};

const mockExternalRules: RuleEntry[] = [
  { index: 0, rule_type: "DOMAIN-SUFFIX", payload: "telegram.org", proxy: "📲 电报消息" },
  { index: 1, rule_type: "DOMAIN-SUFFIX", payload: "openai.com", proxy: "🤖 AI服务" },
  { index: 2, rule_type: "RULE-SET", payload: "cn_domains", proxy: "DIRECT" },
  { index: 3, rule_type: "MATCH", payload: "", proxy: "🚀 节点选择" },
];

const mockExternalConnections: ConnectionItem[] = [
  {
    id: "ext-conn-1",
    metadata: { network: "tcp", type: "HTTPS", host: "github.com", destinationPort: "443", process: "Chrome" },
    upload: 42_000,
    download: 1_240_000,
    start: new Date(Date.now() - 32_000).toISOString(),
    chains: ["香港 01 · BGP", "🚀 节点选择"],
    rule: "Match",
    rulePayload: "",
  },
  {
    id: "ext-conn-2",
    metadata: { network: "tcp", type: "HTTPS", host: "direct.example.invalid", destinationPort: "443", process: "curl" },
    upload: 8_200,
    download: 64_000,
    start: new Date(Date.now() - 10_000).toISOString(),
    chains: ["DIRECT"],
    rule: "DomainSuffix",
    rulePayload: "direct.example.invalid",
  },
];

function getMockSubscriptionInfo(): ActiveSubscriptionInfo {
  const active = mockState.config.profiles.find((p) => p.id === mockState.config.active_profile_id);
  if (!active) {
    return {
      profile_id: null,
      profile_name: "",
      subscription_kind: "external",
      is_kuroshio: false,
      is_hub: false,
      node_count: 0,
      hub_zones: [],
    };
  }
  const kind: SubscriptionKind = active.subscription_kind ?? (active.is_hub ? "kuroshio_hub" : "external");
  return {
    profile_id: active.id,
    profile_name: active.name,
    subscription_kind: kind,
    is_kuroshio: kind !== "external",
    is_hub: kind === "kuroshio_hub",
    node_count: active.node_count,
    hub_zones: kind === "kuroshio_hub" ? ["🇯🇵 日本专区", "🇭🇰 香港专区", "🇺🇸 美国专区"] : [],
  };
}

function getMockActiveProxies(): ProxiesResponse {
  const sub = getMockSubscriptionInfo();
  if (sub.subscription_kind === "kuroshio_hub") return mockProxies;
  if (sub.subscription_kind === "kuroshio_cluster") return mockClusterProxies;
  return mockExternalProxies;
}

export const desktopApi = {
  isTauri,
  async bootstrap(): Promise<BootstrapState> {
    if (isTauri) return tauriInvoke<BootstrapState>("get_bootstrap_state");
    mockState.subscription = getMockSubscriptionInfo();
    return structuredClone(mockState);
  },
  async getProxies(): Promise<ProxiesResponse> {
    if (isTauri) return tauriInvoke<ProxiesResponse>("get_proxies");
    return structuredClone(getMockActiveProxies());
  },
  async selectProxy(group: string, target: string): Promise<void> {
    if (isTauri) return tauriInvoke("select_proxy", { group, target });
    const store = getMockActiveProxies();
    if (store.proxies[group]) store.proxies[group].now = target;
  },
  async switchHubZone(zoneGroup: string): Promise<ZoneSwitchResult> {
    if (isTauri) return tauriInvoke<ZoneSwitchResult>("switch_hub_zone", { zoneGroup });
    if (!getMockSubscriptionInfo().is_hub) {
      throw new Error("当前订阅不是黑潮 Hub 多专区订阅，不支持一键切换专区");
    }
    mockProxies.proxies["🚀 节点选择"].now = zoneGroup;
    const applied: [string, string][] = [["🚀 节点选择", zoneGroup]];
    let linkedTag: string | null = null;
    if (zoneGroup.includes("日本")) linkedTag = "JP";
    else if (zoneGroup.includes("美国")) linkedTag = "LAX";
    if (linkedTag) {
      mockProxies.proxies["🤖 AI 服务"].now = `🛡️ [${linkedTag}] AI 零丢包容灾`;
      mockProxies.proxies["🛡️ AI 异构逃生专组"].now = `🛡️ [${linkedTag}] AI 异构逃生`;
      mockProxies.proxies["📺 视频与大流量分流"].now = `📺 [${linkedTag}] 视频与大流量`;
      applied.push(
        ["🤖 AI 服务", `🛡️ [${linkedTag}] AI 零丢包容灾`],
        ["📺 视频与大流量分流", `📺 [${linkedTag}] 视频与大流量`],
      );
    }
    mockLogs.push({
      ts: new Date().toTimeString().slice(0, 8),
      level: "info",
      scope: "zone",
      message: `已切换至 ${zoneGroup}${linkedTag ? `（联动 ${linkedTag}）` : "（AI/视频保持不变）"}`,
    });
    return { zone: zoneGroup, linked_tag: linkedTag, applied };
  },
  async testGroupDelay(group: string): Promise<Record<string, number>> {
    if (isTauri) return tauriInvoke<Record<string, number>>("test_group_delay", { group });
    const out: Record<string, number> = {};
    for (const [k, v] of Object.entries(getMockActiveProxies().proxies)) {
      if (v.history?.length) {
        if (k.includes("超时") || v.history[0].delay === 0) {
          v.history = [{ delay: 0 }];
          continue;
        }
        const next = Math.max(14, v.history[0].delay + Math.floor(Math.random() * 7) - 3);
        v.history = [{ delay: next }];
        out[k] = next;
      }
    }
    return out;
  },
  async restartMihomo(): Promise<MihomoStatus> {
    if (isTauri) return tauriInvoke<MihomoStatus>("restart_mihomo");
    return structuredClone(mockState.mihomo);
  },
  async importProfileUrl(name: string, url: string): Promise<ProfileItem> {
    if (isTauri) return tauriInvoke<ProfileItem>("import_profile_url", { name, url });
    const item: ProfileItem = {
      id: `mock-${Date.now()}`,
      name: name || "新导入订阅",
      kind: "remote",
      url,
      file_name: `mock-${Date.now()}.yaml`,
      updated_at: Math.floor(Date.now() / 1000),
      update_interval_hours: 4,
      is_hub: false,
      subscription_kind: "external",
      merge_yaml: "",
      script_js: "",
      node_count: 14,
    };
    mockState.config.profiles.push(item);
    mockState.config.active_profile_id = item.id;
    mockState.subscription = getMockSubscriptionInfo();
    return item;
  },
  async activateProfile(id: string): Promise<ActiveSubscriptionInfo | void> {
    if (isTauri) return tauriInvoke<ActiveSubscriptionInfo>("activate_profile", { id });
    mockState.config.active_profile_id = id;
    mockState.subscription = getMockSubscriptionInfo();
    return structuredClone(mockState.subscription);
  },
  async deleteProfile(id: string): Promise<ActiveSubscriptionInfo | void> {
    if (isTauri) return tauriInvoke<ActiveSubscriptionInfo>("delete_profile", { id });
    mockState.config.profiles = mockState.config.profiles.filter((p) => p.id !== id);
    if (mockState.config.active_profile_id === id) {
      mockState.config.active_profile_id = mockState.config.profiles[0]?.id ?? null;
    }
    mockState.subscription = getMockSubscriptionInfo();
    return structuredClone(mockState.subscription);
  },
  async runMigration(): Promise<number> {
    if (isTauri) return tauriInvoke<number>("run_migration");
    mockState.config.migration_prompted = true;
    return mockState.migration.items.length;
  },
  async dismissMigration(): Promise<void> {
    if (isTauri) return tauriInvoke("dismiss_migration");
    mockState.config.migration_prompted = true;
  },
  async setSystemProxy(enable: boolean): Promise<void> {
    if (isTauri) return tauriInvoke("set_system_proxy", { enable });
    mockState.config.system_proxy = enable;
  },
  async updateAppearance(theme: string, accent: string): Promise<void> {
    if (isTauri) return tauriInvoke("update_appearance", { theme, accent });
    mockState.config.theme = theme;
    mockState.config.accent = accent;
  },
  async getRecentLogs(): Promise<LogEntry[]> {
    if (isTauri) return tauriInvoke<LogEntry[]>("get_recent_logs");
    return [...mockLogs];
  },
  async clearLogs(): Promise<void> {
    if (isTauri) return tauriInvoke("clear_logs");
    mockLogs.length = 0;
  },
  async getConnections(): Promise<ConnectionsResponse> {
    if (isTauri) return tauriInvoke<ConnectionsResponse>("get_connections");
    const list = getMockSubscriptionInfo().is_kuroshio ? mockConnections : mockExternalConnections;
    return {
      downloadTotal: list.reduce((acc, c) => acc + c.download, 0),
      uploadTotal: list.reduce((acc, c) => acc + c.upload, 0),
      connections: structuredClone(list),
    };
  },
  async closeConnection(id: string): Promise<void> {
    if (isTauri) return tauriInvoke("close_connection", { id });
    mockConnections = mockConnections.filter((c) => c.id !== id);
    mockLogs.push({ ts: new Date().toTimeString().slice(0, 8), level: "info", scope: "conn", message: `已断开连接 ${id}` });
  },
  async closeAllConnections(): Promise<void> {
    if (isTauri) return tauriInvoke("close_all_connections");
    mockConnections = [];
    mockLogs.push({ ts: new Date().toTimeString().slice(0, 8), level: "info", scope: "conn", message: "已关闭全部活跃连接" });
  },
  async getRules(): Promise<RuleEntry[]> {
    if (isTauri) return tauriInvoke<RuleEntry[]>("get_rules");
    return structuredClone(getMockSubscriptionInfo().is_kuroshio ? mockRules : mockExternalRules);
  },
  async testRuleMatch(domain: string): Promise<RuleTestResult> {
    if (isTauri) return tauriInvoke<RuleTestResult>("test_rule_match", { domain });
    const host = domain.trim().toLowerCase().replace(/^https?:\/\//, "").split(/[/?#:]/)[0];
    if (!host) {
      return { domain, matched: false, rule: null, proxy: "", note: "请输入有效域名" };
    }
    const rules = getMockSubscriptionInfo().is_kuroshio ? mockRules : mockExternalRules;
    for (const r of rules) {
      const rt = r.rule_type.toUpperCase();
      const pl = r.payload.toLowerCase();
      if (rt === "DOMAIN" && host === pl) {
        return { domain: host, matched: true, rule: r, proxy: r.proxy, note: `精确命中第 ${r.index + 1} 条 DOMAIN 规则` };
      }
      if (rt === "DOMAIN-SUFFIX" && (host === pl || host.endsWith(`.${pl}`))) {
        return { domain: host, matched: true, rule: r, proxy: r.proxy, note: `后缀命中第 ${r.index + 1} 条 DOMAIN-SUFFIX 规则` };
      }
      if (rt === "DOMAIN-KEYWORD" && host.includes(pl)) {
        return { domain: host, matched: true, rule: r, proxy: r.proxy, note: `关键词命中第 ${r.index + 1} 条 DOMAIN-KEYWORD 规则` };
      }
    }
    const fb = rules[rules.length - 1];
    return { domain: host, matched: true, rule: fb, proxy: fb.proxy, note: "未命中显式域名规则，兜底命中 MATCH" };
  },
  async getOverrides(): Promise<OverridesBundle> {
    if (isTauri) return tauriInvoke<OverridesBundle>("get_overrides");
    const active = mockState.config.profiles.find((p) => p.id === mockState.config.active_profile_id) ?? null;
    return {
      global_merge_yaml: mockGlobalMergeYaml,
      global_script_js: mockGlobalScriptJs,
      profile_id: active?.id ?? null,
      profile_name: active?.name ?? "当前无活跃订阅",
      profile_merge_yaml: active?.merge_yaml ?? "",
      profile_script_js: active?.script_js ?? "",
      raw_profile_yaml: mockRawYaml,
      compiled_preview_yaml: `${mockRawYaml}# secret: "<redacted>"\n# external-controller: 127.0.0.1:${mockState.config.ports.controller_port}\n`,
    };
  },
  async saveOverrides(
    globalMergeYaml: string,
    globalScriptJs: string,
    profileMergeYaml: string,
    profileScriptJs: string,
  ): Promise<void> {
    if (isTauri) {
      return tauriInvoke("save_overrides", {
        globalMergeYaml,
        globalScriptJs,
        profileMergeYaml,
        profileScriptJs,
      });
    }
    if (globalScriptJs.trim() && !globalScriptJs.includes("main")) {
      throw new Error("JS 覆写脚本必须定义 main(config) 函数");
    }
    mockGlobalMergeYaml = globalMergeYaml;
    mockGlobalScriptJs = globalScriptJs;
    const active = mockState.config.profiles.find((p) => p.id === mockState.config.active_profile_id);
    if (active) {
      active.merge_yaml = profileMergeYaml;
      active.script_js = profileScriptJs;
    }
    mockLogs.push({ ts: new Date().toTimeString().slice(0, 8), level: "info", scope: "override", message: "Merge / JS 覆写已校验并应用" });
  },
  async saveAdvancedSettings(
    dnsOverride: DnsOverrideConfig,
    snifferOverride: SnifferOverrideConfig,
    allowLan: boolean,
    ipv6: boolean,
  ): Promise<void> {
    if (isTauri) {
      return tauriInvoke("save_advanced_settings", {
        dnsOverride,
        snifferOverride,
        allowLan,
        ipv6,
      });
    }
    mockState.config.dns_override = structuredClone(dnsOverride);
    mockState.config.sniffer_override = structuredClone(snifferOverride);
    mockState.config.allow_lan = allowLan;
    mockState.config.ipv6 = ipv6;
    mockLogs.push({ ts: new Date().toTimeString().slice(0, 8), level: "info", scope: "settings", message: "DNS / Sniffer 高级参数已校验并应用" });
  },
  async getServiceStatus(): Promise<ServiceStatus> {
    if (isTauri) return tauriInvoke<ServiceStatus>("get_service_status");
    return structuredClone(mockServiceStatus);
  },
  async installPrivilegedService(): Promise<ServiceStatus> {
    if (isTauri) return tauriInvoke<ServiceStatus>("install_privileged_service");
    mockServiceStatus = {
      ...mockServiceStatus,
      installed: true,
      reachable: true,
      version: "1.3.13",
      detail: "特权守护服务运行正常，可免密开启 TUN",
    };
    mockLogs.push({ ts: new Date().toTimeString().slice(0, 8), level: "info", scope: "service", message: "特权守护服务已安装并运行（预览模式）" });
    return structuredClone(mockServiceStatus);
  },
  async uninstallPrivilegedService(): Promise<ServiceStatus> {
    if (isTauri) return tauriInvoke<ServiceStatus>("uninstall_privileged_service");
    mockState.config.tun_enabled = false;
    mockState.config.tun_mode = "mixed";
    mockState.mihomo.service_managed = false;
    mockServiceStatus = {
      ...mockServiceStatus,
      installed: false,
      reachable: false,
      version: "",
      running_mihomo: false,
      mihomo_pid: null,
      detail: "尚未安装特权守护服务；安装一次后即可无感开关混合 TUN / 全局 TUN",
    };
    mockLogs.push({ ts: new Date().toTimeString().slice(0, 8), level: "info", scope: "service", message: "已卸载特权守护服务并回退用户态侧车" });
    return structuredClone(mockServiceStatus);
  },
  async setTakeoverMode(mode: TakeoverMode): Promise<MihomoStatus> {
    if (isTauri) return tauriInvoke<MihomoStatus>("set_takeover_mode", { mode });
    if ((mode === "mixed_tun" || mode === "global_tun") && !mockServiceStatus.reachable) {
      throw new Error("特权守护服务尚未安装或未运行，请先点击「安装特权服务」后再启用混合 TUN 或全局 TUN");
    }
    if (mode === "off") {
      mockState.config.system_proxy = false;
      mockState.config.tun_enabled = false;
      mockState.config.tun_mode = "mixed";
    } else if (mode === "system_proxy") {
      mockState.config.system_proxy = true;
      mockState.config.tun_enabled = false;
      mockState.config.tun_mode = "mixed";
    } else if (mode === "mixed_tun") {
      mockState.config.system_proxy = true;
      mockState.config.tun_enabled = true;
      mockState.config.tun_mode = "mixed";
    } else {
      mockState.config.system_proxy = false;
      mockState.config.tun_enabled = true;
      mockState.config.tun_mode = "global";
    }
    mockState.mihomo.service_managed = mockState.config.tun_enabled;
    mockServiceStatus.running_mihomo = mockState.config.tun_enabled;
    mockServiceStatus.mihomo_pid = mockState.config.tun_enabled ? mockState.mihomo.pid : null;
    const labels: Record<TakeoverMode, string> = {
      off: "已关闭接管（仅保留本地端口）",
      system_proxy: "仅系统代理（:7897）",
      mixed_tun: "混合 TUN（系统代理 + TUN 兜底，strict-route: false）",
      global_tun: "全局 TUN（纯 TUN 强制接管，strict-route: true）",
    };
    mockLogs.push({ ts: new Date().toTimeString().slice(0, 8), level: "info", scope: "tun", message: `接管模式已切换为：${labels[mode]}` });
    return structuredClone(mockState.mihomo);
  },
  async setTunEnabled(enable: boolean): Promise<MihomoStatus> {
    if (isTauri) return tauriInvoke<MihomoStatus>("set_tun_enabled", { enable });
    if (enable && !mockServiceStatus.reachable) {
      throw new Error("特权守护服务尚未安装或未运行，请先点击「安装特权服务」后再开启 TUN");
    }
    mockState.config.tun_enabled = enable;
    if (!enable) mockState.config.tun_mode = "mixed";
    mockState.mihomo.service_managed = enable;
    mockServiceStatus.running_mihomo = enable;
    mockServiceStatus.mihomo_pid = enable ? mockState.mihomo.pid : null;
    mockLogs.push({ ts: new Date().toTimeString().slice(0, 8), level: "info", scope: "tun", message: enable ? "TUN 虚拟网卡模式已开启" : "TUN 模式已关闭，恢复用户态侧车" });
    return structuredClone(mockState.mihomo);
  },
  async getKernelGeoStatus(): Promise<KernelGeoStatus> {
    if (isTauri) return tauriInvoke<KernelGeoStatus>("get_kernel_geo_status");
    return structuredClone(mockKernelStatus);
  },
  async setMihomoChannel(channel: "stable" | "alpha"): Promise<MihomoStatus> {
    if (isTauri) return tauriInvoke<MihomoStatus>("set_mihomo_channel", { channel });
    mockState.config.mihomo_channel = channel;
    mockState.mihomo.channel = channel;
    mockKernelStatus.channel = channel;
    mockLogs.push({ ts: new Date().toTimeString().slice(0, 8), level: "info", scope: "kernel", message: `已切换 Mihomo 渠道 -> ${channel}` });
    return structuredClone(mockState.mihomo);
  },
  async updateMihomoKernel(): Promise<UpdateResult> {
    if (isTauri) return tauriInvoke<UpdateResult>("update_mihomo_kernel");
    const prev = mockKernelStatus.current_version;
    const nextVer = mockKernelStatus.channel === "alpha" ? "alpha-synthetic-202612" : "v1.19.36";
    mockKernelStatus = {
      ...mockKernelStatus,
      current_version: nextVer,
      binary_source: "updated",
      has_rollback: true,
      rollback_version: prev,
      last_updated_at: Math.floor(Date.now() / 1000),
    };
    mockState.mihomo.version = nextVer;
    mockState.mihomo.binary_source = "updated";
    const msg = `已更新 Mihomo (${mockKernelStatus.channel}) 至 ${nextVer}（SHA-256 校验通过）`;
    mockLogs.push({ ts: new Date().toTimeString().slice(0, 8), level: "info", scope: "kernel", message: msg });
    return {
      component: `mihomo-${mockKernelStatus.channel}`,
      version: nextVer,
      sha256: "0000000000000000000000000000000000000000000000000000000000000000",
      message: msg,
    };
  },
  async rollbackMihomoKernel(): Promise<UpdateResult> {
    if (isTauri) return tauriInvoke<UpdateResult>("rollback_mihomo_kernel");
    if (!mockKernelStatus.has_rollback || !mockKernelStatus.rollback_version) {
      throw new Error("没有可回滚的上一版本内核备份");
    }
    const cur = mockKernelStatus.current_version;
    const target = mockKernelStatus.rollback_version;
    mockKernelStatus.current_version = target;
    mockKernelStatus.rollback_version = cur;
    mockKernelStatus.last_updated_at = Math.floor(Date.now() / 1000);
    mockState.mihomo.version = target;
    const msg = `已回滚 Mihomo (${mockKernelStatus.channel}) 至 ${target}`;
    mockLogs.push({ ts: new Date().toTimeString().slice(0, 8), level: "info", scope: "kernel", message: msg });
    return {
      component: `mihomo-${mockKernelStatus.channel}`,
      version: target,
      sha256: "0000000000000000000000000000000000000000000000000000000000000000",
      message: msg,
    };
  },
  async updateGeoDatabases(): Promise<UpdateResult[]> {
    if (isTauri) return tauriInvoke<UpdateResult[]>("update_geo_databases");
    const now = Math.floor(Date.now() / 1000);
    mockKernelStatus.geo_files = mockKernelStatus.geo_files.map((f) => ({ ...f, updated_at: now }));
    mockLogs.push({ ts: new Date().toTimeString().slice(0, 8), level: "info", scope: "geo", message: "已校验并更新 4 个 Geo 数据库文件" });
    return mockKernelStatus.geo_files.map((f) => ({
      component: f.name,
      version: "latest",
      sha256: "0000000000000000000000000000000000000000000000000000000000000000",
      message: `${f.name} 已更新`,
    }));
  },
  async getDashboardSnapshot(): Promise<DashboardSnapshot> {
    if (isTauri) return tauriInvoke<DashboardSnapshot>("get_dashboard_snapshot");
    const last = mockHistory[mockHistory.length - 1];
    const nextPt: TrafficPoint = {
      ts: Math.floor(Date.now() / 1000),
      up_bps: Math.max(40_000, last.up_bps + Math.round((Math.random() - 0.5) * 160_000)),
      down_bps: Math.max(200_000, last.down_bps + Math.round((Math.random() - 0.5) * 1_400_000)),
    };
    mockHistory.push(nextPt);
    if (mockHistory.length > 60) mockHistory.shift();
    const sub = getMockSubscriptionInfo();
    return {
      mihomo: structuredClone(mockState.mihomo),
      gateway: {
        running: true,
        smart_port: mockState.config.ports.smart_port,
        ai_accel_port: mockState.config.ports.ai_accel_port,
        hedge_port: mockState.config.ports.hedge_port,
        smart_active: 8,
        smart_total: 412,
        ai_active: 12,
        ai_total: 186,
        hedge_wins: 3,
        errors: 0,
        uptime_sec: 320,
      },
      traffic: {
        active_connections: sub.is_kuroshio ? 28 : 2,
        ai_connections: sub.is_kuroshio ? 9 : 0,
        upload_total: 248_000_000,
        download_total: 1_920_000_000,
        up_bps: nextPt.up_bps,
        down_bps: nextPt.down_bps,
        history: [...mockHistory],
      },
      vps_ledger: sub.is_kuroshio ? structuredClone(mockLedger) : [],
      hub_configured: sub.is_kuroshio ? mockHubConfigured : false,
      hub_is_hub: sub.is_hub ? mockHubConfigured : false,
      hub_source_host: sub.is_kuroshio ? (sub.is_hub ? "hub.example.invalid" : "edge.example.invalid") : "",
      hub_web_url: sub.is_kuroshio ? "https://hub.example.invalid/" : "",
      proxy_mode: mockState.config.proxy_mode,
      takeover_mode: resolveTakeoverMode(mockState.config),
      tun_mode: mockState.config.tun_mode,
      system_proxy: mockState.config.system_proxy,
      tun_enabled: mockState.config.tun_enabled,
      subscription: sub,
    };
  },
  async testSingleProxyDelay(proxyName: string): Promise<number> {
    if (isTauri) {
      const res = await tauriInvoke<{ delay?: number }>("test_single_proxy_delay", { proxyName });
      return res.delay ?? 0;
    }
    const p = getMockActiveProxies().proxies[proxyName];
    if (proxyName.includes("超时") || p?.history?.[0]?.delay === 0) {
      if (p) p.history = [{ delay: 0 }];
      return 0;
    }
    const next = Math.max(14, (p?.history?.[0]?.delay ?? 80) + Math.floor(Math.random() * 9) - 4);
    if (p) p.history = [{ delay: next }];
    return next;
  },
  async setProxyMode(mode: "rule" | "global" | "direct"): Promise<void> {
    if (isTauri) return tauriInvoke("set_proxy_mode", { mode });
    mockState.config.proxy_mode = mode;
    mockLogs.push({ ts: new Date().toTimeString().slice(0, 8), level: "info", scope: "mode", message: `切换代理模式 -> ${mode}` });
  },
  async refreshProfile(id: string): Promise<ProfileItem> {
    if (isTauri) return tauriInvoke<ProfileItem>("refresh_profile", { id });
    const item = mockState.config.profiles.find((p) => p.id === id);
    if (!item) throw new Error("订阅不存在");
    item.updated_at = Math.floor(Date.now() / 1000);
    return structuredClone(item);
  },
  async importHubConfigJson(rawJson: string): Promise<string> {
    if (isTauri) return tauriInvoke<string>("import_hub_config_json", { rawJson });
    const parsed = JSON.parse(rawJson) as { cluster_label?: string; sub_url_cf?: string; console_base_url?: string };
    if (parsed.console_base_url && !parsed.console_base_url.startsWith("https://")) {
      throw new Error("字段 console_base_url 仅允许 https:// 协议");
    }
    mockHubConfigured = true;
    mockLogs.push({ ts: new Date().toTimeString().slice(0, 8), level: "info", scope: "hub", message: "已导入 Hub 网关 JSON（预览模式）" });
    return `已接入 Hub：${parsed.cluster_label || "Kuroshio Hub"}`;
  },
  async fetchVpsLedger(): Promise<VpsTrafficNode[]> {
    if (isTauri) return tauriInvoke<VpsTrafficNode[]>("fetch_vps_ledger");
    if (!getMockSubscriptionInfo().is_kuroshio) {
      throw new Error("当前为外部订阅，不拉取黑潮 VPS 流量账本");
    }
    return structuredClone(mockLedger);
  },
  async updateDelayTestUrl(url: string): Promise<string> {
    if (isTauri) return tauriInvoke<string>("update_delay_test_url", { url });
    const trimmed = url.trim() || "https://www.gstatic.com/generate_204";
    if (!trimmed.startsWith("http://") && !trimmed.startsWith("https://")) {
      throw new Error("测速 URL 仅支持 http:// 或 https:// 协议");
    }
    mockState.config.delay_test_url = trimmed;
    mockLogs.push({ ts: new Date().toTimeString().slice(0, 8), level: "info", scope: "delay", message: `测速目标 URL 已更新: ${trimmed}` });
    return trimmed;
  },
  async runCfOptimize(): Promise<CfOptimizeResult> {
    if (isTauri) return tauriInvoke<CfOptimizeResult>("run_cf_optimize");
    if (!getMockSubscriptionInfo().is_kuroshio) {
      throw new Error("当前为外部订阅，已禁用黑潮 CF 优选测速与遥测上报");
    }
    return {
      samples: [
        { ip: "172.64.229.50", rtt_ms: 48.2 },
        { ip: "104.18.42.150", rtt_ms: 54.6 },
      ],
      best_ip: "172.64.229.50",
      best_rtt_ms: 48.2,
      reported_to_hub: getMockSubscriptionInfo().is_hub,
      message: "探测 2 节点，最优 172.64.229.50 (48.2 ms) · 已同步至 Hub 遥测池",
    };
  },
};
