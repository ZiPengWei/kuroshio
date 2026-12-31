//! 桌面客户端配置、多订阅条目与 Hub 对接配置持久化。

use std::fs;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::platform::{atomic_write_bytes, config_file_path, profiles_dir};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PortConfig {
    pub mixed_port: u16,
    pub smart_port: u16,
    pub ai_accel_port: u16,
    pub hedge_port: u16,
    pub controller_port: u16,
}

impl Default for PortConfig {
    fn default() -> Self {
        let dev = std::env::var("KUROSHIO_DESKTOP_DEV_PORTS")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        if dev {
            Self {
                mixed_port: 17897,
                smart_port: 17898,
                ai_accel_port: 17899,
                hedge_port: 17895,
                controller_port: 19090,
            }
        } else {
            Self {
                mixed_port: 7897,
                smart_port: 7898,
                ai_accel_port: 7899,
                hedge_port: 7895,
                controller_port: 19090,
            }
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct HubClientConfig {
    #[serde(default)]
    pub brand_name: String,
    #[serde(default)]
    pub cluster_label: String,
    #[serde(default)]
    pub is_hub: bool,
    #[serde(default)]
    pub base_domain: String,
    #[serde(default)]
    pub edge_host: String,
    #[serde(default)]
    pub landing_host: String,
    #[serde(default)]
    pub web_console_url: String,
    #[serde(default)]
    pub console_base_url: String,
    #[serde(default)]
    pub api_bearer_token: String,
    #[serde(default)]
    pub sub_url_cf: String,
    #[serde(default)]
    pub sub_url_direct: String,
    #[serde(default)]
    pub cf_probe_seeds: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DnsOverrideConfig {
    #[serde(default = "default_true")]
    pub enable: bool,
    #[serde(default)]
    pub ipv6: bool,
    #[serde(default = "default_enhanced_mode")]
    pub enhanced_mode: String,
    #[serde(default)]
    pub extra_fake_ip_filter: Vec<String>,
}

impl Default for DnsOverrideConfig {
    fn default() -> Self {
        Self {
            enable: true,
            ipv6: false,
            enhanced_mode: default_enhanced_mode(),
            extra_fake_ip_filter: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnifferOverrideConfig {
    #[serde(default = "default_true")]
    pub enable: bool,
    #[serde(default)]
    pub extra_skip_domains: Vec<String>,
}

impl Default for SnifferOverrideConfig {
    fn default() -> Self {
        Self {
            enable: true,
            extra_skip_domains: Vec::new(),
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_enhanced_mode() -> String {
    "fake-ip".to_string()
}

fn default_theme() -> String {
    "light".to_string()
}

fn default_accent() -> String {
    "indigo".to_string()
}

fn default_channel() -> String {
    "stable".to_string()
}

fn default_mode() -> String {
    "rule".to_string()
}

pub const DEFAULT_DELAY_TEST_URL: &str = "https://www.gstatic.com/generate_204";

fn default_delay_test_url() -> String {
    DEFAULT_DELAY_TEST_URL.to_string()
}

pub fn validate_delay_test_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(DEFAULT_DELAY_TEST_URL.to_string());
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err("测速 URL 包含非法控制字符".to_string());
    }
    let parsed = url::Url::parse(trimmed).map_err(|e| format!("测速 URL 格式非法: {}", e))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err("测速 URL 仅支持 http:// 或 https:// 协议".to_string());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("测速 URL 禁止包含 userinfo".to_string());
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "测速 URL 缺少主机名".to_string())?
        .trim_matches(|c| c == '[' || c == ']');
    let host_lc = host.to_ascii_lowercase();
    if host_lc == "localhost" || host_lc.ends_with(".localhost") {
        return Err("测速 URL 禁止指向 localhost".to_string());
    }
    if let Ok(v4) = host.parse::<std::net::Ipv4Addr>() {
        if v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified() {
            return Err("测速 URL 禁止指向回环、私网或链路本地地址".to_string());
        }
    }
    if let Ok(v6) = host.parse::<std::net::Ipv6Addr>() {
        if v6.is_loopback() || v6.is_unspecified() || v6.is_unicast_link_local() || v6.is_unique_local() {
            return Err("测速 URL 禁止指向回环、私网或链路本地 IPv6 地址".to_string());
        }
    }
    Ok(trimmed.to_string())
}

fn default_tun_mode() -> String {
    "mixed".to_string()
}

/// 归一化 TUN 子模式（仅允许 "mixed" | "global"，默认 "mixed"）。
pub fn normalize_tun_mode(raw: &str) -> &'static str {
    if raw.trim().eq_ignore_ascii_case("global") {
        "global"
    } else {
        "mixed"
    }
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SubscriptionKind {
    KuroshioHub,
    KuroshioCluster,
    #[default]
    External,
}

impl SubscriptionKind {
    pub fn is_kuroshio(self) -> bool {
        matches!(self, Self::KuroshioHub | Self::KuroshioCluster)
    }

    pub fn is_hub(self) -> bool {
        matches!(self, Self::KuroshioHub)
    }

    pub fn profile_kind_label(self, has_url: bool) -> &'static str {
        if !has_url {
            return "local";
        }
        match self {
            Self::KuroshioHub => "hub",
            Self::KuroshioCluster => "kuroshio",
            Self::External => "remote",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProfileItem {
    pub id: String,
    pub name: String,
    /// "hub" | "kuroshio" | "remote" | "local"
    pub kind: String,
    #[serde(default)]
    pub url: String,
    pub file_name: String,
    #[serde(default)]
    pub updated_at: i64,
    #[serde(default)]
    pub update_interval_hours: u32,
    #[serde(default)]
    pub is_hub: bool,
    #[serde(default)]
    pub subscription_kind: SubscriptionKind,
    #[serde(default)]
    pub merge_yaml: String,
    #[serde(default)]
    pub script_js: String,
    #[serde(default)]
    pub node_count: usize,
}

impl ProfileItem {
    pub fn file_path(&self) -> PathBuf {
        profiles_dir().join(&self.file_name)
    }
}

impl DesktopConfig {
    /// 返回当前生效的四态接管模式：`"off" | "system_proxy" | "mixed_tun" | "global_tun"`。
    pub fn effective_takeover_mode(&self) -> &'static str {
        if self.tun_enabled {
            if normalize_tun_mode(&self.tun_mode) == "global" {
                "global_tun"
            } else {
                "mixed_tun"
            }
        } else if self.system_proxy {
            "system_proxy"
        } else {
            "off"
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DesktopConfig {
    #[serde(default)]
    pub ports: PortConfig,
    #[serde(default = "default_theme")]
    pub theme: String,
    #[serde(default = "default_accent")]
    pub accent: String,
    #[serde(default = "default_mode")]
    pub proxy_mode: String,
    #[serde(default)]
    pub allow_lan: bool,
    #[serde(default = "default_true")]
    pub ipv6: bool,
    #[serde(default)]
    pub system_proxy: bool,
    #[serde(default)]
    pub tun_enabled: bool,
    #[serde(default = "default_tun_mode")]
    pub tun_mode: String,
    #[serde(default)]
    pub auto_launch: bool,
    #[serde(default = "default_channel")]
    pub mihomo_channel: String,
    #[serde(default)]
    pub active_profile_id: Option<String>,
    #[serde(default)]
    pub profiles: Vec<ProfileItem>,
    #[serde(default)]
    pub hub: HubClientConfig,
    #[serde(default)]
    pub dns_override: DnsOverrideConfig,
    #[serde(default)]
    pub sniffer_override: SnifferOverrideConfig,
    #[serde(default)]
    pub global_merge_yaml: String,
    #[serde(default)]
    pub global_script_js: String,
    #[serde(default)]
    pub migration_prompted: bool,
    #[serde(default = "default_delay_test_url")]
    pub delay_test_url: String,
}

impl Default for DesktopConfig {
    fn default() -> Self {
        Self {
            ports: PortConfig::default(),
            theme: default_theme(),
            accent: default_accent(),
            proxy_mode: default_mode(),
            allow_lan: false,
            ipv6: true,
            system_proxy: false,
            tun_enabled: false,
            tun_mode: default_tun_mode(),
            auto_launch: false,
            mihomo_channel: default_channel(),
            active_profile_id: None,
            profiles: Vec::new(),
            hub: HubClientConfig::default(),
            dns_override: DnsOverrideConfig::default(),
            sniffer_override: SnifferOverrideConfig::default(),
            global_merge_yaml: String::new(),
            global_script_js: String::new(),
            migration_prompted: false,
            delay_test_url: default_delay_test_url(),
        }
    }
}

pub fn load_config() -> DesktopConfig {
    let path = config_file_path();
    let Ok(txt) = fs::read_to_string(&path) else {
        return DesktopConfig::default();
    };
    serde_json::from_str::<DesktopConfig>(&txt).unwrap_or_default()
}

pub fn save_config(cfg: &DesktopConfig) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(cfg).map_err(|e| e.to_string())?;
    atomic_write_bytes(&config_file_path(), &bytes, true).map_err(|e| e.to_string())
}

pub fn is_valid_accent(accent: &str) -> bool {
    matches!(
        accent,
        "indigo" | "blue" | "cyan" | "emerald" | "amber" | "rose"
    )
}

pub fn is_valid_theme(theme: &str) -> bool {
    matches!(theme, "light" | "dark" | "system")
}

/// 统计订阅 YAML 中 proxies 数量（容错轻量解析）。
pub fn count_yaml_proxies(raw_yaml: &str) -> usize {
    let Ok(val) = serde_yaml::from_str::<serde_yaml::Value>(raw_yaml) else {
        return 0;
    };
    val.get("proxies")
        .and_then(|v| v.as_sequence())
        .map(|s| s.len())
        .unwrap_or(0)
}

/// 严格基于订阅 YAML 内容识别黑潮 Hub / 黑潮单集群 / 外部订阅（绝不凭 URL `/sub/` 误判）。
pub fn classify_subscription_yaml(raw_yaml: &str) -> SubscriptionKind {
    if raw_yaml.contains("Kuroshio-Hub-Mode:")
        || raw_yaml.contains("kuroshio-region-")
        || (raw_yaml.contains("🛡️ [")
            && raw_yaml.contains("] AI 零丢包容灾")
            && (raw_yaml.contains("日本专区")
                || raw_yaml.contains("香港专区")
                || raw_yaml.contains("美国专区")))
    {
        return SubscriptionKind::KuroshioHub;
    }
    if raw_yaml.contains("kuroshio-ai-direct")
        || raw_yaml.contains("kuroshio-ai-landing")
        || raw_yaml.contains("kuroshio-ai-relay")
        || raw_yaml.contains("🛡️ AI 零丢包自动容灾")
        || raw_yaml.contains("🛡️ AI 异构逃生专组")
        || raw_yaml.contains("🧭 落地直连极速容灾")
        || (raw_yaml.contains("📺 视频与大流量分流") && raw_yaml.contains("🤖 AI 服务"))
    {
        return SubscriptionKind::KuroshioCluster;
    }
    SubscriptionKind::External
}

/// 仅对黑潮 Hub 订阅提取 `🚀 节点选择` 下真实的专区子策略组名称。
pub fn extract_hub_zones_from_yaml(raw_yaml: &str) -> Vec<String> {
    if classify_subscription_yaml(raw_yaml) != SubscriptionKind::KuroshioHub {
        return Vec::new();
    }
    let Ok(val) = serde_yaml::from_str::<serde_yaml::Value>(raw_yaml) else {
        return Vec::new();
    };
    let Some(groups) = val.get("proxy-groups").and_then(|v| v.as_sequence()) else {
        return Vec::new();
    };
    let group_names: std::collections::HashSet<&str> = groups
        .iter()
        .filter_map(|g| g.get("name").and_then(|n| n.as_str()))
        .collect();
    let Some(main_group) = groups
        .iter()
        .find(|g| g.get("name").and_then(|n| n.as_str()) == Some("🚀 节点选择"))
    else {
        return Vec::new();
    };
    let Some(proxies) = main_group.get("proxies").and_then(|v| v.as_sequence()) else {
        return Vec::new();
    };
    proxies
        .iter()
        .filter_map(|p| p.as_str())
        .filter(|name| *name != "DIRECT" && group_names.contains(*name))
        .map(|s| s.to_string())
        .collect()
}

/// 按本地磁盘 YAML 内容重新纠偏所有已保存订阅的 `subscription_kind` / `is_hub` / `kind`。
pub fn reconcile_profile_classifications(cfg: &mut DesktopConfig) -> bool {
    let mut changed = false;
    for p in &mut cfg.profiles {
        let Ok(raw_yaml) = fs::read_to_string(p.file_path()) else {
            continue;
        };
        let next_kind = classify_subscription_yaml(&raw_yaml);
        let next_is_hub = next_kind.is_hub();
        let next_label = next_kind.profile_kind_label(!p.url.trim().is_empty());
        if p.subscription_kind != next_kind || p.is_hub != next_is_hub || p.kind != next_label {
            p.subscription_kind = next_kind;
            p.is_hub = next_is_hub;
            p.kind = next_label.to_string();
            changed = true;
        }
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_defaults_and_proxy_count_work() {
        let cfg = DesktopConfig::default();
        assert!(is_valid_theme(&cfg.theme));
        assert!(is_valid_accent(&cfg.accent));
        let yaml = r#"
proxies:
  - name: "synthetic-a"
    type: vless
    server: 198.51.100.10
    port: 443
  - name: "synthetic-b"
    type: hysteria2
    server: 198.51.100.11
    port: 443
"#;
        assert_eq!(count_yaml_proxies(yaml), 2);
    }

    #[test]
    fn classifies_hub_cluster_and_external_yaml_accurately() {
        let hub_yaml = r#"
# Kuroshio-Hub-Mode: isolated-zones
proxy-groups:
  - name: "🚀 节点选择"
    type: select
    proxies:
      - "🇯🇵 日本专区"
      - "🇭🇰 香港专区"
      - "🇺🇸 美国专区"
      - DIRECT
  - name: "🇯🇵 日本专区"
    type: select
    proxies:
      - "🛡️ [JP] AI 零丢包容灾"
  - name: "🇭🇰 香港专区"
    type: select
    proxies: []
  - name: "🇺🇸 美国专区"
    type: select
    proxies: []
  - name: "🛡️ [JP] AI 零丢包容灾"
    type: fallback
    hidden: true
    proxies: []
"#;
        assert_eq!(classify_subscription_yaml(hub_yaml), SubscriptionKind::KuroshioHub);
        assert_eq!(
            extract_hub_zones_from_yaml(hub_yaml),
            vec!["🇯🇵 日本专区", "🇭🇰 香港专区", "🇺🇸 美国专区"]
        );

        let cluster_yaml = r#"
proxy-groups:
  - name: "🚀 节点选择"
    type: select
    proxies:
      - "⚡ 自动最优"
  - name: "🤖 AI 服务"
    type: select
    proxies:
      - "🛡️ AI 零丢包自动容灾"
  - name: "📺 视频与大流量分流"
    type: select
    proxies: []
"#;
        assert_eq!(
            classify_subscription_yaml(cluster_yaml),
            SubscriptionKind::KuroshioCluster
        );
        assert!(extract_hub_zones_from_yaml(cluster_yaml).is_empty());

        let external_yaml = r#"
proxy-groups:
  - name: "🚀 节点选择"
    type: select
    proxies:
      - "🤖 AI服务"
      - "HK Node 01"
      - DIRECT
  - name: "🤖 AI服务"
    type: select
    proxies:
      - "US Node 01"
"#;
        assert_eq!(
            classify_subscription_yaml(external_yaml),
            SubscriptionKind::External
        );
        assert!(extract_hub_zones_from_yaml(external_yaml).is_empty());
    }

    #[test]
    fn validates_delay_test_url_and_blocks_private_targets() {
        assert_eq!(
            validate_delay_test_url("").unwrap(),
            DEFAULT_DELAY_TEST_URL
        );
        assert_eq!(
            validate_delay_test_url("https://www.gstatic.com/generate_204").unwrap(),
            "https://www.gstatic.com/generate_204"
        );
        assert_eq!(
            validate_delay_test_url("http://cp.cloudflare.com/generate_204").unwrap(),
            "http://cp.cloudflare.com/generate_204"
        );
        assert!(validate_delay_test_url("ftp://example.invalid/204").is_err());
        assert!(validate_delay_test_url("http://127.0.0.1:8080/204").is_err());
        assert!(validate_delay_test_url("http://localhost/generate_204").is_err());
        assert!(validate_delay_test_url("http://192.168.1.1/generate_204").is_err());
        assert!(validate_delay_test_url("https://169.254.169.254/latest").is_err());
        assert!(validate_delay_test_url("https://user:pass@cp.cloudflare.com/generate_204").is_err());
    }
}
