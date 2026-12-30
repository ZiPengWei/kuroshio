use serde::{Deserialize, Serialize};
use std::env;
use std::fs;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerNodeSeed {
    pub id: String,
    pub label: String,
    #[serde(default = "default_mode")]
    pub mode: String,
    #[serde(default)]
    pub quota_gb: f64,
    #[serde(default = "default_accounting")]
    pub accounting: String,
    #[serde(default = "default_reset_day")]
    pub reset_day: u32,
    #[serde(default)]
    pub reset_hour_cst: u32,
}

fn default_mode() -> String {
    "monthly".to_string()
}
fn default_accounting() -> String {
    "both".to_string()
}
fn default_reset_day() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HubAgentConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub cluster_id: String,
    #[serde(default = "default_hub_token_file")]
    pub token_file: String,
    #[serde(default = "default_hub_client_profile_file")]
    pub client_profile_file: String,
    #[serde(default = "default_hub_sub_fallback_dir")]
    pub sub_fallback_dir: String,
    #[serde(default = "default_hub_heartbeat_sec")]
    pub heartbeat_sec: u64,
}

fn default_hub_token_file() -> String {
    "/var/lib/kuroshio/hub-agent-token".to_string()
}

fn default_hub_client_profile_file() -> String {
    "/etc/kuroshio/hub-client-profile.json".to_string()
}

fn default_hub_sub_fallback_dir() -> String {
    "/var/lib/kuroshio/hub-sub-fallback".to_string()
}

fn default_hub_heartbeat_sec() -> u64 {
    30
}

impl Default for HubAgentConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            url: String::new(),
            cluster_id: String::new(),
            token_file: default_hub_token_file(),
            client_profile_file: default_hub_client_profile_file(),
            sub_fallback_dir: default_hub_sub_fallback_dir(),
            heartbeat_sec: default_hub_heartbeat_sec(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsoleRuntimeConfig {
    #[serde(default = "default_console_version")]
    pub version: String,
    #[serde(default = "default_update_repo")]
    pub update_repo: String,
    #[serde(default = "default_brand_name")]
    pub brand_name: String,
    #[serde(default = "default_brand_emblem")]
    pub brand_emblem: String,
    #[serde(default = "default_sub_profile_name")]
    pub sub_profile_name: String,
    #[serde(default = "default_region_badge")]
    pub region_badge: String,
    #[serde(default = "default_listen_addr")]
    pub listen_addr: String,
    #[serde(default = "default_https_port")]
    pub https_port: u16,
    #[serde(default)]
    pub landing_has_ipv6: bool,
    #[serde(default)]
    pub hy2_port_hop_range: String,
    #[serde(default)]
    pub hy2_up_mbps: u32,
    #[serde(default)]
    pub hy2_down_mbps: u32,
    #[serde(default = "default_static_index")]
    pub static_index: String,
    #[serde(default = "default_base_domain")]
    pub base_domain: String,
    #[serde(default = "default_landing_host")]
    pub landing_host: String,
    #[serde(default = "default_edge_host")]
    pub edge_host: String,
    #[serde(default = "default_ipv6_host")]
    pub ipv6_host: String,
    #[serde(default = "default_relay_floating_host")]
    pub relay_floating_host: String,
    #[serde(default = "default_allowed_hosts")]
    pub allowed_hosts: Vec<String>,
    #[serde(default)]
    pub sub_token: String,
    #[serde(default = "default_sub_dir")]
    pub sub_dir: String,
    #[serde(default = "default_cert_path")]
    pub cert_path: String,
    #[serde(default = "default_state_dir")]
    pub state_dir: String,
    #[serde(default = "default_notify_script")]
    pub notify_script: String,
    #[serde(default = "default_notify_env_path")]
    pub notify_env_path: String,
    #[serde(default = "default_update_sub_script")]
    pub update_sub_script: String,
    #[serde(default = "default_watchdog_log_path")]
    pub watchdog_log_path: String,
    #[serde(default)]
    pub relays_configured: usize,
    #[serde(default = "default_monitored_services")]
    pub monitored_services: Vec<String>,
    #[serde(default = "default_ledger_nodes")]
    pub ledger_nodes: Vec<LedgerNodeSeed>,
    #[serde(default)]
    pub default_settings: Option<serde_json::Value>,
    #[serde(default)]
    pub hub: HubAgentConfig,
}

fn default_console_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}
fn default_update_repo() -> String {
    "ZiPengWei/kuroshio".to_string()
}
fn default_brand_name() -> String {
    "Kuroshio".to_string()
}
fn default_brand_emblem() -> String {
    "黒".to_string()
}
fn default_sub_profile_name() -> String {
    "Kuroshio".to_string()
}
fn default_region_badge() -> String {
    "AUTO".to_string()
}
fn default_listen_addr() -> String {
    "127.0.0.1:19443".to_string()
}
fn default_https_port() -> u16 {
    9443
}
fn default_static_index() -> String {
    "/usr/local/share/kuroshio-console/index.html".to_string()
}
fn default_base_domain() -> String {
    "example.com".to_string()
}
fn default_landing_host() -> String {
    "node.example.com".to_string()
}
fn default_edge_host() -> String {
    "edge.example.com".to_string()
}
fn default_ipv6_host() -> String {
    "v6.example.com".to_string()
}
fn default_relay_floating_host() -> String {
    "relay.example.com".to_string()
}
fn default_allowed_hosts() -> Vec<String> {
    vec![
        "edge.example.com".to_string(),
        "node.example.com".to_string(),
        "v6.example.com".to_string(),
    ]
}
fn default_sub_dir() -> String {
    "/var/www/kuroshio-site/sub".to_string()
}
fn default_cert_path() -> String {
    "/etc/sing-box/cert/fullchain.pem".to_string()
}
fn default_state_dir() -> String {
    "/var/lib/kuroshio".to_string()
}
fn default_notify_script() -> String {
    "/usr/local/bin/kuroshio-notify.py".to_string()
}
fn default_notify_env_path() -> String {
    "/var/lib/kuroshio/notify.env".to_string()
}
fn default_update_sub_script() -> String {
    "/usr/local/bin/update-cf-sub.py".to_string()
}
fn default_watchdog_log_path() -> String {
    "/var/log/relay-watchdog.log".to_string()
}
fn default_monitored_services() -> Vec<String> {
    vec![
        "sing-box".to_string(),
        "nginx".to_string(),
        "unbound".to_string(),
        "nftables".to_string(),
        "systemd-timesyncd".to_string(),
        "kuroshio-console".to_string(),
        "fail2ban".to_string(),
    ]
}
fn default_ledger_nodes() -> Vec<LedgerNodeSeed> {
    vec![LedgerNodeSeed {
        id: "landing".to_string(),
        label: "Landing Node".to_string(),
        mode: "monthly".to_string(),
        quota_gb: 2048.0,
        accounting: "both".to_string(),
        reset_day: 1,
        reset_hour_cst: 0,
    }]
}

impl Default for ConsoleRuntimeConfig {
    fn default() -> Self {
        Self {
            version: default_console_version(),
            update_repo: default_update_repo(),
            brand_name: default_brand_name(),
            brand_emblem: default_brand_emblem(),
            sub_profile_name: default_sub_profile_name(),
            region_badge: default_region_badge(),
            listen_addr: default_listen_addr(),
            https_port: default_https_port(),
            landing_has_ipv6: false,
            hy2_port_hop_range: String::new(),
            hy2_up_mbps: 0,
            hy2_down_mbps: 0,
            static_index: default_static_index(),
            base_domain: default_base_domain(),
            landing_host: default_landing_host(),
            edge_host: default_edge_host(),
            ipv6_host: default_ipv6_host(),
            relay_floating_host: default_relay_floating_host(),
            allowed_hosts: default_allowed_hosts(),
            sub_token: String::new(),
            sub_dir: default_sub_dir(),
            cert_path: default_cert_path(),
            state_dir: default_state_dir(),
            notify_script: default_notify_script(),
            notify_env_path: default_notify_env_path(),
            update_sub_script: default_update_sub_script(),
            watchdog_log_path: default_watchdog_log_path(),
            relays_configured: 0,
            monitored_services: default_monitored_services(),
            ledger_nodes: default_ledger_nodes(),
            default_settings: None,
            hub: HubAgentConfig::default(),
        }
    }
}

impl ConsoleRuntimeConfig {
    pub fn load() -> Self {
        let path = env::var("KUROSHIO_CONSOLE_CONFIG")
            .unwrap_or_else(|_| "/etc/kuroshio/console-config.json".to_string());
        if let Ok(raw) = fs::read_to_string(&path) {
            if let Ok(cfg) = serde_json::from_str::<ConsoleRuntimeConfig>(&raw) {
                return cfg;
            }
        }
        Self::default()
    }

    pub fn state_path(&self, rel: &str) -> String {
        format!("{}/{}", self.state_dir.trim_end_matches('/'), rel.trim_start_matches('/'))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_uses_example_domain() {
        let cfg = ConsoleRuntimeConfig::default();
        assert_eq!(cfg.base_domain, "example.com");
        assert_eq!(cfg.brand_name, "Kuroshio");
        assert_eq!(cfg.relays_configured, 0);
        assert_eq!(cfg.https_port, 9443);
        assert!(!cfg.landing_has_ipv6);
        assert!(cfg.monitored_services.iter().any(|s| s == "kuroshio-console"));
    }

    #[test]
    fn legacy_json_without_solo_meta_fields_deserializes_with_defaults() {
        let cfg: ConsoleRuntimeConfig = serde_json::from_str(r#"{"base_domain":"example.invalid"}"#).unwrap();
        assert_eq!(cfg.base_domain, "example.invalid");
        assert_eq!(cfg.https_port, 9443);
        assert!(!cfg.landing_has_ipv6);
        assert_eq!(cfg.hy2_port_hop_range, "");
        assert_eq!(cfg.hy2_up_mbps, 0);
        assert_eq!(cfg.hy2_down_mbps, 0);
    }
}
