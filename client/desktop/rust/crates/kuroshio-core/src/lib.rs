//! Kuroshio 跨平台桌面核心引擎统一出口。

pub mod config;
pub mod gateway_engine;
pub mod hub_client;
pub mod js_override;
pub mod mihomo_api;
pub mod mihomo_manager;
pub mod migration;
pub mod platform;
pub mod profile_pipeline;
pub mod rule_tester;
pub mod service_client;
pub mod sys_proxy;
pub mod traffic_sampler;
pub mod updater;

use std::collections::VecDeque;
use std::fs;
use std::sync::Arc;

use parking_lot::{Mutex, RwLock};
use serde::Serialize;
use serde_json::Value;

use std::time::Instant;

use config::{
    classify_subscription_yaml, count_yaml_proxies, extract_hub_zones_from_yaml, is_valid_accent,
    is_valid_theme, load_config, normalize_tun_mode, reconcile_profile_classifications, save_config,
    validate_delay_test_url, DesktopConfig, DnsOverrideConfig, ProfileItem, SnifferOverrideConfig,
    SubscriptionKind, DEFAULT_DELAY_TEST_URL,
};
use gateway_engine::{GatewayEngine, GatewayStatsSnapshot};
use hub_client::{
    fetch_vps_traffic_ledger, parse_and_validate_hub_json, probe_and_report_cf_telemetry,
    CfOptimizeResult, VpsTrafficNode,
};
use mihomo_api::{
    expected_status_for_delay_url, resolve_leaf_proxy_name, MihomoApiClient, ZoneSwitchResult,
};
use mihomo_manager::{MihomoManager, MihomoStatus};
use migration::{detect_local_migrations, import_detected_migrations, MigrationDetection};
use platform::atomic_write_bytes;
use profile_pipeline::build_runtime_yaml;
use rule_tester::{
    evaluate_domain_against_rules, parse_mihomo_rules_json, parse_yaml_rules, RuleEntry,
    RuleTestResult,
};
use service_client::{
    install_privileged_service, query_service_status, uninstall_privileged_service, ServiceStatus,
};
use serde_json::json;
use traffic_sampler::{TrafficSampler, TrafficSnapshot};
use updater::{
    get_kernel_geo_status, rollback_mihomo_kernel, update_geo_databases, update_mihomo_kernel,
    KernelGeoStatus, UpdateResult,
};

#[derive(Clone, Debug, Serialize)]
pub struct OverridesBundle {
    pub global_merge_yaml: String,
    pub global_script_js: String,
    pub profile_id: Option<String>,
    pub profile_name: String,
    pub profile_merge_yaml: String,
    pub profile_script_js: String,
    pub raw_profile_yaml: String,
    pub compiled_preview_yaml: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct LogEntry {
    pub ts: String,
    pub level: String,
    pub scope: String,
    pub message: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct ActiveSubscriptionInfo {
    pub profile_id: Option<String>,
    pub profile_name: String,
    pub subscription_kind: SubscriptionKind,
    pub is_kuroshio: bool,
    pub is_hub: bool,
    pub node_count: usize,
    pub hub_zones: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct BootstrapState {
    pub config: DesktopConfig,
    pub mihomo: MihomoStatus,
    pub migration: MigrationDetection,
    pub subscription: ActiveSubscriptionInfo,
}

#[derive(Clone, Debug, Serialize)]
pub struct DashboardSnapshot {
    pub mihomo: MihomoStatus,
    pub gateway: GatewayStatsSnapshot,
    pub traffic: TrafficSnapshot,
    pub vps_ledger: Vec<VpsTrafficNode>,
    pub hub_configured: bool,
    pub hub_is_hub: bool,
    pub hub_source_host: String,
    pub hub_web_url: String,
    pub proxy_mode: String,
    pub takeover_mode: String,
    pub tun_mode: String,
    pub system_proxy: bool,
    pub tun_enabled: bool,
    pub subscription: ActiveSubscriptionInfo,
}

pub struct DesktopEngine {
    pub cfg: Arc<RwLock<DesktopConfig>>,
    pub mihomo: Arc<MihomoManager>,
    pub api: Arc<MihomoApiClient>,
    pub gateway: Arc<GatewayEngine>,
    pub sampler: Arc<TrafficSampler>,
    ledger_cache: Arc<RwLock<Vec<VpsTrafficNode>>>,
    logs: Arc<Mutex<VecDeque<LogEntry>>>,
}

impl Default for DesktopEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl DesktopEngine {
    pub fn new() -> Self {
        let mut loaded = load_config();
        if reconcile_profile_classifications(&mut loaded) {
            let _ = save_config(&loaded);
        }
        let ports = loaded.ports.clone();
        Self {
            cfg: Arc::new(RwLock::new(loaded)),
            mihomo: Arc::new(MihomoManager::new()),
            api: Arc::new(MihomoApiClient::new()),
            gateway: Arc::new(GatewayEngine::new(ports)),
            sampler: Arc::new(TrafficSampler::new()),
            ledger_cache: Arc::new(RwLock::new(Vec::new())),
            logs: Arc::new(Mutex::new(VecDeque::with_capacity(400))),
        }
    }

    pub fn active_subscription_info(&self) -> ActiveSubscriptionInfo {
        let cfg = self.cfg.read();
        let Some(active) = cfg
            .active_profile_id
            .as_deref()
            .and_then(|id| cfg.profiles.iter().find(|p| p.id == id))
        else {
            return ActiveSubscriptionInfo {
                profile_id: None,
                profile_name: String::new(),
                subscription_kind: SubscriptionKind::External,
                is_kuroshio: false,
                is_hub: false,
                node_count: 0,
                hub_zones: Vec::new(),
            };
        };
        let raw = fs::read_to_string(active.file_path()).ok();
        let (kind, hub_zones) = match raw.as_deref() {
            Some(txt) => (
                classify_subscription_yaml(txt),
                extract_hub_zones_from_yaml(txt),
            ),
            None => (active.subscription_kind, Vec::new()),
        };
        ActiveSubscriptionInfo {
            profile_id: Some(active.id.clone()),
            profile_name: active.name.clone(),
            subscription_kind: kind,
            is_kuroshio: kind.is_kuroshio(),
            is_hub: kind.is_hub(),
            node_count: active.node_count,
            hub_zones,
        }
    }

    pub async fn start_gateway_services(&self) -> Result<(), String> {
        let ports = self.cfg.read().ports.clone();
        let res = self.gateway.start(ports.clone()).await;
        match &res {
            Ok(_) => self.push_log(
                "info",
                "gateway",
                format!(
                    "本地网关已就绪（智能=:{}, AI热池=:{}, 逃生=:{}）",
                    ports.smart_port, ports.ai_accel_port, ports.hedge_port
                ),
            ),
            Err(e) => self.push_log("warn", "gateway", e.clone()),
        }
        res
    }

    pub async fn sample_connections_once(&self) {
        let (port, secret) = self.mihomo.credentials();
        if port == 0 {
            return;
        }
        if let Ok(val) = self.api.get_connections(port, &secret).await {
            self.sampler
                .record_connections_payload(&val, Instant::now(), chrono::Utc::now().timestamp());
        }
    }

    pub fn dashboard_snapshot(&self) -> DashboardSnapshot {
        let subscription = self.active_subscription_info();
        let cfg = self.cfg.read();
        let proxy_mode = cfg.proxy_mode.clone();
        let takeover_mode = cfg.effective_takeover_mode().to_string();
        let tun_mode = normalize_tun_mode(&cfg.tun_mode).to_string();
        let system_proxy = cfg.system_proxy;
        let tun_enabled = cfg.tun_enabled;
        let (hub_configured, hub_is_hub, hub_source_host, hub_web_url, vps_ledger) =
            if subscription.is_kuroshio {
                let configured =
                    !cfg.hub.console_base_url.is_empty() && !cfg.hub.api_bearer_token.is_empty();
                let source_host = url::Url::parse(&cfg.hub.console_base_url)
                    .ok()
                    .and_then(|u| u.host_str().map(|s| s.to_string()))
                    .unwrap_or_default();
                let web_url = cfg.hub.web_console_url.clone();
                (
                    configured,
                    cfg.hub.is_hub,
                    source_host,
                    web_url,
                    self.ledger_cache.read().clone(),
                )
            } else {
                (false, false, String::new(), String::new(), Vec::new())
            };
        drop(cfg);
        DashboardSnapshot {
            mihomo: self.mihomo.status(),
            gateway: self.gateway.snapshot(),
            traffic: self.sampler.snapshot(),
            vps_ledger,
            hub_configured,
            hub_is_hub,
            hub_source_host,
            hub_web_url,
            proxy_mode,
            takeover_mode,
            tun_mode,
            system_proxy,
            tun_enabled,
            subscription,
        }
    }

    pub fn push_log(&self, level: &str, scope: &str, message: impl Into<String>) {
        let mut g = self.logs.lock();
        if g.len() >= 400 {
            g.pop_front();
        }
        g.push_back(LogEntry {
            ts: chrono::Local::now().format("%H:%M:%S").to_string(),
            level: level.to_string(),
            scope: scope.to_string(),
            message: message.into(),
        });
    }

    pub fn recent_logs(&self) -> Vec<LogEntry> {
        self.logs.lock().iter().cloned().collect()
    }

    pub fn clear_logs(&self) {
        self.logs.lock().clear();
    }

    pub async fn get_connections(&self) -> Result<Value, String> {
        let (port, secret) = self.mihomo.credentials();
        if port == 0 {
            return Err("内置 Mihomo 未运行".to_string());
        }
        self.api.get_connections(port, &secret).await
    }

    pub async fn close_connection(&self, id: &str) -> Result<(), String> {
        let (port, secret) = self.mihomo.credentials();
        if port == 0 {
            return Err("内置 Mihomo 未运行".to_string());
        }
        self.api.close_connection(port, &secret, id).await?;
        self.push_log("info", "conn", format!("已断开连接 {}", id));
        Ok(())
    }

    pub async fn close_all_connections(&self) -> Result<(), String> {
        let (port, secret) = self.mihomo.credentials();
        if port == 0 {
            return Err("内置 Mihomo 未运行".to_string());
        }
        self.api.close_all_connections(port, &secret).await?;
        self.push_log("info", "conn", "已关闭全部活跃连接");
        Ok(())
    }

    pub async fn get_rules(&self) -> Result<Vec<RuleEntry>, String> {
        let (port, secret) = self.mihomo.credentials();
        if port > 0 {
            if let Ok(val) = self.api.get_rules(port, &secret).await {
                return Ok(parse_mihomo_rules_json(&val));
            }
        }
        let (cfg, profile, raw) = self.active_profile_raw_yaml();
        let preview = build_runtime_yaml(&raw, &cfg, profile.as_ref(), 19090, "<redacted>")?;
        Ok(parse_yaml_rules(&preview))
    }

    pub async fn test_rule_match(&self, domain: &str) -> Result<RuleTestResult, String> {
        let rules = self.get_rules().await?;
        Ok(evaluate_domain_against_rules(domain, &rules))
    }

    pub fn get_overrides(&self) -> OverridesBundle {
        let (cfg, profile, raw) = self.active_profile_raw_yaml();
        let compiled_preview_yaml =
            build_runtime_yaml(&raw, &cfg, profile.as_ref(), cfg.ports.controller_port, "<redacted>")
                .unwrap_or_else(|e| format!("# 预编译失败: {}", e));
        OverridesBundle {
            global_merge_yaml: cfg.global_merge_yaml,
            global_script_js: cfg.global_script_js,
            profile_id: profile.as_ref().map(|p| p.id.clone()),
            profile_name: profile
                .as_ref()
                .map(|p| p.name.clone())
                .unwrap_or_else(|| "当前无活跃订阅".to_string()),
            profile_merge_yaml: profile
                .as_ref()
                .map(|p| p.merge_yaml.clone())
                .unwrap_or_default(),
            profile_script_js: profile
                .as_ref()
                .map(|p| p.script_js.clone())
                .unwrap_or_default(),
            raw_profile_yaml: raw,
            compiled_preview_yaml,
        }
    }

    pub async fn save_overrides(
        &self,
        global_merge_yaml: String,
        global_script_js: String,
        profile_merge_yaml: String,
        profile_script_js: String,
    ) -> Result<(), String> {
        let (mut next_cfg, active_id, raw) = {
            let (cfg, profile, raw) = self.active_profile_raw_yaml();
            (cfg, profile.map(|p| p.id), raw)
        };
        next_cfg.global_merge_yaml = global_merge_yaml;
        next_cfg.global_script_js = global_script_js;
        if let Some(ref pid) = active_id {
            if let Some(p) = next_cfg.profiles.iter_mut().find(|x| &x.id == pid) {
                p.merge_yaml = profile_merge_yaml;
                p.script_js = profile_script_js;
            }
        }
        let next_profile = active_id
            .as_deref()
            .and_then(|id| next_cfg.profiles.iter().find(|p| p.id == id));

        // 预演 Merge + JS 沙箱 + 安全护栏（若内核运行中则先经 mihomo -t 再热重载）
        let (ctrl_port, secret) = self.mihomo.credentials();
        let target_port = if ctrl_port > 0 {
            ctrl_port
        } else {
            next_cfg.ports.controller_port
        };
        let target_secret = if ctrl_port > 0 {
            secret
        } else {
            "dry-run-placeholder".to_string()
        };
        let runtime = build_runtime_yaml(&raw, &next_cfg, next_profile, target_port, &target_secret)?;
        if ctrl_port > 0 {
            self.mihomo.reload_yaml(&runtime).await?;
        }

        save_config(&next_cfg)?;
        *self.cfg.write() = next_cfg;
        self.push_log("info", "override", "Merge / JS 覆写已校验并应用");
        Ok(())
    }

    pub async fn save_advanced_settings(
        &self,
        dns_override: DnsOverrideConfig,
        sniffer_override: SnifferOverrideConfig,
        allow_lan: bool,
        ipv6: bool,
    ) -> Result<(), String> {
        if !matches!(dns_override.enhanced_mode.as_str(), "fake-ip" | "redir-host") {
            return Err("DNS 增强模式仅支持 fake-ip 或 redir-host".to_string());
        }
        let (mut next_cfg, active_profile, raw) = self.active_profile_raw_yaml();
        next_cfg.dns_override = dns_override;
        next_cfg.sniffer_override = sniffer_override;
        next_cfg.allow_lan = allow_lan;
        next_cfg.ipv6 = ipv6;

        let (ctrl_port, secret) = self.mihomo.credentials();
        let target_port = if ctrl_port > 0 {
            ctrl_port
        } else {
            next_cfg.ports.controller_port
        };
        let target_secret = if ctrl_port > 0 {
            secret
        } else {
            "dry-run-placeholder".to_string()
        };
        let runtime = build_runtime_yaml(
            &raw,
            &next_cfg,
            active_profile.as_ref(),
            target_port,
            &target_secret,
        )?;
        if ctrl_port > 0 {
            self.mihomo.reload_yaml(&runtime).await?;
        }

        save_config(&next_cfg)?;
        *self.cfg.write() = next_cfg;
        self.push_log("info", "settings", "DNS / Sniffer 高级参数已校验并应用");
        Ok(())
    }

    pub fn bootstrap_state(&self) -> BootstrapState {
        let config = self.cfg.read().clone();
        let mihomo = self.mihomo.status();
        let migration = detect_local_migrations();
        let subscription = self.active_subscription_info();
        BootstrapState {
            config,
            mihomo,
            migration,
            subscription,
        }
    }

    fn active_profile_raw_yaml(&self) -> (DesktopConfig, Option<ProfileItem>, String) {
        let cfg = self.cfg.read().clone();
        let active = cfg
            .active_profile_id
            .as_deref()
            .and_then(|id| cfg.profiles.iter().find(|p| p.id == id))
            .cloned();
        let raw = active
            .as_ref()
            .and_then(|p| fs::read_to_string(p.file_path()).ok())
            .unwrap_or_default();
        (cfg, active, raw)
    }

    pub async fn start_or_restart_mihomo(&self) -> Result<MihomoStatus, String> {
        let (cfg, profile, raw) = self.active_profile_raw_yaml();
        let st = self
            .mihomo
            .start_with_yaml(
                &cfg.mihomo_channel,
                cfg.ports.controller_port,
                cfg.ports.mixed_port,
                cfg.tun_enabled,
                |port, secret| build_runtime_yaml(&raw, &cfg, profile.as_ref(), port, secret),
            )
            .await;
        match &st {
            Ok(s) => self.push_log(
                "info",
                "mihomo",
                format!(
                    "内置 Mihomo 已启动 ({}, ctrl=:{}, mode={})",
                    s.version,
                    s.controller_port,
                    if s.service_managed { "TUN特权托管" } else { "用户态侧车" }
                ),
            ),
            Err(e) => self.push_log("warn", "mihomo", e.clone()),
        }
        st
    }

    pub async fn get_service_status(&self) -> ServiceStatus {
        query_service_status().await
    }

    pub async fn install_privileged_service(&self) -> Result<ServiceStatus, String> {
        let st = install_privileged_service().await?;
        self.push_log("info", "service", format!("特权守护服务安装完成（reachable={}）", st.reachable));
        Ok(st)
    }

    pub async fn uninstall_privileged_service(&self) -> Result<ServiceStatus, String> {
        if self.cfg.read().tun_enabled {
            let mut g = self.cfg.write();
            g.tun_enabled = false;
            g.tun_mode = "mixed".to_string();
            save_config(&g)?;
        }
        let st = uninstall_privileged_service().await?;
        let _ = self.start_or_restart_mihomo().await;
        self.push_log("info", "service", "已卸载特权守护服务并回退至用户态侧车");
        Ok(st)
    }

    /// 原子切换四态接管模式：`"off" | "system_proxy" | "mixed_tun" | "global_tun"`。
    /// 先开目标链路、待新内核就绪后再关旧系统代理；若内核启动失败则完整回滚。
    pub async fn set_takeover_mode(&self, mode: &str) -> Result<MihomoStatus, String> {
        let (target_sys, target_tun, target_tun_mode) = match mode {
            "off" => (false, false, "mixed"),
            "system_proxy" => (true, false, "mixed"),
            "mixed_tun" => (true, true, "mixed"),
            "global_tun" => (false, true, "global"),
            _ => return Err(format!("不支持的接管模式：{}", mode)),
        };

        if target_tun {
            let svc = query_service_status().await;
            if !svc.reachable {
                return Err(
                    "特权守护服务尚未安装或未运行，请先点击「安装特权服务」后再启用混合 TUN 或全局 TUN"
                        .to_string(),
                );
            }
        }

        let (prev_sys, prev_tun, prev_tun_mode, mixed_port) = {
            let c = self.cfg.read();
            (
                c.system_proxy,
                c.tun_enabled,
                normalize_tun_mode(&c.tun_mode).to_string(),
                c.ports.mixed_port,
            )
        };

        if target_sys && !prev_sys {
            sys_proxy::set_system_proxy(true, mixed_port).await?;
        }

        let save_res = {
            let mut g = self.cfg.write();
            g.system_proxy = target_sys;
            g.tun_enabled = target_tun;
            g.tun_mode = target_tun_mode.to_string();
            let r = save_config(&g);
            if r.is_err() {
                g.system_proxy = prev_sys;
                g.tun_enabled = prev_tun;
                g.tun_mode = prev_tun_mode.clone();
            }
            r
        };
        if let Err(e) = save_res {
            if target_sys && !prev_sys {
                let _ = sys_proxy::set_system_proxy(false, mixed_port).await;
            }
            return Err(e);
        }

        let need_restart = target_tun != prev_tun || (target_tun && target_tun_mode != prev_tun_mode);
        let status = if need_restart {
            match self.start_or_restart_mihomo().await {
                Ok(st) => st,
                Err(e) => {
                    {
                        let mut g = self.cfg.write();
                        g.system_proxy = prev_sys;
                        g.tun_enabled = prev_tun;
                        g.tun_mode = prev_tun_mode;
                        let _ = save_config(&g);
                    }
                    if target_sys != prev_sys {
                        let _ = sys_proxy::set_system_proxy(prev_sys, mixed_port).await;
                    }
                    let _ = self.start_or_restart_mihomo().await;
                    return Err(format!("切换接管模式失败，已回滚原模式：{}", e));
                }
            }
        } else {
            self.mihomo.status()
        };

        if !target_sys && prev_sys {
            if let Err(e) = sys_proxy::set_system_proxy(false, mixed_port).await {
                self.push_log("warn", "tun", format!("关闭系统代理失败：{}", e));
            }
        }

        let label = match mode {
            "system_proxy" => "仅系统代理（:7897）",
            "mixed_tun" => "混合 TUN（系统代理 + TUN 兜底，strict-route: false）",
            "global_tun" => "全局 TUN（纯 TUN 强制接管，strict-route: true）",
            _ => "已关闭接管（仅保留本地端口）",
        };
        self.push_log("info", "tun", format!("接管模式已切换为：{}", label));
        Ok(status)
    }

    pub async fn set_tun_enabled(&self, enable: bool) -> Result<MihomoStatus, String> {
        if enable {
            let svc = query_service_status().await;
            if !svc.reachable {
                return Err("特权守护服务尚未安装或未运行，请先点击「安装特权服务」后再开启 TUN".to_string());
            }
        }
        let (prev, prev_tun_mode) = {
            let c = self.cfg.read();
            (c.tun_enabled, normalize_tun_mode(&c.tun_mode).to_string())
        };
        {
            let mut g = self.cfg.write();
            g.tun_enabled = enable;
            if !enable {
                g.tun_mode = "mixed".to_string();
            }
            save_config(&g)?;
        }
        match self.start_or_restart_mihomo().await {
            Ok(st) => {
                self.push_log("info", "tun", if enable { "TUN 虚拟网卡模式已开启" } else { "TUN 模式已关闭，恢复用户态侧车" });
                Ok(st)
            }
            Err(e) => {
                // 启动失败自动回滚开关，避免用户陷入断网（先在同步作用域内释放写锁，保证 Future 为 Send）
                {
                    let mut g = self.cfg.write();
                    g.tun_enabled = prev;
                    g.tun_mode = prev_tun_mode;
                    let _ = save_config(&g);
                }
                let _ = self.start_or_restart_mihomo().await;
                Err(format!("切换 TUN 失败，已回滚原模式：{}", e))
            }
        }
    }

    pub fn get_kernel_geo_status(&self) -> KernelGeoStatus {
        let ch = self.cfg.read().mihomo_channel.clone();
        let st = self.mihomo.status();
        let source = if !st.binary_source.is_empty() {
            st.binary_source
        } else {
            MihomoManager::locate_binary_with_source(&ch)
                .map(|(_, s)| s.to_string())
                .unwrap_or_else(|| "missing".to_string())
        };
        get_kernel_geo_status(&ch, &st.version, &source)
    }

    pub async fn set_mihomo_channel(&self, channel: &str) -> Result<MihomoStatus, String> {
        if !matches!(channel, "stable" | "alpha") {
            return Err("不支持的内核渠道（仅支持 stable / alpha）".to_string());
        }
        {
            let mut g = self.cfg.write();
            g.mihomo_channel = channel.to_string();
            save_config(&g)?;
        }
        let st = self.start_or_restart_mihomo().await?;
        self.push_log("info", "kernel", format!("已切换 Mihomo 渠道 -> {}", channel));
        Ok(st)
    }

    pub async fn update_mihomo_kernel(&self) -> Result<UpdateResult, String> {
        let ch = self.cfg.read().mihomo_channel.clone();
        let res = update_mihomo_kernel(&ch).await?;
        if let Err(restart_err) = self.start_or_restart_mihomo().await {
            self.push_log("warn", "kernel", format!("新内核启动失败，自动回滚上一版本：{}", restart_err));
            let _ = rollback_mihomo_kernel(&ch);
            let _ = self.start_or_restart_mihomo().await;
            return Err(format!("新内核启动失败，已自动回滚至旧版本：{}", restart_err));
        }
        self.push_log("info", "kernel", res.message.clone());
        Ok(res)
    }

    pub async fn rollback_mihomo_kernel(&self) -> Result<UpdateResult, String> {
        let ch = self.cfg.read().mihomo_channel.clone();
        let res = rollback_mihomo_kernel(&ch)?;
        self.start_or_restart_mihomo().await?;
        self.push_log("info", "kernel", res.message.clone());
        Ok(res)
    }

    pub async fn update_geo_databases(&self) -> Result<Vec<UpdateResult>, String> {
        let results = update_geo_databases().await?;
        let _ = self.reload_active_profile().await;
        self.push_log(
            "info",
            "geo",
            format!("已校验并更新 {} 个 Geo 数据库文件", results.len()),
        );
        Ok(results)
    }

    pub async fn reload_active_profile(&self) -> Result<(), String> {
        let (cfg, profile, raw) = self.active_profile_raw_yaml();
        let (ctrl_port, secret) = self.mihomo.credentials();
        if ctrl_port == 0 {
            self.start_or_restart_mihomo().await?;
            return Ok(());
        }
        let runtime = build_runtime_yaml(&raw, &cfg, profile.as_ref(), ctrl_port, &secret)?;
        self.mihomo.reload_yaml(&runtime).await?;
        self.push_log("info", "profile", "订阅配置已通过校验并热重载");
        Ok(())
    }

    pub async fn get_proxies(&self) -> Result<Value, String> {
        let (port, secret) = self.mihomo.credentials();
        if port == 0 {
            return Err("内置 Mihomo 未运行".to_string());
        }
        self.api.get_proxies(port, &secret).await
    }

    pub async fn select_proxy(&self, group: &str, target: &str) -> Result<(), String> {
        let (port, secret) = self.mihomo.credentials();
        self.api.select_proxy(port, &secret, group, target).await?;
        self.push_log("info", "proxy", format!("{} -> {}", group, target));
        Ok(())
    }

    pub async fn switch_hub_zone(&self, zone_group: &str) -> Result<ZoneSwitchResult, String> {
        if !self.active_subscription_info().is_hub {
            return Err("当前订阅不是黑潮 Hub 多专区订阅，不支持一键切换专区".to_string());
        }
        let (port, secret) = self.mihomo.credentials();
        let res = self.api.switch_hub_zone(port, &secret, zone_group).await?;
        self.push_log(
            "info",
            "zone",
            format!("一键切换专区 {}（联动 {} 组）", zone_group, res.applied.len()),
        );
        Ok(res)
    }

    pub fn current_delay_test_url(&self) -> String {
        let g = self.cfg.read();
        let raw = g.delay_test_url.trim();
        if raw.is_empty() {
            DEFAULT_DELAY_TEST_URL.to_string()
        } else {
            raw.to_string()
        }
    }

    pub fn update_delay_test_url(&self, raw_url: &str) -> Result<String, String> {
        let valid = validate_delay_test_url(raw_url)?;
        {
            let mut g = self.cfg.write();
            g.delay_test_url = valid.clone();
            save_config(&g)?;
        }
        self.push_log("info", "delay", format!("测速目标 URL 已更新: {}", valid));
        Ok(valid)
    }

    pub async fn test_group_delay(&self, group: &str) -> Result<Value, String> {
        let (port, secret) = self.mihomo.credentials();
        let url = self.current_delay_test_url();
        let expected = expected_status_for_delay_url(&url);
        self.api
            .test_group_delay(port, &secret, group, &url, 4000, expected)
            .await
    }

    pub async fn test_single_proxy_delay(&self, proxy_name: &str) -> Result<Value, String> {
        let (port, secret) = self.mihomo.credentials();
        let url = self.current_delay_test_url();
        let expected = expected_status_for_delay_url(&url);
        let resolved_leaf = self
            .api
            .get_proxies(port, &secret)
            .await
            .ok()
            .and_then(|val| {
                val.get("proxies")
                    .and_then(|v| v.as_object())
                    .and_then(|pmap| resolve_leaf_proxy_name(pmap, proxy_name))
            });
        let target_name = resolved_leaf.as_deref().unwrap_or(proxy_name);
        let mut first = self
            .api
            .test_proxy_delay(port, &secret, target_name, &url, 4000, expected)
            .await?;

        let first_delay = first.get("delay").and_then(|v| v.as_u64()).unwrap_or(0);
        let is_builtin = matches!(
            target_name,
            "DIRECT" | "REJECT" | "REJECT-DROP" | "COMPATIBLE" | "PASS"
        );
        if first_delay >= 260 && !is_builtin {
            if let Ok(second) = self
                .api
                .test_proxy_delay(port, &secret, target_name, &url, 4000, expected)
                .await
            {
                let second_delay = second.get("delay").and_then(|v| v.as_u64()).unwrap_or(0);
                if second_delay > 0 && second_delay < first_delay {
                    first = second;
                }
            }
        }
        if let (Some(leaf), Some(obj)) = (resolved_leaf, first.as_object_mut()) {
            obj.insert("resolved_node".to_string(), json!(leaf));
        }
        Ok(first)
    }

    pub async fn set_proxy_mode(&self, mode: &str) -> Result<(), String> {
        if !matches!(mode, "rule" | "global" | "direct") {
            return Err("不支持的代理模式（仅支持 rule / global / direct）".to_string());
        }
        {
            let mut g = self.cfg.write();
            g.proxy_mode = mode.to_string();
            save_config(&g)?;
        }
        let (port, secret) = self.mihomo.credentials();
        if port > 0 {
            self.api
                .patch_configs(port, &secret, &json!({ "mode": mode }))
                .await?;
        }
        self.push_log("info", "mode", format!("切换代理模式 -> {}", mode));
        Ok(())
    }

    pub async fn refresh_profile(&self, id: &str) -> Result<ProfileItem, String> {
        let (url, file_path, is_active, name) = {
            let g = self.cfg.read();
            let Some(p) = g.profiles.iter().find(|p| p.id == id) else {
                return Err("订阅不存在".to_string());
            };
            if p.url.trim().is_empty() {
                return Err("本地订阅无远端 URL，无法拉取更新".to_string());
            }
            (
                p.url.clone(),
                p.file_path(),
                g.active_profile_id.as_deref() == Some(id),
                p.name.clone(),
            )
        };
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(20))
            .build()
            .map_err(|e| e.to_string())?;
        let resp = client
            .get(&url)
            .send()
            .await
            .map_err(|e| format!("更新订阅失败: {}", e))?;
        if !resp.status().is_success() {
            return Err(format!("订阅服务器返回 HTTP {}", resp.status()));
        }
        let body = resp.text().await.map_err(|e| e.to_string())?;
        let node_count = count_yaml_proxies(&body);
        if node_count == 0 {
            return Err("更新内容不包含有效节点，已保留原订阅".to_string());
        }
        atomic_write_bytes(&file_path, body.as_bytes(), true).map_err(|e| e.to_string())?;
        let updated = {
            let mut g = self.cfg.write();
            let p = g
                .profiles
                .iter_mut()
                .find(|p| p.id == id)
                .ok_or_else(|| "订阅不存在".to_string())?;
            let sub_kind = classify_subscription_yaml(&body);
            p.node_count = node_count;
            p.updated_at = chrono::Utc::now().timestamp();
            p.subscription_kind = sub_kind;
            p.is_hub = sub_kind.is_hub();
            p.kind = sub_kind
                .profile_kind_label(!p.url.trim().is_empty())
                .to_string();
            let snap = p.clone();
            save_config(&g)?;
            snap
        };
        if is_active {
            let _ = self.reload_active_profile().await;
        }
        self.push_log("info", "profile", format!("已刷新订阅 {}（{} 节点）", name, node_count));
        Ok(updated)
    }

    pub fn is_profile_refresh_due(p: &ProfileItem, now_ts: i64) -> bool {
        !p.url.trim().is_empty()
            && p.update_interval_hours > 0
            && now_ts.saturating_sub(p.updated_at)
                >= (p.update_interval_hours as i64).saturating_mul(3600)
    }

    pub async fn refresh_active_profile_if_due(&self) -> Option<Result<ProfileItem, String>> {
        let due_id = {
            let g = self.cfg.read();
            let active_id = g.active_profile_id.as_deref()?;
            let p = g.profiles.iter().find(|p| p.id == active_id)?;
            if Self::is_profile_refresh_due(p, chrono::Utc::now().timestamp()) {
                Some(p.id.clone())
            } else {
                None
            }
        }?;
        Some(self.refresh_profile(&due_id).await)
    }

    fn find_profile_id_by_url(profiles: &[ProfileItem], target_url: &str) -> Option<String> {
        let trimmed = target_url.trim();
        if trimmed.is_empty() {
            return None;
        }
        profiles
            .iter()
            .find(|p| p.url.trim() == trimmed)
            .map(|p| p.id.clone())
    }

    pub async fn import_hub_config_json(&self, raw_json: &str) -> Result<String, String> {
        let hub_cfg = parse_and_validate_hub_json(raw_json)?;
        let sub_url = hub_cfg.sub_url_cf.clone();
        let label = if hub_cfg.cluster_label.is_empty() {
            "Kuroshio Hub · 融合订阅".to_string()
        } else {
            hub_cfg.cluster_label.clone()
        };
        let existing_id = {
            let mut g = self.cfg.write();
            g.hub = hub_cfg;
            let matched = Self::find_profile_id_by_url(&g.profiles, &sub_url);
            if let Some(ref pid) = matched {
                g.active_profile_id = Some(pid.clone());
            }
            save_config(&g)?;
            matched
        };
        let mut msg = "已保存 Hub 网关接入凭据".to_string();
        if !sub_url.is_empty() {
            if let Some(pid) = existing_id {
                match self.refresh_profile(&pid).await {
                    Ok(item) => {
                        msg = format!("已接入 Hub 并刷新现有融合订阅（{} 节点）", item.node_count);
                    }
                    Err(e) => {
                        msg = format!("Hub 凭据已保存，但刷新现有融合订阅失败：{}", e);
                    }
                }
            } else {
                match self.import_profile_url(&label, &sub_url).await {
                    Ok(item) => {
                        let _ = self.reload_active_profile().await;
                        msg = format!("已接入 Hub 并启用融合订阅（{} 节点）", item.node_count);
                    }
                    Err(e) => {
                        msg = format!("Hub 凭据已保存，但拉取融合订阅失败：{}", e);
                    }
                }
            }
        }
        let _ = self.fetch_vps_ledger().await;
        self.push_log("info", "hub", msg.clone());
        Ok(msg)
    }

    pub async fn refresh_vps_ledger_if_configured(&self) {
        if !self.active_subscription_info().is_kuroshio {
            return;
        }
        let configured = {
            let g = self.cfg.read();
            !g.hub.console_base_url.is_empty() && !g.hub.api_bearer_token.is_empty()
        };
        if configured {
            let _ = self.fetch_vps_ledger().await;
        }
    }

    pub async fn fetch_vps_ledger(&self) -> Result<Vec<VpsTrafficNode>, String> {
        if !self.active_subscription_info().is_kuroshio {
            return Err("当前为外部订阅，不拉取黑潮 VPS 流量账本".to_string());
        }
        let hub = self.cfg.read().hub.clone();
        let nodes = fetch_vps_traffic_ledger(&hub).await?;
        *self.ledger_cache.write() = nodes.clone();
        Ok(nodes)
    }

    pub async fn run_cf_optimize(&self) -> Result<CfOptimizeResult, String> {
        let sub = self.active_subscription_info();
        if !sub.is_kuroshio {
            return Err("当前为外部订阅，已禁用黑潮 CF 优选测速与遥测上报".to_string());
        }
        let hub = self.cfg.read().hub.clone();
        let res = probe_and_report_cf_telemetry(&hub, sub.is_hub).await?;
        self.push_log("info", "cf-opt", res.message.clone());
        Ok(res)
    }

    pub async fn import_profile_url(&self, name: &str, url: &str) -> Result<ProfileItem, String> {
        let trimmed_url = url.trim();
        if !trimmed_url.starts_with("https://") && !trimmed_url.starts_with("http://") {
            return Err("订阅地址须为 http(s):// 链接".to_string());
        }
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(20))
            .build()
            .map_err(|e| e.to_string())?;
        let resp = client
            .get(trimmed_url)
            .send()
            .await
            .map_err(|e| format!("拉取订阅失败: {}", e))?;
        if !resp.status().is_success() {
            return Err(format!("订阅服务器返回异常: HTTP {}", resp.status()));
        }
        let body = resp.text().await.map_err(|e| e.to_string())?;
        let node_count = count_yaml_proxies(&body);
        if node_count == 0 {
            return Err("订阅内容未解析出有效 proxies 节点".to_string());
        }
        let id = format!("sub-{}", &hex::encode(chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0).to_be_bytes())[..10]);
        let file_name = format!("{}.yaml", id);
        let sub_kind = classify_subscription_yaml(&body);
        let item = ProfileItem {
            id: id.clone(),
            name: if name.trim().is_empty() {
                "新订阅".to_string()
            } else {
                name.trim().to_string()
            },
            kind: sub_kind.profile_kind_label(true).to_string(),
            url: trimmed_url.to_string(),
            file_name,
            updated_at: chrono::Utc::now().timestamp(),
            update_interval_hours: 4,
            is_hub: sub_kind.is_hub(),
            subscription_kind: sub_kind,
            merge_yaml: String::new(),
            script_js: String::new(),
            node_count,
        };
        atomic_write_bytes(&item.file_path(), body.as_bytes(), true).map_err(|e| e.to_string())?;
        {
            let mut g = self.cfg.write();
            g.profiles.push(item.clone());
            g.active_profile_id = Some(id);
            save_config(&g)?;
        }
        if self.mihomo.credentials().0 > 0 {
            let _ = self.reload_active_profile().await;
        }
        self.push_log("info", "profile", format!("导入订阅 {}（{} 节点）", item.name, node_count));
        Ok(item)
    }

    pub async fn activate_profile(&self, id: &str) -> Result<ActiveSubscriptionInfo, String> {
        {
            let mut g = self.cfg.write();
            if !g.profiles.iter().any(|p| p.id == id) {
                return Err("订阅不存在".to_string());
            }
            g.active_profile_id = Some(id.to_string());
            save_config(&g)?;
        }
        self.reload_active_profile().await?;
        let sub = self.active_subscription_info();
        if sub.is_kuroshio && self.ledger_cache.read().is_empty() {
            let has_creds = {
                let g = self.cfg.read();
                !g.hub.console_base_url.is_empty() && !g.hub.api_bearer_token.is_empty()
            };
            if has_creds {
                let _ = self.fetch_vps_ledger().await;
            }
        }
        Ok(sub)
    }

    pub fn delete_profile(&self, id: &str) -> Result<ActiveSubscriptionInfo, String> {
        let mut g = self.cfg.write();
        if let Some(pos) = g.profiles.iter().position(|p| p.id == id) {
            let removed = g.profiles.remove(pos);
            let _ = fs::remove_file(removed.file_path());
            if g.active_profile_id.as_deref() == Some(id) {
                g.active_profile_id = g.profiles.first().map(|p| p.id.clone());
            }
            save_config(&g)?;
        }
        drop(g);
        Ok(self.active_subscription_info())
    }

    pub fn run_migration(&self) -> Result<usize, String> {
        let mut g = self.cfg.write();
        let cnt = import_detected_migrations(&mut g)?;
        save_config(&g)?;
        self.push_log("info", "migration", format!("已无损导入 {} 份本地订阅配置", cnt));
        Ok(cnt)
    }

    pub fn dismiss_migration(&self) -> Result<(), String> {
        let mut g = self.cfg.write();
        g.migration_prompted = true;
        save_config(&g)
    }

    pub async fn set_system_proxy(&self, enable: bool) -> Result<(), String> {
        let port = self.cfg.read().ports.mixed_port;
        sys_proxy::set_system_proxy(enable, port).await?;
        {
            let mut g = self.cfg.write();
            g.system_proxy = enable;
            save_config(&g)?;
        }
        self.push_log("info", "proxy", format!("系统代理已{}", if enable { "开启" } else { "关闭" }));
        Ok(())
    }

    pub fn update_appearance(&self, theme: &str, accent: &str) -> Result<(), String> {
        if !is_valid_theme(theme) {
            return Err("不支持的主题值".to_string());
        }
        if !is_valid_accent(accent) {
            return Err("不支持的强调色".to_string());
        }
        let mut g = self.cfg.write();
        g.theme = theme.to_string();
        g.accent = accent.to_string();
        save_config(&g)
    }

    pub async fn shutdown(&self) {
        self.gateway.stop();
        if self.cfg.read().system_proxy {
            let port = self.cfg.read().ports.mixed_port;
            let _ = sys_proxy::set_system_proxy(false, port).await;
        }
        self.mihomo.stop().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn external_subscription_is_strictly_isolated_from_kuroshio_features() {
        let engine = DesktopEngine::new();
        let ext_yaml = r#"
proxies:
  - name: "ext-node-1"
    type: ss
    server: 198.51.100.22
    port: 443
    cipher: aes-128-gcm
    password: synthetic-password
proxy-groups:
  - name: "🚀 节点选择"
    type: select
    proxies:
      - "ext-node-1"
      - DIRECT
"#;
        let tmp_dir = std::env::temp_dir().join(format!(
            "kuroshio-ext-isolation-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(1)
        ));
        fs::create_dir_all(&tmp_dir).unwrap();
        let file_name = format!(
            "synthetic-ext-{}.yaml",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(1)
        );
        let prof_path = platform::profiles_dir().join(&file_name);
        let _ = fs::create_dir_all(platform::profiles_dir());
        fs::write(&prof_path, ext_yaml).unwrap();

        {
            let mut g = engine.cfg.write();
            g.hub.console_base_url = "https://hub.example.invalid/client".to_string();
            g.hub.web_console_url = "https://hub.example.invalid/".to_string();
            g.hub.api_bearer_token = "synthetic-token".to_string();
            g.profiles = vec![ProfileItem {
                id: "synthetic-ext".to_string(),
                name: "External Airport".to_string(),
                kind: "remote".to_string(),
                url: "https://airport.example.invalid/sub/synthetic".to_string(),
                file_name: file_name.clone(),
                updated_at: 0,
                update_interval_hours: 12,
                is_hub: true, // 故意写入脏标记以验证运行时纠偏
                subscription_kind: SubscriptionKind::External,
                merge_yaml: String::new(),
                script_js: String::new(),
                node_count: 1,
            }];
            g.active_profile_id = Some("synthetic-ext".to_string());
        }
        *engine.ledger_cache.write() = vec![VpsTrafficNode {
            id: "jp:hk1".to_string(),
            label: "[JP] HK1".to_string(),
            cluster_id: "jp".to_string(),
            cluster_label: "日本原生主力".to_string(),
            mode: "monthly".to_string(),
            quota_gb: 1.0,
            used_gb: 0.4,
            day_used_gb: 0.1,
            month_used_gb: 0.4,
            pct: 40.0,
            next_reset_cst: String::new(),
        }];

        let snap = engine.dashboard_snapshot();
        assert!(!snap.subscription.is_kuroshio);
        assert!(!snap.subscription.is_hub);
        assert!(snap.subscription.hub_zones.is_empty());
        assert!(!snap.hub_configured);
        assert!(snap.hub_web_url.is_empty());
        assert!(snap.vps_ledger.is_empty());

        assert!(engine.fetch_vps_ledger().await.is_err());
        assert!(engine.run_cf_optimize().await.is_err());
        assert!(engine.switch_hub_zone("🇯🇵 日本专区").await.is_err());

        let _ = fs::remove_file(&prof_path);
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn profile_refresh_due_checks_url_interval_and_age() {
        let base = ProfileItem {
            id: "synthetic-p".to_string(),
            name: "Test".to_string(),
            kind: "remote".to_string(),
            url: "https://sub.example.invalid/clash.yaml".to_string(),
            file_name: "p.yaml".to_string(),
            updated_at: 10_000,
            update_interval_hours: 4,
            is_hub: false,
            subscription_kind: SubscriptionKind::External,
            merge_yaml: String::new(),
            script_js: String::new(),
            node_count: 1,
        };
        assert!(!DesktopEngine::is_profile_refresh_due(&base, 10_000 + 4 * 3600 - 1));
        assert!(DesktopEngine::is_profile_refresh_due(&base, 10_000 + 4 * 3600));

        let mut no_url = base.clone();
        no_url.url.clear();
        assert!(!DesktopEngine::is_profile_refresh_due(&no_url, 10_000 + 100 * 3600));

        let mut disabled = base.clone();
        disabled.update_interval_hours = 0;
        assert!(!DesktopEngine::is_profile_refresh_due(&disabled, 10_000 + 100 * 3600));
    }

    #[test]
    fn dashboard_snapshot_reports_single_cluster_hub_source_and_dedups_profile_url() {
        use crate::config::HubClientConfig;

        let prof_name = format!(
            "synthetic-hub-{}.yaml",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(1)
        );
        let hub_yaml = "proxies:\n  - name: \"[JP] node\"\n    type: vless\n    server: 198.51.100.1\n    port: 443\nproxy-groups:\n  - name: \"🚀 节点选择\"\n    type: select\n    proxies:\n      - \"🇯🇵 日本专区\"\n      - \"🇺🇸 美国专区\"\n  - name: \"🇯🇵 日本专区\"\n    type: select\n    proxies:\n      - \"[JP] node\"\n  - name: \"🇺🇸 美国专区\"\n    type: select\n    proxies:\n      - \"[JP] node\"\n";
        let real_prof_dir = crate::platform::profiles_dir();
        let _ = fs::create_dir_all(&real_prof_dir);
        let real_prof_path = real_prof_dir.join(&prof_name);
        fs::write(&real_prof_path, hub_yaml).unwrap();

        let engine = DesktopEngine::new();
        let hub_sub_url = "https://hub.example.invalid/sub/synthetic-tok/clash.yaml";
        {
            let mut g = engine.cfg.write();
            g.hub = HubClientConfig {
                is_hub: false,
                console_base_url: "https://edge.example.invalid/console".to_string(),
                api_bearer_token: "synthetic-token".to_string(),
                ..HubClientConfig::default()
            };
            g.profiles = vec![ProfileItem {
                id: "synthetic-hub".to_string(),
                name: "Kuroshio-Hub.yaml".to_string(),
                kind: "hub".to_string(),
                url: hub_sub_url.to_string(),
                file_name: prof_name.clone(),
                updated_at: 0,
                update_interval_hours: 4,
                is_hub: true,
                subscription_kind: SubscriptionKind::KuroshioHub,
                merge_yaml: String::new(),
                script_js: String::new(),
                node_count: 1,
            }];
            g.active_profile_id = Some("synthetic-hub".to_string());
        }

        let snap = engine.dashboard_snapshot();
        assert!(snap.subscription.is_hub);
        assert!(snap.hub_configured);
        assert!(!snap.hub_is_hub);
        assert_eq!(snap.hub_source_host, "edge.example.invalid");

        let found = DesktopEngine::find_profile_id_by_url(&engine.cfg.read().profiles, hub_sub_url);
        assert_eq!(found.as_deref(), Some("synthetic-hub"));
        let not_found = DesktopEngine::find_profile_id_by_url(
            &engine.cfg.read().profiles,
            "https://other.example.invalid/sub.yaml",
        );
        assert!(not_found.is_none());

        let _ = fs::remove_file(&real_prof_path);
    }
}
