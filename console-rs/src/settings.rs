use crate::ai_routes::{is_valid_domain, normalize_domain};
use crate::cf_telemetry::is_cloudflare_ipv4;
use crate::config::ConsoleRuntimeConfig;
use crate::fs_util::{atomic_write_json, read_json_file};
use crate::time_util::now_unix;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashSet;
use std::fs;
use std::io::ErrorKind;
use std::net::Ipv4Addr;
use std::path::Path;

pub const USER_SETTINGS_FILE: &str = "user-settings.json";
pub const SETTINGS_SYNC_TRIGGER_FILE: &str = "settings-sync.trigger";
const SETTINGS_SYNC_PATH_UNIT: &str = "/etc/systemd/system/kuroshio-settings-sync.path";

const MAX_DOMAIN_ITEMS: usize = 200;
const MAX_LAN_SUFFIXES: usize = 64;
const MAX_BAD_REGIONS: usize = 20;
const MAX_ISP_TARGETS: usize = 6;
const MAX_CF_SEEDS: usize = 12;

fn default_true() -> bool {
    true
}
fn default_solo_ai_primary() -> String {
    "reality".to_string()
}
fn default_extra_lan_suffixes() -> Vec<String> {
    vec![
        ".local".to_string(),
        ".lan".to_string(),
        ".internal".to_string(),
        ".home.arpa".to_string(),
        ".corp".to_string(),
        ".intranet".to_string(),
    ]
}
fn default_bad_regions() -> Vec<String> {
    vec!["CN".to_string(), "HK".to_string(), "MO".to_string()]
}
fn default_isp_targets() -> Vec<IspTargetPref> {
    vec![
        IspTargetPref {
            id: "ct".to_string(),
            label: "广东电信".to_string(),
            ip: "202.96.134.133".to_string(),
        },
        IspTargetPref {
            id: "cu".to_string(),
            label: "华东联通".to_string(),
            ip: "221.12.1.227".to_string(),
        },
        IspTargetPref {
            id: "cm".to_string(),
            label: "广东移动".to_string(),
            ip: "211.136.192.6".to_string(),
        },
    ]
}
fn default_target_colo() -> String {
    "AUTO".to_string()
}
fn default_seeds_ct() -> Vec<String> {
    vec![
        "172.64.229.50".to_string(),
        "172.64.229.88".to_string(),
        "172.64.229.156".to_string(),
        "104.18.42.150".to_string(),
    ]
}
fn default_seeds_cmcc() -> Vec<String> {
    vec![
        "104.17.213.216".to_string(),
        "172.64.144.141".to_string(),
        "104.18.38.98".to_string(),
        "162.159.153.4".to_string(),
    ]
}
fn default_seeds_cu() -> Vec<String> {
    vec![
        "172.64.229.97".to_string(),
        "104.17.24.10".to_string(),
        "172.66.44.10".to_string(),
        "104.18.32.47".to_string(),
    ]
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutingPrefs {
    #[serde(default)]
    pub direct_bypass_domains: Vec<String>,
    #[serde(default)]
    pub proxy_force_domains: Vec<String>,
    #[serde(default)]
    pub landing_locked_domains: Vec<String>,
    #[serde(default)]
    pub relay_locked_domains: Vec<String>,
    #[serde(default)]
    pub media_offload_domains: Vec<String>,
    #[serde(default = "default_extra_lan_suffixes")]
    pub extra_lan_suffixes: Vec<String>,
    #[serde(default = "default_true")]
    pub media_apps_via_landing: bool,
    #[serde(default = "default_solo_ai_primary")]
    pub solo_ai_primary: String,
}

impl Default for RoutingPrefs {
    fn default() -> Self {
        Self {
            direct_bypass_domains: Vec::new(),
            proxy_force_domains: Vec::new(),
            landing_locked_domains: Vec::new(),
            relay_locked_domains: Vec::new(),
            media_offload_domains: Vec::new(),
            extra_lan_suffixes: default_extra_lan_suffixes(),
            media_apps_via_landing: true,
            solo_ai_primary: default_solo_ai_primary(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientPrefs {
    #[serde(default)]
    pub tun_enable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AntiCnPrefs {
    #[serde(default = "default_bad_regions")]
    pub bad_regions: Vec<String>,
    #[serde(default)]
    pub warp_domains: Vec<String>,
    #[serde(default = "default_true")]
    pub warp_google_scholar: bool,
    #[serde(default = "default_true")]
    pub enable_google_gfe_sticky: bool,
}

impl Default for AntiCnPrefs {
    fn default() -> Self {
        Self {
            bad_regions: default_bad_regions(),
            warp_domains: Vec::new(),
            warp_google_scholar: true,
            enable_google_gfe_sticky: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IspTargetPref {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub ip: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryPrefs {
    #[serde(default = "default_isp_targets")]
    pub cn_isp_targets: Vec<IspTargetPref>,
}

impl Default for TelemetryPrefs {
    fn default() -> Self {
        Self {
            cn_isp_targets: default_isp_targets(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudflarePrefs {
    #[serde(default = "default_target_colo")]
    pub target_colo: String,
    #[serde(default = "default_seeds_ct")]
    pub preferred_seeds_ct: Vec<String>,
    #[serde(default = "default_seeds_cmcc")]
    pub preferred_seeds_cmcc: Vec<String>,
    #[serde(default = "default_seeds_cu")]
    pub preferred_seeds_cu: Vec<String>,
}

impl Default for CloudflarePrefs {
    fn default() -> Self {
        Self {
            target_colo: default_target_colo(),
            preferred_seeds_ct: default_seeds_ct(),
            preferred_seeds_cmcc: default_seeds_cmcc(),
            preferred_seeds_cu: default_seeds_cu(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectPrefs {
    #[serde(default)]
    pub brand_name: String,
    #[serde(default)]
    pub brand_emblem: String,
    #[serde(default)]
    pub sub_profile_name: String,
    #[serde(default)]
    pub region_badge: String,
    #[serde(default)]
    pub update_repo: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonalSettings {
    #[serde(default)]
    pub routing: RoutingPrefs,
    #[serde(default)]
    pub client: ClientPrefs,
    #[serde(default)]
    pub anti_cn: AntiCnPrefs,
    #[serde(default)]
    pub telemetry: TelemetryPrefs,
    #[serde(default)]
    pub cloudflare: CloudflarePrefs,
    #[serde(default)]
    pub project: ProjectPrefs,
    #[serde(default)]
    pub updated_at: i64,
    #[serde(default)]
    pub updated_by: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SettingsDiffFlags {
    pub sub_changed: bool,
    pub cf_seeds_changed: bool,
    pub singbox_changed: bool,
}

fn fill_project_fallbacks(proj: &mut ProjectPrefs, cfg: &ConsoleRuntimeConfig) {
    if proj.brand_name.trim().is_empty() {
        proj.brand_name = cfg.brand_name.clone();
    }
    if proj.brand_emblem.trim().is_empty() {
        proj.brand_emblem = cfg.brand_emblem.clone();
    }
    if proj.sub_profile_name.trim().is_empty() {
        proj.sub_profile_name = cfg.sub_profile_name.clone();
    }
    if proj.region_badge.trim().is_empty() {
        proj.region_badge = cfg.region_badge.clone();
    }
    if proj.update_repo.trim().is_empty() {
        proj.update_repo = cfg.update_repo.clone();
    }
}

pub fn default_settings_from_cfg(cfg: &ConsoleRuntimeConfig) -> PersonalSettings {
    let mut base = cfg
        .default_settings
        .as_ref()
        .and_then(|v| serde_json::from_value::<PersonalSettings>(v.clone()).ok())
        .unwrap_or_default();
    fill_project_fallbacks(&mut base.project, cfg);
    base.updated_at = 0;
    base.updated_by.clear();
    base
}

pub fn load_effective_settings(cfg: &ConsoleRuntimeConfig) -> (PersonalSettings, bool) {
    let defaults = default_settings_from_cfg(cfg);
    let path = cfg.state_path(USER_SETTINGS_FILE);
    if let Some(mut user) = read_json_file::<PersonalSettings>(&path) {
        fill_project_fallbacks(&mut user.project, cfg);
        return (user, true);
    }
    (defaults, false)
}

fn strip_domain_entry(raw: &str) -> String {
    let mut s = normalize_domain(raw);
    while let Some(rest) = s.strip_prefix("*.").or_else(|| s.strip_prefix("+.")) {
        s = rest.to_string();
    }
    s.trim_matches('.').to_string()
}

fn is_valid_single_label(label: &str) -> bool {
    label.len() >= 2
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !label.bytes().all(|b| b.is_ascii_digit())
}

fn is_cluster_infra_domain(cfg: &ConsoleRuntimeConfig, dom: &str) -> bool {
    let d = dom.trim().to_ascii_lowercase();
    let base = cfg.base_domain.trim().to_ascii_lowercase();
    if !base.is_empty() && d == base {
        return true;
    }
    [
        &cfg.edge_host,
        &cfg.landing_host,
        &cfg.ipv6_host,
        &cfg.relay_floating_host,
    ]
    .into_iter()
    .map(|h| h.trim().to_ascii_lowercase())
    .filter(|h| !h.is_empty())
    .any(|h| d == h || d.ends_with(&format!(".{}", h)))
}

fn clean_domain_list(
    cfg: &ConsoleRuntimeConfig,
    raw: Vec<String>,
    field_label: &str,
    allow_single_label: bool,
) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for item in raw {
        let dom = strip_domain_entry(&item);
        if dom.is_empty() {
            continue;
        }
        if dom.parse::<std::net::IpAddr>().is_ok() {
            return Err(format!("{field_label} 不允许填写 IP 地址: {dom}"));
        }
        let valid = is_valid_domain(&dom) || (allow_single_label && is_valid_single_label(&dom));
        if !valid {
            return Err(format!("{field_label} 存在无效域名: {item}"));
        }
        if is_cluster_infra_domain(cfg, &dom) {
            return Err(format!("{field_label} 禁止包含集群基础设施域名: {dom}"));
        }
        if seen.insert(dom.clone()) {
            out.push(dom);
        }
    }
    if out.len() > MAX_DOMAIN_ITEMS {
        return Err(format!("{field_label} 条目数超出上限 ({MAX_DOMAIN_ITEMS})"));
    }
    Ok(out)
}

fn clean_lan_suffixes(raw: Vec<String>) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for item in raw {
        let s = item
            .trim()
            .to_ascii_lowercase()
            .trim_start_matches('*')
            .trim_start_matches('+')
            .trim_matches('.')
            .to_string();
        if s.is_empty() {
            continue;
        }
        let ok = if s.contains('.') {
            s.len() <= 128
                && s.split('.').all(|lbl| {
                    !lbl.is_empty()
                        && lbl.len() <= 63
                        && !lbl.starts_with('-')
                        && !lbl.ends_with('-')
                        && lbl.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
        } else {
            is_valid_single_label(&s)
        };
        if !ok {
            return Err(format!("内网后缀格式无效: {item}"));
        }
        let norm = format!(".{s}");
        if seen.insert(norm.clone()) {
            out.push(norm);
        }
    }
    if out.len() > MAX_LAN_SUFFIXES {
        return Err(format!("内网后缀条目数超出上限 ({MAX_LAN_SUFFIXES})"));
    }
    Ok(out)
}

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (o[0] == 100 && (64..=127).contains(&o[1]))
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        || o[0] >= 240)
}

fn is_valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 24
        && id.as_bytes()[0].is_ascii_alphanumeric()
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn is_valid_update_repo(repo: &str) -> bool {
    if repo.contains("..") {
        return false;
    }
    let Some((owner, name)) = repo.split_once('/') else {
        return false;
    };
    if name.contains('/') || owner.is_empty() || name.is_empty() {
        return false;
    }
    let ok_seg = |s: &str| {
        s.len() <= 80
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    };
    ok_seg(owner) && ok_seg(name)
}

fn has_ctrl(s: &str) -> bool {
    s.chars().any(|c| c.is_control())
}

fn clean_cf_seeds(raw: Vec<String>, label: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for item in raw {
        let s = item.trim().to_string();
        if s.is_empty() {
            continue;
        }
        if !is_cloudflare_ipv4(&s) {
            return Err(format!("{label} 包含非官方 Cloudflare IPv4 地址: {s}"));
        }
        if seen.insert(s.clone()) {
            out.push(s);
        }
    }
    if out.is_empty() {
        return Err(format!("{label} 至少需要保留 1 个 Cloudflare IPv4 种子"));
    }
    if out.len() > MAX_CF_SEEDS {
        return Err(format!("{label} 条目数超出上限 ({MAX_CF_SEEDS})"));
    }
    Ok(out)
}

pub fn validate_and_normalize(
    cfg: &ConsoleRuntimeConfig,
    mut incoming: PersonalSettings,
) -> Result<PersonalSettings, String> {
    // 1. Routing
    incoming.routing.direct_bypass_domains = clean_domain_list(
        cfg,
        incoming.routing.direct_bypass_domains,
        "直连白名单",
        true,
    )?;
    incoming.routing.proxy_force_domains = clean_domain_list(
        cfg,
        incoming.routing.proxy_force_domains,
        "强制代理域名",
        false,
    )?;
    incoming.routing.landing_locked_domains = clean_domain_list(
        cfg,
        incoming.routing.landing_locked_domains,
        "落地/AI 锁定域名",
        false,
    )?;
    incoming.routing.relay_locked_domains = clean_domain_list(
        cfg,
        incoming.routing.relay_locked_domains,
        "中转直出锁定域名",
        false,
    )?;
    incoming.routing.media_offload_domains = clean_domain_list(
        cfg,
        incoming.routing.media_offload_domains,
        "视频与大流量分流域名",
        false,
    )?;
    incoming.routing.extra_lan_suffixes = clean_lan_suffixes(incoming.routing.extra_lan_suffixes)?;

    let solo_primary = incoming.routing.solo_ai_primary.trim().to_ascii_lowercase();
    if !matches!(solo_primary.as_str(), "reality" | "hysteria2") {
        return Err("单机 AI 首选协议仅支持 reality 或 hysteria2".to_string());
    }
    incoming.routing.solo_ai_primary = solo_primary;

    // Cross-group conflict check: direct_bypass vs proxied groups
    let direct_set: HashSet<&str> = incoming
        .routing
        .direct_bypass_domains
        .iter()
        .map(String::as_str)
        .collect();
    for (group_name, list) in [
        ("强制代理域名", &incoming.routing.proxy_force_domains),
        ("落地/AI 锁定域名", &incoming.routing.landing_locked_domains),
        ("中转直出锁定域名", &incoming.routing.relay_locked_domains),
        ("视频与大流量分流域名", &incoming.routing.media_offload_domains),
    ] {
        for d in list {
            if direct_set.contains(d.as_str()) {
                return Err(format!("域名冲突: {d} 同时出现在「直连白名单」与「{group_name}」"));
            }
        }
    }

    // 2. Anti-CN & WARP
    let mut bad_regions = Vec::new();
    let mut seen_reg = HashSet::new();
    for item in incoming.anti_cn.bad_regions {
        let cc = item.trim().to_ascii_uppercase();
        if cc.is_empty() {
            continue;
        }
        if cc.len() != 2 || !cc.bytes().all(|b| b.is_ascii_uppercase()) {
            return Err(format!("异常归属地区码必须为 2 位大写字母: {item}"));
        }
        if seen_reg.insert(cc.clone()) {
            bad_regions.push(cc);
        }
    }
    if bad_regions.len() > MAX_BAD_REGIONS {
        return Err(format!("异常归属地区码超出上限 ({MAX_BAD_REGIONS})"));
    }
    incoming.anti_cn.bad_regions = bad_regions;
    incoming.anti_cn.warp_domains = clean_domain_list(
        cfg,
        incoming.anti_cn.warp_domains,
        "WARP 固定分流域名",
        false,
    )?;

    // 3. Domestic 3-ISP probe targets
    if incoming.telemetry.cn_isp_targets.len() > MAX_ISP_TARGETS {
        return Err(format!("三网探测锚点超出上限 ({MAX_ISP_TARGETS})"));
    }
    let mut seen_ids = HashSet::new();
    let mut clean_targets = Vec::new();
    for t in incoming.telemetry.cn_isp_targets {
        let id = t.id.trim().to_ascii_lowercase();
        let label = t.label.trim().to_string();
        let ip_s = t.ip.trim().to_string();
        if id.is_empty() && label.is_empty() && ip_s.is_empty() {
            continue;
        }
        if !is_valid_id(&id) {
            return Err(format!("探测锚点 ID 无效（仅支持字母/数字/_/-，1..24 位）: {}", t.id));
        }
        if !seen_ids.insert(id.clone()) {
            return Err(format!("探测锚点 ID 重复: {id}"));
        }
        if label.is_empty() || label.chars().count() > 32 || has_ctrl(&label) {
            return Err(format!("探测锚点名称无效（1..32 字符）: {label}"));
        }
        let Ok(ip) = ip_s.parse::<Ipv4Addr>() else {
            return Err(format!("探测锚点 IP 必须为合法 IPv4: {ip_s}"));
        };
        if !is_public_ipv4(ip) {
            return Err(format!("探测锚点禁止填写私网/回环/保留 IPv4: {ip_s}"));
        }
        clean_targets.push(IspTargetPref {
            id,
            label,
            ip: ip.to_string(),
        });
    }
    incoming.telemetry.cn_isp_targets = clean_targets;

    // 4. Cloudflare colo & seeds
    let colo = incoming.cloudflare.target_colo.trim().to_ascii_uppercase();
    let colo_norm = if colo.is_empty() {
        "AUTO".to_string()
    } else if colo == "AUTO" || (colo.len() == 3 && colo.bytes().all(|b| b.is_ascii_uppercase())) {
        colo
    } else {
        return Err(format!("目标 CF 机房必须为 AUTO 或 3 位机场码（如 NRT / LAX）: {colo}"));
    };
    incoming.cloudflare.target_colo = colo_norm;
    incoming.cloudflare.preferred_seeds_ct =
        clean_cf_seeds(incoming.cloudflare.preferred_seeds_ct, "电信 CF 优选种子")?;
    incoming.cloudflare.preferred_seeds_cmcc =
        clean_cf_seeds(incoming.cloudflare.preferred_seeds_cmcc, "移动 CF 优选种子")?;
    incoming.cloudflare.preferred_seeds_cu =
        clean_cf_seeds(incoming.cloudflare.preferred_seeds_cu, "联通 CF 优选种子")?;

    // 5. Project branding & updater repo
    fill_project_fallbacks(&mut incoming.project, cfg);
    let bname = incoming.project.brand_name.trim().to_string();
    if bname.is_empty() || bname.chars().count() > 40 || has_ctrl(&bname) {
        return Err("品牌名称须为 1..40 个有效字符".to_string());
    }
    let emblem = incoming.project.brand_emblem.trim().to_string();
    if emblem.is_empty() || emblem.chars().count() > 6 || has_ctrl(&emblem) {
        return Err("品牌徽标须为 1..6 个有效字符".to_string());
    }
    let profile = incoming.project.sub_profile_name.trim().to_string();
    if profile.is_empty()
        || profile.len() > 48
        || !profile
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err("订阅名称仅支持字母/数字/./_/-（1..48 字符）".to_string());
    }
    let badge = incoming.project.region_badge.trim().to_string();
    if badge.is_empty() || badge.chars().count() > 32 || has_ctrl(&badge) {
        return Err("地区徽标须为 1..32 个有效字符（可填 AUTO）".to_string());
    }
    let repo = incoming.project.update_repo.trim().to_string();
    if !is_valid_update_repo(&repo) {
        return Err("更新仓库格式无效（须为 owner/repo）".to_string());
    }
    incoming.project = ProjectPrefs {
        brand_name: bname,
        brand_emblem: emblem,
        sub_profile_name: profile,
        region_badge: badge,
        update_repo: repo,
    };

    Ok(incoming)
}

pub fn save_user_settings(
    cfg: &ConsoleRuntimeConfig,
    incoming: PersonalSettings,
    username: &str,
) -> Result<(PersonalSettings, SettingsDiffFlags), String> {
    let (prev, _) = load_effective_settings(cfg);
    let mut clean = validate_and_normalize(cfg, incoming)?;
    clean.updated_at = now_unix();
    clean.updated_by = username.trim().to_string();

    let cf_seeds_changed = prev.cloudflare.preferred_seeds_ct != clean.cloudflare.preferred_seeds_ct
        || prev.cloudflare.preferred_seeds_cmcc != clean.cloudflare.preferred_seeds_cmcc
        || prev.cloudflare.preferred_seeds_cu != clean.cloudflare.preferred_seeds_cu
        || prev.cloudflare.target_colo != clean.cloudflare.target_colo;
    let sub_changed = prev.routing != clean.routing
        || prev.client != clean.client
        || prev.project.sub_profile_name != clean.project.sub_profile_name
        || cf_seeds_changed;
    let singbox_changed = prev.anti_cn.warp_domains != clean.anti_cn.warp_domains
        || prev.anti_cn.warp_google_scholar != clean.anti_cn.warp_google_scholar
        || prev.anti_cn.enable_google_gfe_sticky != clean.anti_cn.enable_google_gfe_sticky
        || prev.routing.extra_lan_suffixes != clean.routing.extra_lan_suffixes;

    atomic_write_json(&cfg.state_path(USER_SETTINGS_FILE), &clean, 0o644)
        .map_err(|e| format!("保存个人配置失败: {e}"))?;

    Ok((
        clean,
        SettingsDiffFlags {
            sub_changed,
            cf_seeds_changed,
            singbox_changed,
        },
    ))
}

pub fn reset_user_settings(cfg: &ConsoleRuntimeConfig) -> Result<PersonalSettings, String> {
    let path = cfg.state_path(USER_SETTINGS_FILE);
    match fs::remove_file(&path) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(format!("删除自定义覆盖配置失败: {e}")),
    }
    Ok(default_settings_from_cfg(cfg))
}

pub fn write_singbox_sync_trigger(
    cfg: &ConsoleRuntimeConfig,
    username: &str,
) -> Result<bool, String> {
    let path_unit_exists = Path::new(SETTINGS_SYNC_PATH_UNIT).is_file();
    if !path_unit_exists {
        return Ok(false);
    }
    let trigger = json!({
        "requested_at": now_unix(),
        "requested_by": username,
    });
    atomic_write_json(&cfg.state_path(SETTINGS_SYNC_TRIGGER_FILE), &trigger, 0o600)
        .map_err(|e| format!("写入 sing-box 同步触发信号失败: {e}"))?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_cfg(dir: &str) -> ConsoleRuntimeConfig {
        let mut cfg = ConsoleRuntimeConfig::default();
        cfg.state_dir = dir.to_string();
        cfg.base_domain = "example.com".to_string();
        cfg.edge_host = "edge.example.com".to_string();
        cfg.landing_host = "node.example.com".to_string();
        cfg.ipv6_host = "v6.example.com".to_string();
        cfg.relay_floating_host = "relay.example.com".to_string();
        cfg
    }

    #[test]
    fn normalizes_saves_diffs_and_resets_user_settings() {
        let dir = format!("/tmp/kuroshio-settings-unit-{}", std::process::id());
        let _ = fs::remove_dir_all(&dir);
        let cfg = test_cfg(&dir);

        let mut s = default_settings_from_cfg(&cfg);
        s.routing.direct_bypass_domains = vec![
            "https://Portal.Example.ORG/app".to_string(),
            "intranet".to_string(),
            "*.portal.example.org.".to_string(),
        ];
        s.routing.proxy_force_domains = vec!["docs.example.net".to_string()];
        s.routing.media_offload_domains = vec!["cdn.example.org".to_string()];
        s.routing.extra_lan_suffixes = vec!["corp".to_string(), ".LAN".to_string()];
        s.routing.solo_ai_primary = "hysteria2".to_string();
        s.client.tun_enable = true;
        s.anti_cn.warp_domains = vec!["news.example.org".to_string()];
        s.anti_cn.bad_regions = vec!["cn".to_string(), "hk".to_string(), "CN".to_string()];
        s.project.brand_name = "MyKuroshio".to_string();

        let (saved, diff) = save_user_settings(&cfg, s, "admin").unwrap();
        assert!(diff.sub_changed);
        assert!(diff.singbox_changed);
        assert!(!diff.cf_seeds_changed);
        assert_eq!(
            saved.routing.direct_bypass_domains,
            vec!["portal.example.org", "intranet"]
        );
        assert_eq!(saved.routing.extra_lan_suffixes, vec![".corp", ".lan"]);
        assert_eq!(saved.anti_cn.bad_regions, vec!["CN", "HK"]);

        let (loaded, has_ov) = load_effective_settings(&cfg);
        assert!(has_ov);
        assert_eq!(loaded.project.brand_name, "MyKuroshio");
        assert_eq!(loaded.routing.solo_ai_primary, "hysteria2");

        let reset = reset_user_settings(&cfg).unwrap();
        assert_eq!(reset.project.brand_name, cfg.brand_name);
        let (_, has_ov_after) = load_effective_settings(&cfg);
        assert!(!has_ov_after);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_infra_domains_conflicts_private_isp_and_non_cf_seeds() {
        let dir = format!("/tmp/kuroshio-settings-val-{}", std::process::id());
        let _ = fs::remove_dir_all(&dir);
        let cfg = test_cfg(&dir);

        // Infra domain blocked
        let mut s1 = default_settings_from_cfg(&cfg);
        s1.routing.direct_bypass_domains = vec!["edge.example.com".to_string()];
        assert!(validate_and_normalize(&cfg, s1).is_err());

        // Cross-group conflict blocked
        let mut s2 = default_settings_from_cfg(&cfg);
        s2.routing.direct_bypass_domains = vec!["portal.example.org".to_string()];
        s2.routing.proxy_force_domains = vec!["portal.example.org".to_string()];
        assert!(validate_and_normalize(&cfg, s2).is_err());

        // Private ISP IP blocked
        let mut s3 = default_settings_from_cfg(&cfg);
        s3.telemetry.cn_isp_targets = vec![IspTargetPref {
            id: "ct".to_string(),
            label: "内网".to_string(),
            ip: "127.0.0.1".to_string(),
        }];
        assert!(validate_and_normalize(&cfg, s3).is_err());

        // Non-CF seed IP blocked
        let mut s4 = default_settings_from_cfg(&cfg);
        s4.cloudflare.preferred_seeds_ct = vec!["8.8.8.8".to_string()];
        assert!(validate_and_normalize(&cfg, s4).is_err());

        // Invalid sub_profile_name / update_repo blocked
        let mut s5 = default_settings_from_cfg(&cfg);
        s5.project.update_repo = "bad/../repo".to_string();
        assert!(validate_and_normalize(&cfg, s5).is_err());

        // Single-label rejected in proxy_force_domains
        let mut s6 = default_settings_from_cfg(&cfg);
        s6.routing.proxy_force_domains = vec!["intranet".to_string()];
        assert!(validate_and_normalize(&cfg, s6).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
