//! 首次启动只读检测与一键无损导入本机 Clash Verge / Clash Party / 旧版 Kuroshio Gateway 配置。

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config::{
    classify_subscription_yaml, count_yaml_proxies, DesktopConfig, HubClientConfig, ProfileItem,
    SubscriptionKind,
};
use crate::platform::{atomic_write_bytes, expand_home_path};

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct MigrationItem {
    pub source: String,
    pub label: String,
    pub kind: String,
    pub url: String,
    pub path: String,
    pub is_hub: bool,
    #[serde(default)]
    pub subscription_kind: SubscriptionKind,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct MigrationDetection {
    pub found_verge_count: usize,
    pub found_party_count: usize,
    pub found_legacy_hub: bool,
    pub items: Vec<MigrationItem>,
}

fn clash_verge_dir() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        expand_home_path(
            "~/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev",
        )
    }
    #[cfg(target_os = "windows")]
    {
        dirs::config_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("io.github.clash-verge-rev.clash-verge-rev")
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        expand_home_path("~/.local/share/io.github.clash-verge-rev.clash-verge-rev")
    }
}

fn clash_party_dirs() -> Vec<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        vec![
            expand_home_path("~/Library/Application Support/mihomo-party"),
            expand_home_path("~/Library/Application Support/clash-party"),
        ]
    }
    #[cfg(target_os = "windows")]
    {
        let cfg = dirs::config_dir().unwrap_or_else(|| PathBuf::from("."));
        vec![cfg.join("mihomo-party"), cfg.join("clash-party")]
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        vec![
            expand_home_path("~/.config/mihomo-party"),
            expand_home_path("~/.config/clash-party"),
        ]
    }
}

fn legacy_kuroshio_config_path() -> PathBuf {
    expand_home_path("~/.config/kuroshio-client/config.json")
}

pub fn parse_clash_profiles_index(source: &str, index_path: &Path, profiles_dir: &Path) -> Vec<MigrationItem> {
    let Ok(txt) = fs::read_to_string(index_path) else {
        return Vec::new();
    };
    let Ok(val) = serde_yaml::from_str::<serde_yaml::Value>(&txt) else {
        return Vec::new();
    };
    let Some(items) = val.get("items").and_then(|v| v.as_sequence()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in items {
        let name = item
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let file = item
            .get("file")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let url = item
            .get("url")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let kind_raw = item
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("remote")
            .to_ascii_lowercase();
        if kind_raw == "merge" || kind_raw == "script" || file.is_empty() {
            continue;
        }
        let full_path = profiles_dir.join(&file);
        if !full_path.is_file() {
            continue;
        }
        let raw_yaml = fs::read_to_string(&full_path).unwrap_or_default();
        let subscription_kind = classify_subscription_yaml(&raw_yaml);
        let is_hub = subscription_kind.is_hub();
        let has_url = !url.is_empty() && kind_raw != "local";
        let kind = subscription_kind.profile_kind_label(has_url);
        out.push(MigrationItem {
            source: source.to_string(),
            label: if name.is_empty() { file } else { name },
            kind: kind.to_string(),
            url,
            path: full_path.display().to_string(),
            is_hub,
            subscription_kind,
        });
    }
    out
}

pub fn detect_local_migrations() -> MigrationDetection {
    let mut det = MigrationDetection::default();

    let verge_dir = clash_verge_dir();
    let verge_items = parse_clash_profiles_index(
        "clash-verge",
        &verge_dir.join("profiles.yaml"),
        &verge_dir.join("profiles"),
    );
    det.found_verge_count = verge_items.len();
    det.items.extend(verge_items);

    for pdir in clash_party_dirs() {
        let mut pitems = parse_clash_profiles_index(
            "clash-party",
            &pdir.join("profile.yaml"),
            &pdir.join("profiles"),
        );
        if pitems.is_empty() {
            pitems = parse_clash_profiles_index(
                "clash-party",
                &pdir.join("profiles.yaml"),
                &pdir.join("profiles"),
            );
        }
        if !pitems.is_empty() {
            det.found_party_count += pitems.len();
            det.items.extend(pitems);
            break;
        }
    }

    let legacy_cfg = legacy_kuroshio_config_path();
    if legacy_cfg.is_file() {
        det.found_legacy_hub = true;
    }

    det
}

fn stable_profile_id(label: &str, url: &str, file_path: &str) -> String {
    let mut h = Sha256::new();
    h.update(label.as_bytes());
    h.update(b"|");
    h.update(url.as_bytes());
    h.update(b"|");
    h.update(file_path.as_bytes());
    format!("imp-{}", &hex::encode(h.finalize())[..10])
}

/// 一键无损复制所选本地订阅与旧版 Kuroshio 客户端 Hub 配置（绝不修改或删除源文件）。
pub fn import_detected_migrations(cfg: &mut DesktopConfig) -> Result<usize, String> {
    let det = detect_local_migrations();
    let mut imported = 0usize;

    for item in det.items {
        let pid = stable_profile_id(&item.label, &item.url, &item.path);
        if cfg.profiles.iter().any(|p| p.id == pid) {
            continue;
        }
        let raw_yaml = match fs::read_to_string(&item.path) {
            Ok(s) => s,
            Err(_) => continue,
        };
        let file_name = format!("{}.yaml", pid);
        let dest = crate::platform::profiles_dir().join(&file_name);
        atomic_write_bytes(&dest, raw_yaml.as_bytes(), true).map_err(|e| e.to_string())?;
        let node_count = count_yaml_proxies(&raw_yaml);
        let subscription_kind = classify_subscription_yaml(&raw_yaml);
        let is_hub = subscription_kind.is_hub();
        let kind = subscription_kind.profile_kind_label(!item.url.trim().is_empty()).to_string();
        cfg.profiles.push(ProfileItem {
            id: pid.clone(),
            name: item.label,
            kind,
            url: item.url,
            file_name,
            updated_at: chrono::Utc::now().timestamp(),
            update_interval_hours: 4,
            is_hub,
            subscription_kind,
            merge_yaml: String::new(),
            script_js: String::new(),
            node_count,
        });
        if cfg.active_profile_id.is_none() || subscription_kind == SubscriptionKind::KuroshioHub {
            cfg.active_profile_id = Some(pid);
        }
        imported += 1;
    }

    let legacy_path = legacy_kuroshio_config_path();
    if let Ok(txt) = fs::read_to_string(&legacy_path) {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&txt) {
            if let Ok(hub_cfg) = serde_json::from_value::<HubClientConfig>(v.clone()) {
                if !hub_cfg.console_base_url.is_empty() || !hub_cfg.base_domain.is_empty() {
                    cfg.hub = hub_cfg;
                }
            }
            if let Some(clusters) = v.get("clusters").and_then(|c| c.as_array()) {
                if let Some(hub_entry) = clusters
                    .iter()
                    .find(|c| c.get("is_hub").and_then(|b| b.as_bool()) == Some(true))
                {
                    if let Ok(hc) = serde_json::from_value::<HubClientConfig>(hub_entry.clone()) {
                        cfg.hub = hc;
                    }
                }
            }
        }
    }

    cfg.migration_prompted = true;
    Ok(imported)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_clash_verge_profiles_yaml_safely() {
        let dir = std::env::temp_dir().join(format!(
            "kuroshio-mig-test-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(1)
        ));
        let prof_dir = dir.join("profiles");
        fs::create_dir_all(&prof_dir).unwrap();
        fs::write(
            prof_dir.join("p1.yaml"),
            "# Kuroshio-Hub-Mode: isolated-zones\nproxies: []\n",
        )
        .unwrap();
        fs::write(
            prof_dir.join("p2.yaml"),
            "proxies: []\nproxy-groups:\n  - name: \"🚀 节点选择\"\n    type: select\n    proxies: [DIRECT]\n",
        )
        .unwrap();
        let idx = dir.join("profiles.yaml");
        fs::write(
            &idx,
            r#"
items:
  - uid: p1
    type: remote
    name: Kuroshio-Hub
    file: p1.yaml
    url: https://hub.example.invalid/sub/synthetic-token/clash.yaml
  - uid: p2
    type: remote
    name: External-HubLikeName
    file: p2.yaml
    url: https://airport.example.invalid/sub/synthetic-other/clash.yaml
  - uid: m1
    type: merge
    name: IgnoreMerge
    file: m1.yaml
"#,
        )
        .unwrap();
        let items = parse_clash_profiles_index("clash-verge", &idx, &prof_dir);
        assert_eq!(items.len(), 2);
        assert!(items[0].is_hub);
        assert_eq!(items[0].subscription_kind, SubscriptionKind::KuroshioHub);
        assert_eq!(items[0].kind, "hub");
        assert!(!items[1].is_hub);
        assert_eq!(items[1].subscription_kind, SubscriptionKind::External);
        assert_eq!(items[1].kind, "remote");
        let _ = fs::remove_dir_all(&dir);
    }
}
