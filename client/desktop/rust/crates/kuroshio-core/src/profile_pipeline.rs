//! 订阅配置构建管线：原始 YAML → 全局/单订阅 Merge → JS 沙箱覆写 → 安全护栏/防回环注入 → runtime.yaml。

use serde_yaml::{Mapping, Value};

use crate::config::{DesktopConfig, ProfileItem};
use crate::js_override::apply_js_override;

const HEDGE_GROUP_NAME: &str = "🛡️ AI 异构逃生专组";

const LOOP_GUARD_RULES: &[&str] = &[
    "AND,((IN-TYPE,TUN),(PROCESS-NAME,kuroshio-desktop)),DIRECT",
    "AND,((IN-TYPE,TUN),(PROCESS-NAME,kuroshio-daemon)),DIRECT",
    "AND,((IN-TYPE,TUN),(PROCESS-NAME,kuroshio-daemon.exe)),DIRECT",
    "AND,((IN-TYPE,TUN),(PROCESS-NAME,kuroshio-service)),DIRECT",
    "AND,((IN-TYPE,TUN),(PROCESS-NAME,kuroshio-service.exe)),DIRECT",
    "AND,((IN-TYPE,TUN),(PROCESS-NAME,Kuroshio)),DIRECT",
    "AND,((IN-TYPE,TUN),(PROCESS-NAME,Kuroshio.exe)),DIRECT",
    "AND,((IN-TYPE,TUN),(PROCESS-NAME,mihomo)),DIRECT",
    "AND,((IN-TYPE,TUN),(PROCESS-NAME,mihomo.exe)),DIRECT",
];

fn key(s: &str) -> Value {
    Value::String(s.to_string())
}

/// 深度合并 YAML 映射；支持特殊键 `prepend-rules` / `append-rules` / `prepend-proxies` / `append-proxies`。
pub fn merge_yaml_values(base: &mut Mapping, overlay_yaml: &str) -> Result<(), String> {
    let trimmed = overlay_yaml.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let overlay_val: Value =
        serde_yaml::from_str(trimmed).map_err(|e| format!("Merge YAML 解析失败: {}", e))?;
    let Some(ov_map) = overlay_val.as_mapping() else {
        return Err("Merge YAML 顶层必须为映射对象".to_string());
    };

    for (k, v) in ov_map {
        let k_str = k.as_str().unwrap_or("");
        match k_str {
            "prepend-rules" => prepend_seq(base, "rules", v),
            "append-rules" => append_seq(base, "rules", v),
            "prepend-proxies" => prepend_seq(base, "proxies", v),
            "append-proxies" => append_seq(base, "proxies", v),
            _ => deep_merge_entry(base, k.clone(), v.clone()),
        }
    }
    Ok(())
}

fn prepend_seq(base: &mut Mapping, target_key: &str, items: &Value) {
    let Some(add) = items.as_sequence() else {
        return;
    };
    let tk = key(target_key);
    let mut next = add.clone();
    if let Some(existing) = base.get(&tk).and_then(|v| v.as_sequence()) {
        next.extend(existing.iter().cloned());
    }
    base.insert(tk, Value::Sequence(next));
}

fn append_seq(base: &mut Mapping, target_key: &str, items: &Value) {
    let Some(add) = items.as_sequence() else {
        return;
    };
    let tk = key(target_key);
    let mut next = base
        .get(&tk)
        .and_then(|v| v.as_sequence())
        .cloned()
        .unwrap_or_default();
    next.extend(add.iter().cloned());
    base.insert(tk, Value::Sequence(next));
}

fn deep_merge_entry(base: &mut Mapping, k: Value, v: Value) {
    if let (Some(existing_map), Some(ov_map)) = (
        base.get_mut(&k).and_then(|ev| ev.as_mapping_mut()),
        v.as_mapping(),
    ) {
        for (ck, cv) in ov_map {
            deep_merge_entry(existing_map, ck.clone(), cv.clone());
        }
        return;
    }
    base.insert(k, v);
}

fn ensure_loop_guard_rules(map: &mut Mapping) {
    let rk = key("rules");
    let mut rules = map
        .get(&rk)
        .and_then(|v| v.as_sequence())
        .cloned()
        .unwrap_or_default();
    for rule in LOOP_GUARD_RULES.iter().rev() {
        let exists = rules.iter().any(|r| r.as_str() == Some(*rule));
        if !exists {
            rules.insert(0, Value::String((*rule).to_string()));
        }
    }
    map.insert(rk, Value::Sequence(rules));
}

fn ensure_hedge_listener(map: &mut Mapping, hedge_port: u16) {
    if hedge_port == 0 {
        return;
    }
    let has_hedge_group = map
        .get(&key("proxy-groups"))
        .and_then(|v| v.as_sequence())
        .map(|groups| {
            groups.iter().any(|g| {
                g.get("name").and_then(|n| n.as_str()) == Some(HEDGE_GROUP_NAME)
            })
        })
        .unwrap_or(false);
    if !has_hedge_group {
        return;
    }
    let lk = key("listeners");
    let mut listeners = map
        .get(&lk)
        .and_then(|v| v.as_sequence())
        .cloned()
        .unwrap_or_default();
    listeners.retain(|l| l.get("name").and_then(|n| n.as_str()) != Some("kuroshio-ai-hedge"));
    let mut entry = Mapping::new();
    entry.insert(key("name"), key("kuroshio-ai-hedge"));
    entry.insert(key("type"), key("mixed"));
    entry.insert(key("port"), Value::Number(hedge_port.into()));
    entry.insert(key("listen"), key("127.0.0.1"));
    entry.insert(key("proxy"), key(HEDGE_GROUP_NAME));
    listeners.push(Value::Mapping(entry));
    map.insert(lk, Value::Sequence(listeners));
}

fn is_forbidden_skip_domain(raw: &str, hub_host: &str) -> bool {
    let s = raw.trim().to_ascii_lowercase();
    let stripped = s
        .trim_start_matches("+.")
        .trim_start_matches("*.")
        .trim_start_matches('.');
    if stripped == "edge"
        || stripped.starts_with("edge.")
        || stripped == "hub"
        || stripped.starts_with("hub.")
    {
        return true;
    }
    if !hub_host.is_empty() && (stripped == hub_host || stripped.ends_with(&format!(".{}", hub_host)))
    {
        return true;
    }
    false
}

fn apply_tun_config(map: &mut Mapping, tun_enabled: bool, tun_mode: &str) {
    let tk = key("tun");
    if tun_enabled {
        let is_global = tun_mode.trim().eq_ignore_ascii_case("global");
        let mut tun_map = map
            .get(&tk)
            .and_then(|v| v.as_mapping())
            .cloned()
            .unwrap_or_default();
        tun_map.insert(key("enable"), Value::Bool(true));
        if !tun_map.contains_key(&key("stack")) {
            tun_map.insert(key("stack"), key("mixed"));
        }
        tun_map.insert(key("auto-route"), Value::Bool(true));
        tun_map.insert(key("auto-detect-interface"), Value::Bool(true));
        // 混合 TUN（兜底）强制 strict-route: false；全局 TUN（严格）强制 strict-route: true
        tun_map.insert(key("strict-route"), Value::Bool(is_global));
        if !tun_map.contains_key(&key("endpoint-independent-nat")) {
            tun_map.insert(key("endpoint-independent-nat"), Value::Bool(true));
        }
        if !tun_map.contains_key(&key("dns-hijack")) {
            tun_map.insert(
                key("dns-hijack"),
                Value::Sequence(vec![key("any:53"), key("tcp://any:53")]),
            );
        }
        map.insert(tk, Value::Mapping(tun_map));

        // TUN 模式要求启用 DNS 解析，若原始订阅缺少 dns 块则注入最小安全配置
        let dk = key("dns");
        let mut dns_map = map
            .get(&dk)
            .and_then(|v| v.as_mapping())
            .cloned()
            .unwrap_or_default();
        dns_map.insert(key("enable"), Value::Bool(true));
        if !dns_map.contains_key(&key("enhanced-mode")) {
            dns_map.insert(key("enhanced-mode"), key("fake-ip"));
        }
        if !dns_map.contains_key(&key("nameserver")) {
            dns_map.insert(
                key("nameserver"),
                Value::Sequence(vec![key("223.5.5.5"), key("119.29.29.29")]),
            );
        }
        map.insert(dk, Value::Mapping(dns_map));
    } else if let Some(tun_map) = map.get_mut(&tk).and_then(|v| v.as_mapping_mut()) {
        tun_map.insert(key("enable"), Value::Bool(false));
    }
}

/// 严格清洗 `sniffer.skip-domain`（严禁混入 `edge.*` 或 `hub.*` 防止 TUN 回环与 ISP 退化）。
fn sanitize_sniffer_skip_domains(map: &mut Mapping, cfg: &DesktopConfig) {
    let hub_host = cfg.hub.edge_host.trim().to_ascii_lowercase();
    let sniffer_key = key("sniffer");
    if let Some(sniffer) = map.get_mut(&sniffer_key).and_then(|v| v.as_mapping_mut()) {
        if !cfg.sniffer_override.enable {
            sniffer.insert(key("enable"), Value::Bool(false));
        } else {
            sniffer.insert(key("enable"), Value::Bool(true));
        }
        if let Some(skip) = sniffer
            .get_mut(&key("skip-domain"))
            .and_then(|v| v.as_sequence_mut())
        {
            skip.retain(|item| {
                let s = item.as_str().unwrap_or("");
                !is_forbidden_skip_domain(s, &hub_host)
            });
            for extra in &cfg.sniffer_override.extra_skip_domains {
                let clean = extra.trim().to_ascii_lowercase();
                if clean.is_empty() || is_forbidden_skip_domain(&clean, &hub_host) {
                    continue;
                }
                if !skip.iter().any(|x| x.as_str() == Some(clean.as_str())) {
                    skip.push(Value::String(clean));
                }
            }
        }
    }
}

/// 生成供内置 Mihomo 加载的最小安全默认配置（当用户尚未导入订阅时使用）。
pub fn minimal_bootstrap_yaml() -> String {
    r#"mode: rule
log-level: warning
proxies: []
proxy-groups:
  - name: "🚀 节点选择"
    type: select
    proxies:
      - DIRECT
rules:
  - MATCH,DIRECT
"#
    .to_string()
}

/// 将原始订阅 YAML 编译为可直接通过 `mihomo -t` 校验并运行的 `runtime.yaml`。
fn ensure_profile_persistence(root: &mut Mapping) {
    let pk = key("profile");
    let mut prof = root
        .get(&pk)
        .and_then(|v| v.as_mapping())
        .cloned()
        .unwrap_or_default();
    prof.insert(key("store-selected"), Value::Bool(true));
    if !prof.contains_key(&key("store-fake-ip")) {
        prof.insert(key("store-fake-ip"), Value::Bool(true));
    }
    root.insert(pk, Value::Mapping(prof));
}

pub fn build_runtime_yaml(
    raw_yaml: &str,
    cfg: &DesktopConfig,
    profile: Option<&ProfileItem>,
    controller_port: u16,
    secret: &str,
) -> Result<String, String> {
    let source = if raw_yaml.trim().is_empty() {
        minimal_bootstrap_yaml()
    } else {
        raw_yaml.to_string()
    };
    let parsed: Value =
        serde_yaml::from_str(&source).map_err(|e| format!("订阅 YAML 语法错误: {}", e))?;
    let mut root = parsed
        .as_mapping()
        .cloned()
        .ok_or_else(|| "订阅 YAML 顶层必须为映射对象".to_string())?;

    // 1. 依次应用全局 Merge、单订阅 Merge 与全局/单订阅 JS 沙箱覆写
    merge_yaml_values(&mut root, &cfg.global_merge_yaml)?;
    if let Some(p) = profile {
        merge_yaml_values(&mut root, &p.merge_yaml)?;
    }
    apply_js_override(&mut root, &cfg.global_script_js)?;
    if let Some(p) = profile {
        apply_js_override(&mut root, &p.script_js)?;
    }

    // 2. 注入核心运行时参数（强制仅回环暴露控制器 + 随机 Bearer secret，不可被 JS 覆写绕过）
    root.insert(key("mixed-port"), Value::Number(cfg.ports.mixed_port.into()));
    root.insert(
        key("external-controller"),
        Value::String(format!("127.0.0.1:{}", controller_port)),
    );
    root.insert(key("secret"), Value::String(secret.to_string()));
    root.insert(key("allow-lan"), Value::Bool(cfg.allow_lan));
    root.insert(key("ipv6"), Value::Bool(cfg.ipv6));
    let mode = match cfg.proxy_mode.as_str() {
        "global" | "direct" | "rule" => cfg.proxy_mode.as_str(),
        _ => "rule",
    };
    root.insert(key("mode"), key(mode));
    if !root.contains_key(&key("unified-delay")) {
        root.insert(key("unified-delay"), Value::Bool(true));
    }
    if !root.contains_key(&key("tcp-concurrent")) {
        root.insert(key("tcp-concurrent"), Value::Bool(true));
    }
    ensure_profile_persistence(&mut root);

    // 3. 同步 DNS 覆盖
    if let Some(dns_map) = root.get_mut(&key("dns")).and_then(|v| v.as_mapping_mut()) {
        dns_map.insert(key("enable"), Value::Bool(cfg.dns_override.enable));
        dns_map.insert(key("ipv6"), Value::Bool(cfg.dns_override.ipv6));
        if matches!(
            cfg.dns_override.enhanced_mode.as_str(),
            "fake-ip" | "redir-host"
        ) {
            dns_map.insert(key("enhanced-mode"), key(&cfg.dns_override.enhanced_mode));
        }
        if !cfg.dns_override.extra_fake_ip_filter.is_empty() {
            let fk = key("fake-ip-filter");
            let mut list = dns_map
                .get(&fk)
                .and_then(|v| v.as_sequence())
                .cloned()
                .unwrap_or_default();
            for item in &cfg.dns_override.extra_fake_ip_filter {
                let s = item.trim();
                if !s.is_empty() && !list.iter().any(|x| x.as_str() == Some(s)) {
                    list.push(Value::String(s.to_string()));
                }
            }
            dns_map.insert(fk, Value::Sequence(list));
        }
    }

    // 4. 清理 sniffer.skip-domain 中的边缘域并补齐 TUN 块 + 防回环规则 + :7895 异构逃生监听
    apply_tun_config(&mut root, cfg.tun_enabled, &cfg.tun_mode);
    sanitize_sniffer_skip_domains(&mut root, cfg);
    ensure_loop_guard_rules(&mut root);
    ensure_hedge_listener(&mut root, cfg.ports.hedge_port);

    serde_yaml::to_string(&Value::Mapping(root))
        .map_err(|e| format!("序列化 runtime.yaml 失败: {}", e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pipeline_merges_rules_injects_secret_and_sanitizes_sniffer() {
        let raw = r#"
sniffer:
  enable: true
  skip-domain:
    - "node.example.invalid"
    - "edge.example.invalid"
    - "hub.example.invalid"
proxies:
  - name: "synthetic-jp"
    type: vless
    server: 198.51.100.10
    port: 443
proxy-groups:
  - name: "🛡️ AI 异构逃生专组"
    type: select
    proxies:
      - "synthetic-jp"
rules:
  - MATCH,DIRECT
"#;
        let mut cfg = DesktopConfig::default();
        cfg.ports.mixed_port = 17897;
        cfg.ports.hedge_port = 17895;
        cfg.hub.edge_host = "hub.example.invalid".to_string();
        cfg.global_merge_yaml = "prepend-rules:\n  - DOMAIN-SUFFIX,test.example.invalid,DIRECT\n".to_string();

        let out = build_runtime_yaml(raw, &cfg, None, 19090, "synthetic-secret").unwrap();
        assert!(out.contains("mixed-port: 17897"));
        assert!(out.contains("external-controller: 127.0.0.1:19090"));
        assert!(out.contains("secret: synthetic-secret"));
        assert!(out.contains("kuroshio-ai-hedge"));
        assert!(out.contains("DOMAIN-SUFFIX,test.example.invalid,DIRECT"));
        assert!(out.contains("node.example.invalid"));
        assert!(!out.contains("edge.example.invalid"));
        assert!(!out.contains("hub.example.invalid"));
    }

    #[test]
    fn guardrails_reclaim_controller_and_strip_js_injected_edge_skip() {
        let raw = r#"
sniffer:
  enable: true
  skip-domain:
    - "node.example.invalid"
dns:
  enable: true
  ipv6: false
  enhanced-mode: fake-ip
proxies:
  - name: "synthetic-jp"
    type: vless
    server: 198.51.100.10
    port: 443
rules:
  - MATCH,DIRECT
"#;
        let mut cfg = DesktopConfig::default();
        cfg.hub.edge_host = "custom-edge.example.invalid".to_string();
        cfg.global_script_js = r#"
function main(config) {
  config["external-controller"] = "0.0.0.0:9999";
  config["secret"] = "hijacked";
  config.sniffer["skip-domain"].push("edge.example.invalid");
  config.sniffer["skip-domain"].push("+.custom-edge.example.invalid");
  config.sniffer["skip-domain"].push("hub.example.invalid");
  config.rules.unshift("DOMAIN-SUFFIX,js-added.example.invalid,DIRECT");
  return config;
}
"#
        .to_string();

        let out = build_runtime_yaml(raw, &cfg, None, 19090, "synthetic-secret").unwrap();
        assert!(out.contains("external-controller: 127.0.0.1:19090"));
        assert!(out.contains("secret: synthetic-secret"));
        assert!(!out.contains("hijacked"));
        assert!(!out.contains("edge.example.invalid"));
        assert!(!out.contains("custom-edge.example.invalid"));
        assert!(!out.contains("hub.example.invalid"));
        assert!(out.contains("DOMAIN-SUFFIX,js-added.example.invalid,DIRECT"));
    }

    #[test]
    fn tun_toggle_injects_or_disables_tun_and_ensures_dns() {
        let raw = r#"
sniffer:
  enable: true
  skip-domain:
    - "edge.example.invalid"
proxies:
  - name: "synthetic-jp"
    type: vless
    server: 198.51.100.10
    port: 443
rules:
  - MATCH,DIRECT
"#;
        let mut cfg = DesktopConfig::default();
        cfg.tun_enabled = true;
        cfg.tun_mode = "mixed".to_string();
        let on_yaml = build_runtime_yaml(raw, &cfg, None, 19090, "synthetic-secret").unwrap();
        assert!(on_yaml.contains("tun:"));
        assert!(on_yaml.contains("stack: mixed"));
        assert!(on_yaml.contains("auto-route: true"));
        assert!(on_yaml.contains("strict-route: false"));
        assert!(on_yaml.contains("endpoint-independent-nat: true"));
        assert!(on_yaml.contains("dns-hijack:"));
        assert!(on_yaml.contains("dns:"));
        assert!(on_yaml.contains("PROCESS-NAME,kuroshio-daemon"));
        assert!(on_yaml.contains("PROCESS-NAME,Kuroshio"));
        assert!(!on_yaml.contains("edge.example.invalid"));

        // 混合 TUN 显式保证 strict-route: false（即便原订阅写了 true）
        let raw_strict = format!("{}\ntun:\n  strict-route: true\n", raw);
        let mixed_override =
            build_runtime_yaml(&raw_strict, &cfg, None, 19090, "synthetic-secret").unwrap();
        assert!(mixed_override.contains("strict-route: false"));

        // 全局 TUN 强制 strict-route: true
        cfg.tun_mode = "global".to_string();
        let global_yaml =
            build_runtime_yaml(raw, &cfg, None, 19090, "synthetic-secret").unwrap();
        assert!(global_yaml.contains("strict-route: true"));
        assert!(global_yaml.contains("stack: mixed"));

        cfg.tun_enabled = false;
        let raw_with_tun = format!("{}\ntun:\n  enable: true\n", raw);
        let off_yaml =
            build_runtime_yaml(&raw_with_tun, &cfg, None, 19090, "synthetic-secret").unwrap();
        assert!(off_yaml.contains("enable: false"));
    }

    #[test]
    fn enforces_profile_store_selected_persistence() {
        let raw_plain = r#"
proxies:
  - name: "synthetic-us"
    type: vless
    server: 198.51.100.20
    port: 443
rules:
  - MATCH,DIRECT
"#;
        let cfg = DesktopConfig::default();
        let out_plain =
            build_runtime_yaml(raw_plain, &cfg, None, 19090, "synthetic-secret").unwrap();
        let parsed_plain: Value = serde_yaml::from_str(&out_plain).unwrap();
        assert_eq!(parsed_plain["profile"]["store-selected"], Value::Bool(true));
        assert_eq!(parsed_plain["profile"]["store-fake-ip"], Value::Bool(true));

        let raw_disabled = r#"
profile:
  store-selected: false
  store-fake-ip: false
  tracing: true
proxies:
  - name: "synthetic-us"
    type: vless
    server: 198.51.100.20
    port: 443
rules:
  - MATCH,DIRECT
"#;
        let out_disabled =
            build_runtime_yaml(raw_disabled, &cfg, None, 19090, "synthetic-secret").unwrap();
        let parsed_disabled: Value = serde_yaml::from_str(&out_disabled).unwrap();
        assert_eq!(parsed_disabled["profile"]["store-selected"], Value::Bool(true));
        assert_eq!(parsed_disabled["profile"]["store-fake-ip"], Value::Bool(false));
        assert_eq!(parsed_disabled["profile"]["tracing"], Value::Bool(true));
    }
}
