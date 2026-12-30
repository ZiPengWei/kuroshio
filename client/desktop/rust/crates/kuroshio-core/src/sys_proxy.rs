//! 跨平台系统代理管理（macOS networksetup + Windows Registry/WinINet）。

pub const DEFAULT_BYPASS_DOMAINS: &[&str] = &[
    "localhost",
    "127.0.0.1",
    "::1",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "169.254.0.0/16",
    "*.local",
    "*.lan",
    "*.internal",
];

/// 生成 Windows `ProxyOverride` 字符串（分号分隔 + `<local>`）。
pub fn windows_proxy_override_string() -> String {
    let mut parts: Vec<String> = DEFAULT_BYPASS_DOMAINS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    parts.push("<local>".to_string());
    parts.join(";")
}

/// 生成 Windows `reg.exe` 设置系统代理的参数（供单测与执行复用）。
pub fn build_windows_reg_args(enable: bool, port: u16) -> Vec<Vec<String>> {
    let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    let mut cmds = vec![vec![
        "add".to_string(),
        key.to_string(),
        "/v".to_string(),
        "ProxyEnable".to_string(),
        "/t".to_string(),
        "REG_DWORD".to_string(),
        "/d".to_string(),
        if enable { "1" } else { "0" }.to_string(),
        "/f".to_string(),
    ]];
    if enable {
        cmds.push(vec![
            "add".to_string(),
            key.to_string(),
            "/v".to_string(),
            "ProxyServer".to_string(),
            "/t".to_string(),
            "REG_SZ".to_string(),
            "/d".to_string(),
            format!("127.0.0.1:{}", port),
            "/f".to_string(),
        ]);
        cmds.push(vec![
            "add".to_string(),
            key.to_string(),
            "/v".to_string(),
            "ProxyOverride".to_string(),
            "/t".to_string(),
            "REG_SZ".to_string(),
            "/d".to_string(),
            windows_proxy_override_string(),
            "/f".to_string(),
        ]);
    }
    cmds
}

/// 从 `networksetup -listallnetworkservices` 输出提取有效物理网络服务名称。
pub fn parse_macos_network_services(output: &str) -> Vec<String> {
    output
        .lines()
        .skip(1)
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('*'))
        .map(|l| l.to_string())
        .collect()
}

/// 从 `route -n get default` 提取默认出口网卡名（如 `en7`、`en0`）。
pub fn parse_default_interface(route_output: &str) -> Option<String> {
    for line in route_output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("interface:") {
            let iface = rest.trim();
            if !iface.is_empty() {
                return Some(iface.to_string());
            }
        }
    }
    None
}

/// 从 `networksetup -listnetworkserviceorder` 提取 `(服务名, 设备名)` 列表。
pub fn parse_macos_service_order(order_output: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut current_name: Option<String> = None;
    for raw in order_output.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix('(') {
            if let Some((prefix, name_part)) = rest.split_once(')') {
                let prefix_trim = prefix.trim();
                let name = name_part.trim();
                if prefix_trim == "*" {
                    current_name = None;
                } else if prefix_trim.chars().all(|c| c.is_ascii_digit()) && !name.is_empty() {
                    current_name = Some(name.to_string());
                } else if let Some(dev_idx) = line.find("Device:") {
                    if let Some(svc) = current_name.take() {
                        let dev_tail = &line[dev_idx + "Device:".len()..];
                        let dev = dev_tail.trim_end_matches(')').trim().to_string();
                        if !dev.is_empty() {
                            out.push((svc, dev));
                        }
                    }
                }
            }
        }
    }
    out
}

/// 将网络服务拆分为「当前默认出口主服务」与「后台异步同步的其余物理服务」，剔除非默认桥接。
pub fn select_macos_target_services(
    order_output: &str,
    default_iface: Option<&str>,
) -> (Vec<String>, Vec<String>) {
    let entries = parse_macos_service_order(order_output);
    let mut primary = Vec::new();
    let mut secondary = Vec::new();

    for (svc, dev) in entries {
        let is_default = default_iface.map(|d| d == dev).unwrap_or(false);
        let is_bridge = dev.starts_with("bridge")
            || svc.eq_ignore_ascii_case("Thunderbolt Bridge");
        if is_bridge && !is_default {
            continue;
        }
        if is_default {
            primary.push(svc);
        } else {
            secondary.push(svc);
        }
    }

    // 若未能匹配默认网卡，将首个物理服务提升为主服务
    if primary.is_empty() && !secondary.is_empty() {
        primary.push(secondary.remove(0));
    }
    (primary, secondary)
}

#[cfg(target_os = "macos")]
async fn apply_macos_proxy_for_service(svc: &str, enable: bool, port: u16) {
    let port_str = port.to_string();
    if enable {
        // -setwebproxy / -setsecurewebproxy / -setsocksfirewallproxy 已自动启用代理，无需再重复调 -set*proxystate on
        let _ = tokio::process::Command::new("/usr/sbin/networksetup")
            .args(["-setwebproxy", svc, "127.0.0.1", &port_str])
            .output()
            .await;
        let _ = tokio::process::Command::new("/usr/sbin/networksetup")
            .args(["-setsecurewebproxy", svc, "127.0.0.1", &port_str])
            .output()
            .await;
        let _ = tokio::process::Command::new("/usr/sbin/networksetup")
            .args(["-setsocksfirewallproxy", svc, "127.0.0.1", &port_str])
            .output()
            .await;
        let mut bypass = vec!["-setproxybypassdomains".to_string(), svc.to_string()];
        for d in DEFAULT_BYPASS_DOMAINS {
            bypass.push((*d).to_string());
        }
        let _ = tokio::process::Command::new("/usr/sbin/networksetup")
            .args(&bypass)
            .output()
            .await;
    } else {
        let _ = tokio::process::Command::new("/usr/sbin/networksetup")
            .args(["-setwebproxystate", svc, "off"])
            .output()
            .await;
        let _ = tokio::process::Command::new("/usr/sbin/networksetup")
            .args(["-setsecurewebproxystate", svc, "off"])
            .output()
            .await;
        let _ = tokio::process::Command::new("/usr/sbin/networksetup")
            .args(["-setsocksfirewallproxystate", svc, "off"])
            .output()
            .await;
    }
}

pub async fn set_system_proxy(enable: bool, port: u16) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        let (order_res, route_res) = tokio::join!(
            tokio::process::Command::new("/usr/sbin/networksetup")
                .arg("-listnetworkserviceorder")
                .output(),
            tokio::process::Command::new("/sbin/route")
                .args(["-n", "get", "default"])
                .output()
        );
        let order_out = order_res
            .map_err(|e| format!("读取 macOS 网络服务列表失败: {}", e))?;
        let order_text = String::from_utf8_lossy(&order_out.stdout);
        let default_iface = route_res
            .ok()
            .and_then(|o| parse_default_interface(&String::from_utf8_lossy(&o.stdout)));
        let (mut primary, secondary) =
            select_macos_target_services(&order_text, default_iface.as_deref());

        if primary.is_empty() && secondary.is_empty() {
            let fallback = tokio::process::Command::new("/usr/sbin/networksetup")
                .arg("-listallnetworkservices")
                .output()
                .await
                .map_err(|e| format!("读取 macOS 网络服务失败: {}", e))?;
            primary = parse_macos_network_services(&String::from_utf8_lossy(&fallback.stdout));
        }

        // 优先同步切换默认出口网卡，确保界面 <300ms 立即响应
        for svc in primary {
            apply_macos_proxy_for_service(&svc, enable, port).await;
        }
        // 其余次要物理网卡放至后台静默同步，不阻塞 UI
        if !secondary.is_empty() {
            tokio::spawn(async move {
                for svc in secondary {
                    apply_macos_proxy_for_service(&svc, enable, port).await;
                }
            });
        }
        return Ok(());
    }
    #[cfg(target_os = "windows")]
    {
        for args in build_windows_reg_args(enable, port) {
            let st = tokio::process::Command::new("reg")
                .args(&args)
                .status()
                .await
                .map_err(|e| format!("设置 Windows 系统代理失败: {}", e))?;
            if !st.success() {
                return Err(format!("reg 命令执行失败: {:?}", args));
            }
        }
        return Ok(());
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = (enable, port);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_valid_macos_and_windows_proxy_commands() {
        let svcs = parse_macos_network_services(
            "An asterisk (*) denotes that a network service is disabled.\nWi-Fi\n*Thunderbolt Bridge\nUSB LAN\n",
        );
        assert_eq!(svcs, vec!["Wi-Fi", "USB LAN"]);

        let route = "   route to: default\n  interface: en7\n";
        assert_eq!(parse_default_interface(route).as_deref(), Some("en7"));

        let order = r#"An asterisk (*) denotes that a network service is disabled.
(1) AX88179A
(Hardware Port: AX88179A, Device: en7)

(*) Disabled USB
(Hardware Port: USB, Device: en9)

(2) Thunderbolt Bridge
(Hardware Port: Thunderbolt Bridge, Device: bridge0)

(3) Wi-Fi
(Hardware Port: Wi-Fi, Device: en0)
"#;
        let (primary, secondary) = select_macos_target_services(order, Some("en7"));
        assert_eq!(primary, vec!["AX88179A"]);
        assert_eq!(secondary, vec!["Wi-Fi"]);

        let win_on = build_windows_reg_args(true, 7897);
        assert_eq!(win_on.len(), 3);
        assert!(win_on[1].contains(&"127.0.0.1:7897".to_string()));
        assert!(windows_proxy_override_string().contains("<local>"));

        let win_off = build_windows_reg_args(false, 7897);
        assert_eq!(win_off.len(), 1);
    }
}
