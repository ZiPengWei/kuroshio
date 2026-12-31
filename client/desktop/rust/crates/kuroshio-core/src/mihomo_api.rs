//! 跨平台 Mihomo RESTful 控制客户端 + `<10ms` 原子 Hub 专区联动切换。

use std::collections::HashSet;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const MAIN_GROUP: &str = "🚀 节点选择";
pub const AI_GROUP: &str = "🤖 AI 服务";
pub const HEDGE_GROUP: &str = "🛡️ AI 异构逃生专组";
pub const MEDIA_GROUP: &str = "📺 视频与大流量分流";

fn is_builtin_pseudo_node(name: &str) -> bool {
    matches!(
        name,
        "DIRECT" | "REJECT" | "REJECT-DROP" | "COMPATIBLE" | "PASS"
    )
}

pub fn expected_status_for_delay_url(url: &str) -> Option<&'static str> {
    let lower = url.to_ascii_lowercase();
    if lower.contains("generate_204") || lower.contains("/204") {
        Some("204")
    } else {
        None
    }
}

/// 沿着策略组 `now` 字段递归追踪到最底层真实叶子节点（防环、上限 10 跳）。
/// 若起始节点不是策略组，或最终解析为 DIRECT/REJECT 等内置伪节点，返回 `None`。
pub fn resolve_leaf_proxy_name(
    pmap: &serde_json::Map<String, Value>,
    start: &str,
) -> Option<String> {
    let start_entry = pmap.get(start)?;
    if start_entry.get("all").and_then(|v| v.as_array()).is_none() {
        return None;
    }
    let mut visited = HashSet::new();
    visited.insert(start.to_string());
    let mut cur = start_entry.get("now").and_then(|v| v.as_str())?.to_string();
    for _ in 0..10 {
        if is_builtin_pseudo_node(&cur) {
            return None;
        }
        if !visited.insert(cur.clone()) {
            return None;
        }
        let Some(entry) = pmap.get(&cur) else {
            return Some(cur);
        };
        if entry.get("all").and_then(|v| v.as_array()).is_some() {
            let next = entry.get("now").and_then(|v| v.as_str())?;
            cur = next.to_string();
        } else {
            return Some(cur);
        }
    }
    None
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ZoneSwitchResult {
    pub zone: String,
    pub linked_tag: Option<String>,
    pub applied: Vec<(String, String)>,
}

fn extract_zone_tag_from_ai_group(name: &str) -> Option<&str> {
    name.strip_prefix("🛡️ [")
        .and_then(|s| s.strip_suffix("] AI 零丢包容灾"))
        .filter(|tag| !tag.is_empty())
}

fn group_has_option(pmap: &serde_json::Map<String, Value>, group: &str, option: &str) -> bool {
    pmap.get(group)
        .and_then(|v| v.get("all"))
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().any(|x| x.as_str() == Some(option)))
        .unwrap_or(false)
}

/// 纯函数规划 Hub 原子切区动作（切日/美全量联动 AI+零中转视频+逃生；切香港不断 AI、不烧 HK 流量）。
pub fn plan_atomic_zone_switch(
    pmap: &serde_json::Map<String, Value>,
    target_zone_group: &str,
) -> Result<ZoneSwitchResult, String> {
    if !group_has_option(pmap, MAIN_GROUP, target_zone_group) {
        return Err(format!("当前订阅不包含专区选项: {}", target_zone_group));
    }
    let mut applied = vec![(MAIN_GROUP.to_string(), target_zone_group.to_string())];
    let linked_tag = pmap
        .get(target_zone_group)
        .and_then(|v| v.get("all"))
        .and_then(|v| v.as_array())
        .and_then(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str())
                .find_map(extract_zone_tag_from_ai_group)
        })
        .map(|s| s.to_string());

    if let Some(ref tag) = linked_tag {
        let ai_target = format!("🛡️ [{}] AI 零丢包容灾", tag);
        if group_has_option(pmap, AI_GROUP, &ai_target) {
            applied.push((AI_GROUP.to_string(), ai_target));
        }
        let hedge_target = format!("🛡️ [{}] AI 异构逃生", tag);
        if group_has_option(pmap, HEDGE_GROUP, &hedge_target) {
            applied.push((HEDGE_GROUP.to_string(), hedge_target));
        }
        let media_target = format!("📺 [{}] 视频与大流量", tag);
        if group_has_option(pmap, MEDIA_GROUP, &media_target) {
            applied.push((MEDIA_GROUP.to_string(), media_target));
        }
    }

    Ok(ZoneSwitchResult {
        zone: target_zone_group.to_string(),
        linked_tag,
        applied,
    })
}

pub struct MihomoApiClient {
    http: reqwest::Client,
}

impl Default for MihomoApiClient {
    fn default() -> Self {
        Self::new()
    }
}

impl MihomoApiClient {
    pub fn new() -> Self {
        let http = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(6))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self { http }
    }

    fn base_url(port: u16, path: &str) -> String {
        format!("http://127.0.0.1:{}{}", port, path)
    }

    pub async fn get_version(&self, port: u16, secret: &str) -> Result<Value, String> {
        let resp = self
            .http
            .get(Self::base_url(port, "/version"))
            .bearer_auth(secret)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            return Err(format!("HTTP {}", resp.status()));
        }
        resp.json::<Value>().await.map_err(|e| e.to_string())
    }

    pub async fn get_proxies(&self, port: u16, secret: &str) -> Result<Value, String> {
        let resp = self
            .http
            .get(Self::base_url(port, "/proxies"))
            .bearer_auth(secret)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            return Err(format!("HTTP {}", resp.status()));
        }
        resp.json::<Value>().await.map_err(|e| e.to_string())
    }

    pub async fn select_proxy(
        &self,
        port: u16,
        secret: &str,
        group: &str,
        target: &str,
    ) -> Result<(), String> {
        let path = format!("/proxies/{}", urlencoding::encode(group));
        let resp = self
            .http
            .put(Self::base_url(port, &path))
            .bearer_auth(secret)
            .json(&json!({ "name": target }))
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            return Err(format!("切换策略组失败 ({}): HTTP {}", group, resp.status()));
        }
        Ok(())
    }

    pub async fn switch_hub_zone(
        &self,
        port: u16,
        secret: &str,
        target_zone_group: &str,
    ) -> Result<ZoneSwitchResult, String> {
        let proxies_val = self.get_proxies(port, secret).await?;
        let pmap = proxies_val
            .get("proxies")
            .and_then(|v| v.as_object())
            .ok_or_else(|| "Mihomo /proxies 响应缺少 proxies 对象".to_string())?;
        let plan = plan_atomic_zone_switch(pmap, target_zone_group)?;

        let mut tasks = Vec::with_capacity(plan.applied.len());
        for (grp, target) in &plan.applied {
            tasks.push(self.select_proxy(port, secret, grp, target));
        }
        for res in futures_join_all(tasks).await {
            res?;
        }
        Ok(plan)
    }

    pub async fn test_group_delay(
        &self,
        port: u16,
        secret: &str,
        group: &str,
        url: &str,
        timeout_ms: u32,
        expected: Option<&str>,
    ) -> Result<Value, String> {
        let mut path = format!(
            "/group/{}/delay?url={}&timeout={}",
            urlencoding::encode(group),
            urlencoding::encode(url),
            timeout_ms
        );
        if let Some(exp) = expected.filter(|s| !s.trim().is_empty()) {
            path.push_str("&expected=");
            path.push_str(&urlencoding::encode(exp.trim()));
        }
        let resp = self
            .http
            .get(Self::base_url(port, &path))
            .bearer_auth(secret)
            .timeout(Duration::from_millis(timeout_ms as u64 + 2500))
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            return Err(format!("测速失败: HTTP {}", resp.status()));
        }
        resp.json::<Value>().await.map_err(|e| e.to_string())
    }

    pub async fn test_proxy_delay(
        &self,
        port: u16,
        secret: &str,
        proxy_name: &str,
        url: &str,
        timeout_ms: u32,
        expected: Option<&str>,
    ) -> Result<Value, String> {
        let mut path = format!(
            "/proxies/{}/delay?url={}&timeout={}",
            urlencoding::encode(proxy_name),
            urlencoding::encode(url),
            timeout_ms
        );
        if let Some(exp) = expected.filter(|s| !s.trim().is_empty()) {
            path.push_str("&expected=");
            path.push_str(&urlencoding::encode(exp.trim()));
        }
        let resp = self
            .http
            .get(Self::base_url(port, &path))
            .bearer_auth(secret)
            .timeout(Duration::from_millis(timeout_ms as u64 + 2500))
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            return Err(format!("单节点测速失败: HTTP {}", resp.status()));
        }
        resp.json::<Value>().await.map_err(|e| e.to_string())
    }

    pub async fn get_connections(&self, port: u16, secret: &str) -> Result<Value, String> {
        let resp = self
            .http
            .get(Self::base_url(port, "/connections"))
            .bearer_auth(secret)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            return Err(format!("HTTP {}", resp.status()));
        }
        resp.json::<Value>().await.map_err(|e| e.to_string())
    }

    pub async fn close_connection(&self, port: u16, secret: &str, id: &str) -> Result<(), String> {
        let path = format!("/connections/{}", urlencoding::encode(id));
        let resp = self
            .http
            .delete(Self::base_url(port, &path))
            .bearer_auth(secret)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            return Err(format!("关闭连接失败: HTTP {}", resp.status()));
        }
        Ok(())
    }

    pub async fn close_all_connections(&self, port: u16, secret: &str) -> Result<(), String> {
        let resp = self
            .http
            .delete(Self::base_url(port, "/connections"))
            .bearer_auth(secret)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            return Err(format!("关闭全部连接失败: HTTP {}", resp.status()));
        }
        Ok(())
    }

    pub async fn get_rules(&self, port: u16, secret: &str) -> Result<Value, String> {
        let resp = self
            .http
            .get(Self::base_url(port, "/rules"))
            .bearer_auth(secret)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            return Err(format!("HTTP {}", resp.status()));
        }
        resp.json::<Value>().await.map_err(|e| e.to_string())
    }

    pub async fn patch_configs(&self, port: u16, secret: &str, patch: &Value) -> Result<(), String> {
        let resp = self
            .http
            .patch(Self::base_url(port, "/configs"))
            .bearer_auth(secret)
            .json(patch)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            return Err(format!("更新内核配置失败: HTTP {}", resp.status()));
        }
        Ok(())
    }
}

async fn futures_join_all<F, T>(futs: Vec<F>) -> Vec<T>
where
    F: std::future::Future<Output = T>,
{
    let mut out = Vec::with_capacity(futs.len());
    for f in futs {
        out.push(f.await);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_zone_switch_links_landing_and_preserves_hk() {
        let mut pmap = serde_json::Map::new();
        pmap.insert(
            MAIN_GROUP.to_string(),
            json!({ "type": "Selector", "all": ["🇯🇵 日本专区", "🇭🇰 香港专区", "🇺🇸 美国专区", "DIRECT"] }),
        );
        pmap.insert(
            AI_GROUP.to_string(),
            json!({ "type": "Selector", "all": ["🛡️ [JP] AI 零丢包容灾", "🛡️ [LAX] AI 零丢包容灾"] }),
        );
        pmap.insert(
            HEDGE_GROUP.to_string(),
            json!({ "type": "Selector", "all": ["🤖 AI 服务", "🛡️ [JP] AI 异构逃生", "🛡️ [LAX] AI 异构逃生"] }),
        );
        pmap.insert(
            MEDIA_GROUP.to_string(),
            json!({ "type": "Selector", "all": ["📺 [JP] 视频与大流量", "📺 [LAX] 视频与大流量", "🇭🇰 香港专区"] }),
        );
        pmap.insert(
            "🇯🇵 日本专区".to_string(),
            json!({ "type": "Selector", "all": ["[JP] 自动最优", "🛡️ [JP] AI 零丢包容灾", "📺 [JP] 视频与大流量"] }),
        );
        pmap.insert(
            "🇺🇸 美国专区".to_string(),
            json!({ "type": "Selector", "all": ["[LAX] 自动最优", "🛡️ [LAX] AI 零丢包容灾", "📺 [LAX] 视频与大流量"] }),
        );
        pmap.insert(
            "🇭🇰 香港专区".to_string(),
            json!({ "type": "Selector", "all": ["[HK] 自动最优"] }),
        );

        let lax = plan_atomic_zone_switch(&pmap, "🇺🇸 美国专区").unwrap();
        assert_eq!(lax.linked_tag.as_deref(), Some("LAX"));
        assert_eq!(lax.applied.len(), 4);
        assert!(lax.applied.contains(&(MEDIA_GROUP.to_string(), "📺 [LAX] 视频与大流量".to_string())));

        let hk = plan_atomic_zone_switch(&pmap, "🇭🇰 香港专区").unwrap();
        assert_eq!(hk.linked_tag, None);
        assert_eq!(hk.applied, vec![(MAIN_GROUP.to_string(), "🇭🇰 香港专区".to_string())]);
    }

    #[test]
    fn resolves_nested_leaf_proxy_and_expected_status() {
        assert_eq!(
            expected_status_for_delay_url("https://www.gstatic.com/generate_204"),
            Some("204")
        );
        assert_eq!(
            expected_status_for_delay_url("http://cp.cloudflare.com/generate_204"),
            Some("204")
        );
        assert_eq!(expected_status_for_delay_url("https://example.invalid/ping"), None);

        let mut pmap = serde_json::Map::new();
        pmap.insert(
            "🇯🇵 日本专区".to_string(),
            json!({ "type": "Selector", "now": "[JP] 自动最优", "all": ["[JP] 自动最优"] }),
        );
        pmap.insert(
            "[JP] 自动最优".to_string(),
            json!({ "type": "Fallback", "now": "leaf-jp-1", "all": ["leaf-jp-1"] }),
        );
        pmap.insert("leaf-jp-1".to_string(), json!({ "type": "Vless" }));
        pmap.insert(
            "direct-grp".to_string(),
            json!({ "type": "Selector", "now": "DIRECT", "all": ["DIRECT"] }),
        );
        pmap.insert(
            "loop-a".to_string(),
            json!({ "type": "Selector", "now": "loop-b", "all": ["loop-b"] }),
        );
        pmap.insert(
            "loop-b".to_string(),
            json!({ "type": "Selector", "now": "loop-a", "all": ["loop-a"] }),
        );

        assert_eq!(
            resolve_leaf_proxy_name(&pmap, "🇯🇵 日本专区").as_deref(),
            Some("leaf-jp-1")
        );
        assert_eq!(resolve_leaf_proxy_name(&pmap, "leaf-jp-1"), None);
        assert_eq!(resolve_leaf_proxy_name(&pmap, "direct-grp"), None);
        assert_eq!(resolve_leaf_proxy_name(&pmap, "loop-a"), None);
    }
}
