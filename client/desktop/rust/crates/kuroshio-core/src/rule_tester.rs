//! 规则解析与域名命中测试器（用于 UI「规则与编辑」页签实时调试）。

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuleEntry {
    pub index: usize,
    pub rule_type: String,
    pub payload: String,
    pub proxy: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuleTestResult {
    pub domain: String,
    pub matched: bool,
    pub rule: Option<RuleEntry>,
    pub proxy: String,
    pub note: String,
}

/// 解析 Mihomo `GET /rules` JSON 响应。
pub fn parse_mihomo_rules_json(val: &Value) -> Vec<RuleEntry> {
    val.get("rules")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .enumerate()
                .map(|(i, item)| RuleEntry {
                    index: i,
                    rule_type: item
                        .get("type")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                    payload: item
                        .get("payload")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                    proxy: item
                        .get("proxy")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                })
                .collect()
        })
        .unwrap_or_default()
}

/// 从 YAML `rules:` 列表中解析规则（在 Mihomo 未启动或预演测试时兜底）。
pub fn parse_yaml_rules(raw_yaml: &str) -> Vec<RuleEntry> {
    let Ok(val) = serde_yaml::from_str::<serde_yaml::Value>(raw_yaml) else {
        return Vec::new();
    };
    let Some(seq) = val.get("rules").and_then(|v| v.as_sequence()) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(seq.len());
    for (i, item) in seq.iter().enumerate() {
        let Some(line) = item.as_str() else {
            continue;
        };
        let parts: Vec<&str> = line.split(',').map(|s| s.trim()).collect();
        if parts.is_empty() {
            continue;
        }
        let rule_type = parts[0].to_string();
        let (payload, proxy) = if rule_type.eq_ignore_ascii_case("MATCH") {
            (String::new(), parts.get(1).copied().unwrap_or("DIRECT").to_string())
        } else if rule_type.eq_ignore_ascii_case("AND")
            || rule_type.eq_ignore_ascii_case("OR")
            || rule_type.eq_ignore_ascii_case("NOT")
        {
            if parts.len() >= 2 {
                let p = parts[parts.len() - 1].to_string();
                let pl = parts[1..parts.len() - 1].join(",");
                (pl, p)
            } else {
                (String::new(), String::new())
            }
        } else {
            (
                parts.get(1).copied().unwrap_or("").to_string(),
                parts.get(2).copied().unwrap_or("").to_string(),
            )
        };
        out.push(RuleEntry {
            index: i,
            rule_type,
            payload,
            proxy,
        });
    }
    out
}

/// 按 Clash/Mihomo 规则顺序评估目标域名命中的首条规则。
///
/// 支持 `DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`MATCH`；
/// `RULE-SET` 会基于名称给出提示，其余依赖 IP/ASN/进程的规则跳过并标注。
pub fn evaluate_domain_against_rules(domain: &str, rules: &[RuleEntry]) -> RuleTestResult {
    let raw = domain.trim();
    let host = strip_host(raw);
    if host.is_empty() {
        return RuleTestResult {
            domain: raw.to_string(),
            matched: false,
            rule: None,
            proxy: String::new(),
            note: "请输入有效域名，例如 claude.ai 或 youtube.com".to_string(),
        };
    }

    let mut skipped_rulesets = 0usize;
    let mut skipped_dynamic = 0usize;
    let mut match_fallback: Option<&RuleEntry> = None;

    for r in rules {
        let rt = r.rule_type.to_ascii_uppercase();
        let pl = r.payload.trim().to_ascii_lowercase();
        match rt.as_str() {
            "DOMAIN" | "DOMAINMATCH" => {
                if !pl.is_empty() && host == pl {
                    return RuleTestResult {
                        domain: host,
                        matched: true,
                        rule: Some(r.clone()),
                        proxy: r.proxy.clone(),
                        note: format!("精确命中第 {} 条 DOMAIN 规则", r.index + 1),
                    };
                }
            }
            "DOMAIN-SUFFIX" | "DOMAINSUFFIX" => {
                let clean = pl.trim_start_matches('.').trim_start_matches('+').trim_start_matches('.');
                if !clean.is_empty() && (host == clean || host.ends_with(&format!(".{}", clean))) {
                    return RuleTestResult {
                        domain: host,
                        matched: true,
                        rule: Some(r.clone()),
                        proxy: r.proxy.clone(),
                        note: format!("后缀命中第 {} 条 DOMAIN-SUFFIX 规则", r.index + 1),
                    };
                }
            }
            "DOMAIN-KEYWORD" | "DOMAINKEYWORD" => {
                if !pl.is_empty() && host.contains(&pl) {
                    return RuleTestResult {
                        domain: host,
                        matched: true,
                        rule: Some(r.clone()),
                        proxy: r.proxy.clone(),
                        note: format!("关键词命中第 {} 条 DOMAIN-KEYWORD 规则", r.index + 1),
                    };
                }
            }
            "RULE-SET" | "RULESET" | "GEOSITE" => {
                skipped_rulesets += 1;
            }
            "MATCH" => {
                if match_fallback.is_none() {
                    match_fallback = Some(r);
                }
            }
            _ => {
                skipped_dynamic += 1;
            }
        }
    }

    if let Some(fb) = match_fallback {
        let mut hints = Vec::new();
        if skipped_rulesets > 0 {
            hints.push(format!("已跳过 {} 条 RULE-SET/GEOSITE 集合", skipped_rulesets));
        }
        if skipped_dynamic > 0 {
            hints.push(format!("{} 条动态/IP/进程规则", skipped_dynamic));
        }
        let note = if hints.is_empty() {
            format!("未命中显式域名规则，兜底命中 MATCH（第 {} 条）", fb.index + 1)
        } else {
            format!("未命中显式域名规则，兜底命中 MATCH（{}）", hints.join("、"))
        };
        return RuleTestResult {
            domain: host,
            matched: true,
            rule: Some(fb.clone()),
            proxy: fb.proxy.clone(),
            note,
        };
    }

    RuleTestResult {
        domain: host,
        matched: false,
        rule: None,
        proxy: String::new(),
        note: "未命中任何规则（当前列表缺少 MATCH 兜底）".to_string(),
    }
}

fn strip_host(input: &str) -> String {
    let lower = input.trim().to_ascii_lowercase();
    let without_scheme = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
        .unwrap_or(&lower);
    let host_port = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    let host = host_port
        .rsplit('@')
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .trim_end_matches('.');
    host.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluates_domain_suffix_keyword_and_match_in_order() {
        let raw = r#"
rules:
  - AND,((IN-TYPE,TUN),(PROCESS-NAME,mihomo)),DIRECT
  - DOMAIN,exact.example.invalid,DIRECT
  - DOMAIN-SUFFIX,claude.ai,🤖 AI 服务
  - DOMAIN-KEYWORD,youtube,📺 视频与大流量分流
  - RULE-SET,private_domains,DIRECT
  - MATCH,🚀 节点选择
"#;
        let rules = parse_yaml_rules(raw);
        assert_eq!(rules.len(), 6);

        let r1 = evaluate_domain_against_rules("https://api.claude.ai/v1/messages", &rules);
        assert!(r1.matched);
        assert_eq!(r1.proxy, "🤖 AI 服务");
        assert_eq!(r1.domain, "api.claude.ai");

        let r2 = evaluate_domain_against_rules("exact.example.invalid", &rules);
        assert_eq!(r2.proxy, "DIRECT");

        let r3 = evaluate_domain_against_rules("www.youtube.com", &rules);
        assert_eq!(r3.proxy, "📺 视频与大流量分流");

        let r4 = evaluate_domain_against_rules("unknown.example.invalid", &rules);
        assert_eq!(r4.proxy, "🚀 节点选择");
        assert!(r4.note.contains("RULE-SET"));
    }

    #[test]
    fn parses_mihomo_rules_json_payload() {
        let json = serde_json::json!({
            "rules": [
                { "type": "DomainSuffix", "payload": "openai.com", "proxy": "🤖 AI 服务" },
                { "type": "Match", "payload": "", "proxy": "🚀 节点选择" }
            ]
        });
        let entries = parse_mihomo_rules_json(&json);
        let res = evaluate_domain_against_rules("api.openai.com", &entries);
        assert_eq!(res.proxy, "🤖 AI 服务");
    }
}
