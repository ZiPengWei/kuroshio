//! 纯 Rust 沙箱 JS 覆写引擎（基于 boa_engine，支持 `main(config)` 与 `export function main(config)`）。

use boa_engine::{Context, Source};
use regex::Regex;
use serde_yaml::Mapping;

const MAX_LOOP_ITERATIONS: u64 = 50_000;
const MAX_RECURSION_DEPTH: usize = 128;

/// 将常见的 ES Module 导出语法转换为经典脚本函数声明，避免 boa 脚本模式报错。
fn normalize_esm_main(script: &str) -> String {
    let re_export_default_named = Regex::new(r"(?m)^(\s*)export\s+default\s+function\s+main\s*\(")
        .expect("valid regex");
    let re_export_default_anon =
        Regex::new(r"(?m)^(\s*)export\s+default\s+function\s*\(").expect("valid regex");
    let re_export_named =
        Regex::new(r"(?m)^(\s*)export\s+function\s+main\s*\(").expect("valid regex");
    let re_export_default_ref =
        Regex::new(r"(?m)^(\s*)export\s+default\s+main\s*;?\s*$").expect("valid regex");
    let re_export_brace =
        Regex::new(r"(?m)^(\s*)export\s*\{\s*main\s*\}\s*;?\s*$").expect("valid regex");

    let s = re_export_default_named.replace_all(script, "${1}function main(");
    let s = re_export_default_anon.replace_all(&s, "${1}function main(");
    let s = re_export_named.replace_all(&s, "${1}function main(");
    let s = re_export_default_ref.replace_all(&s, "");
    let s = re_export_brace.replace_all(&s, "");
    s.into_owned()
}

/// 在受限 JS 沙箱中执行用户覆写脚本 `main(config)`，通过 JSON 往返写回 YAML 映射。
pub fn apply_js_override(root: &mut Mapping, script_js: &str) -> Result<(), String> {
    let trimmed = script_js.trim();
    if trimmed.is_empty() {
        return Ok(());
    }

    let input_yaml = serde_yaml::Value::Mapping(root.clone());
    let input_json_val: serde_json::Value = serde_json::to_value(&input_yaml)
        .map_err(|e| format!("JS 覆写前配置序列化失败: {}", e))?;
    let input_json_str = serde_json::to_string(&input_json_val)
        .map_err(|e| format!("JS 覆写前 JSON 编码失败: {}", e))?;
    let escaped_json_literal = serde_json::to_string(&input_json_str)
        .map_err(|e| format!("JS 覆写输入转义失败: {}", e))?;

    let normalized_script = normalize_esm_main(trimmed);

    let mut context = Context::default();
    context
        .runtime_limits_mut()
        .set_loop_iteration_limit(MAX_LOOP_ITERATIONS);
    context
        .runtime_limits_mut()
        .set_recursion_limit(MAX_RECURSION_DEPTH);

    // 1. 注入用户脚本（支持 `function main(config)` 或 `export function main(config)`）
    context
        .eval(Source::from_bytes(normalized_script.as_bytes()))
        .map_err(|e| format!("JS 覆写脚本解析/执行失败: {}", e))?;

    // 2. 调用 main(config) 并序列化返回值
    let runner = format!(
        r#"(function () {{
  if (typeof main !== "function") {{
    throw new Error("JS 覆写脚本必须定义 main(config) 函数");
  }}
  var __cfg = JSON.parse({escaped_json_literal});
  var __res = main(__cfg);
  if (__res === null || typeof __res !== "object" || Array.isArray(__res)) {{
    throw new Error("main(config) 必须返回配置对象");
  }}
  return JSON.stringify(__res);
}})()"#
    );

    let result_val = context
        .eval(Source::from_bytes(runner.as_bytes()))
        .map_err(|e| format!("JS 覆写函数 main(config) 执行失败: {}", e))?;

    let out_json_str = result_val
        .as_string()
        .ok_or_else(|| "JS 覆写返回结果无法序列化为 JSON 字符串".to_string())?
        .to_std_string()
        .map_err(|e| format!("JS 覆写返回字符串编码异常: {}", e))?;

    let out_json_val: serde_json::Value = serde_json::from_str(&out_json_str)
        .map_err(|e| format!("JS 覆写返回值 JSON 解析失败: {}", e))?;
    let out_yaml_val: serde_yaml::Value = serde_yaml::to_value(&out_json_val)
        .map_err(|e| format!("JS 覆写返回值转换为 YAML 失败: {}", e))?;
    let Some(new_map) = out_yaml_val.as_mapping().cloned() else {
        return Err("JS 覆写返回值顶层必须为 YAML/JSON 对象".to_string());
    };

    *root = new_map;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_map() -> Mapping {
        let yaml = r#"
mode: rule
proxy-groups:
  - name: "🚀 节点选择"
    type: select
    proxies:
      - DIRECT
rules:
  - MATCH,🚀 节点选择
"#;
        serde_yaml::from_str::<serde_yaml::Value>(yaml)
            .unwrap()
            .as_mapping()
            .unwrap()
            .clone()
    }

    #[test]
    fn executes_standard_main_and_preserves_unicode() {
        let mut map = sample_map();
        let script = r#"
function main(config) {
  config.rules = config.rules || [];
  config.rules.unshift("DOMAIN-SUFFIX,synthetic.example.invalid,DIRECT");
  config["unified-delay"] = true;
  return config;
}
"#;
        apply_js_override(&mut map, script).unwrap();
        let rules = map
            .get(serde_yaml::Value::String("rules".to_string()))
            .and_then(|v| v.as_sequence())
            .unwrap();
        assert_eq!(
            rules[0].as_str(),
            Some("DOMAIN-SUFFIX,synthetic.example.invalid,DIRECT")
        );
        assert_eq!(rules[1].as_str(), Some("MATCH,🚀 节点选择"));
        assert_eq!(
            map.get(serde_yaml::Value::String("unified-delay".to_string()))
                .and_then(|v| v.as_bool()),
            Some(true)
        );
    }

    #[test]
    fn supports_export_function_main() {
        let mut map = sample_map();
        let script = r#"
export function main(config) {
  config["log-level"] = "info";
  return config;
}
"#;
        apply_js_override(&mut map, script).unwrap();
        assert_eq!(
            map.get(serde_yaml::Value::String("log-level".to_string()))
                .and_then(|v| v.as_str()),
            Some("info")
        );
    }

    #[test]
    fn rejects_syntax_error_and_missing_main() {
        let mut map = sample_map();
        assert!(apply_js_override(&mut map, "function main( { broken").is_err());
        let err = apply_js_override(&mut map, "var x = 1;").unwrap_err();
        assert!(err.contains("main(config)"));
    }

    #[test]
    fn blocks_infinite_loop_via_runtime_limit() {
        let mut map = sample_map();
        let script = r#"
function main(config) {
  while (true) {}
  return config;
}
"#;
        let err = apply_js_override(&mut map, script).unwrap_err();
        assert!(err.contains("执行失败"));
    }

    #[test]
    fn rejects_non_object_return_value() {
        let mut map = sample_map();
        let err = apply_js_override(&mut map, "function main(config) { return [1, 2, 3]; }")
            .unwrap_err();
        assert!(err.contains("配置对象"));
    }
}
