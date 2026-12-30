//! Mihomo 内核与 Geo 数据库在线更新器（严格 HTTPS 白名单 + 逐跳重定向校验 + SHA-256 强制验签 + 原子回滚）。

use std::fs;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;

use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use url::Url;
use zip::ZipArchive;

use crate::platform::{app_data_dir, atomic_write_bytes, mihomo_work_dir};

const ALLOWED_UPDATE_HOSTS: &[&str] = &[
    "api.github.com",
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "raw.githubusercontent.com",
];

const GEO_FILENAMES: &[&str] = &["geoip.dat", "geosite.dat", "ASN.mmdb", "Country.mmdb"];

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct KernelManifest {
    pub channel: String,
    pub version: String,
    pub sha256: String,
    pub updated_at: i64,
    #[serde(default)]
    pub prev_version: Option<String>,
    #[serde(default)]
    pub prev_sha256: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GeoFileStatus {
    pub name: String,
    pub exists: bool,
    pub size_bytes: u64,
    pub updated_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KernelGeoStatus {
    pub channel: String,
    pub current_version: String,
    pub binary_source: String,
    pub has_rollback: bool,
    pub rollback_version: Option<String>,
    pub last_updated_at: i64,
    pub geo_files: Vec<GeoFileStatus>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UpdateResult {
    pub component: String,
    pub version: String,
    pub sha256: String,
    pub message: String,
}

pub fn kernel_dir(channel: &str) -> PathBuf {
    let ch = if channel == "alpha" { "alpha" } else { "stable" };
    app_data_dir().join("kernels").join(ch)
}

pub fn kernel_binary_path(channel: &str) -> PathBuf {
    let name = if cfg!(target_os = "windows") {
        "mihomo.exe"
    } else {
        "mihomo"
    };
    kernel_dir(channel).join(name)
}

fn kernel_prev_path(channel: &str) -> PathBuf {
    let name = if cfg!(target_os = "windows") {
        "mihomo.exe.prev"
    } else {
        "mihomo.prev"
    };
    kernel_dir(channel).join(name)
}

fn kernel_manifest_path(channel: &str) -> PathBuf {
    kernel_dir(channel).join("manifest.json")
}

fn read_manifest(channel: &str) -> Option<KernelManifest> {
    let txt = fs::read_to_string(kernel_manifest_path(channel)).ok()?;
    serde_json::from_str(&txt).ok()
}

fn write_manifest(channel: &str, m: &KernelManifest) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(m).map_err(|e| e.to_string())?;
    atomic_write_bytes(&kernel_manifest_path(channel), &bytes, true).map_err(|e| e.to_string())
}

/// 严格校验更新 URL（仅放行 HTTPS 默认 443 端口、无 userinfo、无控制字符、白名单 GitHub 主机）。
pub fn validate_release_url(raw: &str) -> Result<Url, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control()) {
        return Err("更新 URL 为空或含非法控制字符".to_string());
    }
    let parsed = Url::parse(trimmed).map_err(|e| format!("更新 URL 解析失败: {}", e))?;
    if parsed.scheme() != "https" {
        return Err("更新下载仅允许 https:// 协议".to_string());
    }
    if let Some(port) = parsed.port() {
        if port != 443 {
            return Err(format!("更新下载拒绝非标准端口: {}", port));
        }
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("更新下载禁止包含 userinfo".to_string());
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "更新 URL 缺少主机名".to_string())?
        .to_ascii_lowercase();
    if !ALLOWED_UPDATE_HOSTS.iter().any(|h| *h == host) {
        return Err(format!("拒绝未授权更新域名: {}", host));
    }
    Ok(parsed)
}

fn build_update_http_client() -> Result<reqwest::Client, String> {
    let policy = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 6 {
            return attempt.error("重定向次数过多");
        }
        match validate_release_url(attempt.url().as_str()) {
            Ok(_) => attempt.follow(),
            Err(e) => attempt.error(e),
        }
    });
    reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .user_agent(concat!("kuroshio-desktop/", env!("CARGO_PKG_VERSION")))
        .redirect(policy)
        .build()
        .map_err(|e| format!("构建更新 HTTP 客户端失败: {}", e))
}

fn normalize_sha256_hex(raw: &str) -> Option<String> {
    let s = raw
        .trim()
        .strip_prefix("sha256:")
        .or_else(|| raw.trim().strip_prefix("SHA256:"))
        .unwrap_or(raw.trim())
        .to_ascii_lowercase();
    if s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(s)
    } else {
        None
    }
}

/// 从 GitHub Release `asset.digest` 或 checksum 文本中提取对应文件名的 SHA-256。
pub fn parse_expected_sha256_from_asset_or_text(
    asset: &Value,
    checksum_text: Option<&str>,
    filename: &str,
) -> Option<String> {
    if let Some(digest) = asset.get("digest").and_then(|v| v.as_str()) {
        if let Some(hex) = normalize_sha256_hex(digest) {
            return Some(hex);
        }
    }
    if let Some(txt) = checksum_text {
        let target = filename.trim().to_ascii_lowercase();
        for line in txt.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() >= 2 {
                let candidate_hex = normalize_sha256_hex(parts[0]);
                let candidate_name = parts[1].trim_start_matches('*').to_ascii_lowercase();
                if let Some(hex) = candidate_hex {
                    if candidate_name == target || candidate_name.ends_with(&format!("/{}", target)) {
                        return Some(hex);
                    }
                }
            } else if parts.len() == 1 {
                if let Some(hex) = normalize_sha256_hex(parts[0]) {
                    return Some(hex);
                }
            }
        }
    }
    None
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

pub fn verify_sha256_bytes(bytes: &[u8], expected_hex: &str) -> Result<String, String> {
    let expected = normalize_sha256_hex(expected_hex)
        .ok_or_else(|| "SHA-256 期望值格式无效（必须为 64 位十六进制）".to_string())?;
    let actual = sha256_hex(bytes);
    if actual != expected {
        return Err(format!(
            "SHA-256 校验不匹配（期望 {}，实际 {}）",
            &expected[..12],
            &actual[..12]
        ));
    }
    Ok(actual)
}

pub fn extract_mihomo_from_gz(gz_bytes: &[u8]) -> Result<Vec<u8>, String> {
    let mut dec = GzDecoder::new(Cursor::new(gz_bytes));
    let mut out = Vec::new();
    dec.read_to_end(&mut out)
        .map_err(|e| format!("gzip 解压失败: {}", e))?;
    if out.is_empty() {
        return Err("gzip 解压结果为空".to_string());
    }
    Ok(out)
}

pub fn extract_mihomo_from_zip(zip_bytes: &[u8]) -> Result<Vec<u8>, String> {
    let mut archive = ZipArchive::new(Cursor::new(zip_bytes))
        .map_err(|e| format!("zip 解压初始化失败: {}", e))?;
    let mut found: Option<Vec<u8>> = None;
    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|e| format!("读取 zip 条目失败: {}", e))?;
        let name = entry
            .name()
            .map_err(|e| format!("读取 zip 条目名称失败: {}", e))?
            .into_owned();
        if name.contains("..") || name.starts_with('/') || name.starts_with('\\') {
            return Err(format!("zip 包含非法路径穿越条目: {}", name));
        }
        if entry.is_dir() {
            continue;
        }
        let lower = Path::new(&name)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if lower.ends_with(".exe") && lower.contains("mihomo") {
            let mut buf = Vec::new();
            entry
                .read_to_end(&mut buf)
                .map_err(|e| format!("提取 {} 失败: {}", name, e))?;
            found = Some(buf);
            break;
        }
    }
    found.ok_or_else(|| "zip 归档内未找到 mihomo*.exe".to_string())
}

fn current_mihomo_asset_prefix() -> &'static str {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        "mihomo-darwin-arm64-"
    }
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    {
        "mihomo-darwin-amd64-compatible-"
    }
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    {
        "mihomo-windows-amd64-compatible-"
    }
    #[cfg(not(any(
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "x86_64"),
        all(target_os = "windows", target_arch = "x86_64")
    )))]
    {
        "mihomo-linux-amd64-compatible-"
    }
}

fn select_mihomo_asset<'a>(assets: &'a [Value]) -> Option<&'a Value> {
    let prefix = current_mihomo_asset_prefix();
    let suffix = if cfg!(target_os = "windows") {
        ".zip"
    } else {
        ".gz"
    };
    assets.iter().find(|a| {
        let name = a.get("name").and_then(|v| v.as_str()).unwrap_or("");
        name.starts_with(prefix) && name.ends_with(suffix) && !name.contains("go1")
    })
}

async fn download_bytes(client: &reqwest::Client, url: &str) -> Result<Vec<u8>, String> {
    let validated = validate_release_url(url)?;
    let resp = client
        .get(validated)
        .send()
        .await
        .map_err(|e| format!("下载失败: {}", e))?;
    if !resp.status().is_success() {
        return Err(format!("下载服务器返回 HTTP {}", resp.status()));
    }
    let bytes = resp.bytes().await.map_err(|e| format!("读取下载流失败: {}", e))?;
    Ok(bytes.to_vec())
}

async fn resolve_checksum_text(
    client: &reqwest::Client,
    assets: &[Value],
    target_filename: &str,
) -> Option<String> {
    let exact_name = format!("{}.sha256sum", target_filename);
    let candidate = assets
        .iter()
        .find(|a| a.get("name").and_then(|v| v.as_str()) == Some(exact_name.as_str()))
        .or_else(|| {
            assets.iter().find(|a| {
                let n = a
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                n == "checksums.txt" || n == "sha256sums" || n.ends_with("sha256sums.txt")
            })
        })?;
    let url = candidate.get("browser_download_url").and_then(|v| v.as_str())?;
    let bytes = download_bytes(client, url).await.ok()?;
    String::from_utf8(bytes).ok()
}

pub fn get_kernel_geo_status(
    channel: &str,
    running_version: &str,
    binary_source: &str,
) -> KernelGeoStatus {
    let ch = if channel == "alpha" { "alpha" } else { "stable" };
    let manifest = read_manifest(ch);
    let has_rollback = kernel_prev_path(ch).is_file();
    let work_dir = mihomo_work_dir();
    let geo_files = GEO_FILENAMES
        .iter()
        .map(|name| {
            let p = work_dir.join(name);
            let meta = fs::metadata(&p).ok();
            let updated_at = meta
                .as_ref()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            GeoFileStatus {
                name: (*name).to_string(),
                exists: meta.as_ref().map(|m| m.is_file()).unwrap_or(false),
                size_bytes: meta.as_ref().map(|m| m.len()).unwrap_or(0),
                updated_at,
            }
        })
        .collect();

    KernelGeoStatus {
        channel: ch.to_string(),
        current_version: if !running_version.is_empty() {
            running_version.to_string()
        } else {
            manifest
                .as_ref()
                .map(|m| m.version.clone())
                .unwrap_or_default()
        },
        binary_source: binary_source.to_string(),
        has_rollback,
        rollback_version: if has_rollback {
            manifest.as_ref().and_then(|m| m.prev_version.clone())
        } else {
            None
        },
        last_updated_at: manifest.as_ref().map(|m| m.updated_at).unwrap_or(0),
        geo_files,
    }
}

/// 从官方 MetaCubeX Release 下载、SHA-256 强制校验并安装指定渠道的 Mihomo 内核。
pub async fn update_mihomo_kernel(channel: &str) -> Result<UpdateResult, String> {
    let ch = if channel == "alpha" { "alpha" } else { "stable" };
    let api_url = if ch == "alpha" {
        "https://api.github.com/repos/MetaCubeX/mihomo/releases/tags/Prerelease-Alpha"
    } else {
        "https://api.github.com/repos/MetaCubeX/mihomo/releases/latest"
    };
    let client = build_update_http_client()?;
    let rel_bytes = download_bytes(&client, api_url).await?;
    let rel: Value =
        serde_json::from_slice(&rel_bytes).map_err(|e| format!("解析 Release JSON 失败: {}", e))?;
    let tag = rel
        .get("tag_name")
        .and_then(|v| v.as_str())
        .unwrap_or(ch)
        .to_string();
    let assets = rel
        .get("assets")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "Release 响应缺少 assets 列表".to_string())?;
    let asset = select_mihomo_asset(assets)
        .ok_or_else(|| format!("未找到匹配当前平台的 Mihomo {} 安装资产", ch))?;
    let filename = asset
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "资产缺少 filename".to_string())?;
    let dl_url = asset
        .get("browser_download_url")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "资产缺少下载链接".to_string())?;

    let expected_sha = match parse_expected_sha256_from_asset_or_text(asset, None, filename) {
        Some(h) => h,
        None => {
            let checksum_txt = resolve_checksum_text(&client, assets, filename).await;
            parse_expected_sha256_from_asset_or_text(asset, checksum_txt.as_deref(), filename)
                .ok_or_else(|| format!("未找到 {} 的 SHA-256 校验值，已拒绝安装（Fail Closed）", filename))?
        }
    };

    let archive_bytes = download_bytes(&client, dl_url).await?;
    let verified_sha = verify_sha256_bytes(&archive_bytes, &expected_sha)?;

    let bin_bytes = if filename.ends_with(".zip") {
        extract_mihomo_from_zip(&archive_bytes)?
    } else {
        extract_mihomo_from_gz(&archive_bytes)?
    };

    let dir = kernel_dir(ch);
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let target = kernel_binary_path(ch);
    let tmp = dir.join(format!(
        "mihomo.tmp.{}",
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    fs::write(&tmp, &bin_bytes).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755));
    }

    // 运行 `-v` 确认可执行且未损坏
    let probe = std::process::Command::new(&tmp).arg("-v").output();
    match probe {
        Ok(out) if out.status.success() => {}
        _ => {
            let _ = fs::remove_file(&tmp);
            return Err("下载的 Mihomo 二进制未通过 -v 自检，已丢弃".to_string());
        }
    }

    let old_manifest = read_manifest(ch);
    let prev = kernel_prev_path(ch);
    if target.is_file() {
        let _ = fs::copy(&target, &prev);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&prev, fs::Permissions::from_mode(0o755));
        }
    }
    fs::rename(&tmp, &target).map_err(|e| format!("原子替换内核二进制失败: {}", e))?;

    let next_manifest = KernelManifest {
        channel: ch.to_string(),
        version: tag.clone(),
        sha256: verified_sha.clone(),
        updated_at: chrono::Utc::now().timestamp(),
        prev_version: old_manifest.as_ref().map(|m| m.version.clone()),
        prev_sha256: old_manifest.as_ref().map(|m| m.sha256.clone()),
    };
    write_manifest(ch, &next_manifest)?;

    Ok(UpdateResult {
        component: format!("mihomo-{}", ch),
        version: tag.clone(),
        sha256: verified_sha,
        message: format!("已更新 Mihomo ({}) 至 {}（SHA-256 校验通过）", ch, tag),
    })
}

/// 将在线更新目录中的当前版本与 `.prev` 回滚版本原子互换。
pub fn rollback_mihomo_kernel(channel: &str) -> Result<UpdateResult, String> {
    let ch = if channel == "alpha" { "alpha" } else { "stable" };
    let target = kernel_binary_path(ch);
    let prev = kernel_prev_path(ch);
    if !prev.is_file() {
        return Err("没有可回滚的上一版本内核备份".to_string());
    }
    let dir = kernel_dir(ch);
    let swap_tmp = dir.join("mihomo.swap.tmp");
    if target.is_file() {
        fs::rename(&target, &swap_tmp).map_err(|e| format!("暂存当前内核失败: {}", e))?;
    }
    if let Err(e) = fs::rename(&prev, &target) {
        if swap_tmp.is_file() {
            let _ = fs::rename(&swap_tmp, &target);
        }
        return Err(format!("恢复上一版本失败: {}", e));
    }
    if swap_tmp.is_file() {
        let _ = fs::rename(&swap_tmp, &prev);
    }

    let mut m = read_manifest(ch).unwrap_or_else(|| KernelManifest {
        channel: ch.to_string(),
        version: "unknown".to_string(),
        sha256: String::new(),
        updated_at: chrono::Utc::now().timestamp(),
        prev_version: None,
        prev_sha256: None,
    });
    let old_cur_ver = m.version.clone();
    let old_cur_sha = m.sha256.clone();
    m.version = m.prev_version.take().unwrap_or_else(|| "previous".to_string());
    m.sha256 = m.prev_sha256.take().unwrap_or_default();
    m.prev_version = Some(old_cur_ver);
    m.prev_sha256 = Some(old_cur_sha);
    m.updated_at = chrono::Utc::now().timestamp();
    write_manifest(ch, &m)?;

    Ok(UpdateResult {
        component: format!("mihomo-{}", ch),
        version: m.version.clone(),
        sha256: m.sha256,
        message: format!("已回滚 Mihomo ({}) 至 {}", ch, m.version),
    })
}

/// 更新 Geo 数据库（geoip.dat / geosite.dat / ASN.mmdb / Country.mmdb），逐文件强制 SHA-256 校验。
pub async fn update_geo_databases() -> Result<Vec<UpdateResult>, String> {
    let api_url = "https://api.github.com/repos/MetaCubeX/meta-rules-dat/releases/latest";
    let client = build_update_http_client()?;
    let rel_bytes = download_bytes(&client, api_url).await?;
    let rel: Value =
        serde_json::from_slice(&rel_bytes).map_err(|e| format!("解析 Geo Release 失败: {}", e))?;
    let tag = rel
        .get("tag_name")
        .and_then(|v| v.as_str())
        .unwrap_or("latest")
        .to_string();
    let assets = rel
        .get("assets")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "Geo Release 缺少 assets".to_string())?;

    let work_dir = mihomo_work_dir();
    fs::create_dir_all(&work_dir).map_err(|e| e.to_string())?;

    let mut results = Vec::new();
    for geo_name in GEO_FILENAMES {
        let Some(asset) = assets
            .iter()
            .find(|a| a.get("name").and_then(|v| v.as_str()) == Some(*geo_name))
        else {
            continue;
        };
        let dl_url = asset
            .get("browser_download_url")
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("{} 缺少下载链接", geo_name))?;
        let expected_sha = match parse_expected_sha256_from_asset_or_text(asset, None, geo_name) {
            Some(h) => h,
            None => {
                let checksum_txt = resolve_checksum_text(&client, assets, geo_name).await;
                parse_expected_sha256_from_asset_or_text(asset, checksum_txt.as_deref(), geo_name)
                    .ok_or_else(|| format!("未找到 {} 的 SHA-256 校验值，已拒绝覆盖", geo_name))?
            }
        };
        let bytes = download_bytes(&client, dl_url).await?;
        let verified_sha = verify_sha256_bytes(&bytes, &expected_sha)?;
        atomic_write_bytes(&work_dir.join(geo_name), &bytes, true).map_err(|e| e.to_string())?;
        results.push(UpdateResult {
            component: (*geo_name).to_string(),
            version: tag.clone(),
            sha256: verified_sha,
            message: format!("{} 已更新 ({})", geo_name, tag),
        });
    }

    if results.is_empty() {
        return Err("未在 meta-rules-dat Release 中匹配到任何 Geo 文件".to_string());
    }
    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;
    use zip::write::SimpleFileOptions;
    use zip::ZipWriter;

    #[test]
    fn validates_release_urls_strictly() {
        assert!(validate_release_url(
            "https://api.github.com/repos/MetaCubeX/mihomo/releases/latest"
        )
        .is_ok());
        assert!(validate_release_url("https://release-assets.githubusercontent.com/a/b").is_ok());
        assert!(validate_release_url("http://github.com/a").is_err());
        assert!(validate_release_url("https://github.com:8443/a").is_err());
        assert!(validate_release_url("https://user:pass@github.com/a").is_err());
        assert!(validate_release_url("https://evil.example.invalid/mihomo.gz").is_err());
    }

    #[test]
    fn verifies_sha256_and_parses_asset_digest_or_text() {
        let payload = b"synthetic-mihomo-bytes";
        let digest = sha256_hex(payload);
        assert_eq!(verify_sha256_bytes(payload, &digest).unwrap(), digest);
        assert!(verify_sha256_bytes(b"tampered", &digest).is_err());

        let asset = serde_json::json!({ "digest": format!("sha256:{}", digest) });
        assert_eq!(
            parse_expected_sha256_from_asset_or_text(&asset, None, "a.gz"),
            Some(digest.clone())
        );

        let empty_asset = serde_json::json!({});
        let txt = format!("{}  mihomo-darwin-arm64-v1.19.gz\n", digest);
        assert_eq!(
            parse_expected_sha256_from_asset_or_text(
                &empty_asset,
                Some(&txt),
                "mihomo-darwin-arm64-v1.19.gz"
            ),
            Some(digest)
        );
        assert!(parse_expected_sha256_from_asset_or_text(&empty_asset, None, "a.gz").is_none());
    }

    #[test]
    fn extracts_gzip_and_zip_and_rejects_zip_traversal() {
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(b"synthetic-bin").unwrap();
        let gz = enc.finish().unwrap();
        assert_eq!(extract_mihomo_from_gz(&gz).unwrap(), b"synthetic-bin");

        let mut buf = Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut buf);
            zw.start_file("mihomo-windows-amd64-compatible.exe", SimpleFileOptions::default())
                .unwrap();
            zw.write_all(b"synthetic-exe").unwrap();
            zw.finish().unwrap();
        }
        assert_eq!(extract_mihomo_from_zip(buf.get_ref()).unwrap(), b"synthetic-exe");

        let mut bad_buf = Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut bad_buf);
            zw.start_file("../evil.exe", SimpleFileOptions::default())
                .unwrap();
            zw.write_all(b"bad").unwrap();
            zw.finish().unwrap();
        }
        assert!(extract_mihomo_from_zip(bad_buf.get_ref()).is_err());
    }

    #[test]
    fn rollback_swaps_current_and_previous_kernel() {
        let tmp = std::env::temp_dir().join(format!(
            "kuroshio-updater-rb-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(1)
        ));
        std::env::set_var("KUROSHIO_DESKTOP_DATA_DIR", &tmp);
        let dir = kernel_dir("stable");
        fs::create_dir_all(&dir).unwrap();
        fs::write(kernel_binary_path("stable"), b"v2").unwrap();
        fs::write(kernel_prev_path("stable"), b"v1").unwrap();
        write_manifest(
            "stable",
            &KernelManifest {
                channel: "stable".to_string(),
                version: "v2.0".to_string(),
                sha256: sha256_hex(b"v2"),
                updated_at: 20,
                prev_version: Some("v1.0".to_string()),
                prev_sha256: Some(sha256_hex(b"v1")),
            },
        )
        .unwrap();

        let res = rollback_mihomo_kernel("stable").unwrap();
        assert_eq!(res.version, "v1.0");
        assert_eq!(fs::read(kernel_binary_path("stable")).unwrap(), b"v1");
        assert_eq!(fs::read(kernel_prev_path("stable")).unwrap(), b"v2");

        let _ = fs::remove_dir_all(&tmp);
        std::env::remove_var("KUROSHIO_DESKTOP_DATA_DIR");
    }
}
