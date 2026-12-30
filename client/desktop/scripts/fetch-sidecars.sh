#!/usr/bin/env bash
set -euo pipefail

# 拉取或从本机开发机提取内置 Mihomo sidecar、Windows wintun.dll 与 Geo 数据库至 client/desktop/rust/{binaries,resources}/
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
RUST_DIR="$(cd "${SCRIPT_DIR}/../rust" && pwd)"
BIN_DIR="${RUST_DIR}/binaries"
RES_DIR="${RUST_DIR}/resources"
mkdir -p "$BIN_DIR" "$RES_DIR"

MODE="${1:-}"
if [ "$MODE" = "--from-local-verge" ]; then
  VERGE_APP="/Applications/Clash Verge.app"
  if [ ! -x "${VERGE_APP}/Contents/MacOS/verge-mihomo" ]; then
    echo "错误: 未找到 ${VERGE_APP}/Contents/MacOS/verge-mihomo" >&2
    exit 1
  fi
  ARCH="$(uname -m)"
  if [ "$ARCH" = "arm64" ]; then
    TRIPLE="aarch64-apple-darwin"
  else
    TRIPLE="x86_64-apple-darwin"
  fi
  cp -f "${VERGE_APP}/Contents/MacOS/verge-mihomo" "${BIN_DIR}/mihomo-${TRIPLE}"
  chmod 755 "${BIN_DIR}/mihomo-${TRIPLE}"
  for f in geoip.dat geosite.dat ASN.mmdb Country.mmdb; do
    if [ -f "${VERGE_APP}/Contents/Resources/resources/${f}" ]; then
      cp -f "${VERGE_APP}/Contents/Resources/resources/${f}" "${RES_DIR}/${f}"
    fi
  done
  echo "[fetch-sidecars] 已从本地提取 mihomo-${TRIPLE} 与 Geo 资源至 ${TAURI_DIR}"
  exit 0
fi

# 远端官方发布拉取（支持 --target macos-arm64|macos-x64|win-x64|all）
TARGET="${2:-macos-arm64}"
if [ -z "${MIHOMO_VER:-}" ]; then
  MIHOMO_VER="$(curl -fsSL "https://api.github.com/repos/MetaCubeX/mihomo/releases/latest" | python3 -c 'import json,sys; print(json.load(sys.stdin)["tag_name"])')"
fi
echo "[fetch-sidecars] 目标=${TARGET} Mihomo版本=${MIHOMO_VER}"
BASE_URL="https://github.com/MetaCubeX/mihomo/releases/download/${MIHOMO_VER}"
RULES_URL="https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest"
WINTUN_URL="https://www.wintun.net/builds/wintun-0.14.1.zip"
WINTUN_SHA256="07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"

fetch_wintun() {
  local tmpz
  tmpz="$(mktemp /tmp/wintun-XXXXXX.zip)"
  trap 'rm -f "$tmpz"' RETURN
  curl -fsSL -o "$tmpz" "$WINTUN_URL"
  local actual
  actual="$(shasum -a 256 "$tmpz" | awk '{print $1}')"
  if [ "$actual" != "$WINTUN_SHA256" ]; then
    echo "错误: wintun-0.14.1.zip SHA-256 校验失败（期望 ${WINTUN_SHA256}，实际 ${actual}）" >&2
    exit 1
  fi
  unzip -p "$tmpz" "wintun/bin/amd64/wintun.dll" > "${RES_DIR}/wintun.dll"
  file "${RES_DIR}/wintun.dll" | grep -qi "PE32+" || {
    echo "错误: wintun.dll 不是有效 PE32+ 文件" >&2
    exit 1
  }
  echo "[fetch-sidecars] wintun.dll (amd64) SHA-256 校验通过"
}

fetch_mihomo() {
  local t="$1"
  case "$t" in
    macos-arm64)
      curl -fsSL "${BASE_URL}/mihomo-darwin-arm64-${MIHOMO_VER}.gz" | gzip -d > "${BIN_DIR}/mihomo-aarch64-apple-darwin"
      chmod 755 "${BIN_DIR}/mihomo-aarch64-apple-darwin"
      ;;
    macos-x64)
      curl -fsSL "${BASE_URL}/mihomo-darwin-amd64-compatible-${MIHOMO_VER}.gz" | gzip -d > "${BIN_DIR}/mihomo-x86_64-apple-darwin"
      chmod 755 "${BIN_DIR}/mihomo-x86_64-apple-darwin"
      ;;
    win-x64)
      local tmpz
      tmpz="$(mktemp /tmp/mihomo-win-XXXXXX.zip)"
      trap 'rm -f "$tmpz"' RETURN
      local asset_url="${BASE_URL}/mihomo-windows-amd64-compatible-${MIHOMO_VER}.zip"
      curl -fsSL -o "$tmpz" "$asset_url"
      local exe_entry
      exe_entry="$(unzip -Z1 "$tmpz" | grep -E 'mihomo.*\.exe$' | head -n 1)"
      if [ -z "$exe_entry" ]; then
        echo "错误: zip 内未找到 mihomo*.exe" >&2
        exit 1
      fi
      unzip -p "$tmpz" "$exe_entry" > "${BIN_DIR}/mihomo-x86_64-pc-windows-msvc.exe"
      file "${BIN_DIR}/mihomo-x86_64-pc-windows-msvc.exe" | grep -qi "PE32+" || {
        echo "错误: mihomo-x86_64-pc-windows-msvc.exe 不是有效 PE32+ 文件" >&2
        exit 1
      }
      echo "[fetch-sidecars] 已拉取并校验 ${exe_entry} -> mihomo-x86_64-pc-windows-msvc.exe"
      fetch_wintun
      ;;
    *)
      echo "未知目标: $t" >&2
      exit 2
      ;;
  esac
}

if [ "$TARGET" = "all" ]; then
  fetch_mihomo macos-arm64
  fetch_mihomo macos-x64
  fetch_mihomo win-x64
else
  fetch_mihomo "$TARGET"
fi

for geo in geoip.dat geosite.dat ASN.mmdb Country.mmdb; do
  if [ "${FORCE_GEO:-0}" = "1" ] || [ ! -s "${RES_DIR}/${geo}" ]; then
    if curl -fsSL -o "${RES_DIR}/${geo}" "${RULES_URL}/${geo}"; then
      echo "[fetch-sidecars] 已更新 ${geo}"
    fi
  fi
done

echo "[fetch-sidecars] 完成 (${TARGET})"
