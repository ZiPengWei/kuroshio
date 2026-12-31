#!/usr/bin/env bash
set -euo pipefail

# 在 macOS 本机一键构建 Kuroshio Electron 双端安装包（macOS arm64 .dmg/.zip + Windows x64 NSIS .exe）
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
DESKTOP_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
RUST_DIR="${DESKTOP_DIR}/rust"
REPO_ROOT="$(cd "${DESKTOP_DIR}/../.." && pwd)"
BIN_DIR="${RUST_DIR}/binaries"
OUT_DIR="${REPO_ROOT}/dist/desktop"

export PATH="${HOME}/.cargo/bin:/usr/bin:/bin:/opt/homebrew/bin:${PATH}"

MODE="${1:---all}"
mkdir -p "$BIN_DIR" "$OUT_DIR"

log() {
  printf '[build-desktop] %s\n' "$*"
}

sha_file() {
  local f="$1"
  shasum -a 256 "$f" | awk -v base="$(basename "$f")" '{print $1 "  " base}' > "${f}.sha256"
}

build_macos() {
  if [ ! -f "${BIN_DIR}/mihomo-aarch64-apple-darwin" ]; then
    echo "错误: 缺少 macOS arm64 侧车 mihomo-aarch64-apple-darwin，请先运行 bash scripts/fetch-sidecars.sh --target macos-arm64" >&2
    exit 1
  fi

  log "开始构建 macOS arm64 Rust 引擎（kuroshio-daemon + kuroshio-service）..."
  (cd "$RUST_DIR" && cargo build --release -p kuroshio-daemon -p kuroshio-service --target aarch64-apple-darwin)
  cp -f "${RUST_DIR}/target/aarch64-apple-darwin/release/kuroshio-daemon" \
    "${BIN_DIR}/kuroshio-daemon-aarch64-apple-darwin"
  cp -f "${RUST_DIR}/target/aarch64-apple-darwin/release/kuroshio-service" \
    "${BIN_DIR}/kuroshio-service-aarch64-apple-darwin"
  chmod 755 "${BIN_DIR}/kuroshio-daemon-aarch64-apple-darwin" \
    "${BIN_DIR}/kuroshio-service-aarch64-apple-darwin"

  log "开始构建前端与 Electron macOS arm64 应用..."
  local eb_args=(--mac dir --arm64)
  if [ -d "${DESKTOP_DIR}/node_modules/electron/dist/Electron.app" ]; then
    eb_args+=("-c.electronDist=${DESKTOP_DIR}/node_modules/electron/dist")
  fi
  (cd "$DESKTOP_DIR" && pnpm run build && pnpm exec electron-builder "${eb_args[@]}")

  local app_path="${DESKTOP_DIR}/release/mac-arm64/Kuroshio.app"
  if [ ! -d "$app_path" ]; then
    echo "错误: 未找到打包产物 ${app_path}" >&2
    exit 1
  fi

  local app_ver
  app_ver="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "${app_path}/Contents/Info.plist" 2>/dev/null || echo 'unknown')"
  log "Kuroshio.app CFBundleShortVersionString=${app_ver}"

  chmod 755 "${app_path}/Contents/Resources/bin/"* 2>/dev/null || true

  log "执行 ad-hoc 签名与严格校验..."
  /usr/bin/codesign --force --deep --sign - "$app_path"
  /usr/bin/codesign --verify --deep --strict "$app_path"

  local dmg_out="${OUT_DIR}/Kuroshio-Desktop-macOS-arm64.dmg"
  local zip_out="${OUT_DIR}/Kuroshio-Desktop-macOS-arm64.zip"
  local stage_dir
  stage_dir="$(mktemp -d /tmp/kuroshio-dmg-XXXXXX)"
  /usr/bin/ditto "$app_path" "${stage_dir}/Kuroshio.app"
  ln -s /Applications "${stage_dir}/Applications"

  rm -f "$dmg_out" "$zip_out"
  /usr/bin/hdiutil create -volname "Kuroshio" -srcfolder "$stage_dir" -ov -format UDZO "$dmg_out" >/dev/null
  /usr/bin/ditto -c -k --sequesterRsrc --keepParent "$app_path" "$zip_out"
  rm -rf "$stage_dir"

  sha_file "$dmg_out"
  sha_file "$zip_out"
  log "macOS arm64 产物就绪: ${dmg_out}, ${zip_out}"
}

build_windows() {
  if [ ! -f "${BIN_DIR}/mihomo-x86_64-pc-windows-msvc.exe" ]; then
    echo "错误: 缺少 Windows 侧车 mihomo-x86_64-pc-windows-msvc.exe，请先运行 bash scripts/fetch-sidecars.sh --target win-x64" >&2
    exit 1
  fi
  if [ ! -f "${RUST_DIR}/resources/wintun.dll" ]; then
    echo "错误: 缺少 Windows 资源 resources/wintun.dll，请先运行 bash scripts/fetch-sidecars.sh --target win-x64" >&2
    exit 1
  fi

  log "开始交叉编译 Windows x64 Rust 引擎（kuroshio-daemon.exe + kuroshio-service.exe）..."
  (export PATH="${HOME}/.cargo/bin:/opt/homebrew/opt/llvm/bin:/usr/bin:/bin:/opt/homebrew/bin:${PATH}" && \
    cd "$RUST_DIR" && \
    cargo xwin build --release -p kuroshio-daemon -p kuroshio-service --target x86_64-pc-windows-msvc)
  cp -f "${RUST_DIR}/target/x86_64-pc-windows-msvc/release/kuroshio-daemon.exe" \
    "${BIN_DIR}/kuroshio-daemon-x86_64-pc-windows-msvc.exe"
  cp -f "${RUST_DIR}/target/x86_64-pc-windows-msvc/release/kuroshio-service.exe" \
    "${BIN_DIR}/kuroshio-service-x86_64-pc-windows-msvc.exe"
  file "${BIN_DIR}/kuroshio-daemon-x86_64-pc-windows-msvc.exe" | grep -qi "PE32+" || {
    echo "错误: kuroshio-daemon-x86_64-pc-windows-msvc.exe 不是有效 PE32+ 文件" >&2
    exit 1
  }
  file "${BIN_DIR}/kuroshio-service-x86_64-pc-windows-msvc.exe" | grep -qi "PE32+" || {
    echo "错误: kuroshio-service-x86_64-pc-windows-msvc.exe 不是有效 PE32+ 文件" >&2
    exit 1
  }

  log "开始构建 Electron Windows x64 NSIS 安装包..."
  rm -f "${DESKTOP_DIR}/release/"*Setup*.exe "${DESKTOP_DIR}/release/"*Setup*.exe.blockmap "${DESKTOP_DIR}/release/"*setup*.exe
  (cd "$DESKTOP_DIR" && pnpm run build && pnpm exec electron-builder --win nsis --x64)

  local setup_exe
  setup_exe="$(find "${DESKTOP_DIR}/release" -maxdepth 1 -type f \( -name '*Setup*.exe' -o -name '*setup*.exe' \) | head -n 1)"
  if [ -z "$setup_exe" ]; then
    echo "错误: 未找到 NSIS 安装包于 ${DESKTOP_DIR}/release" >&2
    exit 1
  fi

  local win_out="${OUT_DIR}/Kuroshio-Desktop-Windows-x64-setup.exe"
  cp -f "$setup_exe" "$win_out"
  file "$win_out" | grep -qi "PE32" || {
    echo "错误: 输出安装包不是有效 Windows PE 文件" >&2
    exit 1
  }
  sha_file "$win_out"
  log "Windows x64 安装包就绪: ${win_out}"
}

case "$MODE" in
  --macos) build_macos ;;
  --windows) build_windows ;;
  --all)
    build_macos
    build_windows
    ;;
  *)
    echo "用法: $0 [--macos|--windows|--all]" >&2
    exit 2
    ;;
esac

log "全部构建产物清单:"
ls -lh "$OUT_DIR"
