#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
RUST_DIR="${SCRIPT_DIR}/gateway-rs"
SWIFT_DIR="${SCRIPT_DIR}/swift-app"
BUILD_DIR="${REPO_ROOT}/dist/macos-app"
APP_NAME="Kuroshio Gateway.app"
STAGE_APP="${BUILD_DIR}/${APP_NAME}"
DEST_DIR="/Applications"
SKIP_RUST=0
NO_INSTALL=0
OFFLINE=0
PACKAGE=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --skip-rust) SKIP_RUST=1; shift ;;
    --no-install) NO_INSTALL=1; shift ;;
    --offline) OFFLINE=1; shift ;;
    --package) PACKAGE=1; shift ;;
    --dest)
      if [ "$#" -lt 2 ]; then
        echo "错误: --dest 需要目录参数" >&2
        exit 2
      fi
      DEST_DIR="$2"
      shift 2
      ;;
    *)
      echo "未知参数: $1 (支持 --skip-rust, --no-install, --dest <dir>, --offline, --package)" >&2
      exit 2
      ;;
  esac
done

log() {
  printf '[build-app] %s\n' "$*"
}

mkdir -p "$BUILD_DIR"

if [ "$SKIP_RUST" -eq 0 ]; then
  log "编译 release 版 Rust 网关引擎 (kuroshio-gatewayd)..."
  CARGO_ARGS=(build --release --manifest-path "${RUST_DIR}/Cargo.toml")
  if [ "$OFFLINE" -eq 1 ]; then
    CARGO_ARGS+=(--offline)
  fi
  cargo "${CARGO_ARGS[@]}"
fi

RUST_BIN="${RUST_DIR}/target/release/kuroshio-gatewayd"
if [ ! -x "$RUST_BIN" ]; then
  echo "错误: 未找到可执行文件 ${RUST_BIN}" >&2
  exit 1
fi

ARCH="$(uname -m)"
if [ "$ARCH" = "arm64" ]; then
  SWIFT_TARGET="arm64-apple-macosx14.0"
else
  SWIFT_TARGET="x86_64-apple-macosx14.0"
fi

log "渲染 AppIcon.icns 与菜单栏图标..."
ICONSET_DIR="${BUILD_DIR}/AppIcon.iconset"
ICNS_FILE="${BUILD_DIR}/AppIcon.icns"
LOGO_FILE="${REPO_ROOT}/assets/logo.png"
rm -rf "$ICONSET_DIR" "$ICNS_FILE" "${BUILD_DIR}/StatusBarIcon.png" "${BUILD_DIR}/StatusBarIcon@2x.png"
xcrun swift "${SWIFT_DIR}/render-icon.swift" "$ICONSET_DIR" "$LOGO_FILE" "$BUILD_DIR"
iconutil -c icns "$ICONSET_DIR" -o "$ICNS_FILE"
rm -rf "$ICONSET_DIR"

log "编译原生 SwiftUI 菜单栏 App (${SWIFT_TARGET})..."
SWIFT_BIN="${BUILD_DIR}/KuroshioGateway"
rm -f "$SWIFT_BIN"
xcrun swiftc -O -parse-as-library \
  -target "$SWIFT_TARGET" \
  -framework SwiftUI \
  -framework AppKit \
  -framework Foundation \
  "${SWIFT_DIR}/Sources/"*.swift \
  -o "$SWIFT_BIN"

log "组装 ${APP_NAME}..."
rm -rf "$STAGE_APP"
mkdir -p "${STAGE_APP}/Contents/MacOS" "${STAGE_APP}/Contents/Resources"
install -m 755 "$SWIFT_BIN" "${STAGE_APP}/Contents/MacOS/KuroshioGateway"
install -m 755 "$RUST_BIN" "${STAGE_APP}/Contents/MacOS/kuroshio-gatewayd"
install -m 644 "$ICNS_FILE" "${STAGE_APP}/Contents/Resources/AppIcon.icns"
install -m 644 "${BUILD_DIR}/StatusBarIcon.png" "${STAGE_APP}/Contents/Resources/StatusBarIcon.png"
install -m 644 "${BUILD_DIR}/StatusBarIcon@2x.png" "${STAGE_APP}/Contents/Resources/StatusBarIcon@2x.png"
rm -f "$SWIFT_BIN" "$ICNS_FILE" "${BUILD_DIR}/StatusBarIcon.png" "${BUILD_DIR}/StatusBarIcon@2x.png"

cat > "${STAGE_APP}/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>zh_CN</string>
  <key>CFBundleDisplayName</key>
  <string>Kuroshio 网关</string>
  <key>CFBundleExecutable</key>
  <string>KuroshioGateway</string>
  <key>CFBundleIconFile</key>
  <string>AppIcon</string>
  <key>CFBundleIdentifier</key>
  <string>io.kuroshio.gateway</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>Kuroshio Gateway</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>1.3.12</string>
  <key>CFBundleVersion</key>
  <string>15</string>
  <key>LSMinimumSystemVersion</key>
  <string>14.0</string>
  <key>LSUIElement</key>
  <true/>
  <key>NSHighResolutionCapable</key>
  <true/>
  <key>NSAppTransportSecurity</key>
  <dict>
    <key>NSAllowsLocalNetworking</key>
    <true/>
  </dict>
</dict>
</plist>
PLIST

log "执行 ad-hoc 代码签名..."
codesign --force --deep --sign - "$STAGE_APP"
codesign --verify --deep --strict "$STAGE_APP"

if [ "$PACKAGE" -eq 1 ]; then
  DMG_NAME="Kuroshio-Gateway-macOS-${ARCH}.dmg"
  ZIP_NAME="Kuroshio-Gateway-macOS-${ARCH}.zip"
  DMG_PATH="${BUILD_DIR}/${DMG_NAME}"
  ZIP_PATH="${BUILD_DIR}/${ZIP_NAME}"
  DMG_STAGE="${BUILD_DIR}/dmg-stage"

  log "打包 ${ZIP_NAME}..."
  rm -f "$ZIP_PATH" "${ZIP_PATH}.sha256"
  ditto -c -k --sequesterRsrc --keepParent "$STAGE_APP" "$ZIP_PATH"

  log "打包拖拽安装镜像 ${DMG_NAME}..."
  rm -rf "$DMG_STAGE" "$DMG_PATH" "${DMG_PATH}.sha256"
  mkdir -p "$DMG_STAGE"
  ditto "$STAGE_APP" "${DMG_STAGE}/${APP_NAME}"
  ln -s /Applications "${DMG_STAGE}/Applications"
  /usr/bin/hdiutil create -volname "Kuroshio Gateway" -srcfolder "$DMG_STAGE" -ov -format UDZO "$DMG_PATH" >/dev/null
  rm -rf "$DMG_STAGE"

  (
    cd "$BUILD_DIR"
    shasum -a 256 "$DMG_NAME" > "${DMG_NAME}.sha256"
    shasum -a 256 "$ZIP_NAME" > "${ZIP_NAME}.sha256"
  )
  log "发布包已生成：${DMG_PATH} / ${ZIP_PATH}"
fi

if [ "$NO_INSTALL" -eq 0 ]; then
  DEST_APP="${DEST_DIR%/}/${APP_NAME}"
  if [ ! -d "$DEST_DIR" ] || [ ! -w "$DEST_DIR" ]; then
    echo "错误: 目标目录 ${DEST_DIR} 不存在或不可写，无法安装 ${DEST_APP}" >&2
    exit 1
  fi
  log "安装至 ${DEST_APP}..."
  rm -rf "$DEST_APP"
  ditto "$STAGE_APP" "$DEST_APP"
  codesign --verify --deep --strict "$DEST_APP"
  log "安装完成：${DEST_APP}"
  ls -lh "${DEST_APP}/Contents/MacOS/KuroshioGateway" "${DEST_APP}/Contents/MacOS/kuroshio-gatewayd"
else
  log "已打包至 ${STAGE_APP} (--no-install)"
fi
