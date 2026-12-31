#!/usr/bin/env bash
# 本机一键全量构建与发布 GitHub Release（Kuroshio-Desktop 双端 + Linux 静态 musl + 确定性服务端升级包）。
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

usage() {
  cat <<'EOF'
用法:
  bash scripts/release_local.sh [vX.Y.Z] [选项]

说明:
  在 macOS 本机并行构建全部 12 份 Kuroshio 发布资产并直接上传至 GitHub Release：
    - Kuroshio-Desktop-macOS-<arch>.{dmg,zip} 及 .sha256
    - Kuroshio-Desktop-Windows-x64-setup.exe 及 .sha256
    - kuroshio-console-linux-{x86_64,aarch64} 及 .sha256
    - kuroshio-server-bundle.tar.gz 及 .sha256

参数:
  vX.Y.Z          目标发布标签；省略时自动读取 kuroshio_lib/__init__.py 中的 __version__

选项:
  --build-only    仅执行校验与本地构建，不上传 GitHub Release（保留输出目录）
  --skip-tests    跳过测试门禁（仅供快速构建干跑使用）
  --out <dir>     指定输出暂存目录（默认 /tmp/kuroshio-release-<tag>）
  --keep-out      上传完成后保留输出目录
  --draft         新建 Release 时标记为 Draft 草稿
  -h, --help      显示本帮助信息
EOF
}

log() {
  printf '[release-local] %s\n' "$*"
}

die() {
  printf '[release-local] 错误: %s\n' "$*" >&2
  exit 1
}

TAG=""
BUILD_ONLY=0
SKIP_TESTS=0
OUT_DIR=""
KEEP_OUT=0
DRAFT=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --build-only) BUILD_ONLY=1; shift ;;
    --skip-tests) SKIP_TESTS=1; shift ;;
    --keep-out) KEEP_OUT=1; shift ;;
    --draft) DRAFT=1; shift ;;
    --out)
      if [ "$#" -lt 2 ]; then
        die "--out 需要目录参数"
      fi
      OUT_DIR="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    -*)
      die "未知选项: $1（使用 --help 查看用法）"
      ;;
    *)
      if [ -n "$TAG" ]; then
        die "多余的位置参数: $1（仅支持单个版本号标签 vX.Y.Z）"
      fi
      TAG="$1"
      shift
      ;;
  esac
done

if [ "$(uname -s)" != "Darwin" ]; then
  die "本脚本仅支持在 macOS 本机执行（构建 Kuroshio.app 需要 codesign/hdiutil 及交叉编译环境）"
fi

ARCH="$(uname -m)"
if [ "$ARCH" != "arm64" ]; then
  die "当前 Kuroshio-Desktop macOS 打包目标仅支持 Apple Silicon (arm64)，当前架构: ${ARCH}"
fi

cd "$REPO_ROOT"

if [ -z "$TAG" ]; then
  AUTO_VER="$(python3 -c '
import re
from pathlib import Path
text = Path("kuroshio_lib/__init__.py").read_text(encoding="utf-8")
m = re.search(r"__version__\s*=\s*\"([^\"]+)\"", text)
if not m:
    raise SystemExit(1)
print(m.group(1))
')" || die "无法从 kuroshio_lib/__init__.py 读取 __version__"
  TAG="v${AUTO_VER}"
fi

if [[ ! "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  die "标签格式无效: ${TAG}（必须匹配 ^v[0-9]+\.[0-9]+\.[0-9]+$）"
fi

BARE_VER="${TAG#v}"
DEFAULT_OUT_DIR="/tmp/kuroshio-release-${TAG}"
USING_DEFAULT_OUT=0
if [ -z "$OUT_DIR" ]; then
  OUT_DIR="$DEFAULT_OUT_DIR"
  USING_DEFAULT_OUT=1
fi
ASSETS_DIR="${OUT_DIR}/assets"
LOGS_DIR="${OUT_DIR}/logs"
NOTES_FILE="${OUT_DIR}/release-notes.md"

log "目标版本: ${TAG}（输出目录: ${OUT_DIR}）"

# 1. 版本一致性与 CHANGELOG 预检
log "校验各处版本号与 CHANGELOG.md 一致性..."
python3 - "$BARE_VER" <<'PY'
import json
import re
import sys
from pathlib import Path

target = sys.argv[1]
errors = []

def check_regex(path_str: str, pattern: str, label: str, required: bool = True) -> None:
    path = Path(path_str)
    if not path.is_file():
        errors.append(f"缺少文件: {path_str}")
        return
    text = path.read_text(encoding="utf-8")
    matches = re.findall(pattern, text, flags=re.MULTILINE)
    if not matches:
        if required:
            errors.append(f"{path_str} 未找到 {label}")
        return
    for val in matches:
        if val != target:
            errors.append(f"{path_str} 中的 {label} 为 {val}，预期 {target}")

def check_cargo_package_version(path_str: str) -> None:
    path = Path(path_str)
    if not path.is_file():
        errors.append(f"缺少文件: {path_str}")
        return
    in_pkg = False
    found = None
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            in_pkg = (stripped == "[package]")
            continue
        if in_pkg:
            m = re.match(r'^version\s*=\s*"([^"]+)"', stripped)
            if m:
                found = m.group(1)
                break
    if found is None:
        errors.append(f"{path_str} [package] 未找到 version")
    elif found != target:
        errors.append(f"{path_str} [package].version 为 {found}，预期 {target}")

check_regex("kuroshio_lib/__init__.py", r'^__version__\s*=\s*"([^"]+)"', "__version__")
check_cargo_package_version("console-rs/Cargo.toml")
check_cargo_package_version("client/desktop/rust/crates/kuroshio-core/Cargo.toml")
check_cargo_package_version("client/desktop/rust/crates/kuroshio-daemon/Cargo.toml")
check_cargo_package_version("client/desktop/rust/crates/kuroshio-service/Cargo.toml")

pkg_json_path = Path("client/desktop/package.json")
if not pkg_json_path.is_file():
    errors.append("缺少文件: client/desktop/package.json")
else:
    pkg_ver = json.loads(pkg_json_path.read_text(encoding="utf-8")).get("version")
    if pkg_ver != target:
        errors.append(f"client/desktop/package.json version 为 {pkg_ver}，预期 {target}")
html_path = Path("console-rs/index.html")
if html_path.is_file():
    html_text = html_path.read_text(encoding="utf-8")
    for elem_id in ("verPill", "updCurVer"):
        m = re.search(rf'id="{elem_id}"[^>]*>v([0-9]+\.[0-9]+\.[0-9]+)<', html_text)
        if m and m.group(1) != target:
            errors.append(f"console-rs/index.html #{elem_id} 为 v{m.group(1)}，预期 v{target}")

changelog = Path("CHANGELOG.md")
if not changelog.is_file():
    errors.append("缺少文件: CHANGELOG.md")
else:
    cl_text = changelog.read_text(encoding="utf-8")
    candidates = {target, f"v{target}"}
    headers = re.findall(r'^##\s+\[([^\]]+)\]', cl_text, flags=re.MULTILINE)
    if not any(h.strip() in candidates for h in headers):
        errors.append(f"CHANGELOG.md 中未找到 ## [{target}] 或 ## [v{target}] 章节")

if errors:
    for err in errors:
        print(f"[release-local] 版本校验失败: {err}", file=sys.stderr)
    raise SystemExit(1)

print(f"[release-local] 版本校验通过: v{target}")
PY

# 2. 发布前测试门禁
if [ "$SKIP_TESTS" -eq 0 ]; then
  log "执行发布前全量校验与测试门禁..."
  python3 scripts/check_secrets.py
  python3 -m py_compile deploy.py kuroshio_lib/*.py server/landing/*.py server/relay/*.py client/*.py scripts/*.py tests/*.py
  python3 -m unittest discover -s tests -p 'test_*.py'
  node -e '
    const fs = require("fs");
    const html = fs.readFileSync("console-rs/index.html", "utf8");
    const scripts = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/gi)];
    if (scripts.length === 0) process.exit(1);
    for (const m of scripts) new Function(m[1]);
    console.log(`index.html JS syntax OK (${scripts.length} script block(s))`);
  '
  cargo test --manifest-path console-rs/Cargo.toml
  bash -n client/desktop/scripts/build-desktop.sh
  (
    cd client/desktop
    node --test tests/*.test.cjs
    node --check electron/main.cjs
    node --check electron/trayMenu.cjs
    node --check electron/preload.cjs
    pnpm exec tsc --noEmit
  )
  cargo test --manifest-path client/desktop/rust/Cargo.toml --workspace
  (
    cd hub-cf
    npm run typecheck
    npm test
  )
else
  log "已按 --skip-tests 跳过测试门禁"
fi

# 3. 准备隔离暂存目录
rm -rf "$OUT_DIR"
mkdir -p "$ASSETS_DIR" "$LOGS_DIR"

# 4. 三路并行构建全部 12 份发布资产
log "并行构建 Kuroshio-Desktop（macOS arm64 + Windows x64）、Linux 静态 musl 二进制与服务端升级包..."

(
  set -euo pipefail
  bash client/desktop/scripts/build-desktop.sh --all
  cp "dist/desktop/Kuroshio-Desktop-macOS-${ARCH}.dmg" "${ASSETS_DIR}/"
  cp "dist/desktop/Kuroshio-Desktop-macOS-${ARCH}.dmg.sha256" "${ASSETS_DIR}/"
  cp "dist/desktop/Kuroshio-Desktop-macOS-${ARCH}.zip" "${ASSETS_DIR}/"
  cp "dist/desktop/Kuroshio-Desktop-macOS-${ARCH}.zip.sha256" "${ASSETS_DIR}/"
  cp "dist/desktop/Kuroshio-Desktop-Windows-x64-setup.exe" "${ASSETS_DIR}/"
  cp "dist/desktop/Kuroshio-Desktop-Windows-x64-setup.exe.sha256" "${ASSETS_DIR}/"
) >"${LOGS_DIR}/desktop.log" 2>&1 &
PID_DESKTOP=$!

(
  set -euo pipefail
  # 两个 musl target 同槽串行，避免争抢 console-rs/target/.cargo-lock
  for pair in "x86_64-unknown-linux-musl:x86_64" "aarch64-unknown-linux-musl:aarch64"; do
    target="${pair%%:*}"
    out_arch="${pair##*:}"
    bash scripts/build_musl.sh "$target"
    out_name="kuroshio-console-linux-${out_arch}"
    cp "console-rs/target/${target}/release/kuroshio-console" "${ASSETS_DIR}/${out_name}"
    chmod 755 "${ASSETS_DIR}/${out_name}"
    (
      cd "$ASSETS_DIR"
      shasum -a 256 "$out_name" > "${out_name}.sha256"
    )
  done
) >"${LOGS_DIR}/musl.log" 2>&1 &
PID_MUSL=$!

(
  set -euo pipefail
  python3 - "$BARE_VER" "$ASSETS_DIR" <<'PY'
import io
import os
import sys
import tarfile
from pathlib import Path

bare_ver = sys.argv[1]
assets_dir = Path(sys.argv[2])
bundle_path = assets_dir / "kuroshio-server-bundle.tar.gz"
excluded_names = {"__pycache__", ".DS_Store"}
excluded_suffixes = (".pyc", ".pyo")

def is_excluded(rel_path: Path) -> bool:
    for part in rel_path.parts:
        if part in excluded_names or part.startswith("._"):
            return True
    name = rel_path.name
    return name.endswith(excluded_suffixes)

entries = []
for top in ("server/landing", "server/relay", "kuroshio_lib"):
    root = Path(top)
    if not root.is_dir():
        raise SystemExit(f"缺少目录: {top}")
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dp = Path(dirpath)
        # 检查并剪枝排除目录，拒绝软链接目录
        kept_dirs = []
        for d in sorted(dirnames):
            cand = dp / d
            if cand.is_symlink():
                raise SystemExit(f"拒绝打包软链接目录: {cand}")
            if not is_excluded(cand):
                kept_dirs.append(d)
                entries.append(cand)
        dirnames[:] = kept_dirs
        for f in sorted(filenames):
            cand = dp / f
            if cand.is_symlink():
                raise SystemExit(f"拒绝打包软链接文件: {cand}")
            if not is_excluded(cand):
                entries.append(cand)

index_html = Path("console-rs/index.html")
if not index_html.is_file() or index_html.is_symlink():
    raise SystemExit("缺少或非法文件: console-rs/index.html")
entries.append(index_html)

# 确保父目录先于文件出现并按路径字典序确定性排列
all_dirs = set()
files = []
for p in entries:
    for parent in p.parents:
        if str(parent) != ".":
            all_dirs.add(parent)
    if p.is_dir():
        all_dirs.add(p)
    else:
        files.append(p)

def make_info(name: str, is_dir: bool, size: int = 0, mode: int = 0o644) -> tarfile.TarInfo:
    ti = tarfile.TarInfo(name=name)
    ti.uid = 0
    ti.gid = 0
    ti.uname = "root"
    ti.gname = "root"
    ti.mtime = 0
    if is_dir:
        ti.type = tarfile.DIRTYPE
        ti.mode = 0o755
        ti.size = 0
    else:
        ti.type = tarfile.REGTYPE
        ti.mode = mode
        ti.size = size
    return ti

with tarfile.open(bundle_path, mode="w:gz", format=tarfile.GNU_FORMAT) as tf:
    ver_bytes = f"{bare_ver}\n".encode("utf-8")
    tf.addfile(make_info("VERSION", is_dir=False, size=len(ver_bytes), mode=0o644), io.BytesIO(ver_bytes))
    for d in sorted(all_dirs, key=lambda p: p.as_posix()):
        tf.addfile(make_info(d.as_posix(), is_dir=True))
    for f in sorted(set(files), key=lambda p: p.as_posix()):
        raw = f.read_bytes()
        st_mode = f.stat().st_mode
        file_mode = 0o755 if (st_mode & 0o111) else 0o644
        tf.addfile(make_info(f.as_posix(), is_dir=False, size=len(raw), mode=file_mode), io.BytesIO(raw))

print(f"Packed {len(files) + 1} files into {bundle_path.name}")
PY
  (
    cd "$ASSETS_DIR"
    shasum -a 256 kuroshio-server-bundle.tar.gz > kuroshio-server-bundle.tar.gz.sha256
  )
) >"${LOGS_DIR}/bundle.log" 2>&1 &
PID_BUNDLE=$!

FAILED=0
wait_job() {
  local label="$1"
  local pid="$2"
  local logfile="$3"
  local rc=0
  wait "$pid" || rc=$?
  if [ "$rc" -ne 0 ]; then
    FAILED=1
    printf '[release-local] 构建失败: %s (exit=%d)，日志末尾如下：\n' "$label" "$rc" >&2
    tail -n 80 "$logfile" >&2 || true
  else
    log "构建完成: ${label}"
  fi
}

wait_job "Kuroshio-Desktop (macOS ${ARCH} + Windows x64)" "$PID_DESKTOP" "${LOGS_DIR}/desktop.log"
wait_job "Linux static musl (x86_64/aarch64)" "$PID_MUSL" "${LOGS_DIR}/musl.log"
wait_job "Server bundle (tar.gz)" "$PID_BUNDLE" "${LOGS_DIR}/bundle.log"

if [ "$FAILED" -ne 0 ]; then
  die "存在构建失败项，请查看日志目录: ${LOGS_DIR}"
fi

# 5. 本地资产数量、校验和与服务端包内容自检
EXPECTED_FILES=(
  "Kuroshio-Desktop-macOS-${ARCH}.dmg"
  "Kuroshio-Desktop-macOS-${ARCH}.dmg.sha256"
  "Kuroshio-Desktop-macOS-${ARCH}.zip"
  "Kuroshio-Desktop-macOS-${ARCH}.zip.sha256"
  "Kuroshio-Desktop-Windows-x64-setup.exe"
  "Kuroshio-Desktop-Windows-x64-setup.exe.sha256"
  "kuroshio-console-linux-x86_64"
  "kuroshio-console-linux-x86_64.sha256"
  "kuroshio-console-linux-aarch64"
  "kuroshio-console-linux-aarch64.sha256"
  "kuroshio-server-bundle.tar.gz"
  "kuroshio-server-bundle.tar.gz.sha256"
)

ACTUAL_COUNT="$(find "$ASSETS_DIR" -maxdepth 1 -type f | wc -l | tr -d ' ')"
if [ "$ACTUAL_COUNT" != "12" ]; then
  ls -la "$ASSETS_DIR" >&2
  die "资产数量异常: 预期 12 份，实际 ${ACTUAL_COUNT} 份"
fi

for f in "${EXPECTED_FILES[@]}"; do
  [ -f "${ASSETS_DIR}/${f}" ] || die "缺少预期资产: ${f}"
done

log "校验全部 SHA-256 校验和..."
(
  cd "$ASSETS_DIR"
  shasum -a 256 -c ./*.sha256
)

log "校验 kuroshio-server-bundle.tar.gz 内容安全性与完整性..."
python3 - "${ASSETS_DIR}/kuroshio-server-bundle.tar.gz" "$BARE_VER" <<'PY'
import sys
import tarfile
from pathlib import Path, PurePosixPath

bundle = Path(sys.argv[1])
bare_ver = sys.argv[2]
required = {"VERSION", "console-rs/index.html", "kuroshio_lib/__init__.py"}
seen = set()

with tarfile.open(bundle, mode="r:gz") as tf:
    for m in tf.getmembers():
        if m.issym() or m.islnk() or not (m.isfile() or m.isdir()):
            raise SystemExit(f"非法 tar 条目类型: {m.name}")
        p = PurePosixPath(m.name)
        if p.is_absolute() or ".." in p.parts:
            raise SystemExit(f"非法 tar 路径: {m.name}")
        for part in p.parts:
            if part in {"__pycache__", ".DS_Store"} or part.startswith("._"):
                raise SystemExit(f"包含禁止的垃圾文件: {m.name}")
        if m.name.endswith((".pyc", ".pyo")):
            raise SystemExit(f"包含禁止的字节码文件: {m.name}")
        seen.add(m.name)
    ver_content = tf.extractfile("VERSION").read().decode("utf-8").strip()
    if ver_content != bare_ver:
        raise SystemExit(f"VERSION 内容为 {ver_content}，预期 {bare_ver}")

missing = required - seen
if missing:
    raise SystemExit(f"服务端升级包缺少必要文件: {sorted(missing)}")
print(f"[release-local] server bundle 校验通过（{len(seen)} 条目）")
PY

python3 scripts/extract_release_notes.py "$TAG" > "$NOTES_FILE"
log "已生成双语 Release Notes: ${NOTES_FILE}"
ls -lh "$ASSETS_DIR"

if [ "$BUILD_ONLY" -eq 1 ]; then
  log "已完成本地全量构建与校验（--build-only），资产目录: ${ASSETS_DIR}"
  exit 0
fi

# 6. 上传至 GitHub Release
command -v gh >/dev/null 2>&1 || die "未找到 gh CLI，请先安装并登录 GitHub CLI"
gh auth status >/dev/null 2>&1 || die "gh CLI 未登录，请先执行 gh auth login"

git rev-parse -q --verify "refs/tags/${TAG}" >/dev/null 2>&1 || die "本地不存在 tag ${TAG}，请先创建并推送 tag 后再发布"
REMOTE_TAG_LINE="$(git ls-remote --tags origin "refs/tags/${TAG}" || true)"
[ -n "$REMOTE_TAG_LINE" ] || die "远端 origin 尚未推送 tag ${TAG}，请先执行 git push origin ${TAG}"

if gh release view "$TAG" >/dev/null 2>&1; then
  log "Release ${TAG} 已存在，覆盖上传资产并同步正文..."
  gh release upload "$TAG" "${ASSETS_DIR}"/* --clobber
  gh release edit "$TAG" --title "Kuroshio ${TAG}" --notes-file "$NOTES_FILE"

  # 上传成功后自动清理不在 EXPECTED_FILES 中的过期资产（例如已淘汰的旧版客户端包）
  EXISTING_JSON="$(gh release view "$TAG" --json assets)"
  STALE_ASSETS="$(python3 -c '
import json, sys
expected = set(sys.argv[2:])
data = json.loads(sys.argv[1])
for asset in data.get("assets") or []:
    name = asset.get("name") or ""
    if name and name not in expected:
        print(name)
' "$EXISTING_JSON" "${EXPECTED_FILES[@]}")"
  if [ -n "$STALE_ASSETS" ]; then
    while IFS= read -r old_name; do
      [ -z "$old_name" ] && continue
      log "清理过期资产: ${old_name}"
      gh release delete-asset "$TAG" "$old_name" --yes
    done <<< "$STALE_ASSETS"
  fi
else
  log "创建并发布 GitHub Release ${TAG}..."
  CREATE_ARGS=("$TAG" "${ASSETS_DIR}"/* --title "Kuroshio ${TAG}" --notes-file "$NOTES_FILE")
  if [ "$DRAFT" -eq 1 ]; then
    CREATE_ARGS+=(--draft)
  fi
  gh release create "${CREATE_ARGS[@]}"
fi

log "核验 GitHub Release 线上资产..."
# 注意: gh 2.92.0 的 --json 不支持 isLatest 字段，Latest 状态通过 gh release list 单独查看
RELEASE_JSON="$(gh release view "$TAG" --json name,tagName,isDraft,isPrerelease,publishedAt,url,assets)"
python3 -c '
import json, sys
data = json.loads(sys.argv[1])
expected = set(sys.argv[2:])
assets = data.get("assets") or []
actual = {a.get("name") or "" for a in assets}
name = data.get("name")
url = data.get("url")
print(f"[release-local] Release: {name} ({url}), 资产数={len(assets)}")
if len(assets) != 12 or actual != expected:
    missing = sorted(expected - actual)
    extra = sorted(actual - expected)
    raise SystemExit(f"线上资产集合异常: 预期 {len(expected)} 份，实际 {len(assets)} 份; 缺少={missing}, 多余={extra}")
' "$RELEASE_JSON" "${EXPECTED_FILES[@]}"

gh release list --limit 3

if [ "$USING_DEFAULT_OUT" -eq 1 ] && [ "$KEEP_OUT" -eq 0 ]; then
  rm -rf "$OUT_DIR"
  log "已清理默认暂存目录: ${OUT_DIR}"
else
  log "已保留输出目录: ${OUT_DIR}"
fi

log "发布完成: Kuroshio ${TAG}"
