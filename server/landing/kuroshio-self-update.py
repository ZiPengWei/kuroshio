#!/usr/bin/env python3
"""Kuroshio (黑潮) 服务端全栈检查更新与原子自更新工具（纯 Python 3.9+ 标准库）。

职责：
  - --check [--json]       查询 GitHub Releases 最新版本，匹配当前架构资产，原子写 update-status.json
  - --apply [--version tag] [--force] [--json]
                           下载 -> SHA-256 强校验 -> ELF 魔数校验 -> 安全解压 -> 备份 -> 原子替换
                           -> 可选重渲染 clash-template.yaml 与刷新订阅 -> 重启服务 -> 健康检查 -> 失败自动回滚
  - --trigger-file <path>  由 root 级 kuroshio-self-update.path/service 触发，执行完无条件删除触发文件防死循环
"""

import argparse
import fcntl
import hashlib
import hmac
import json
import os
import platform
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path, PurePosixPath
from typing import Any, Dict, List, Optional, Tuple, Union

DEFAULT_UPDATE_REPO = "ZiPengWei/kuroshio"
VERSION_TAG_RE = re.compile(r"^v\d+\.\d+\.\d+(?:-[A-Za-z0-9.]+)?$")
SEMVER_CORE_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")
SEMVER_PRE_RE = re.compile(r"^[A-Za-z0-9]+(?:\.[A-Za-z0-9]+)*$")
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")

ALLOWED_API_HOSTS = ("api.github.com",)
ALLOWED_DOWNLOAD_HOSTS = (
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
)
LOOPBACK_HOSTS = ("127.0.0.1", "localhost")

_REDACT_PATTERNS = [
    (re.compile(r"/sub/[A-Za-z0-9_.-]+/"), "/sub/[REDACTED]/"),
    (re.compile(r"/rules/[A-Za-z0-9_.-]+/"), "/rules/[REDACTED]/"),
    (re.compile(r"(?i)(https?://)[^\s/@:]+:[^\s/@]+@"), r"\1[REDACTED]@"),
    (re.compile(r"(?i)(bearer\s+)[^\s\"']+"), r"\1[REDACTED]"),
    (
        re.compile(
            r"(?i)([\"']?(?:[a-z0-9_]*(?:token|key|password|secret|uuid|webhook)[a-z0-9_]*)[\"']?\s*[:=]\s*[\"']?)[^\s\"',;}]+"
        ),
        r"\1[REDACTED]",
    ),
]

MAX_API_BYTES = 2 * 1024 * 1024
MAX_SHA_BYTES = 4096
MAX_BIN_BYTES = 64 * 1024 * 1024
MAX_BUNDLE_BYTES = 32 * 1024 * 1024
MAX_EXTRACT_BYTES = 64 * 1024 * 1024
MAX_EXTRACT_MEMBERS = 500


def _base_dir() -> Path:
    raw = os.environ.get("KUROSHIO_UPDATE_BASE_DIR", "/").strip() or "/"
    return Path(raw)


def _bpath(rel: str) -> Path:
    return _base_dir() / rel.lstrip("/")


def _redact_text(text: str) -> str:
    out = str(text or "")
    for pat, repl in _REDACT_PATTERNS:
        out = pat.sub(repl, out)
    return out


def _parse_safe_url(url: str) -> Optional[urllib.parse.ParseResult]:
    if not isinstance(url, str):
        return None
    if not url or url != url.strip():
        return None
    if any(ord(ch) <= 0x1F or ord(ch) == 0x7F or ch.isspace() or ch == "\\" for ch in url):
        return None
    try:
        p = urllib.parse.urlparse(url)
        _ = p.port
    except ValueError:
        return None
    if not p.scheme or not p.netloc or not p.hostname:
        return None
    if p.username is not None or p.password is not None or "@" in p.netloc:
        return None
    return p


def _is_loopback_http(url: str) -> bool:
    p = _parse_safe_url(url)
    if p is None or p.scheme.lower() != "http":
        return False
    if (p.hostname or "").lower() not in LOOPBACK_HOSTS:
        return False
    return p.port is not None and 1 <= p.port <= 65535


def _is_allowed_health_url(url: str) -> bool:
    """健康检查仅允许无 userinfo、无控制字符的本机回环 HTTP URL。"""
    return _is_loopback_http(url)


def _is_allowed_release_page_url(url: str, test_mode: Optional[bool] = None) -> bool:
    p = _parse_safe_url(url)
    if p is None:
        return False
    if p.scheme.lower() == "https" and (p.hostname or "").lower() == "github.com" and p.port in (None, 443):
        return True
    tm = _is_test_mode() if test_mode is None else test_mode
    if tm and _is_loopback_http(url):
        return True
    return False


def _is_test_mode() -> bool:
    api_override = os.environ.get("KUROSHIO_UPDATE_API_URL", "").strip()
    if api_override and _is_loopback_http(api_override):
        return True
    return os.environ.get("KUROSHIO_UPDATE_ALLOW_LOOPBACK_HTTP", "") == "1"


def is_valid_version_tag(tag: str) -> bool:
    return bool(VERSION_TAG_RE.fullmatch((tag or "").strip()))


def normalize_tag(ver: str) -> str:
    s = (ver or "").strip()
    if not s:
        return "v0.0.0"
    return s if s.startswith("v") else f"v{s}"


def parse_semver(ver: str) -> Optional[Tuple[int, int, int, List[Union[int, str]]]]:
    s = (ver or "").strip()
    if s.startswith(("v", "V")):
        s = s[1:]
    if not s:
        return None
    if "-" in s:
        core, pre = s.split("-", 1)
    else:
        core, pre = s, ""
    m = SEMVER_CORE_RE.fullmatch(core)
    if not m:
        return None
    major, minor, patch = int(m.group(1)), int(m.group(2)), int(m.group(3))
    pre_parts: List[Union[int, str]] = []
    if pre:
        if not SEMVER_PRE_RE.fullmatch(pre):
            return None
        for seg in pre.split("."):
            pre_parts.append(int(seg) if seg.isdigit() else seg)
    return (major, minor, patch, pre_parts)


def is_newer_version(current: str, latest: str) -> bool:
    """严格 SemVer 2.0.0 比较，latest > current 时返回 True。"""
    cur_p = parse_semver(current)
    lat_p = parse_semver(latest)
    if cur_p is None or lat_p is None:
        return False
    if lat_p[:3] != cur_p[:3]:
        return lat_p[:3] > cur_p[:3]
    c_pre, l_pre = cur_p[3], lat_p[3]
    if not c_pre and not l_pre:
        return False
    if c_pre and not l_pre:
        return True
    if not c_pre and l_pre:
        return False
    for cp, lp in zip(c_pre, l_pre):
        if cp == lp:
            continue
        if isinstance(cp, int) and isinstance(lp, int):
            return lp > cp
        if isinstance(cp, int) and isinstance(lp, str):
            return True
        if isinstance(cp, str) and isinstance(lp, int):
            return False
        return str(lp) > str(cp)
    return len(l_pre) > len(c_pre)


def is_allowed_api_url(url: str, test_mode: Optional[bool] = None) -> bool:
    p = _parse_safe_url(url)
    if p is None:
        return False
    if p.scheme.lower() == "https" and (p.hostname or "").lower() in ALLOWED_API_HOSTS and p.port in (None, 443):
        return True
    tm = _is_test_mode() if test_mode is None else test_mode
    if tm and _is_loopback_http(url):
        return True
    return False


def is_allowed_download_url(url: str, test_mode: Optional[bool] = None) -> bool:
    p = _parse_safe_url(url)
    if p is None:
        return False
    if p.scheme.lower() == "https" and (p.hostname or "").lower() in ALLOWED_DOWNLOAD_HOSTS and p.port in (None, 443):
        return True
    tm = _is_test_mode() if test_mode is None else test_mode
    if tm and _is_loopback_http(url):
        return True
    return False


def _load_json(path: Path, default: Any = None) -> Any:
    try:
        if path.is_file():
            return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        pass
    return default


def atomic_write_bytes(path: Path, data: bytes, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.tmp.{os.getpid()}"
    try:
        with open(tmp, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def atomic_write_json(path: Path, payload: Dict[str, Any], mode: int = 0o644) -> None:
    body = (json.dumps(payload, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    atomic_write_bytes(path, body, mode=mode)


def detect_arch() -> str:
    raw = (os.environ.get("KUROSHIO_UPDATE_ARCH") or platform.machine() or "x86_64").strip().lower()
    if raw in ("aarch64", "arm64"):
        return "aarch64"
    if raw in ("x86_64", "amd64"):
        return "x86_64"
    raise RuntimeError(f"不支持的 CPU 架构: {raw}")


def _parse_listen_port(listen_addr: str) -> int:
    s = (listen_addr or "").strip()
    if ":" in s:
        try:
            p = int(s.rsplit(":", 1)[1])
            if 1 <= p <= 65535:
                return p
        except ValueError:
            pass
    return 10090


def load_env_context() -> Dict[str, Any]:
    console_cfg_path = _bpath("/etc/kuroshio/console-config.json")
    runtime_cfg_path = _bpath("/etc/kuroshio/cluster-runtime.json")
    console_cfg = _load_json(console_cfg_path, {}) or {}
    runtime_cfg = _load_json(runtime_cfg_path, {}) or {}

    repo = str(
        console_cfg.get("update_repo")
        or runtime_cfg.get("update_repo")
        or DEFAULT_UPDATE_REPO
    ).strip()
    if not REPO_RE.fullmatch(repo) or ".." in repo:
        repo = DEFAULT_UPDATE_REPO

    state_dir_raw = str(
        console_cfg.get("state_dir")
        or (runtime_cfg.get("paths") or {}).get("state_dir")
        or "/var/lib/kuroshio"
    ).strip()
    state_dir = _bpath(state_dir_raw)

    loopback_port = _parse_listen_port(str(console_cfg.get("listen_addr") or ""))
    rt_port = (runtime_cfg.get("paths") or {}).get("console_loopback_port")
    if isinstance(rt_port, int) and 1 <= rt_port <= 65535:
        loopback_port = rt_port

    console_bin = _bpath("/usr/local/bin/kuroshio-console")
    current_version = _detect_current_version(console_bin, console_cfg)

    return {
        "console_cfg_path": console_cfg_path,
        "runtime_cfg_path": runtime_cfg_path,
        "console_cfg": console_cfg,
        "runtime_cfg": runtime_cfg,
        "update_repo": repo,
        "current_version": current_version,
        "loopback_port": loopback_port,
        "state_dir": state_dir,
        "status_path": state_dir / "update-status.json",
        "rollback_dir": state_dir / "rollback" / "prev",
        "render_config_path": state_dir / "render-config.json",
        "lock_path": _bpath("/run/lock/kuroshio-self-update.lock"),
        "console_bin": console_bin,
        "console_index": _bpath(str(console_cfg.get("static_index") or "/usr/local/share/kuroshio-console/index.html")),
        "bin_dir": _bpath("/usr/local/bin"),
        "lib_dir": _bpath("/usr/local/lib/kuroshio/kuroshio_lib"),
        "clash_template": _bpath(str((runtime_cfg.get("paths") or {}).get("clash_template") or "/etc/sing-box/clash-template.yaml")),
        "update_cf_sub": _bpath(str((runtime_cfg.get("paths") or {}).get("update_sub_script") or "/usr/local/bin/update-cf-sub.py")),
    }


def _detect_current_version(console_bin: Path, console_cfg: Dict[str, Any]) -> str:
    if console_bin.is_file() and os.access(console_bin, os.X_OK):
        try:
            proc = subprocess.run(
                [str(console_bin), "--version"],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            if proc.returncode == 0:
                out = (proc.stdout or "").strip()
                m = re.search(r"(\d+\.\d+\.\d+(?:-[A-Za-z0-9.]+)?)", out)
                if m and parse_semver(m.group(1)):
                    return normalize_tag(m.group(1))
        except (OSError, subprocess.SubprocessError):
            pass
    cfg_ver = str(console_cfg.get("version") or "").strip()
    if cfg_ver and parse_semver(cfg_ver):
        return normalize_tag(cfg_ver)
    return "v0.0.0"


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, validator):
        super().__init__()
        self._validator = validator

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        abs_url = urllib.parse.urljoin(req.full_url, newurl)
        if not self._validator(abs_url):
            raise urllib.error.URLError(f"重定向目标 URL 被安全策略拒绝: {abs_url}")
        return super().redirect_request(req, fp, code, msg, headers, abs_url)


def _http_get_bytes(url: str, validator, max_bytes: int, timeout: float = 30.0, accept: str = "*/*") -> bytes:
    if not validator(url):
        raise ValueError(f"URL 不在允许白名单中: {url}")
    opener = urllib.request.build_opener(_SafeRedirectHandler(validator))
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "Kuroshio-Self-Updater/1.0",
            "Accept": accept,
        },
        method="GET",
    )
    with opener.open(req, timeout=timeout) as resp:
        chunks: List[bytes] = []
        total = 0
        while True:
            buf = resp.read(65536)
            if not buf:
                break
            total += len(buf)
            if total > max_bytes:
                raise RuntimeError(f"下载体积超过上限 ({max_bytes} bytes)")
            chunks.append(buf)
        return b"".join(chunks)


def build_release_api_url(update_repo: str, version_tag: Optional[str] = None) -> str:
    override = os.environ.get("KUROSHIO_UPDATE_API_URL", "").strip()
    if override:
        if version_tag:
            if "{tag}" in override:
                url = override.format(tag=urllib.parse.quote(version_tag, safe=""))
            elif override.rstrip("/").endswith("/releases/latest"):
                url = override.rstrip("/")[:-len("/releases/latest")] + f"/releases/tags/{urllib.parse.quote(version_tag, safe='')}"
            else:
                url = override
        else:
            url = override
    else:
        if version_tag:
            url = f"https://api.github.com/repos/{update_repo}/releases/tags/{urllib.parse.quote(version_tag, safe='')}"
        else:
            url = f"https://api.github.com/repos/{update_repo}/releases/latest"
    test_mode = _is_test_mode()
    if not is_allowed_api_url(url, test_mode=test_mode):
        raise ValueError(f"更新 API URL 不安全: {_redact_text(url)}")
    return url


def fetch_and_parse_release(ctx: Dict[str, Any], version_tag: Optional[str] = None) -> Dict[str, Any]:
    if version_tag and not is_valid_version_tag(version_tag):
        raise ValueError(f"目标版本号格式非法: {version_tag!r}")
    arch = detect_arch()
    test_mode = _is_test_mode()
    api_url = build_release_api_url(ctx["update_repo"], version_tag)
    raw = _http_get_bytes(
        api_url,
        lambda u: is_allowed_api_url(u, test_mode=test_mode),
        max_bytes=MAX_API_BYTES,
        timeout=15.0,
        accept="application/vnd.github+json",
    )
    release = json.loads(raw.decode("utf-8"))
    if not isinstance(release, dict):
        raise RuntimeError("Release API 返回格式非法")

    tag = str(release.get("tag_name") or "").strip()
    if not is_valid_version_tag(tag):
        raise RuntimeError(f"Release tag_name 格式非法: {tag!r}")

    assets = release.get("assets") or []
    asset_map: Dict[str, str] = {}
    for a in assets:
        if isinstance(a, dict) and a.get("name") and a.get("browser_download_url"):
            asset_map[str(a["name"])] = str(a["browser_download_url"])

    bin_name = f"kuroshio-console-linux-{arch}"
    bin_sha_name = f"{bin_name}.sha256"
    bundle_name = "kuroshio-server-bundle.tar.gz"
    bundle_sha_name = f"{bundle_name}.sha256"

    if bin_name not in asset_map or bin_sha_name not in asset_map:
        raise RuntimeError(f"Release {tag} 缺少匹配架构的资产: {bin_name} / {bin_sha_name}")

    bin_url = asset_map[bin_name]
    bin_sha_url = asset_map[bin_sha_name]
    if not is_allowed_download_url(bin_url, test_mode=test_mode) or not is_allowed_download_url(bin_sha_url, test_mode=test_mode):
        raise RuntimeError("资产下载地址不在 GitHub 白名单内")

    bundle_url = asset_map.get(bundle_name, "")
    bundle_sha_url = asset_map.get(bundle_sha_name, "")
    has_bundle = bool(bundle_url and bundle_sha_url)
    if has_bundle:
        if not is_allowed_download_url(bundle_url, test_mode=test_mode) or not is_allowed_download_url(bundle_sha_url, test_mode=test_mode):
            raise RuntimeError("服务端脚本包下载地址不在 GitHub 白名单内")

    body = str(release.get("body") or "")
    notes_preview = body[:1200]
    release_url = str(release.get("html_url") or "")
    if release_url and not _is_allowed_release_page_url(release_url, test_mode=test_mode):
        release_url = ""

    return {
        "tag_name": tag,
        "published_at": str(release.get("published_at") or ""),
        "release_url": release_url,
        "notes_preview": notes_preview,
        "arch": arch,
        "asset_name": bin_name,
        "asset_url": bin_url,
        "asset_sha256_url": bin_sha_url,
        "has_server_bundle": has_bundle,
        "bundle_name": bundle_name if has_bundle else "",
        "bundle_url": bundle_url if has_bundle else "",
        "bundle_sha256_url": bundle_sha_url if has_bundle else "",
    }


def verify_sha256_bytes(data: bytes, expected_text: str) -> None:
    first_line = (expected_text or "").strip().splitlines()
    if not first_line:
        raise ValueError("SHA-256 校验文件内容为空")
    digest_token = first_line[0].strip().split()[0].lower()
    if not SHA256_RE.fullmatch(digest_token):
        raise ValueError(f"SHA-256 校验文件格式非法: {digest_token!r}")
    actual = hashlib.sha256(data).hexdigest().lower()
    if not hmac.compare_digest(actual, digest_token):
        raise ValueError(f"SHA-256 校验失败: 期望 {digest_token[:12]}... 实际 {actual[:12]}...")


def verify_elf_magic(data: bytes) -> None:
    if len(data) < 4 or data[:4] != b"\x7fELF":
        raise ValueError("下载的 kuroshio-console 不是合法 ELF 可执行文件")


def _is_allowed_bundle_path(rel_posix: str) -> bool:
    p = PurePosixPath(rel_posix)
    if p.is_absolute() or ".." in p.parts or not p.parts:
        return False
    if any(part in ("__pycache__", ".git", ".DS_Store") for part in p.parts):
        return False
    if rel_posix.endswith((".pyc", ".pyo")):
        return False
    if rel_posix == "VERSION" or rel_posix == "console-rs/index.html":
        return True
    if p.parts[0] == "server" and len(p.parts) >= 2 and p.parts[1] in ("landing", "relay"):
        return True
    if p.parts[0] == "kuroshio_lib":
        return True
    return False


def safe_extract_bundle(bundle_path: Path, staging_dir: Path) -> List[str]:
    """安全解压 server-bundle.tar.gz：严禁路径穿越、绝对路径、软硬链接及设备节点。"""
    staging_root = staging_dir.resolve()
    staging_root.mkdir(parents=True, exist_ok=True)
    extracted: List[str] = []
    total_size = 0
    member_count = 0

    with tarfile.open(bundle_path, mode="r:gz") as tf:
        for member in tf.getmembers():
            member_count += 1
            if member_count > MAX_EXTRACT_MEMBERS:
                raise ValueError("压缩包成员数量超过安全上限")
            raw_name = member.name
            if not raw_name or "\x00" in raw_name or "\\" in raw_name:
                raise ValueError(f"压缩包包含非法文件名: {raw_name!r}")
            if raw_name.startswith("/"):
                raise ValueError(f"压缩包包含绝对路径: {raw_name!r}")
            if any(ord(ch) <= 0x1F or ord(ch) == 0x7F for ch in raw_name):
                raise ValueError(f"压缩包文件名包含控制字符: {raw_name!r}")
            raw_pp = PurePosixPath(raw_name)
            if raw_pp.is_absolute() or ".." in raw_pp.parts:
                raise ValueError(f"压缩包检测到路径穿越成员: {raw_name!r}")
            norm = raw_name
            while norm.startswith("./"):
                norm = norm[2:]
            if norm in ("", "."):
                continue
            pp = PurePosixPath(norm)
            if pp.is_absolute() or ".." in pp.parts:
                raise ValueError(f"压缩包检测到路径穿越成员: {raw_name!r}")
            if member.issym() or member.islnk():
                raise ValueError(f"压缩包禁止包含符号链接或硬链接: {raw_name!r}")
            if member.isdev() or member.ischr() or member.isblk() or member.isfifo():
                raise ValueError(f"压缩包禁止包含特殊设备文件: {raw_name!r}")

            rel_str = str(pp)
            if not _is_allowed_bundle_path(rel_str):
                # 忽略允许树外的无关目录条目（例如打包根级目录本身）
                if member.isdir() and rel_str in ("server", "console-rs"):
                    continue
                raise ValueError(f"压缩包包含未授权路径: {rel_str!r}")

            dest = (staging_root / Path(*pp.parts)).resolve()
            try:
                dest.relative_to(staging_root)
            except ValueError as exc:
                raise ValueError(f"压缩包路径逃逸目标目录: {raw_name!r}") from exc

            if member.isdir():
                dest.mkdir(parents=True, exist_ok=True)
                continue
            if not member.isfile():
                continue

            total_size += max(0, int(member.size))
            if total_size > MAX_EXTRACT_BYTES:
                raise ValueError("压缩包解压体积超过安全上限")
            src_f = tf.extractfile(member)
            if src_f is None:
                continue
            data = src_f.read(MAX_EXTRACT_BYTES + 1)
            if len(data) > MAX_EXTRACT_BYTES:
                raise ValueError("单文件解压体积超过安全上限")
            dest.parent.mkdir(parents=True, exist_ok=True)
            mode = 0o755 if rel_str.endswith((".py", ".sh")) else 0o644
            atomic_write_bytes(dest, data, mode=mode)
            extracted.append(rel_str)

    return extracted


def _write_status(ctx: Dict[str, Any], base: Dict[str, Any], **updates: Any) -> Dict[str, Any]:
    now = int(time.time())
    st = dict(base)
    st.update(updates)
    if "error" in st and st["error"] is not None:
        st["error"] = _redact_text(str(st["error"]))[:400]
    if "message" in st and st["message"] is not None:
        st["message"] = _redact_text(str(st["message"]))[:500]
    st["current_version"] = st.get("current_version") or ctx["current_version"]
    st["update_repo"] = ctx["update_repo"]
    st["updated_at"] = now
    atomic_write_json(ctx["status_path"], st, mode=0o644)
    return st


def _backup_current(ctx: Dict[str, Any]) -> Dict[str, Any]:
    rdir: Path = ctx["rollback_dir"]
    if rdir.exists():
        shutil.rmtree(rdir)
    rdir.mkdir(parents=True, exist_ok=True)
    os.chmod(rdir, 0o700)
    (rdir / "bin").mkdir(parents=True, exist_ok=True)
    os.chmod(rdir / "bin", 0o700)

    manifest: Dict[str, Any] = {
        "console_bin": False,
        "console_index": False,
        "clash_template": False,
        "console_cfg": False,
        "bin_scripts": [],
        "lib_files": [],
    }
    if ctx["console_bin"].is_file():
        shutil.copy2(ctx["console_bin"], rdir / "kuroshio-console")
        manifest["console_bin"] = True
    if ctx["console_index"].is_file():
        shutil.copy2(ctx["console_index"], rdir / "index.html")
        manifest["console_index"] = True
    if ctx["clash_template"].is_file():
        shutil.copy2(ctx["clash_template"], rdir / "clash-template.yaml")
        manifest["clash_template"] = True
    if ctx["console_cfg_path"].is_file():
        shutil.copy2(ctx["console_cfg_path"], rdir / "console-config.json")
        manifest["console_cfg"] = True

    if ctx["bin_dir"].is_dir():
        for fp in sorted(ctx["bin_dir"].iterdir()):
            if fp.is_file() and fp.suffix in (".py", ".sh"):
                shutil.copy2(fp, rdir / "bin" / fp.name)
                manifest["bin_scripts"].append(fp.name)

    if ctx["lib_dir"].is_dir():
        (rdir / "lib").mkdir(parents=True, exist_ok=True)
        os.chmod(rdir / "lib", 0o700)
        for fp in sorted(ctx["lib_dir"].glob("*.py")):
            if fp.is_file():
                shutil.copy2(fp, rdir / "lib" / fp.name)
                manifest["lib_files"].append(fp.name)

    atomic_write_json(rdir / "manifest.json", manifest, mode=0o600)
    return manifest


def _rollback_from_backup(
    ctx: Dict[str, Any],
    manifest: Dict[str, Any],
    created_scripts: List[str],
    created_libs: Optional[List[str]] = None,
) -> None:
    rdir: Path = ctx["rollback_dir"]
    if manifest.get("console_bin") and (rdir / "kuroshio-console").is_file():
        atomic_write_bytes(ctx["console_bin"], (rdir / "kuroshio-console").read_bytes(), mode=0o755)
    if manifest.get("console_index") and (rdir / "index.html").is_file():
        atomic_write_bytes(ctx["console_index"], (rdir / "index.html").read_bytes(), mode=0o644)
    if manifest.get("clash_template") and (rdir / "clash-template.yaml").is_file():
        atomic_write_bytes(ctx["clash_template"], (rdir / "clash-template.yaml").read_bytes(), mode=0o644)
    if manifest.get("console_cfg") and (rdir / "console-config.json").is_file():
        atomic_write_bytes(ctx["console_cfg_path"], (rdir / "console-config.json").read_bytes(), mode=0o644)
    for sname in manifest.get("bin_scripts") or []:
        src = rdir / "bin" / sname
        if src.is_file():
            atomic_write_bytes(ctx["bin_dir"] / sname, src.read_bytes(), mode=0o755)
    for lname in manifest.get("lib_files") or []:
        src = rdir / "lib" / lname
        if src.is_file():
            atomic_write_bytes(ctx["lib_dir"] / lname, src.read_bytes(), mode=0o644)
    for sname in created_scripts:
        tgt = ctx["bin_dir"] / sname
        if tgt.is_file():
            try:
                tgt.unlink()
            except OSError:
                pass
    for lname in created_libs or []:
        tgt = ctx["lib_dir"] / lname
        if tgt.is_file():
            try:
                tgt.unlink()
            except OSError:
                pass


def _restart_service() -> Tuple[bool, str]:
    override = os.environ.get("KUROSHIO_UPDATE_RESTART_CMD", "").strip()
    cmd = shlex.split(override) if override else ["systemctl", "restart", "kuroshio-console.service"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=False)
        if proc.returncode == 0:
            return True, ""
        return False, _redact_text((proc.stderr or proc.stdout or f"exit {proc.returncode}").strip())[:300]
    except Exception as exc:
        return False, _redact_text(str(exc))[:300]


def _wait_for_health(ctx: Dict[str, Any]) -> Tuple[bool, str]:
    health_url = os.environ.get("KUROSHIO_UPDATE_HEALTH_URL", "").strip()
    if not health_url:
        health_url = f"http://127.0.0.1:{ctx['loopback_port']}/console/api/auth/status"
    if not _is_allowed_health_url(health_url):
        return False, f"健康检查 URL 非法: {_redact_text(health_url)}"

    opener = urllib.request.build_opener(_SafeRedirectHandler(_is_allowed_health_url))
    timeout_sec = float(os.environ.get("KUROSHIO_UPDATE_HEALTH_TIMEOUT_SEC", "12") or 12)
    deadline = time.monotonic() + max(1.0, timeout_sec)
    last_err = "超时未响应"
    while True:
        try:
            req = urllib.request.Request(health_url, headers={"User-Agent": "Kuroshio-HealthCheck/1.0"})
            with opener.open(req, timeout=2.5) as resp:
                if resp.status == 200:
                    data = json.loads(resp.read().decode("utf-8"))
                    if isinstance(data, dict) and data.get("ok") is True:
                        return True, ""
                    last_err = "健康检查返回 ok != true"
                else:
                    last_err = f"HTTP {resp.status}"
        except Exception as exc:
            last_err = _redact_text(str(exc))[:200]
        if time.monotonic() >= deadline:
            break
        time.sleep(0.5)
    return False, last_err


def _rerender_clash_template(
    staging_dir: Path,
    render_cfg_path: Path,
    user_settings_path: Optional[Path] = None,
) -> str:
    """在独立子进程中使用新版 kuroshio_lib 渲染 clash-template.yaml，避免污染当前进程 sys.modules。"""
    helper = (
        "import json, os, sys\n"
        "sys.path.insert(0, sys.argv[1])\n"
        "from kuroshio_lib.schema import normalize_and_validate\n"
        "from kuroshio_lib.renderer import render_clash_template\n"
        "raw = json.load(open(sys.argv[2], encoding='utf-8'))\n"
        "cfg = normalize_and_validate(raw)\n"
        "us_path = sys.argv[3] if len(sys.argv) > 3 else ''\n"
        "if us_path and os.path.isfile(us_path):\n"
        "    try:\n"
        "        from kuroshio_lib.schema import apply_user_settings_overlay\n"
        "        ov = json.load(open(us_path, encoding='utf-8'))\n"
        "        cfg = apply_user_settings_overlay(cfg, ov)\n"
        "    except ImportError:\n"
        "        pass\n"
        "sys.stdout.write(render_clash_template(cfg))\n"
    )
    args = [sys.executable, "-c", helper, str(staging_dir), str(render_cfg_path)]
    if user_settings_path is not None:
        args.append(str(user_settings_path))
    proc = subprocess.run(
        args,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if proc.returncode != 0:
        err = _redact_text((proc.stderr or proc.stdout or f"exit {proc.returncode}").strip())
        raise RuntimeError(f"新版模板重渲染失败: {err[:400]}")
    yaml_text = proc.stdout
    if not yaml_text.strip() or "proxies:" not in yaml_text or "proxy-groups:" not in yaml_text:
        raise RuntimeError("重渲染后的 clash-template.yaml 缺少 proxies: 或 proxy-groups: 段落")
    return yaml_text


def _update_console_config_version(ctx: Dict[str, Any], new_tag: str) -> None:
    cfg_path: Path = ctx["console_cfg_path"]
    if not cfg_path.is_file():
        return
    data = _load_json(cfg_path, None)
    if not isinstance(data, dict):
        return
    data["version"] = new_tag.lstrip("v")
    atomic_write_json(cfg_path, data, mode=0o644)


def run_check(ctx: Dict[str, Any]) -> Dict[str, Any]:
    now = int(time.time())
    cur = ctx["current_version"]
    existing = _load_json(ctx["status_path"], {}) or {}
    rel = fetch_and_parse_release(ctx)
    latest = rel["tag_name"]
    has_update = is_newer_version(cur, latest)
    status = _write_status(
        ctx,
        existing if isinstance(existing, dict) else {},
        state="available" if has_update else "up_to_date",
        current_version=cur,
        latest_version=latest,
        has_update=has_update,
        release_url=rel["release_url"],
        published_at=rel["published_at"],
        notes_preview=rel["notes_preview"],
        asset_name=rel["asset_name"],
        bundle_name=rel["bundle_name"],
        has_server_bundle=rel["has_server_bundle"],
        checked_at=now,
        progress=0,
        error="",
        message=(
            f"发现新版本 {latest}（当前 {cur}）"
            if has_update
            else f"当前已是最新版本 {cur}"
        ),
    )
    return status


def _acquire_lock(lock_path: Path):
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fp = open(lock_path, "a+")
    try:
        fcntl.flock(fp.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as exc:
        fp.close()
        raise RuntimeError("已有另一个自更新任务正在执行中") from exc
    return fp


def run_apply(
    ctx: Dict[str, Any],
    target_version: Optional[str] = None,
    force: bool = False,
) -> Tuple[int, Dict[str, Any]]:
    cur = ctx["current_version"]
    existing = _load_json(ctx["status_path"], {}) or {}
    base_status: Dict[str, Any] = existing if isinstance(existing, dict) else {}

    lock_fp = _acquire_lock(ctx["lock_path"])
    manifest: Optional[Dict[str, Any]] = None
    installed_any = False
    created_scripts: List[str] = []
    created_libs: List[str] = []
    notes: List[str] = []

    try:
        if target_version and not is_valid_version_tag(target_version):
            st = _write_status(
                ctx,
                base_status,
                state="failed",
                current_version=cur,
                target_version=target_version,
                error=f"目标版本号格式非法: {target_version}",
                message="升级中止：目标版本号格式非法",
            )
            return 1, st

        base_status = _write_status(
            ctx,
            base_status,
            state="downloading",
            current_version=cur,
            target_version=target_version or "",
            progress=10,
            error="",
            message="正在查询目标版本发布信息...",
        )

        rel = fetch_and_parse_release(ctx, version_tag=target_version)
        latest = rel["tag_name"]
        if not force and not is_newer_version(cur, latest):
            st = _write_status(
                ctx,
                base_status,
                state="up_to_date",
                current_version=cur,
                latest_version=latest,
                target_version=latest,
                has_update=False,
                release_url=rel["release_url"],
                published_at=rel["published_at"],
                notes_preview=rel["notes_preview"],
                asset_name=rel["asset_name"],
                bundle_name=rel["bundle_name"],
                has_server_bundle=rel["has_server_bundle"],
                progress=100,
                error="",
                message=f"当前版本 {cur} 已不低于目标版本 {latest}，跳过升级",
            )
            return 0, st

        test_mode = _is_test_mode()
        dl_validator = lambda u: is_allowed_download_url(u, test_mode=test_mode)

        base_status = _write_status(
            ctx,
            base_status,
            state="downloading",
            current_version=cur,
            latest_version=latest,
            target_version=latest,
            has_update=True,
            release_url=rel["release_url"],
            published_at=rel["published_at"],
            notes_preview=rel["notes_preview"],
            asset_name=rel["asset_name"],
            bundle_name=rel["bundle_name"],
            has_server_bundle=rel["has_server_bundle"],
            progress=25,
            error="",
            message=f"正在下载 {rel['asset_name']} 与校验文件...",
        )

        bin_bytes = _http_get_bytes(rel["asset_url"], dl_validator, MAX_BIN_BYTES, timeout=90.0)
        bin_sha_text = _http_get_bytes(rel["asset_sha256_url"], dl_validator, MAX_SHA_BYTES, timeout=30.0).decode("utf-8", errors="replace")

        bundle_bytes: Optional[bytes] = None
        bundle_sha_text = ""
        if rel["has_server_bundle"]:
            base_status = _write_status(
                ctx,
                base_status,
                state="downloading",
                progress=45,
                message=f"正在下载服务端脚本包 {rel['bundle_name']}...",
            )
            bundle_bytes = _http_get_bytes(rel["bundle_url"], dl_validator, MAX_BUNDLE_BYTES, timeout=90.0)
            bundle_sha_text = _http_get_bytes(rel["bundle_sha256_url"], dl_validator, MAX_SHA_BYTES, timeout=30.0).decode("utf-8", errors="replace")

        # 强校验阶段（绝不修改任何线上文件）
        base_status = _write_status(
            ctx,
            base_status,
            state="verifying",
            progress=60,
            message="正在执行 SHA-256 与 ELF 完整性校验...",
        )
        verify_sha256_bytes(bin_bytes, bin_sha_text)
        verify_elf_magic(bin_bytes)

        with tempfile.TemporaryDirectory(prefix="kuroshio-upd-") as td:
            staging_dir = Path(td) / "staging"
            extracted_files: List[str] = []
            if bundle_bytes is not None:
                verify_sha256_bytes(bundle_bytes, bundle_sha_text)
                bundle_file = Path(td) / "server-bundle.tar.gz"
                bundle_file.write_bytes(bundle_bytes)
                extracted_files = safe_extract_bundle(bundle_file, staging_dir)
            else:
                notes.append("该版本未附带服务端脚本包，仅升级管制台二进制")

            # 备份当前环境
            base_status = _write_status(
                ctx,
                base_status,
                state="installing",
                progress=72,
                message="正在备份当前版本并准备原子替换...",
            )
            manifest = _backup_current(ctx)
            backed_up_scripts = set(manifest.get("bin_scripts") or [])

            # 原子替换主程序
            installed_any = True
            atomic_write_bytes(ctx["console_bin"], bin_bytes, mode=0o755)

            # 应用 server-bundle（仅 index.html、server/landing/* 与可选重渲染 clash-template.yaml）
            if extracted_files:
                staged_index = staging_dir / "console-rs" / "index.html"
                if staged_index.is_file():
                    atomic_write_bytes(ctx["console_index"], staged_index.read_bytes(), mode=0o644)
                    notes.append("已更新控制台前端")

                staged_landing = staging_dir / "server" / "landing"
                if staged_landing.is_dir():
                    updated_cnt = 0
                    for fp in sorted(staged_landing.iterdir()):
                        if fp.is_file() and fp.suffix in (".py", ".sh"):
                            if fp.name not in backed_up_scripts:
                                created_scripts.append(fp.name)
                            atomic_write_bytes(ctx["bin_dir"] / fp.name, fp.read_bytes(), mode=0o755)
                            updated_cnt += 1
                    if updated_cnt:
                        notes.append(f"已更新 {updated_cnt} 个服务端脚本")

                staged_lib = staging_dir / "kuroshio_lib"
                render_cfg_path: Path = ctx["render_config_path"]
                user_settings_path: Path = ctx["state_dir"] / "user-settings.json"
                if staged_lib.is_dir():
                    backed_up_libs = set(manifest.get("lib_files") or [])
                    updated_libs = 0
                    for fp in sorted(staged_lib.glob("*.py")):
                        if fp.is_file():
                            if fp.name not in backed_up_libs:
                                created_libs.append(fp.name)
                            atomic_write_bytes(ctx["lib_dir"] / fp.name, fp.read_bytes(), mode=0o644)
                            updated_libs += 1
                    if updated_libs:
                        notes.append(f"已更新 {updated_libs} 个运行时库模块")
                if staged_lib.is_dir() and render_cfg_path.is_file():
                    new_yaml = _rerender_clash_template(staging_dir, render_cfg_path, user_settings_path)
                    atomic_write_bytes(ctx["clash_template"], new_yaml.encode("utf-8"), mode=0o644)
                    if os.geteuid() == 0:
                        try:
                            os.chown(ctx["clash_template"], 0, 0)
                        except OSError:
                            pass
                    notes.append("已重渲染 clash-template.yaml")
                    sub_script: Path = ctx["update_cf_sub"]
                    if sub_script.is_file():
                        sub_proc = subprocess.run(
                            [sys.executable, str(sub_script)],
                            capture_output=True,
                            text=True,
                            timeout=120,
                            check=False,
                        )
                        if sub_proc.returncode == 0:
                            notes.append("已刷新三网订阅")
                        else:
                            err_s = _redact_text((sub_proc.stderr or sub_proc.stdout or "").strip())[:120]
                            notes.append(f"订阅刷新返回非零({sub_proc.returncode}): {err_s}")

            # 重启并健康检查
            base_status = _write_status(
                ctx,
                base_status,
                state="restarting",
                progress=88,
                message="正在重启 kuroshio-console 并执行健康检查...",
            )
            ok_restart, err_restart = _restart_service()
            if not ok_restart:
                raise RuntimeError(f"服务重启失败: {err_restart}")
            ok_health, err_health = _wait_for_health(ctx)
            if not ok_health:
                raise RuntimeError(f"健康检查未通过: {err_health}")

            _update_console_config_version(ctx, latest)
            summary = "；".join(notes) if notes else "升级已完成"
            final_st = _write_status(
                ctx,
                base_status,
                state="succeeded",
                current_version=latest,
                latest_version=latest,
                target_version=latest,
                has_update=False,
                progress=100,
                error="",
                message=f"已成功升级至 {latest}（{summary}）",
            )
            return 0, final_st

    except Exception as exc:
        err_msg = _redact_text(str(exc).strip())[:400]
        if installed_any and manifest is not None:
            try:
                _rollback_from_backup(ctx, manifest, created_scripts, created_libs)
                _restart_service()
            except Exception as rb_exc:
                err_msg = _redact_text(f"{err_msg}（回滚附加异常: {rb_exc}）")[:400]
            st = _write_status(
                ctx,
                base_status,
                state="rolled_back",
                current_version=cur,
                progress=0,
                error=err_msg,
                message=f"升级失败，已自动回滚至 {cur}：{err_msg}",
            )
            return 1, st
        st = _write_status(
            ctx,
            base_status,
            state="failed",
            current_version=cur,
            progress=0,
            error=err_msg,
            message=f"升级已中止（线上文件未改动）：{err_msg}",
        )
        return 1, st
    finally:
        try:
            fcntl.flock(lock_fp.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass
        lock_fp.close()


def _parse_trigger_file(trigger_path: Path) -> Tuple[Optional[str], bool]:
    raw = json.loads(trigger_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("trigger 文件必须为 JSON 对象")
    tv = raw.get("target_version")
    target_version: Optional[str] = None
    if tv is not None and str(tv).strip():
        target_version = str(tv).strip()
        if not is_valid_version_tag(target_version):
            raise ValueError(f"trigger 中 target_version 格式非法: {target_version!r}")
    force = bool(raw.get("force", False))
    return target_version, force


def _emit(payload: Dict[str, Any], as_json: bool) -> None:
    safe_payload = dict(payload)
    if "error" in safe_payload and safe_payload["error"] is not None:
        safe_payload["error"] = _redact_text(str(safe_payload["error"]))
    if "message" in safe_payload and safe_payload["message"] is not None:
        safe_payload["message"] = _redact_text(str(safe_payload["message"]))
    if as_json:
        print(json.dumps(safe_payload, ensure_ascii=False))
    else:
        st = safe_payload.get("state", "-")
        cur = safe_payload.get("current_version", "-")
        lat = safe_payload.get("latest_version", "-")
        msg = safe_payload.get("message", "")
        print(f"[{st}] 当前版本: {cur} | 最新版本: {lat} | {msg}")
        if safe_payload.get("error"):
            print(f"错误详情: {safe_payload['error']}", file=sys.stderr)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="kuroshio-self-update.py", description="Kuroshio 服务端自更新工具")
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="检查最新 Release 版本")
    mode.add_argument("--apply", action="store_true", help="下载校验并执行原子升级与自动回滚")
    p.add_argument("--version", dest="version", default="", help="指定目标版本 tag（如 v1.3.8）")
    p.add_argument("--force", action="store_true", help="即使版本相同或更低也强制重装")
    p.add_argument("--trigger-file", default="", help="从 Web 触发文件读取参数并在结束时删除")
    p.add_argument("--json", action="store_true", help="以 JSON 格式输出结果")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    ctx = load_env_context()

    if args.check:
        try:
            st = run_check(ctx)
            _emit(st, args.json)
            return 0
        except Exception as exc:
            err = {
                "ok": False,
                "state": "failed",
                "current_version": ctx["current_version"],
                "update_repo": ctx["update_repo"],
                "error": str(exc)[:400],
                "message": f"检查更新失败: {exc}",
            }
            _emit(err, args.json)
            return 1

    trigger_path: Optional[Path] = Path(args.trigger_file) if args.trigger_file else None
    target_version: Optional[str] = args.version.strip() or None
    force = bool(args.force)

    try:
        if trigger_path is not None:
            if not trigger_path.is_file():
                err = {
                    "state": "failed",
                    "current_version": ctx["current_version"],
                    "error": f"触发文件不存在: {trigger_path}",
                    "message": "升级跳过：触发文件不存在",
                }
                _emit(err, args.json)
                return 0
            try:
                target_version, force = _parse_trigger_file(trigger_path)
            except Exception as exc:
                existing = _load_json(ctx["status_path"], {}) or {}
                st = _write_status(
                    ctx,
                    existing if isinstance(existing, dict) else {},
                    state="failed",
                    current_version=ctx["current_version"],
                    error=str(exc)[:400],
                    message=f"触发参数非法: {exc}",
                )
                _emit(st, args.json)
                return 1

        try:
            rc, st = run_apply(ctx, target_version=target_version, force=force)
        except Exception as exc:
            existing = _load_json(ctx["status_path"], {}) or {}
            st = _write_status(
                ctx,
                existing if isinstance(existing, dict) else {},
                state="failed",
                current_version=ctx["current_version"],
                error=str(exc)[:400],
                message=f"升级启动失败: {exc}",
            )
            rc = 1
        _emit(st, args.json)
        return rc
    finally:
        if trigger_path is not None and trigger_path.exists():
            try:
                trigger_path.unlink()
            except OSError:
                pass


if __name__ == "__main__":
    sys.exit(main())
