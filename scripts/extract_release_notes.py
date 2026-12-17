#!/usr/bin/env python3
"""Extract bilingual (Chinese + English) release notes for a given tag from CHANGELOG.md."""

import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CHANGELOG = REPO_ROOT / "CHANGELOG.md"


def extract_notes(tag: str, changelog_path: Path = DEFAULT_CHANGELOG) -> str:
    norm_tag = tag.strip()
    if not norm_tag:
        raise ValueError("tag must not be empty")
    bare = norm_tag.lstrip("vV")
    candidates = {norm_tag, f"v{bare}", bare}

    if changelog_path.is_file():
        text = changelog_path.read_text(encoding="utf-8")
        pattern = re.compile(r"^##\s+\[([^\]]+)\][^\n]*$", re.MULTILINE)
        matches = list(pattern.finditer(text))
        for idx, m in enumerate(matches):
            ver = m.group(1).strip()
            if ver in candidates:
                start = m.end()
                end = matches[idx + 1].start() if idx + 1 < len(matches) else len(text)
                body = text[start:end].strip()
                body = re.sub(r"\n---\s*$", "", body).strip()
                if body:
                    return body + "\n"

    return f"""### 简体中文

**Kuroshio {norm_tag}** 正式发布。

#### 📦 安装包与预编译资产说明
| 资产文件名 | 适用平台 | 说明 |
|---|---|---|
| `Kuroshio-Gateway-macOS-arm64.dmg` | macOS 14+ (Apple Silicon) | 原生菜单栏网关 App 拖拽安装包 |
| `Kuroshio-Gateway-macOS-arm64.zip` | macOS 14+ (Apple Silicon) | 原生菜单栏网关 App 压缩包 |
| `kuroshio-console-linux-x86_64` | Linux x86_64 (静态 musl) | 纯 Rust 运维管制台二进制 |
| `kuroshio-console-linux-aarch64` | Linux ARM64 (静态 musl) | 纯 Rust 运维管制台二进制 |
| `*.sha256` | 全平台 | SHA-256 校验文件 |

---

### English

**Kuroshio {norm_tag}** is now available.

#### 📦 Prebuilt Packages & Assets
| Asset | Platform | Description |
|---|---|---|
| `Kuroshio-Gateway-macOS-arm64.dmg` | macOS 14+ (Apple Silicon) | Native menu bar gateway `.dmg` installer |
| `Kuroshio-Gateway-macOS-arm64.zip` | macOS 14+ (Apple Silicon) | Zipped `Kuroshio Gateway.app` bundle |
| `kuroshio-console-linux-x86_64` | Linux x86_64 (static musl) | Pure-Rust Ops Console binary |
| `kuroshio-console-linux-aarch64` | Linux ARM64 (static musl) | Pure-Rust Ops Console binary |
| `*.sha256` | All | SHA-256 checksums |
"""


def main() -> int:
    if len(sys.argv) < 2:
        print("Usage: extract_release_notes.py <tag> [CHANGELOG.md]", file=sys.stderr)
        return 2
    tag = sys.argv[1]
    path = Path(sys.argv[2]) if len(sys.argv) >= 3 else DEFAULT_CHANGELOG
    sys.stdout.write(extract_notes(tag, path))
    return 0


if __name__ == "__main__":
    sys.exit(main())
