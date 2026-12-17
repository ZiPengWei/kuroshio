#!/usr/bin/env python3
"""Kuroshio Client AI Acceleration Suite Installer.

- macOS (default `--mode auto`): builds and installs native `Kuroshio Gateway.app`
  (single-process pure-Rust `kuroshio-gatewayd` + SwiftUI menu bar app) when `cargo`
  and `xcrun swiftc` are present, or falls back to Python LaunchAgents (`--mode launchd`).
- Linux: installs `systemd --user` units for `smart_proxy`, `ai_accel`, and `net_guard`.
"""

import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
import time
from pathlib import Path

CLIENT_DIR = Path(__file__).resolve().parent
CONFIG_DIR = Path.home() / ".config" / "kuroshio-client"
CONFIG_FILE = CONFIG_DIR / "config.json"
LOG_DIR = CONFIG_DIR / "logs"

MAC_APP_BUNDLE_ID = "io.kuroshio.gateway"
MAC_APP_PATH = Path("/Applications/Kuroshio Gateway.app")
MAC_LOGIN_LABEL = "io.kuroshio.gateway.login"
MAC_LOGIN_PLIST = Path.home() / "Library/LaunchAgents" / f"{MAC_LOGIN_LABEL}.plist"
MAC_BUILD_SCRIPT = CLIENT_DIR / "macos-app" / "build-app.sh"

MAC_AGENTS = {
    "io.kuroshio.smart-proxy": CLIENT_DIR / "smart_proxy.py",
    "io.kuroshio.ai-accel": CLIENT_DIR / "ai_accel.py",
    "io.kuroshio.net-guard": CLIENT_DIR / "net_guard.py",
}

LINUX_UNITS = [
    ("kuroshio-smart-proxy", CLIENT_DIR / "smart_proxy.py"),
    ("kuroshio-ai-accel", CLIENT_DIR / "ai_accel.py"),
    ("kuroshio-net-guard", CLIENT_DIR / "net_guard.py"),
]


def _has_macos_app_toolchain() -> bool:
    if shutil.which("cargo") is None or not MAC_BUILD_SCRIPT.is_file():
        return False
    r = subprocess.run(["xcrun", "--find", "swiftc"], capture_output=True)
    return r.returncode == 0


def render_macos_plist(label: str, script_path: Path) -> str:
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>{label}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{sys.executable}</string>
    <string>{script_path}</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>{LOG_DIR / (label + '.out.log')}</string>
  <key>StandardErrorPath</key><string>{LOG_DIR / (label + '.err.log')}</string>
</dict>
</plist>
"""


def render_macos_login_plist() -> str:
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>{MAC_LOGIN_LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{MAC_APP_PATH / 'Contents/MacOS/KuroshioGateway'}</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><false/>
  <key>ProcessType</key><string>Interactive</string>
</dict>
</plist>
"""


def render_linux_unit(name: str, script_path: Path) -> str:
    return f"""[Unit]
Description=Kuroshio Client {name}
After=network-online.target

[Service]
Type=simple
ExecStart={sys.executable} {script_path}
Restart=always
RestartSec=3s

[Install]
WantedBy=default.target
"""


def _unload_macos_python_agents() -> None:
    uid = os.getuid()
    la_dir = Path.home() / "Library/LaunchAgents"
    for label in MAC_AGENTS:
        plist = la_dir / f"{label}.plist"
        subprocess.run(["/bin/launchctl", "bootout", f"gui/{uid}/{label}"], capture_output=True)
        if plist.exists():
            subprocess.run(["/bin/launchctl", "bootout", f"gui/{uid}", str(plist)], capture_output=True)
            plist.unlink()


def _quit_macos_app() -> None:
    subprocess.run(
        ["/usr/bin/osascript", "-e", f'tell application id "{MAC_APP_BUNDLE_ID}" to quit'],
        capture_output=True,
    )
    deadline = time.time() + 3.0
    while time.time() < deadline:
        r = subprocess.run(["/usr/bin/pgrep", "-x", "KuroshioGateway"], capture_output=True)
        if r.returncode != 0:
            break
        time.sleep(0.1)


def cmd_install(args: argparse.Namespace) -> int:
    src_cfg = Path(args.config).expanduser().resolve()
    if not src_cfg.is_file():
        print(f"ERROR: client config not found: {src_cfg}", file=sys.stderr)
        return 1
    cfg = json.loads(src_cfg.read_text(encoding="utf-8"))
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src_cfg, CONFIG_FILE)
    os.chmod(CONFIG_FILE, 0o600)

    sys_name = platform.system()
    if sys_name == "Darwin":
        use_app = args.mode == "app" or (args.mode == "auto" and _has_macos_app_toolchain())
        if use_app:
            if not _has_macos_app_toolchain():
                print("ERROR: --mode app requires `cargo` and Xcode Command Line Tools (`xcrun swiftc`).", file=sys.stderr)
                return 1
            _unload_macos_python_agents()
            _quit_macos_app()
            subprocess.run(["/bin/bash", str(MAC_BUILD_SCRIPT)], check=True)
            MAC_LOGIN_PLIST.parent.mkdir(parents=True, exist_ok=True)
            MAC_LOGIN_PLIST.write_text(render_macos_login_plist(), encoding="utf-8")
            os.chmod(MAC_LOGIN_PLIST, 0o644)
            subprocess.run(["/usr/bin/open", "-g", "-a", str(MAC_APP_PATH)], check=True)
            print(f"✅ 已安装并启动原生菜单栏应用: {MAC_APP_PATH}（开机自启 KeepAlive=false）")
        else:
            la_dir = Path.home() / "Library/LaunchAgents"
            la_dir.mkdir(parents=True, exist_ok=True)
            uid = os.getuid()
            for label, script in MAC_AGENTS.items():
                plist = la_dir / f"{label}.plist"
                plist.write_text(render_macos_plist(label, script), encoding="utf-8")
                subprocess.run(["/bin/launchctl", "bootout", f"gui/{uid}", str(plist)], capture_output=True)
                subprocess.run(["/bin/launchctl", "bootstrap", f"gui/{uid}", str(plist)], check=False)
                print(f"✅ 已注册 macOS LaunchAgent: {label}")
    elif sys_name == "Linux":
        unit_dir = Path.home() / ".config/systemd/user"
        unit_dir.mkdir(parents=True, exist_ok=True)
        for name, script in LINUX_UNITS:
            (unit_dir / f"{name}.service").write_text(render_linux_unit(name, script), encoding="utf-8")
        subprocess.run(["systemctl", "--user", "daemon-reload"], check=False)
        subprocess.run(["systemctl", "--user", "enable", "--now"] + [f"{n}.service" for n, _ in LINUX_UNITS], check=False)
        print("✅ 已注册 Linux systemd --user 守护 (smart-proxy / ai-accel / net-guard)")

    sp_port = int(cfg.get("smart_proxy_port", 7898))
    ac_port = int(cfg.get("ai_accel_port", 7899))
    no_proxy = ",".join(["localhost", "127.0.0.1", "::1", ".local"] + list(cfg.get("extra_no_proxy") or []))
    print("\n请将以下环境变量追加到 ~/.zshrc 或 ~/.bashrc（可选，加速 Coding Agent 与终端工具）:")
    print(f'  export HTTP_PROXY="http://127.0.0.1:{sp_port}"')
    print(f'  export HTTPS_PROXY="http://127.0.0.1:{sp_port}"')
    print(f'  export ALL_PROXY="http://127.0.0.1:{sp_port}"')
    print(f'  export NO_PROXY="{no_proxy}"')
    print(f"\nAI 热连接池加速网关: http://127.0.0.1:{ac_port}（例：/anthropic、/openai、/https/<host>）")
    return 0


def cmd_uninstall(_: argparse.Namespace) -> int:
    sys_name = platform.system()
    if sys_name == "Darwin":
        _quit_macos_app()
        uid = os.getuid()
        subprocess.run(["/bin/launchctl", "bootout", f"gui/{uid}/{MAC_LOGIN_LABEL}"], capture_output=True)
        if MAC_LOGIN_PLIST.exists():
            MAC_LOGIN_PLIST.unlink()
            print(f"已移除登录自启项 {MAC_LOGIN_LABEL}")
        if MAC_APP_PATH.exists():
            shutil.rmtree(MAC_APP_PATH)
            print(f"已卸载 {MAC_APP_PATH}")
        _unload_macos_python_agents()
        print("已清理全部 macOS LaunchAgents")
    elif sys_name == "Linux":
        names = [f"{n}.service" for n, _ in LINUX_UNITS]
        subprocess.run(["systemctl", "--user", "disable", "--now"] + names, check=False)
        for name in names:
            p = Path.home() / ".config/systemd/user" / name
            if p.exists():
                p.unlink()
        subprocess.run(["systemctl", "--user", "daemon-reload"], check=False)
        print("已卸载 systemd --user 守护")
    return 0


def cmd_status(_: argparse.Namespace) -> int:
    print(f"配置文件: {CONFIG_FILE} ({'存在' if CONFIG_FILE.is_file() else '缺失'})")
    sys_name = platform.system()
    if sys_name == "Darwin":
        if MAC_APP_PATH.is_dir():
            r_app = subprocess.run(["/usr/bin/pgrep", "-x", "KuroshioGateway"], capture_output=True, text=True)
            r_eng = subprocess.run(["/usr/bin/pgrep", "-x", "kuroshio-gatewayd"], capture_output=True, text=True)
            app_pid = r_app.stdout.strip().replace("\n", ",") or "未运行"
            eng_pid = r_eng.stdout.strip().replace("\n", ",") or "未运行"
            print(f"  Kuroshio Gateway.app: 已安装 | app={app_pid} | engine={eng_pid} | 开机自启={'ON' if MAC_LOGIN_PLIST.exists() else 'OFF'}")
        for label in MAC_AGENTS:
            r = subprocess.run(["/bin/launchctl", "list", label], capture_output=True, text=True)
            if r.returncode == 0 or (Path.home() / "Library/LaunchAgents" / f"{label}.plist").exists():
                print(f"  {label}: {'运行中' if r.returncode == 0 else '未运行'}")
    elif sys_name == "Linux":
        for name, _ in LINUX_UNITS:
            r = subprocess.run(["systemctl", "--user", "is-active", f"{name}.service"], capture_output=True, text=True)
            print(f"  {name}.service: {r.stdout.strip() or 'inactive'}")
    return 0


def main() -> int:
    p = argparse.ArgumentParser(description="Kuroshio Client Suite Installer")
    sub = p.add_subparsers(dest="cmd", required=True)
    p_in = sub.add_parser("install")
    p_in.add_argument("-c", "--config", required=True, help="Path to rendered client-config.json")
    p_in.add_argument("--mode", choices=("auto", "app", "launchd"), default="auto", help="macOS install mode (default: auto)")
    p_in.set_defaults(func=cmd_install)
    p_un = sub.add_parser("uninstall")
    p_un.set_defaults(func=cmd_uninstall)
    p_st = sub.add_parser("status")
    p_st.set_defaults(func=cmd_status)
    args = p.parse_args()
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
