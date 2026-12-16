#!/usr/bin/env python3
"""Kuroshio Client AI Acceleration Suite Installer (macOS LaunchAgents / Linux systemd --user)."""

import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

CLIENT_DIR = Path(__file__).resolve().parent
CONFIG_DIR = Path.home() / ".config" / "kuroshio-client"
CONFIG_FILE = CONFIG_DIR / "config.json"
LOG_DIR = CONFIG_DIR / "logs"

MAC_AGENTS = {
    "io.kuroshio.smart-proxy": CLIENT_DIR / "smart_proxy.py",
    "io.kuroshio.net-guard": CLIENT_DIR / "net_guard.py",
}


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
        la_dir = Path.home() / "Library" / "LaunchAgents"
        la_dir.mkdir(parents=True, exist_ok=True)
        for label, script in MAC_AGENTS.items():
            plist = la_dir / f"{label}.plist"
            plist.write_text(render_macos_plist(label, script), encoding="utf-8")
            subprocess.run(["launchctl", "unload", str(plist)], capture_output=True)
            subprocess.run(["launchctl", "load", "-w", str(plist)], check=False)
            print(f"✅ 已注册 macOS LaunchAgent: {label}")
    elif sys_name == "Linux":
        unit_dir = Path.home() / ".config" / "systemd" / "user"
        unit_dir.mkdir(parents=True, exist_ok=True)
        for name, script in [("kuroshio-smart-proxy", CLIENT_DIR / "smart_proxy.py"), ("kuroshio-net-guard", CLIENT_DIR / "net_guard.py")]:
            uf = unit_dir / f"{name}.service"
            uf.write_text(render_linux_unit(name, script), encoding="utf-8")
        subprocess.run(["systemctl", "--user", "daemon-reload"], check=False)
        subprocess.run(["systemctl", "--user", "enable", "--now", "kuroshio-smart-proxy.service", "kuroshio-net-guard.service"], check=False)
        print("✅ 已注册 Linux systemd --user 守护")

    port = cfg.get("smart_proxy_port", 17899)
    no_proxy = ",".join(["localhost", "127.0.0.1", "::1", ".local"] + list(cfg.get("extra_no_proxy") or []))
    print("\n请将以下环境变量追加到 ~/.zshrc 或 ~/.bashrc（可选，加速 Coding Agent 与终端工具）:")
    print(f'  export HTTP_PROXY="http://127.0.0.1:{port}"')
    print(f'  export HTTPS_PROXY="http://127.0.0.1:{port}"')
    print(f'  export ALL_PROXY="http://127.0.0.1:{port}"')
    print(f'  export NO_PROXY="{no_proxy}"')
    return 0


def cmd_uninstall(_: argparse.Namespace) -> int:
    sys_name = platform.system()
    if sys_name == "Darwin":
        la_dir = Path.home() / "Library" / "LaunchAgents"
        for label in MAC_AGENTS:
            plist = la_dir / f"{label}.plist"
            if plist.exists():
                subprocess.run(["launchctl", "unload", str(plist)], capture_output=True)
                plist.unlink()
                print(f"已卸载 {label}")
    elif sys_name == "Linux":
        subprocess.run(["systemctl", "--user", "disable", "--now", "kuroshio-smart-proxy.service", "kuroshio-net-guard.service"], check=False)
        for name in ("kuroshio-smart-proxy.service", "kuroshio-net-guard.service"):
            p = Path.home() / ".config" / "systemd" / "user" / name
            if p.exists():
                p.unlink()
        subprocess.run(["systemctl", "--user", "daemon-reload"], check=False)
        print("已卸载 systemd --user 守护")
    return 0


def cmd_status(_: argparse.Namespace) -> int:
    print(f"配置文件: {CONFIG_FILE} ({'存在' if CONFIG_FILE.is_file() else '缺失'})")
    sys_name = platform.system()
    if sys_name == "Darwin":
        for label in MAC_AGENTS:
            r = subprocess.run(["launchctl", "list", label], capture_output=True, text=True)
            print(f"  {label}: {'运行中' if r.returncode == 0 else '未运行'}")
    elif sys_name == "Linux":
        for name in ("kuroshio-smart-proxy.service", "kuroshio-net-guard.service"):
            r = subprocess.run(["systemctl", "--user", "is-active", name], capture_output=True, text=True)
            print(f"  {name}: {r.stdout.strip() or 'inactive'}")
    return 0


def main() -> int:
    p = argparse.ArgumentParser(description="Kuroshio Client Suite Installer")
    sub = p.add_subparsers(dest="cmd", required=True)
    p_in = sub.add_parser("install")
    p_in.add_argument("-c", "--config", required=True, help="Path to rendered client-config.json")
    p_in.set_defaults(func=cmd_install)
    p_un = sub.add_parser("uninstall")
    p_un.set_defaults(func=cmd_uninstall)
    p_st = sub.add_parser("status")
    p_st.set_defaults(func=cmd_status)
    args = p.parse_args()
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
