#!/usr/bin/env python3
"""Kuroshio Net Guard — Network Switch Healer, Gemini.app Zero-TUN & CF Telemetry Reporter.

Reads ~/.config/kuroshio-client/config.json (zero third-party dependencies).
- Detects OS network interface / gateway changes (macOS scutil / Linux ip route),
  purges stale Mihomo/Clash connections via Unix socket (Clash Verge Rev / Clash Party) or REST API,
  and resets smart_proxy state (/__smart_proxy_reset).
- On macOS, exports zero-TUN GUI session proxy env vars via `launchctl setenv` and
  idempotently enables macOS Gemini.app's native proxy resolver (`sys_preferences.json`).
- Periodically probes configured Cloudflare edge seed IPs (X-Kuroshio-Probe: 1) directly
  from the client network and reports low-latency samples to `{console_base_url}/api/cf-telemetry`.
"""

import glob
import http.client
import json
import os
import platform
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

CONFIG_PATH = Path(
    os.environ.get(
        "KUROSHIO_CLIENT_CONFIG",
        os.path.expanduser("~/.config/kuroshio-client/config.json"),
    )
)
CHECK_INTERVAL_SEC = 10
TELEMETRY_INTERVAL_SEC = 1800

GEMINI_APP_BUNDLE = "/Applications/Gemini.app"
GEMINI_CONFIG_DIR = os.path.expanduser("~/Library/Application Support/com.google.GeminiMacOS")
GEMINI_SYS_PREFS_PATH = os.path.join(GEMINI_CONFIG_DIR, "sys_preferences.json")

DEFAULT_NO_PROXY_ITEMS = [
    "localhost", "127.0.0.1", "::1",
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16",
    ".local", ".lan", ".internal", ".home.arpa",
    ".qq.com", ".wechat.com", ".weixin.qq.com", ".dingtalk.com",
    ".aliyun.com", ".aliyuncs.com", ".feishu.cn", ".baidu.com",
    ".taobao.com", ".tmall.com", ".alipay.com", ".jd.com", ".bilibili.com",
]


def load_config() -> Dict[str, Any]:
    try:
        if CONFIG_PATH.is_file():
            data = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
    except Exception:
        pass
    return {}


def ensure_gemini_app_zero_tun_prefs() -> bool:
    """Idempotently enable Argo's system proxy resolver for macOS Gemini.app without TUN."""
    if platform.system() != "Darwin":
        return True
    if not os.path.exists(GEMINI_APP_BUNDLE) and not os.path.isdir(GEMINI_CONFIG_DIR):
        return True
    data: Dict[str, Any] = {}
    if os.path.exists(GEMINI_SYS_PREFS_PATH):
        try:
            loaded = json.loads(Path(GEMINI_SYS_PREFS_PATH).read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                data = loaded
        except Exception:
            data = {}
    if data.get("EnableProxyResolver") is True and data.get("DirectConnection") is False:
        return True
    data["DirectConnection"] = False
    data["EnableProxyResolver"] = True
    tmp_path = ""
    try:
        os.makedirs(GEMINI_CONFIG_DIR, exist_ok=True)
        fd, tmp_path = tempfile.mkstemp(prefix=".sys_preferences.", suffix=".tmp", dir=GEMINI_CONFIG_DIR)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, sort_keys=True)
            f.write("\n")
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, GEMINI_SYS_PREFS_PATH)
        tmp_path = ""
        print(f"[kuroshio-net-guard] enabled Gemini.app zero-TUN proxy resolver -> {GEMINI_SYS_PREFS_PATH}")
        return True
    except Exception as exc:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        print(f"[kuroshio-net-guard] failed updating Gemini.app sys_preferences.json: {exc}", file=sys.stderr)
        return False


def export_macos_gui_proxy_env(cfg: Dict[str, Any]) -> None:
    if platform.system() != "Darwin":
        return
    port = int(cfg.get("smart_proxy_port", 7898))
    proxy_url = f"http://127.0.0.1:{port}"
    no_proxy_items = list(DEFAULT_NO_PROXY_ITEMS)
    base_dom = str(cfg.get("base_domain") or "").strip().lstrip(".")
    if base_dom:
        no_proxy_items.append(f".{base_dom}")
    for extra in cfg.get("extra_no_proxy") or []:
        s = str(extra).strip()
        if s and s not in no_proxy_items:
            no_proxy_items.append(s)
    no_proxy = ",".join(no_proxy_items)
    for k, v in (
        ("http_proxy", proxy_url), ("https_proxy", proxy_url), ("all_proxy", proxy_url),
        ("HTTP_PROXY", proxy_url), ("HTTPS_PROXY", proxy_url), ("ALL_PROXY", proxy_url),
        ("no_proxy", no_proxy), ("NO_PROXY", no_proxy),
    ):
        subprocess.run(["/bin/launchctl", "setenv", k, v], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)


def network_fingerprint() -> str:
    sys_name = platform.system()
    try:
        if sys_name == "Darwin":
            r = subprocess.run(["/usr/sbin/scutil", "--nwi"], capture_output=True, text=True, timeout=3)
            return r.stdout.strip()
        r = subprocess.run(["ip", "route", "show", "default"], capture_output=True, text=True, timeout=3)
        return r.stdout.strip()
    except Exception:
        return ""


def _is_party_sock_name(name: str) -> bool:
    low = name.lower()
    if not low.endswith(".sock") or "helper" in low:
        return False
    return low.startswith(("mihomo-party", "clash-party"))


def _file_mtime(path: str) -> float:
    try:
        return os.path.getmtime(path)
    except OSError:
        return 0.0


def find_mihomo_socket() -> Optional[str]:
    uid = os.getuid() if hasattr(os, "getuid") else 0
    tmp_dir = tempfile.gettempdir()
    raw_cands = [
        f"/var/run/clash-verge-service/users/{uid}/verge-mihomo.sock",
        os.path.join(tmp_dir, "verge-mihomo.sock"),
    ]
    raw_cands += glob.glob("/var/run/clash-verge-service/users/*/verge-mihomo.sock")
    raw_cands += glob.glob("/var/folders/*/*/T/verge-mihomo.sock")
    for base in {"/tmp", tmp_dir}:
        try:
            for name in os.listdir(base):
                if _is_party_sock_name(name):
                    raw_cands.append(os.path.join(base, name))
        except OSError:
            continue
    for path in glob.glob("/run/clash-party/*.sock"):
        if "helper" not in os.path.basename(path).lower():
            raw_cands.append(path)

    existing = [p for p in dict.fromkeys(raw_cands) if os.path.exists(p)]
    for sock_path in sorted(existing, key=lambda p: (_file_mtime(p), p), reverse=True):
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(0.3)
                s.connect(sock_path)
            return sock_path
        except OSError:
            continue
    return None


def purge_clash_connections(api_base: str = "http://127.0.0.1:9097", secret: str = "") -> bool:
    sock_path = find_mihomo_socket()
    if sock_path:
        try:
            class _UConn(http.client.HTTPConnection):
                def connect(self) -> None:
                    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    s.settimeout(4.0)
                    s.connect(sock_path)
                    self.sock = s
            conn = _UConn("localhost", timeout=4.0)
            conn.request("DELETE", "/connections", headers={"Host": "localhost", "Connection": "close"})
            st = conn.getresponse().status
            conn.close()
            if 200 <= st < 300:
                return True
        except Exception:
            pass

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for base in (api_base, "http://127.0.0.1:9090"):
        try:
            headers = {"Authorization": f"Bearer {secret}"} if secret else {}
            req = urllib.request.Request(f"{base.rstrip('/')}/connections", headers=headers, method="DELETE")
            with opener.open(req, timeout=2) as resp:
                if 200 <= resp.getcode() < 300:
                    return True
        except Exception:
            continue
    return False


def reset_smart_proxy(port: int) -> None:
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(f"http://127.0.0.1:{port}/__smart_proxy_reset", timeout=2):
            pass
    except Exception:
        pass


def probe_cf_ip(ip: str, edge_host: str, ws_path: str = "/ws", timeout: float = 2.5) -> Tuple[bool, float]:
    ctx = ssl.create_default_context()
    ctx.set_alpn_protocols(["http/1.1"])
    t0 = time.monotonic()
    try:
        with socket.create_connection((ip, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=edge_host) as ssock:
                ssock.settimeout(timeout)
                req = (
                    f"GET {ws_path} HTTP/1.1\r\n"
                    f"Host: {edge_host}\r\n"
                    f"X-Kuroshio-Probe: 1\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii")
                ssock.sendall(req)
                first = ssock.recv(256).decode("ascii", errors="ignore").splitlines()
                rtt = round((time.monotonic() - t0) * 1000.0, 1)
                if first and (" 204 " in first[0] or " 200 " in first[0]):
                    return True, rtt
    except Exception:
        pass
    return False, 9999.0


def report_cf_telemetry(cfg: Dict[str, Any]) -> None:
    console_base = str(cfg.get("console_base_url", "")).rstrip("/")
    token = str(cfg.get("api_bearer_token", "")).strip()
    edge_host = str(cfg.get("edge_host", "")).strip()
    seeds: List[str] = list(cfg.get("cf_probe_seeds") or [])
    if not (console_base and token and edge_host and seeds):
        return

    samples = []
    for ip in seeds[:16]:
        ok, rtt = probe_cf_ip(str(ip), edge_host)
        if ok:
            samples.append({"ip": str(ip), "rtt_ms": rtt})
    if not samples:
        return

    samples.sort(key=lambda x: x["rtt_ms"])
    payload = json.dumps({"samples": samples[:12]}).encode("utf-8")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(
        f"{console_base}/api/cf-telemetry",
        data=payload,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
            "User-Agent": "Kuroshio-NetGuard/1.1",
        },
        method="POST",
    )
    try:
        with opener.open(req, timeout=10):
            print(f"[kuroshio-net-guard] reported {len(samples[:12])} CF samples (best={samples[0]['ip']} {samples[0]['rtt_ms']}ms)")
    except Exception as exc:
        print(f"[kuroshio-net-guard] telemetry report failed: {exc}", file=sys.stderr)


def main() -> int:
    cfg = load_config()
    sp_port = int(cfg.get("smart_proxy_port", 7898))
    export_macos_gui_proxy_env(cfg)
    ensure_gemini_app_zero_tun_prefs()
    last_fp = network_fingerprint()
    last_tele = 0.0
    print("[kuroshio-net-guard] started")
    while True:
        fp = network_fingerprint()
        if fp and last_fp and fp != last_fp:
            print("[kuroshio-net-guard] network switch detected -> purging stale proxy connections")
            export_macos_gui_proxy_env(cfg)
            ensure_gemini_app_zero_tun_prefs()
            purge_clash_connections(
                str(cfg.get("clash_api_url", "http://127.0.0.1:9097")),
                str(cfg.get("clash_api_secret", "")),
            )
            reset_smart_proxy(sp_port)
            last_fp = fp
            last_tele = 0.0
        elif fp:
            last_fp = fp

        now = time.time()
        if now - last_tele >= TELEMETRY_INTERVAL_SEC:
            ensure_gemini_app_zero_tun_prefs()
            report_cf_telemetry(cfg)
            last_tele = now
        time.sleep(CHECK_INTERVAL_SEC)


if __name__ == "__main__":
    sys.exit(main())
