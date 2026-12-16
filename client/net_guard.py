#!/usr/bin/env python3
"""Kuroshio Net Guard — Network Switch Healer & Client-Side CF Preferred IP Telemetry Reporter.

Reads ~/.config/kuroshio-client/config.json.
- Detects OS network interface / gateway changes (macOS scutil / Linux ip route) and
  purges stale Mihomo/Clash connections via local REST API to eliminate 60s hangs.
- Periodically probes configured Cloudflare edge seed IPs (X-Kuroshio-Probe: 1) from
  the real client network and reports low-latency winners to Kuroshio Console.
"""

import json
import os
import platform
import socket
import ssl
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Tuple

CONFIG_PATH = Path(os.environ.get("KUROSHIO_CLIENT_CONFIG", os.path.expanduser("~/.config/kuroshio-client/config.json")))
CHECK_INTERVAL_SEC = 10
TELEMETRY_INTERVAL_SEC = 1800


def load_config() -> Dict[str, Any]:
    try:
        if CONFIG_PATH.is_file():
            return json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    except Exception:
        pass
    return {}


def network_fingerprint() -> str:
    sys_name = platform.system()
    try:
        if sys_name == "Darwin":
            r = subprocess.run(["scutil", "--nwi"], capture_output=True, text=True, timeout=3)
            return r.stdout.strip()
        r = subprocess.run(["ip", "route", "show", "default"], capture_output=True, text=True, timeout=3)
        return r.stdout.strip()
    except Exception:
        return ""


def purge_clash_connections(api_base: str = "http://127.0.0.1:9097", secret: str = "") -> bool:
    for base in (api_base, "http://127.0.0.1:9090"):
        try:
            headers = {"Authorization": f"Bearer {secret}"} if secret else {}
            req = urllib.request.Request(f"{base.rstrip('/')}/connections", headers=headers, method="DELETE")
            with urllib.request.urlopen(req, timeout=2) as resp:
                if 200 <= resp.getcode() < 300:
                    return True
        except Exception:
            continue
    return False


def probe_cf_ip(ip: str, edge_host: str, ws_path: str = "/ws", timeout: float = 2.5) -> Tuple[bool, float]:
    ctx = ssl.create_default_context()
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
    for ip in seeds[:12]:
        ok, rtt = probe_cf_ip(str(ip), edge_host)
        if ok:
            samples.append({"ip": str(ip), "rtt_ms": rtt})
    if not samples:
        return

    samples.sort(key=lambda x: x["rtt_ms"])
    payload = json.dumps({"samples": samples[:6], "ts": int(time.time())}).encode("utf-8")
    req = urllib.request.Request(
        f"{console_base}/api/cf-telemetry",
        data=payload,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
            "User-Agent": "Kuroshio-NetGuard/1.0",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10):
            print(f"[kuroshio-net-guard] reported {len(samples[:6])} CF samples (best={samples[0]['ip']} {samples[0]['rtt_ms']}ms)")
    except Exception as exc:
        print(f"[kuroshio-net-guard] telemetry report failed: {exc}", file=sys.stderr)


def main() -> int:
    cfg = load_config()
    last_fp = network_fingerprint()
    last_tele = 0.0
    print("[kuroshio-net-guard] started")
    while True:
        fp = network_fingerprint()
        if fp and last_fp and fp != last_fp:
            print("[kuroshio-net-guard] network switch detected -> purging stale proxy connections")
            purge_clash_connections(
                str(cfg.get("clash_api_url", "http://127.0.0.1:9097")),
                str(cfg.get("clash_api_secret", "")),
            )
            last_fp = fp
            last_tele = 0.0  # trigger fresh CF probe after switch
        elif fp:
            last_fp = fp

        now = time.time()
        if now - last_tele >= TELEMETRY_INTERVAL_SEC:
            report_cf_telemetry(cfg)
            last_tele = now
        time.sleep(CHECK_INTERVAL_SEC)


if __name__ == "__main__":
    sys.exit(main())
