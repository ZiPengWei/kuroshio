#!/usr/bin/env python3
"""Kuroshio Out-of-Band AI Endpoint Route Learner.

Reads ~/.config/kuroshio-client/config.json.
Benchmarks custom/third-party AI API domains out-of-band without blocking active Coding Agent traffic
and publishes optimal 0%-loss route choices to {console_base_url}/api/ai-routes/report.
"""

import argparse
import json
import os
import socket
import ssl
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any, Dict, Tuple

CONFIG_PATH = Path(os.environ.get("KUROSHIO_CLIENT_CONFIG", os.path.expanduser("~/.config/kuroshio-client/config.json")))


def load_config() -> Dict[str, Any]:
    if CONFIG_PATH.is_file():
        return json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    return {}


def probe_direct_tls(domain: str, timeout: float = 3.0) -> Tuple[bool, float]:
    ctx = ssl.create_default_context()
    t0 = time.monotonic()
    try:
        with socket.create_connection((domain, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain):
                return True, round((time.monotonic() - t0) * 1000.0, 1)
    except Exception:
        return False, 9999.0


def probe_via_http_proxy(proxy_port: int, domain: str, timeout: float = 4.0) -> Tuple[bool, float]:
    ctx = ssl.create_default_context()
    t0 = time.monotonic()
    try:
        with socket.create_connection(("127.0.0.1", proxy_port), timeout=timeout) as sock:
            sock.sendall(f"CONNECT {domain}:443 HTTP/1.1\r\nHost: {domain}:443\r\n\r\n".encode("ascii"))
            head = sock.recv(512)
            if b" 200 " not in head.split(b"\r\n", 1)[0]:
                return False, 9999.0
            with ctx.wrap_socket(sock, server_hostname=domain):
                return True, round((time.monotonic() - t0) * 1000.0, 1)
    except Exception:
        return False, 9999.0


def report_route(cfg: Dict[str, Any], domain: str, route: str, rtt_ms: float) -> bool:
    console_base = str(cfg.get("console_base_url", "")).rstrip("/")
    token = str(cfg.get("api_bearer_token", "")).strip()
    if not console_base or not token:
        print("ERROR: console_base_url or api_bearer_token missing in client config", file=sys.stderr)
        return False
    payload = json.dumps({"domain": domain, "route": route, "rtt_ms": rtt_ms}).encode("utf-8")
    req = urllib.request.Request(
        f"{console_base}/api/ai-routes/report",
        data=payload,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
            "User-Agent": "Kuroshio-AILearner/1.0",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return 200 <= resp.getcode() < 300


def main() -> int:
    parser = argparse.ArgumentParser(description="Kuroshio AI API route learner")
    parser.add_argument("domain", help="Third-party AI API domain to benchmark and register (e.g. api.example.org)")
    parser.add_argument("--route", choices=("auto", "landing_first", "relay_direct", "cf_opt", "direct"), default="auto")
    args = parser.parse_args()

    cfg = load_config()
    dom = args.domain.strip().lower()
    base_dom = str(cfg.get("base_domain", "")).lower()
    if base_dom and (dom == base_dom or dom.endswith("." + base_dom)):
        print(f"SKIP: refusing to learn cluster own domain {dom}", file=sys.stderr)
        return 1

    if args.route != "auto":
        ok = report_route(cfg, dom, args.route, 0.0)
        print(f"reported {dom} -> {args.route} (ok={ok})")
        return 0 if ok else 1

    d_ok, d_rtt = probe_direct_tls(dom)
    p_port = int((cfg.get("upstream_ports") or [7897])[0])
    p_ok, p_rtt = probe_via_http_proxy(p_port, dom)

    if d_ok and (not p_ok or d_rtt <= p_rtt * 0.85):
        chosen, rtt = "direct", d_rtt
    elif p_ok:
        chosen, rtt = "landing_first", p_rtt
    else:
        print(f"ERROR: unable to reach {dom} via direct or proxy", file=sys.stderr)
        return 1

    ok = report_route(cfg, dom, chosen, rtt)
    print(f"learned {dom} -> {chosen} (rtt={rtt}ms, reported={ok})")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
