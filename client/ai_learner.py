#!/usr/bin/env python3
"""Kuroshio Out-of-Band AI Endpoint Route Learner.

Reads ~/.config/kuroshio-client/config.json.
Benchmarks custom/third-party AI API domains out-of-band without blocking active Coding Agent traffic
and publishes optimal 0%-loss route choices to {console_base_url}/api/ai-routes/report.
"""

import argparse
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

CONFIG_PATH = Path(os.environ.get("KUROSHIO_CLIENT_CONFIG", os.path.expanduser("~/.config/kuroshio-client/config.json")))
CLASH_CONFIG_CANDIDATES = (
    "~/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/clash-verge.yaml",
    "~/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/verge.yaml",
    "~/Library/Application Support/mihomo-party/work/config.yaml",
    "~/Library/Application Support/mihomo-party/mihomo.yaml",
    "~/Library/Application Support/clash-party/work/config.yaml",
    "~/Library/Application Support/clash-party/mihomo.yaml",
    "~/.config/mihomo-party/work/config.yaml",
    "~/.config/mihomo-party/mihomo.yaml",
    "~/.config/clash-party/work/config.yaml",
    "~/.config/clash-party/mihomo.yaml",
    "~/.config/mihomo/config.yaml",
)
CLASH_PARTY_WORK_GLOBS = (
    "~/Library/Application Support/mihomo-party/work/*/config.yaml",
    "~/Library/Application Support/clash-party/work/*/config.yaml",
    "~/.config/mihomo-party/work/*/config.yaml",
    "~/.config/clash-party/work/*/config.yaml",
)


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


def _collect_mihomo_socket_candidates() -> List[str]:
    raw_cands: List[str] = []
    uid = os.getuid() if hasattr(os, "getuid") else 0
    tmp_dir = tempfile.gettempdir()
    raw_cands.extend([
        f"/var/run/clash-verge-service/users/{uid}/verge-mihomo.sock",
        os.path.join(tmp_dir, "verge-mihomo.sock"),
    ])
    raw_cands.extend(glob.glob("/var/run/clash-verge-service/users/*/verge-mihomo.sock"))
    raw_cands.extend(glob.glob("/var/folders/*/*/T/verge-mihomo.sock"))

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
    return sorted(existing, key=lambda p: (_file_mtime(p), p), reverse=True)


def _find_mihomo_socket() -> Optional[str]:
    for sock_path in _collect_mihomo_socket_candidates():
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(0.3)
                s.connect(sock_path)
            return sock_path
        except OSError:
            continue
    return None


def _expand_config_candidates() -> List[Path]:
    paths: List[Path] = []
    seen = set()
    for raw_path in CLASH_CONFIG_CANDIDATES:
        p = os.path.expanduser(raw_path)
        if p not in seen:
            seen.add(p)
            paths.append(Path(p))
    dynamic_party: List[str] = []
    for pat in CLASH_PARTY_WORK_GLOBS:
        dynamic_party.extend(glob.glob(os.path.expanduser(pat)))
    for p in sorted(set(dynamic_party), key=_file_mtime, reverse=True):
        if p not in seen:
            seen.add(p)
            paths.append(Path(p))
    return paths


def _valid_port(val: Any) -> Optional[int]:
    if isinstance(val, bool):
        return None
    try:
        p = int(str(val).strip().strip('"').strip("'"))
    except (TypeError, ValueError):
        return None
    return p if 1 <= p <= 65535 else None


def _is_port_open(port: int, timeout: float = 0.25) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout):
            return True
    except OSError:
        return False


def _parse_yaml_proxy_ports(text: str) -> List[int]:
    found: Dict[str, int] = {}
    for raw in text.splitlines():
        if raw.startswith((" ", "\t")):
            continue
        stripped = raw.strip()
        if not stripped or stripped.startswith("#") or ":" not in raw:
            continue
        key, rest = raw.split(":", 1)
        k = key.strip()
        if k not in ("mixed-port", "verge_mixed_port", "port"):
            continue
        port = _valid_port(rest.split("#", 1)[0])
        if port and k not in found:
            found[k] = port
    out: List[int] = []
    for k in ("mixed-port", "verge_mixed_port", "port"):
        p = found.get(k)
        if p and p not in out:
            out.append(p)
    return out


def _query_live_mihomo_port(api_base: str = "http://127.0.0.1:9097", secret: str = "") -> Optional[int]:
    sock_path = _find_mihomo_socket()
    if sock_path:
        try:
            class _UConn(http.client.HTTPConnection):
                def connect(self) -> None:
                    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    s.settimeout(0.8)
                    s.connect(sock_path)
                    self.sock = s

            conn = _UConn("localhost", timeout=0.8)
            conn.request("GET", "/configs", headers={"Host": "localhost", "Connection": "close"})
            resp = conn.getresponse()
            body = resp.read().decode("utf-8", errors="ignore") if 200 <= resp.status < 300 else ""
            conn.close()
            if body:
                data = json.loads(body)
                port = _valid_port(data.get("mixed-port")) or _valid_port(data.get("port"))
                if port:
                    return port
        except Exception:
            pass

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    bases: List[str] = []
    for cand in (api_base, "http://127.0.0.1:9097", "http://127.0.0.1:9090"):
        b = str(cand or "").strip().rstrip("/")
        if b and b not in bases:
            bases.append(b)
    for base in bases:
        try:
            headers = {"Authorization": f"Bearer {secret}"} if secret else {}
            req = urllib.request.Request(f"{base}/configs", headers=headers, method="GET")
            with opener.open(req, timeout=0.8) as resp:
                if 200 <= resp.getcode() < 300:
                    data = json.loads(resp.read().decode("utf-8", errors="ignore"))
                    port = _valid_port(data.get("mixed-port")) or _valid_port(data.get("port"))
                    if port:
                        return port
        except Exception:
            continue
    return None


def _read_scutil_loopback_port(excluded_ports: set) -> Optional[int]:
    if platform.system() != "Darwin":
        return None
    try:
        r = subprocess.run(["/usr/sbin/scutil", "--proxy"], capture_output=True, text=True, timeout=1.5)
        if r.returncode != 0:
            return None
    except Exception:
        return None
    kv: Dict[str, str] = {}
    in_exc = False
    for line in r.stdout.splitlines():
        s = line.strip()
        if s.startswith("ExceptionsList"):
            in_exc = True
            continue
        if in_exc:
            if s == "}":
                in_exc = False
            continue
        if ":" in s:
            k, v = s.split(":", 1)
            kv[k.strip()] = v.strip()
    for en_k, host_k, port_k in (("HTTPEnable", "HTTPProxy", "HTTPPort"), ("HTTPSEnable", "HTTPSProxy", "HTTPSPort")):
        if kv.get(en_k) == "1":
            h = kv.get(host_k, "").strip().lower()
            p = _valid_port(kv.get(port_k))
            if h in ("127.0.0.1", "localhost", "::1") and p and p not in excluded_ports:
                return p
    return None


def resolve_proxy_port(cfg: Dict[str, Any], explicit_port: int = 0) -> int:
    """按优先级自动解析本地 HTTP/mixed 代理端口，兼容任意非 7897 端口。"""
    exp = _valid_port(explicit_port)
    if exp:
        return exp

    smart_port = _valid_port(cfg.get("smart_proxy_port"))
    hedge_port = _valid_port(cfg.get("hedged_escape_port"))
    excluded = {p for p in (smart_port, hedge_port) if p}

    configured_upstreams: List[int] = []
    for item in cfg.get("upstream_ports") or [7897, 7890]:
        p = _valid_port(item)
        if p and p not in configured_upstreams:
            configured_upstreams.append(p)

    candidates: List[int] = []

    def push(p: Optional[int]) -> None:
        if p and p not in excluded and p not in candidates:
            candidates.append(p)

    push(_query_live_mihomo_port(str(cfg.get("clash_api_url") or "http://127.0.0.1:9097"), str(cfg.get("clash_api_secret") or "")))
    push(_read_scutil_loopback_port(excluded))
    for path in _expand_config_candidates():
        try:
            if path.is_file():
                for p in _parse_yaml_proxy_ports(path.read_text(encoding="utf-8", errors="ignore")):
                    push(p)
        except OSError:
            continue
    for p in configured_upstreams:
        push(p)

    for p in candidates:
        if _is_port_open(p):
            return p
    if smart_port and _is_port_open(smart_port):
        return smart_port
    return configured_upstreams[0] if configured_upstreams else 7897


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
    parser.add_argument("--proxy-port", type=int, default=0, help="Explicit local HTTP/mixed proxy port (0 = auto-detect)")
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
    p_port = resolve_proxy_port(cfg, explicit_port=args.proxy_port)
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
