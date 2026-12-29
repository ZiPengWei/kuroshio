#!/usr/bin/env python3
"""Kuroshio Smart Proxy — Local Mixed HTTP/CONNECT/SOCKS5 Proxy with TLS ClientHello Hedged Dialing.

Reads ~/.config/kuroshio-client/config.json (zero third-party dependencies).
- Tracks active local proxy ports (e.g., 7897, 7890) and falls back to direct connections
  when the local proxy app is stopped (while protecting NEVER_DIRECT AI domains during transient
  proxy failures).
- Buffers complete idempotent initial TLS ClientHello records (0x16 0x03) on HTTPS CONNECT tunnels
  and races the primary upstream against the heterogeneous escape port (e.g., 7895) after
  hedge_delay_sec.
- Exposes loopback diagnostic endpoints:
  GET  /__smart_proxy_status
  GET|POST /__smart_proxy_reset
"""

import asyncio
import glob
import http.client
import ipaddress
import json
import os
import platform
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union
from urllib.parse import urlsplit

CONFIG_PATH = Path(
    os.environ.get(
        "KUROSHIO_CLIENT_CONFIG",
        os.path.expanduser("~/.config/kuroshio-client/config.json"),
    )
)

DEFAULT_CFG: Dict[str, Any] = {
    "smart_proxy_port": 7898,
    "hedged_escape_port": 7895,
    "hedge_delay_sec": 1.35,
    "upstream_ports": [7897, 7890],
    "extra_no_proxy": [],
}

MAX_BUFFER_BYTES = 65536
NEVER_DIRECT_SUFFIXES = (
    ".googleapis.com",
    ".google.com",
    ".antigravity.google",
    ".google.dev",
    ".ai.dev",
    ".deepmind.google",
    ".labs.google",
    ".notebooklm.google",
    ".anthropic.com",
    ".claude.ai",
    ".claude.com",
    ".claudeusercontent.com",
    ".openai.com",
    ".chatgpt.com",
    ".oaistatic.com",
    ".oaiusercontent.com",
    ".x.ai",
    ".grok.com",
    ".openrouter.ai",
    ".perplexity.ai",
    ".cursor.sh",
    ".cursor.com",
    ".cursorapi.com",
    ".githubcopilot.com",
    ".groq.com",
    ".mistral.ai",
    ".huggingface.co",
    ".hf.co",
)
ORIGIN_HEADER_HINTS = (
    b"date:",
    b"server:",
    b"content-type:",
    b"content-length:",
    b"location:",
    b"via:",
    b"cf-ray:",
    b"x-request-id:",
)


def load_config() -> Dict[str, Any]:
    cfg = dict(DEFAULT_CFG)
    try:
        if CONFIG_PATH.is_file():
            data = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                cfg.update(data)
    except Exception:
        pass
    return cfg


def _normalize_host(host: str) -> str:
    return host.strip().lower().strip("[]").rstrip(".")


def is_never_direct_host(host: str) -> bool:
    h = _normalize_host(host)
    return any(h == s[1:] or h.endswith(s) for s in NEVER_DIRECT_SUFFIXES)


def is_direct_target(host: str, extra_no_proxy: List[str], base_domain: str = "") -> bool:
    h = _normalize_host(host)
    if not h or h in ("localhost", "127.0.0.1", "::1") or "." not in h:
        return True
    if h.endswith((".local", ".lan", ".internal", ".home.arpa")):
        return True
    bd = base_domain.strip().lower().lstrip(".")
    if bd and (h == bd or h.endswith("." + bd)):
        return True
    try:
        ip = ipaddress.ip_address(h)
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_unspecified
            or ip in ipaddress.ip_network("100.64.0.0/10")
        ):
            return True
    except ValueError:
        pass
    for pat in extra_no_proxy:
        p = str(pat).strip().lower()
        if not p:
            continue
        if "/" in p:
            try:
                if ipaddress.ip_address(h) in ipaddress.ip_network(p, strict=False):
                    return True
            except ValueError:
                pass
            continue
        if p.startswith("*."):
            p = p[1:]
        if p.startswith(".") and (h.endswith(p) or h == p[1:]):
            return True
        if h == p or h.endswith("." + p):
            return True
    return False


def is_bare_proxy_502(header_bytes: bytes) -> bool:
    lines = header_bytes.split(b"\r\n")
    if not lines:
        return False
    first = lines[0]
    if b" 502 " not in first and not first.endswith(b" 502"):
        return False
    for ln in lines[1:]:
        low = ln.strip().lower()
        if any(low.startswith(h) for h in ORIGIN_HEADER_HINTS):
            return False
    return True


def format_host_port(host: str, port: int) -> str:
    return f"[{host}]:{port}" if ":" in host and not host.startswith("[") else f"{host}:{port}"


def parse_host_port(authority: str, default_port: int) -> Tuple[str, int]:
    a = authority.strip()
    if a.startswith("["):
        end = a.find("]")
        host = a[1:end] if end != -1 else a
        rest = a[end + 1 :] if end != -1 else ""
        port = int(rest[1:]) if rest.startswith(":") else default_port
        return host, port
    if a.count(":") == 1:
        host, pstr = a.rsplit(":", 1)
        return host, int(pstr)
    return a, default_port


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
DISCOVERY_CACHE_TTL_SEC = 5.0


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


def parse_yaml_proxy_ports(text: str) -> List[int]:
    """解析 Clash/Mihomo/Verge 顶层 HTTP/mixed 端口（忽略缩进字段、注释与 socks-port）。"""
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
        val_part = rest.split("#", 1)[0].strip()
        port = _valid_port(val_part)
        if port and k not in found:
            found[k] = port
    out: List[int] = []
    for k in ("mixed-port", "verge_mixed_port", "port"):
        p = found.get(k)
        if p and p not in out:
            out.append(p)
    return out


def read_clash_configured_ports() -> List[int]:
    ports: List[int] = []
    for path in _expand_config_candidates():
        try:
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for p in parse_yaml_proxy_ports(text):
            if p not in ports:
                ports.append(p)
    return ports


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


def _pick_live_unix_socket(candidates: List[str]) -> Optional[str]:
    for sock_path in sorted(candidates, key=lambda p: (_file_mtime(p), p), reverse=True):
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(0.3)
                s.connect(sock_path)
            return sock_path
        except OSError:
            continue
    return None


def _find_mihomo_socket() -> Optional[str]:
    return _pick_live_unix_socket(_collect_mihomo_socket_candidates())


def _extract_mihomo_port(payload: str) -> Optional[int]:
    try:
        data = json.loads(payload)
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    return _valid_port(data.get("mixed-port")) or _valid_port(data.get("port"))


def query_live_mihomo_port(api_base: str = "http://127.0.0.1:9097", secret: str = "") -> Optional[int]:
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
            port = _extract_mihomo_port(body)
            if port:
                return port
        except Exception:
            pass

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    bases = []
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
                    port = _extract_mihomo_port(resp.read().decode("utf-8", errors="ignore"))
                    if port:
                        return port
        except Exception:
            continue
    return None


def read_scutil_proxy_endpoint() -> Optional[Tuple[str, int]]:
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
    if kv.get("HTTPEnable") == "1":
        h, p = kv.get("HTTPProxy", "").strip(), _valid_port(kv.get("HTTPPort"))
        if h and p:
            return h, p
    if kv.get("HTTPSEnable") == "1":
        h, p = kv.get("HTTPSProxy", "").strip(), _valid_port(kv.get("HTTPSPort"))
        if h and p:
            return h, p
    return None


def _normalize_endpoint(endpoint: Union[int, Tuple[str, int]]) -> Tuple[str, int]:
    if isinstance(endpoint, tuple):
        return endpoint[0], int(endpoint[1])
    return "127.0.0.1", int(endpoint)


def _format_endpoint(endpoint: Tuple[str, int]) -> str:
    return format_host_port(endpoint[0], endpoint[1])


class ProxyState:
    def __init__(self, cfg: Dict[str, Any]) -> None:
        self.cfg = cfg
        self.listen_port = int(cfg.get("smart_proxy_port", 7898))
        self.escape_port = int(cfg.get("hedged_escape_port") or 0)
        self.hedge_delay = max(0.1, float(cfg.get("hedge_delay_sec", 1.35)))
        self.clash_api_url = str(cfg.get("clash_api_url") or "http://127.0.0.1:9097")
        self.clash_api_secret = str(cfg.get("clash_api_secret") or "")
        self.upstream_ports = [
            int(p)
            for p in (cfg.get("upstream_ports") or [7897, 7890])
            if 1 <= int(p) <= 65535 and int(p) != self.listen_port and int(p) != self.escape_port
        ]
        self.extra_no_proxy = list(cfg.get("extra_no_proxy") or [])
        self.base_domain = str(cfg.get("base_domain") or "")
        self.started_at = time.time()
        self.upstream_state = "healthy"
        self.remembered_upstream: Optional[Tuple[str, int]] = None
        self.last_upstream: Optional[Tuple[str, int]] = (
            ("127.0.0.1", self.upstream_ports[0]) if self.upstream_ports else None
        )
        self._discovery_cached_at: float = 0.0
        self.direct_cache: Dict[str, float] = {}
        self.stats = {
            "proxied": 0,
            "hedged_wins": 0,
            "direct_bypass": 0,
            "fallback_direct": 0,
            "failed": 0,
        }

    def _is_forbidden_upstream(self, host: str, port: int) -> bool:
        if port <= 0 or port > 65535:
            return True
        is_loop = _normalize_host(host) in ("127.0.0.1", "localhost", "::1")
        if is_loop and (port == self.listen_port or (self.escape_port and port == self.escape_port)):
            return True
        return False

    def discover_upstream_candidates(self) -> List[Tuple[str, int]]:
        cands: List[Tuple[str, int]] = []

        def add(host: str, port: int) -> None:
            ep = (host, int(port))
            if not self._is_forbidden_upstream(ep[0], ep[1]) and ep not in cands:
                cands.append(ep)

        scutil_ep = read_scutil_proxy_endpoint()
        if scutil_ep:
            add(scutil_ep[0], scutil_ep[1])

        live_port = query_live_mihomo_port(self.clash_api_url, self.clash_api_secret)
        if live_port:
            add("127.0.0.1", live_port)

        for p in read_clash_configured_ports():
            add("127.0.0.1", p)

        if self.remembered_upstream:
            add(self.remembered_upstream[0], self.remembered_upstream[1])

        for p in self.upstream_ports:
            add("127.0.0.1", p)

        return cands

    async def _is_endpoint_open(self, ep: Tuple[str, int], timeout: float = 0.25) -> bool:
        try:
            _, w = await asyncio.wait_for(asyncio.open_connection(ep[0], ep[1]), timeout=timeout)
            w.close()
            await w.wait_closed()
            return True
        except Exception:
            return False

    async def pick_active_upstream(self) -> Optional[Tuple[str, int]]:
        now = time.monotonic()
        if (
            self.last_upstream
            and self.upstream_state == "healthy"
            and (now - self._discovery_cached_at) < DISCOVERY_CACHE_TTL_SEC
            and not self._is_forbidden_upstream(self.last_upstream[0], self.last_upstream[1])
        ):
            if await self._is_endpoint_open(self.last_upstream, timeout=0.2):
                return self.last_upstream
            self._discovery_cached_at = 0.0

        loop = asyncio.get_running_loop()
        candidates = await loop.run_in_executor(None, self.discover_upstream_candidates)
        for ep in candidates:
            if await self._is_endpoint_open(ep, timeout=0.25):
                self.last_upstream = ep
                self.remembered_upstream = ep
                self.upstream_state = "healthy"
                self._discovery_cached_at = time.monotonic()
                return ep

        self._discovery_cached_at = 0.0
        self.upstream_state = "port_closed"
        return None

    async def status_dict(self) -> Dict[str, Any]:
        up = await self.pick_active_upstream()
        now = time.monotonic()
        active_direct = sorted(k for k, v in self.direct_cache.items() if v > now)
        return {
            "mode": "auto",
            "listen": f"127.0.0.1:{self.listen_port}",
            "upstream": _format_endpoint(up) if up else None,
            "upstream_state": self.upstream_state,
            "cooldown_remaining_sec": 0.0,
            "uptime_sec": round(time.time() - self.started_at, 1),
            "stats": dict(self.stats),
            "direct_cached_hosts": active_direct,
        }

    async def reset(self) -> Dict[str, Any]:
        cleared = len(self.direct_cache)
        self.direct_cache.clear()
        self._discovery_cached_at = 0.0
        up = await self.pick_active_upstream()
        return {
            "ok": True,
            "cleared_direct_hosts": cleared,
            "upstream": _format_endpoint(up) if up else None,
            "upstream_state": self.upstream_state,
        }


async def read_initial_client_payload(cr: asyncio.StreamReader, timeout: float = 0.08) -> Optional[bytes]:
    try:
        chunk = await asyncio.wait_for(cr.read(MAX_BUFFER_BYTES), timeout=timeout)
    except asyncio.TimeoutError:
        return b""
    except (ConnectionError, OSError):
        return None
    if not chunk:
        return None
    buf = bytearray(chunk)
    if len(buf) >= 5 and buf[0] == 0x16 and buf[1] == 0x03:
        rec_len = 5 + int.from_bytes(buf[3:5], "big")
        while len(buf) < rec_len <= MAX_BUFFER_BYTES:
            try:
                more = await asyncio.wait_for(cr.read(rec_len - len(buf)), timeout=0.2)
            except Exception:
                break
            if not more:
                break
            buf.extend(more)
    return bytes(buf)


async def open_http_connect_upstream(
    upstream: Union[int, Tuple[str, int]], target_host: str, target_port: int, timeout: float = 6.0
) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    up_host, up_port = _normalize_endpoint(upstream)
    r, w = await asyncio.wait_for(asyncio.open_connection(up_host, up_port), timeout=2.0)
    try:
        auth = format_host_port(target_host, target_port)
        w.write(f"CONNECT {auth} HTTP/1.1\r\nHost: {auth}\r\n\r\n".encode("latin1"))
        await w.drain()
        header = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), timeout=timeout)
        first = header.split(b"\r\n", 1)[0]
        if b" 200 " not in first:
            raise OSError(f"upstream CONNECT failed: {first!r}")
        return r, w
    except Exception:
        w.close()
        raise


async def hedged_tls_dial(
    primary_upstream: Union[int, Tuple[str, int]],
    escape_port: int,
    target_host: str,
    target_port: int,
    client_hello: bytes,
    hedge_delay: float,
) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter, bytes, bool]:
    primary_ep = _normalize_endpoint(primary_upstream)
    escape_ep = ("127.0.0.1", int(escape_port)) if escape_port else None

    async def attempt(up_ep: Tuple[str, int], is_hedge: bool) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter, bytes, bool]:
        r, w = await open_http_connect_upstream(up_ep, target_host, target_port, timeout=10.0)
        try:
            w.write(client_hello)
            await w.drain()
            first_resp = await asyncio.wait_for(r.read(65536), timeout=15.0)
            if not first_resp:
                raise EOFError("empty ServerHello")
            return r, w, first_resp, is_hedge
        except Exception:
            w.close()
            raise

    t_primary = asyncio.create_task(attempt(primary_ep, False))
    t_escape: Optional[asyncio.Task] = None
    try:
        done, _ = await asyncio.wait({t_primary}, timeout=max(0.1, hedge_delay))
        if t_primary in done and not t_primary.cancelled() and t_primary.exception() is None:
            return t_primary.result()

        if escape_ep and escape_ep != primary_ep:
            t_escape = asyncio.create_task(attempt(escape_ep, True))
            tasks = {t_primary, t_escape}
            while tasks:
                done, tasks = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
                for d in done:
                    if not d.cancelled() and d.exception() is None:
                        for other in tasks:
                            other.cancel()
                        return d.result()
            raise OSError("both primary and escape hedged paths failed")
        return await t_primary
    finally:
        for t in (t_primary, t_escape):
            if t is not None and not t.done():
                t.cancel()


async def pipe_bidirectional(
    cr: asyncio.StreamReader, cw: asyncio.StreamWriter,
    ur: asyncio.StreamReader, uw: asyncio.StreamWriter,
) -> None:
    async def pump(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
        try:
            while True:
                chunk = await src.read(131072)
                if not chunk:
                    break
                dst.write(chunk)
                await dst.drain()
        except Exception:
            pass
        finally:
            try:
                if dst.can_write_eof():
                    dst.write_eof()
            except Exception:
                pass

    await asyncio.gather(pump(cr, uw), pump(ur, cw), return_exceptions=True)


async def send_json(cw: asyncio.StreamWriter, obj: Dict[str, Any], status: int = 200) -> None:
    body = (json.dumps(obj, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    cw.write(
        f"HTTP/1.1 {status} OK\r\n"
        f"Content-Type: application/json; charset=utf-8\r\n"
        f"Cache-Control: no-store\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: close\r\n\r\n".encode("ascii")
        + body
    )
    await cw.drain()


async def handle_connect(target: str, cr: asyncio.StreamReader, cw: asyncio.StreamWriter, st: ProxyState) -> None:
    host, port = parse_host_port(target, 443)
    host_clean = _normalize_host(host)
    if port == st.listen_port and host_clean in ("127.0.0.1", "localhost", "::1"):
        cw.write(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
        await cw.drain()
        return

    bypass = is_direct_target(host, st.extra_no_proxy, st.base_domain)
    now = time.monotonic()
    cached_direct = st.direct_cache.get(host_clean, 0.0) > now
    upstream = None if (bypass or cached_direct) else await st.pick_active_upstream()

    cw.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
    await cw.drain()

    initial = await read_initial_client_payload(cr, timeout=0.08)
    if initial is None:
        return

    upstream_failed = False
    if upstream is not None:
        try:
            is_tls_hello = len(initial) >= 2 and initial[0] == 0x16 and initial[1] == 0x03
            if is_tls_hello and st.escape_port and upstream != ("127.0.0.1", st.escape_port) and is_never_direct_host(host):
                ur, uw, server_first, hedged = await hedged_tls_dial(
                    upstream, st.escape_port, host, port, initial, st.hedge_delay
                )
                if hedged:
                    st.stats["hedged_wins"] += 1
                st.stats["proxied"] += 1
                cw.write(server_first)
                await cw.drain()
                try:
                    await pipe_bidirectional(cr, cw, ur, uw)
                finally:
                    uw.close()
                return
            ur, uw = await open_http_connect_upstream(upstream, host, port, timeout=10.0)
            try:
                if initial:
                    uw.write(initial)
                    await uw.drain()
                st.stats["proxied"] += 1
                await pipe_bidirectional(cr, cw, ur, uw)
            finally:
                uw.close()
            return
        except Exception:
            upstream_failed = True
            if is_never_direct_host(host):
                st.stats["failed"] += 1
                return

    if is_never_direct_host(host):
        st.stats["failed"] += 1
        return

    try:
        dr, dw = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=5.0)
        try:
            if initial:
                dw.write(initial)
                await dw.drain()
            if bypass:
                st.stats["direct_bypass"] += 1
            else:
                st.stats["fallback_direct"] += 1
                if upstream_failed:
                    st.direct_cache[host_clean] = time.monotonic() + 120.0
            await pipe_bidirectional(cr, cw, dr, dw)
        finally:
            dw.close()
    except Exception:
        st.stats["failed"] += 1


async def handle_client(cr: asyncio.StreamReader, cw: asyncio.StreamWriter, st: ProxyState) -> None:
    try:
        first_byte = await asyncio.wait_for(cr.read(1), timeout=15.0)
        if not first_byte:
            return
        if first_byte == b"\x05":
            upstream = await st.pick_active_upstream()
            if not upstream:
                return
            ur, uw = await asyncio.wait_for(asyncio.open_connection(upstream[0], upstream[1]), timeout=5.0)
            try:
                uw.write(first_byte)
                await uw.drain()
                st.stats["proxied"] += 1
                await pipe_bidirectional(cr, cw, ur, uw)
            finally:
                uw.close()
            return

        rest = await asyncio.wait_for(cr.readuntil(b"\r\n\r\n"), timeout=15.0)
        raw_head = first_byte + rest
        req_line = raw_head.split(b"\r\n", 1)[0].decode("latin1", errors="ignore")
        parts = req_line.split(" ", 2)
        if len(parts) < 2:
            return
        method, target = parts[0].upper(), parts[1]
        path_only = target.split("?", 1)[0]

        if method == "GET" and path_only == "/__smart_proxy_status":
            await send_json(cw, await st.status_dict())
            return
        if method in ("GET", "POST") and path_only == "/__smart_proxy_reset":
            await send_json(cw, await st.reset())
            return

        if method == "CONNECT":
            await handle_connect(target, cr, cw, st)
            return

        parsed = urlsplit(target) if target.startswith(("http://", "https://")) else None
        host = parsed.hostname if parsed and parsed.hostname else ""
        port = (parsed.port or (443 if parsed.scheme == "https" else 80)) if parsed else 80
        bypass = bool(host) and is_direct_target(host, st.extra_no_proxy, st.base_domain)
        upstream = None if bypass else await st.pick_active_upstream()

        if upstream is not None:
            try:
                ur, uw = await asyncio.wait_for(asyncio.open_connection(upstream[0], upstream[1]), timeout=3.0)
                try:
                    uw.write(raw_head)
                    await uw.drain()
                    first_resp = await asyncio.wait_for(ur.read(65536), timeout=30.0)
                    if not first_resp:
                        raise EOFError("empty HTTP response")
                    sep = first_resp.find(b"\r\n\r\n")
                    head_part = first_resp[:sep] if sep != -1 else first_resp
                    if is_bare_proxy_502(head_part) and host and not is_never_direct_host(host):
                        raise ConnectionError("bare proxy 502")
                    st.stats["proxied"] += 1
                    cw.write(first_resp)
                    await cw.drain()
                    await pipe_bidirectional(cr, cw, ur, uw)
                    return
                finally:
                    uw.close()
            except Exception:
                if not host or is_never_direct_host(host):
                    st.stats["failed"] += 1
                    cw.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                    await cw.drain()
                    return

        if not host or is_never_direct_host(host):
            st.stats["failed"] += 1
            cw.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            await cw.drain()
            return

        dr, dw = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=5.0)
        try:
            origin_path = (parsed.path or "/") + (f"?{parsed.query}" if parsed and parsed.query else "") if parsed else target
            lines = raw_head.decode("latin1", errors="ignore").split("\r\n")
            lines[0] = f"{method} {origin_path} HTTP/1.1"
            dw.write(("\r\n".join(lines)).encode("latin1"))
            await dw.drain()
            st.stats["direct_bypass" if bypass else "fallback_direct"] += 1
            await pipe_bidirectional(cr, cw, dr, dw)
        finally:
            dw.close()
    except Exception:
        pass
    finally:
        try:
            cw.close()
            await cw.wait_closed()
        except Exception:
            pass


async def run_server() -> None:
    st = ProxyState(load_config())
    server = await asyncio.start_server(lambda r, w: handle_client(r, w, st), "127.0.0.1", st.listen_port, reuse_address=True)
    stop_evt = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_evt.set)
        except NotImplementedError:
            pass
    print(f"[kuroshio-smart-proxy] listening on 127.0.0.1:{st.listen_port} (hedge_port={st.escape_port}, delay={st.hedge_delay}s)")
    async with server:
        await stop_evt.wait()


def main() -> int:
    asyncio.run(run_server())
    return 0


if __name__ == "__main__":
    sys.exit(main())
