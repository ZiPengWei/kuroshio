#!/usr/bin/env python3
"""Kuroshio Local Zero-Dependency AI Acceleration Gateway (default 127.0.0.1:7899).

Reads ~/.config/kuroshio-client/config.json (zero third-party dependencies, loopback-only):
1. Persistent warm TLS 1.3 (ALPN http/1.1) keep-alive pool tunneled via smart_proxy.
2. Deterministic Prompt Cache JSON tool-schema key canonicalizer (sorts `tools` keys only).
3. Inline Base64 multimodal image auto-slimmer via macOS `/usr/bin/sips` (no-op on Linux).
4. Adaptive request body gzip compression (>=32KB) with automatic 400/415/422 plain fallback.
5. Extended-thinking anti-timeout SSE heartbeat (`: kuroshio-keepalive\\n\\n` every 15s).
"""

import argparse
import base64
import gzip
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import queue
import re
import select
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlsplit

CONFIG_PATH = Path(
    os.environ.get(
        "KUROSHIO_CLIENT_CONFIG",
        os.path.expanduser("~/.config/kuroshio-client/config.json"),
    )
)

DEFAULT_LISTEN_HOST = "127.0.0.1"
DEFAULT_LISTEN_PORT = 7899
DEFAULT_UPSTREAM_PROXY_PORT = 7898
DEFAULT_ROUTE_ALIASES: Dict[str, Tuple[str, int]] = {
    "anthropic": ("api.anthropic.com", 443),
    "openai": ("api.openai.com", 443),
}

IDLE_POOL_TTL_SEC = 55.0
CONNECT_TIMEOUT_SEC = 20.0
STREAM_READ_TIMEOUT_SEC = 3600.0
MAX_POOL_PER_HOST = 8
SSE_HEARTBEAT_SEC = 15.0
MAX_JSON_TRANSFORM_BYTES = 16 * 1024 * 1024
IMG_SLIM_MIN_BYTES = 512 * 1024
GZIP_MIN_BYTES = 32 * 1024

HOP_BY_HOP_HEADERS = frozenset({
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "proxy-connection", "te", "trailers", "transfer-encoding", "upgrade",
})
PRIVATE_NETWORKS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)
DATA_URI_RE = re.compile(r"^data:image/(png|jpeg|jpg|webp);base64,([A-Za-z0-9+/=\s]+)$", re.I)


def load_config() -> Dict[str, Any]:
    try:
        if CONFIG_PATH.is_file():
            data = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
    except Exception:
        pass
    return {}


def parse_route_aliases(raw: Any) -> Dict[str, Tuple[str, int]]:
    aliases = dict(DEFAULT_ROUTE_ALIASES)
    if isinstance(raw, dict):
        for k, v in raw.items():
            name = str(k).strip().lower()
            val = str(v).strip()
            if not name or not val:
                continue
            if ":" in val:
                h, ps = val.rsplit(":", 1)
                try:
                    aliases[name] = (h.strip(), int(ps))
                except ValueError:
                    continue
            else:
                aliases[name] = (val, 443)
    return aliases


def tune_socket(sock: Optional[socket.socket]) -> None:
    if sock is None:
        return
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    except OSError:
        pass
    for opt_name, val in (("TCP_KEEPALIVE", 15), ("TCP_KEEPIDLE", 15), ("TCP_KEEPINTVL", 10), ("TCP_KEEPCNT", 3)):
        opt = getattr(socket, opt_name, None)
        if opt is not None:
            try:
                sock.setsockopt(socket.IPPROTO_TCP, opt, val)
            except OSError:
                pass


def validate_public_host_port(authority: str) -> Optional[Tuple[str, int]]:
    s = (authority or "").strip().lower()
    if not s or "/" in s or "@" in s:
        return None
    if ":" in s:
        host, port_s = s.rsplit(":", 1)
        try:
            port = int(port_s)
        except ValueError:
            return None
        if not (1 <= port <= 65535):
            return None
    else:
        host, port = s, 443
    host = host.strip(".")
    if len(host) < 3 or len(host) > 253 or "." not in host:
        return None
    if host in ("localhost", "ip6-localhost") or host.endswith((".local", ".lan", ".internal")):
        return None
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_unspecified:
            return None
        if any(ip in net for net in PRIVATE_NETWORKS):
            return None
    except ValueError:
        for label in host.split("."):
            if not label or len(label) > 63 or label.startswith("-") or label.endswith("-"):
                return None
            if not re.match(r"^[a-z0-9-]+$", label):
                return None
    return host, port


def resolve_route(raw_path: str, aliases: Dict[str, Tuple[str, int]]) -> Optional[Tuple[str, int, str]]:
    sp = urlsplit(raw_path)
    path = sp.path or "/"
    query = sp.query

    def _finish(host: str, port: int, rest: str) -> Tuple[str, int, str]:
        out_path = rest if rest.startswith("/") else ("/" + rest)
        return host, port, (f"{out_path}?{query}" if query else out_path)

    parts = path.lstrip("/").split("/", 2)
    if not parts or not parts[0]:
        return None
    head = parts[0].lower()
    if head in aliases:
        host, port = aliases[head]
        rest = "/" + "/".join(parts[1:]) if len(parts) > 1 else "/"
        return _finish(host, port, rest)
    if head == "https" and len(parts) >= 2:
        hp = validate_public_host_port(parts[1])
        if hp is None:
            return None
        rest = "/" + parts[2] if len(parts) >= 3 else "/"
        return _finish(hp[0], hp[1], rest)
    return None


def _canonicalize_dict_keys(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: _canonicalize_dict_keys(obj[k]) for k in sorted(obj.keys())}
    if isinstance(obj, list):
        return [_canonicalize_dict_keys(x) for x in obj]
    return obj


def _slim_image_bytes(raw_bytes: bytes, max_px: int) -> Optional[Tuple[bytes, str]]:
    if len(raw_bytes) < IMG_SLIM_MIN_BYTES or not os.path.exists("/usr/bin/sips"):
        return None
    td = tempfile.mkdtemp(prefix="kuroshio-img-")
    os.chmod(td, 0o700)
    try:
        in_p = os.path.join(td, "in.img")
        out_p = os.path.join(td, "out.jpg")
        Path(in_p).write_bytes(raw_bytes)
        probe = subprocess.run(
            ["/usr/bin/sips", "-g", "pixelWidth", "-g", "pixelHeight", in_p],
            capture_output=True, text=True, timeout=5,
        )
        if probe.returncode != 0:
            return None
        mw = re.search(r"pixelWidth:\s*(\d+)", probe.stdout)
        mh = re.search(r"pixelHeight:\s*(\d+)", probe.stdout)
        w = int(mw.group(1)) if mw else 0
        h = int(mh.group(1)) if mh else 0
        if max(w, h) <= max_px and len(raw_bytes) <= 1024 * 1024:
            return None
        cmd = ["/usr/bin/sips"]
        if max(w, h) > max_px:
            cmd.extend(["-Z", str(max_px)])
        cmd.extend(["-s", "format", "jpeg", "-s", "formatOptions", "85", in_p, "--out", out_p])
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=8)
        if res.returncode != 0 or not os.path.exists(out_p):
            return None
        new_bytes = Path(out_p).read_bytes()
        if new_bytes and len(new_bytes) < int(len(raw_bytes) * 0.92):
            return new_bytes, "image/jpeg"
        return None
    except Exception:
        return None
    finally:
        for name in ("in.img", "out.jpg"):
            fp = os.path.join(td, name)
            if os.path.exists(fp):
                try:
                    os.unlink(fp)
                except OSError:
                    pass
        try:
            os.rmdir(td)
        except OSError:
            pass


def _walk_and_slim_images(node: Any, max_px: int, counters: Dict[str, int]) -> None:
    if isinstance(node, list):
        for item in node:
            _walk_and_slim_images(item, max_px, counters)
        return
    if not isinstance(node, dict):
        return
    if (
        node.get("type") == "image"
        and isinstance(node.get("source"), dict)
        and node["source"].get("type") == "base64"
        and isinstance(node["source"].get("data"), str)
    ):
        b64_s = node["source"]["data"]
        if len(b64_s) >= int(IMG_SLIM_MIN_BYTES * 1.3):
            try:
                slimmed = _slim_image_bytes(base64.b64decode(b64_s, validate=False), max_px)
                if slimmed is not None:
                    new_raw, new_mime = slimmed
                    new_b64 = base64.b64encode(new_raw).decode("ascii")
                    node["source"]["data"] = new_b64
                    node["source"]["media_type"] = new_mime
                    counters["img_slimmed"] += 1
                    counters["img_bytes_saved"] += max(0, len(b64_s) - len(new_b64))
            except Exception:
                pass
        return
    for key in ("url", "image_url"):
        val = node.get(key)
        if isinstance(val, str) and val.startswith("data:image/") and len(val) >= int(IMG_SLIM_MIN_BYTES * 1.3):
            m = DATA_URI_RE.match(val)
            if m:
                try:
                    slimmed = _slim_image_bytes(base64.b64decode(m.group(2), validate=False), max_px)
                    if slimmed is not None:
                        new_raw, new_mime = slimmed
                        new_uri = f"data:{new_mime};base64,{base64.b64encode(new_raw).decode('ascii')}"
                        node[key] = new_uri
                        counters["img_slimmed"] += 1
                        counters["img_bytes_saved"] += max(0, len(val) - len(new_uri))
                except Exception:
                    pass
    for v in node.values():
        if isinstance(v, (dict, list)):
            _walk_and_slim_images(v, max_px, counters)


class TunneledHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, port: Optional[int] = None, *, context: Optional[ssl.SSLContext] = None) -> None:
        super().__init__(host, port, timeout=CONNECT_TIMEOUT_SEC, context=context)

    def connect(self) -> None:
        self.timeout = CONNECT_TIMEOUT_SEC
        super().connect()
        tune_socket(self.sock)
        if self.sock is not None:
            self.sock.settimeout(STREAM_READ_TIMEOUT_SEC)
        self.timeout = STREAM_READ_TIMEOUT_SEC


class UpstreamPool:
    def __init__(self, proxy_addr: Optional[Tuple[str, int]]) -> None:
        self.proxy_addr = proxy_addr
        self._lock = threading.Lock()
        self._pools: Dict[Tuple[str, int], List[Tuple[TunneledHTTPSConnection, float]]] = {}
        self.no_gzip_hosts: Set[str] = set()
        self.ssl_ctx = ssl.create_default_context()
        self.ssl_ctx.set_alpn_protocols(["http/1.1"])
        self.started_at = time.time()
        self.stats: Dict[str, int] = {
            "requests": 0, "reused_connections": 0, "new_connections": 0,
            "prompt_cache_normalized": 0, "img_slimmed": 0, "img_bytes_saved": 0,
            "gzip_requests": 0, "gzip_bytes_saved": 0, "gzip_fallbacks": 0,
            "sse_streams": 0, "sse_pings": 0, "errors": 0,
        }

    def inc(self, key: str, delta: int = 1) -> None:
        with self._lock:
            self.stats[key] = self.stats.get(key, 0) + delta

    def _is_conn_alive(self, conn: TunneledHTTPSConnection) -> bool:
        sock = conn.sock
        if sock is None:
            return False
        try:
            r, _, _ = select.select([sock], [], [], 0.0)
            return not bool(r)
        except Exception:
            return False

    def acquire(self, host: str, port: int) -> Tuple[TunneledHTTPSConnection, bool]:
        now = time.monotonic()
        with self._lock:
            bucket = self._pools.get((host, port))
            while bucket:
                conn, last_ts = bucket.pop()
                if now - last_ts <= IDLE_POOL_TTL_SEC and self._is_conn_alive(conn):
                    self.stats["reused_connections"] += 1
                    return conn, True
                try:
                    conn.close()
                except Exception:
                    pass
            self.stats["new_connections"] += 1
        if self.proxy_addr is not None:
            conn = TunneledHTTPSConnection(self.proxy_addr[0], self.proxy_addr[1], context=self.ssl_ctx)
            conn.set_tunnel(host, port)
        else:
            conn = TunneledHTTPSConnection(host, port, context=self.ssl_ctx)
        return conn, False

    def release(self, host: str, port: int, conn: TunneledHTTPSConnection) -> None:
        if not self._is_conn_alive(conn):
            try:
                conn.close()
            except Exception:
                pass
            return
        with self._lock:
            bucket = self._pools.setdefault((host, port), [])
            if len(bucket) >= MAX_POOL_PER_HOST:
                old_conn, _ = bucket.pop(0)
                try:
                    old_conn.close()
                except Exception:
                    pass
            bucket.append((conn, time.monotonic()))

    def status_dict(self, listen_host: str, listen_port: int) -> dict:
        with self._lock:
            return {
                "ok": True,
                "listen": f"{listen_host}:{listen_port}",
                "upstream_proxy": f"{self.proxy_addr[0]}:{self.proxy_addr[1]}" if self.proxy_addr else "direct",
                "uptime_sec": round(time.time() - self.started_at, 1),
                "pool_idle_conns": sum(len(v) for v in self._pools.values()),
                "no_gzip_hosts": sorted(self.no_gzip_hosts),
                "stats": dict(self.stats),
            }


def make_handler(pool: UpstreamPool, listen_host: str, listen_port: int, auto_gzip: bool, aliases: Dict[str, Tuple[str, int]]):
    class AiAccelHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, status: int, obj: dict) -> None:
            body = (json.dumps(obj, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            self.close_connection = True

        def _read_request_body(self) -> bytes:
            te = (self.headers.get("Transfer-Encoding") or "").lower()
            if "chunked" in te:
                buf = bytearray()
                while True:
                    line = self.rfile.readline(65536)
                    if not line:
                        break
                    chunk_len = int(line.split(b";", 1)[0].strip(), 16)
                    if chunk_len == 0:
                        while True:
                            tr = self.rfile.readline(65536)
                            if not tr or tr in (b"\r\n", b"\n"):
                                break
                        break
                    buf.extend(self.rfile.read(chunk_len))
                    self.rfile.read(2)
                return bytes(buf)
            cl_s = self.headers.get("Content-Length")
            if cl_s:
                try:
                    n = int(cl_s)
                    if n > 0:
                        return self.rfile.read(n)
                except ValueError:
                    pass
            return b""

        def _execute_upstream(self, host: str, port: int, up_path: str, fwd_headers: Dict[str, str], send_payload: bytes, used_gzip: bool, plain_payload: bytes):
            for attempt in range(2):
                conn, was_reused = pool.acquire(host, port)
                try:
                    conn.request(self.command, up_path, body=send_payload or None, headers=fwd_headers)
                    resp = conn.getresponse()
                    if used_gzip and resp.status in (400, 415, 422):
                        try:
                            resp.read()
                        except Exception:
                            pass
                        conn.close()
                        with pool._lock:
                            pool.no_gzip_hosts.add(host)
                        pool.inc("gzip_fallbacks", 1)
                        plain_hdrs = {k: v for k, v in fwd_headers.items() if k.lower() != "content-encoding"}
                        plain_hdrs["Content-Length"] = str(len(plain_payload))
                        conn2, _ = pool.acquire(host, port)
                        conn2.request(self.command, up_path, body=plain_payload or None, headers=plain_hdrs)
                        return conn2.getresponse(), conn2
                    return resp, conn
                except Exception:
                    try:
                        conn.close()
                    except Exception:
                        pass
                    if was_reused and attempt == 0:
                        continue
                    return None, None
            return None, None

        def _stream_sse_with_heartbeat(self, resp: http.client.HTTPResponse) -> bool:
            q: "queue.Queue[Optional[bytes]]" = queue.Queue(maxsize=64)
            stop_reader = threading.Event()
            errs: List[BaseException] = []

            def _reader() -> None:
                try:
                    while not stop_reader.is_set():
                        chunk = resp.read1(8192) if hasattr(resp, "read1") else resp.read(4096)
                        if not chunk:
                            break
                        q.put(chunk)
                except Exception as exc:
                    if not stop_reader.is_set():
                        errs.append(exc)
                finally:
                    q.put(None)

            threading.Thread(target=_reader, daemon=True).start()
            try:
                while True:
                    try:
                        item = q.get(timeout=SSE_HEARTBEAT_SEC)
                    except queue.Empty:
                        ping = b": kuroshio-keepalive\n\n"
                        self.wfile.write(f"{len(ping):x}\r\n".encode("ascii") + ping + b"\r\n")
                        self.wfile.flush()
                        pool.inc("sse_pings", 1)
                        continue
                    if item is None:
                        break
                    self.wfile.write(f"{len(item):x}\r\n".encode("ascii") + item + b"\r\n")
                    self.wfile.flush()
                if errs:
                    pool.inc("errors", 1)
                    self.close_connection = True
                    return False
                self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()
                return True
            finally:
                stop_reader.set()

        def _handle_all(self) -> None:
            tune_socket(self.connection)
            if self.command == "GET" and self.path.split("?", 1)[0] == "/__ai_accel_status":
                self._send_json(200, pool.status_dict(listen_host, listen_port))
                return
            routed = resolve_route(self.path, aliases)
            if routed is None:
                self._send_json(400, {"ok": False, "error": "Invalid route; use /anthropic/..., /openai/..., or /https/<host>/..."})
                return
            host, port, up_path = routed
            pool.inc("requests", 1)
            raw_body = self._read_request_body()
            ctype = (self.headers.get("Content-Type") or "").lower()
            already_encoded = bool(self.headers.get("Content-Encoding"))
            no_img_slim = (self.headers.get("X-Kuroshio-No-Img-Slim") or "").strip() == "1"
            req_gzip_hdr = (self.headers.get("X-Kuroshio-Gzip-Req") or "").strip() == "1"

            body_to_send = raw_body
            if "application/json" in ctype and not already_encoded and raw_body and len(raw_body) <= MAX_JSON_TRANSFORM_BYTES:
                try:
                    obj = json.loads(raw_body.decode("utf-8"))
                    if isinstance(obj, dict):
                        mutated = False
                        if isinstance(obj.get("tools"), list) and obj["tools"]:
                            obj["tools"] = _canonicalize_dict_keys(obj["tools"])
                            pool.inc("prompt_cache_normalized", 1)
                            mutated = True
                        if not no_img_slim and len(raw_body) >= IMG_SLIM_MIN_BYTES:
                            max_px = 1568 if ("/messages" in up_path or self.path.startswith("/anthropic")) else 2048
                            counters = {"img_slimmed": 0, "img_bytes_saved": 0}
                            _walk_and_slim_images(obj, max_px, counters)
                            if counters["img_slimmed"] > 0:
                                pool.inc("img_slimmed", counters["img_slimmed"])
                                pool.inc("img_bytes_saved", counters["img_bytes_saved"])
                                mutated = True
                        if mutated:
                            body_to_send = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                except Exception:
                    pass

            fwd_headers = {
                k: v for k, v in self.headers.items()
                if k.lower() not in HOP_BY_HOP_HEADERS and k.lower() not in ("host", "content-length", "x-kuroshio-no-img-slim", "x-kuroshio-gzip-req")
            }
            fwd_headers["Host"] = host if port == 443 else f"{host}:{port}"
            fwd_headers["Connection"] = "keep-alive"

            used_gzip = False
            send_payload = body_to_send
            if (req_gzip_hdr or auto_gzip) and not already_encoded and len(body_to_send) >= GZIP_MIN_BYTES and host not in pool.no_gzip_hosts:
                gz = gzip.compress(body_to_send, compresslevel=5)
                if len(gz) < int(len(body_to_send) * 0.85):
                    send_payload = gz
                    used_gzip = True
                    fwd_headers["Content-Encoding"] = "gzip"
                    pool.inc("gzip_requests", 1)
                    pool.inc("gzip_bytes_saved", len(body_to_send) - len(gz))
            if send_payload or self.command in ("POST", "PUT", "PATCH"):
                fwd_headers["Content-Length"] = str(len(send_payload))

            resp, conn = self._execute_upstream(host, port, up_path, fwd_headers, send_payload, used_gzip, body_to_send)
            if resp is None or conn is None:
                pool.inc("errors", 1)
                self._send_json(502, {"ok": False, "error": f"Upstream request to {host} failed"})
                return
            try:
                is_sse = resp.status == 200 and "text/event-stream" in (resp.getheader("Content-Type") or "").lower()
                self.send_response(resp.status, resp.reason)
                for hk, hv in resp.getheaders():
                    if hk.lower() in HOP_BY_HOP_HEADERS or hk.lower() == "content-length":
                        continue
                    self.send_header(hk, hv)
                sse_ok = True
                if is_sse:
                    pool.inc("sse_streams", 1)
                    self.send_header("Transfer-Encoding", "chunked")
                    self.send_header("Cache-Control", "no-cache")
                    self.send_header("X-Accel-Buffering", "no")
                    self.end_headers()
                    sse_ok = self._stream_sse_with_heartbeat(resp)
                else:
                    raw_resp = resp.read()
                    self.send_header("Content-Length", str(len(raw_resp)))
                    self.end_headers()
                    if raw_resp and self.command != "HEAD":
                        self.wfile.write(raw_resp)
                    self.wfile.flush()
                if sse_ok and not resp.will_close:
                    pool.release(host, port, conn)
                else:
                    conn.close()
            except Exception:
                try:
                    conn.close()
                except Exception:
                    pass
                self.close_connection = True

        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _handle_all

    return AiAccelHandler


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def main() -> int:
    cfg = load_config()
    parser = argparse.ArgumentParser(description="Kuroshio Local AI Acceleration Gateway")
    parser.add_argument("--host", default=DEFAULT_LISTEN_HOST)
    parser.add_argument("--port", type=int, default=int(cfg.get("ai_accel_port", DEFAULT_LISTEN_PORT)))
    parser.add_argument("--upstream-proxy", default=f"127.0.0.1:{int(cfg.get('smart_proxy_port', DEFAULT_UPSTREAM_PROXY_PORT))}")
    parser.add_argument("--auto-gzip", action="store_true", default=True)
    parser.add_argument("--no-auto-gzip", action="store_false", dest="auto_gzip")
    args = parser.parse_args()

    proxy_addr: Optional[Tuple[str, int]] = None
    if args.upstream_proxy and args.upstream_proxy.lower() != "direct":
        ph, pp = args.upstream_proxy.rsplit(":", 1)
        proxy_addr = (ph, int(pp))

    aliases = parse_route_aliases(cfg.get("route_aliases"))
    pool = UpstreamPool(proxy_addr)
    httpd = ReusableThreadingHTTPServer((args.host, args.port), make_handler(pool, args.host, args.port, args.auto_gzip, aliases))

    def _sig(_signum, _frame):
        threading.Thread(target=httpd.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _sig)
    signal.signal(signal.SIGINT, _sig)
    print(f"[kuroshio-ai-accel] listening on {args.host}:{args.port} (upstream_proxy={args.upstream_proxy}, auto_gzip={args.auto_gzip})")
    try:
        httpd.serve_forever(poll_interval=0.5)
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
