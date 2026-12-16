#!/usr/bin/env python3
"""Kuroshio Smart Proxy — Local Mixed HTTP/CONNECT/SOCKS5 Proxy with TLS ClientHello Hedged Dialing.

Reads ~/.config/kuroshio-client/config.json (zero third-party dependencies).
- Automatically tracks active local proxy ports (e.g., 7897, 7890) and gracefully falls back
  to direct connections when the local proxy app is stopped.
- For HTTPS CONNECT tunnels, peeks the idempotent initial TLS ClientHello (0x16) and races
  the primary upstream against the heterogeneous escape port (e.g., 7898) after hedge_delay_sec.
"""

import asyncio
import ipaddress
import json
import os
import signal
import socket
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

CONFIG_PATH = Path(os.environ.get("KUROSHIO_CLIENT_CONFIG", os.path.expanduser("~/.config/kuroshio-client/config.json")))

DEFAULT_CFG: Dict[str, Any] = {
    "smart_proxy_port": 17899,
    "hedged_escape_port": 7898,
    "hedge_delay_sec": 1.35,
    "upstream_ports": [7897, 7890],
    "extra_no_proxy": [],
}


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


def is_direct_target(host: str, extra_no_proxy: List[str]) -> bool:
    h = host.strip().lower().strip("[]")
    if h in ("localhost", "127.0.0.1", "::1") or h.endswith((".local", ".lan", ".internal")):
        return True
    try:
        ip = ipaddress.ip_address(h)
        if ip.is_private or ip.is_loopback or ip.is_link_local:
            return True
    except ValueError:
        pass
    for pat in extra_no_proxy:
        p = str(pat).strip().lower()
        if not p:
            continue
        if p.startswith(".") and (h.endswith(p) or h == p[1:]):
            return True
        if h == p or h.endswith("." + p):
            return True
    return False


async def pick_active_upstream(ports: List[int]) -> Optional[int]:
    for port in ports:
        try:
            r, w = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", int(port)), timeout=0.35)
            w.close()
            await w.wait_closed()
            return int(port)
        except Exception:
            continue
    return None


async def open_http_connect_upstream(upstream_port: int, target_host: str, target_port: int, timeout: float = 4.0) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    r, w = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", upstream_port), timeout=timeout)
    try:
        req = f"CONNECT {target_host}:{target_port} HTTP/1.1\r\nHost: {target_host}:{target_port}\r\n\r\n".encode("ascii")
        w.write(req)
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
    primary_port: int,
    escape_port: int,
    target_host: str,
    target_port: int,
    client_hello: bytes,
    hedge_delay: float,
) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter, bytes]:
    """Race primary upstream vs escape upstream using idempotent TLS ClientHello."""
    async def attempt(uport: int) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter, bytes]:
        r, w = await open_http_connect_upstream(uport, target_host, target_port, timeout=6.0)
        try:
            w.write(client_hello)
            await w.drain()
            first_resp = await asyncio.wait_for(r.read(16384), timeout=8.0)
            if not first_resp:
                raise EOFError("empty ServerHello")
            return r, w, first_resp
        except Exception:
            w.close()
            raise

    t_primary = asyncio.create_task(attempt(primary_port))
    t_escape: Optional[asyncio.Task] = None
    try:
        done, _ = await asyncio.wait({t_primary}, timeout=max(0.2, hedge_delay))
        if t_primary in done and not t_primary.cancelled() and t_primary.exception() is None:
            return t_primary.result()

        # Launch heterogeneous escape path if port differs
        if escape_port and escape_port != primary_port:
            t_escape = asyncio.create_task(attempt(escape_port))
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
                chunk = await src.read(65536)
                if not chunk:
                    break
                dst.write(chunk)
                await dst.drain()
        except Exception:
            pass
        finally:
            try:
                dst.write_eof()
            except Exception:
                pass

    await asyncio.gather(pump(cr, uw), pump(ur, cw), return_exceptions=True)


async def handle_connect(
    target: str,
    cr: asyncio.StreamReader,
    cw: asyncio.StreamWriter,
    cfg: Dict[str, Any],
) -> None:
    if ":" in target:
        host, pstr = target.rsplit(":", 1)
        port = int(pstr)
    else:
        host, port = target, 443
    host = host.strip("[]")

    direct = is_direct_target(host, cfg.get("extra_no_proxy") or [])
    upstream = None if direct else await pick_active_upstream(cfg.get("upstream_ports") or [7897, 7890])

    if upstream is None:
        ur, uw = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=6.0)
        cw.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await cw.drain()
        await pipe_bidirectional(cr, cw, ur, uw)
        uw.close()
        return

    # Send 200 immediately so we can peek the initial TLS ClientHello for safe hedging
    cw.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
    await cw.drain()
    initial = await asyncio.wait_for(cr.read(16384), timeout=5.0)
    if not initial:
        return

    is_tls_client_hello = len(initial) >= 6 and initial[0] == 0x16 and initial[1] == 0x03
    escape_port = int(cfg.get("hedged_escape_port") or 0)
    if is_tls_client_hello and escape_port and escape_port != upstream:
        ur, uw, server_first = await hedged_tls_dial(
            upstream, escape_port, host, port, initial, float(cfg.get("hedge_delay_sec", 1.35))
        )
        cw.write(server_first)
        await cw.drain()
        await pipe_bidirectional(cr, cw, ur, uw)
        uw.close()
    else:
        ur, uw = await open_http_connect_upstream(upstream, host, port, timeout=6.0)
        uw.write(initial)
        await uw.drain()
        await pipe_bidirectional(cr, cw, ur, uw)
        uw.close()


async def handle_client(cr: asyncio.StreamReader, cw: asyncio.StreamWriter, cfg: Dict[str, Any]) -> None:
    try:
        first_byte = await asyncio.wait_for(cr.read(1), timeout=10.0)
        if not first_byte:
            return
        if first_byte == b"\x05":
            # Forward SOCKS5 directly to active upstream
            upstream = await pick_active_upstream(cfg.get("upstream_ports") or [7897, 7890])
            if not upstream:
                return
            ur, uw = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", upstream), timeout=5.0)
            uw.write(first_byte)
            await uw.drain()
            await pipe_bidirectional(cr, cw, ur, uw)
            uw.close()
            return

        rest = await asyncio.wait_for(cr.readuntil(b"\r\n\r\n"), timeout=10.0)
        raw_head = first_byte + rest
        req_line = raw_head.split(b"\r\n", 1)[0].decode("latin1", errors="ignore")
        parts = req_line.split()
        if len(parts) < 2:
            return
        method, target = parts[0].upper(), parts[1]
        if method == "CONNECT":
            await handle_connect(target, cr, cw, cfg)
            return

        # Plain HTTP proxy forward
        upstream = await pick_active_upstream(cfg.get("upstream_ports") or [7897, 7890])
        if not upstream:
            cw.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            await cw.drain()
            return
        ur, uw = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", upstream), timeout=5.0)
        uw.write(raw_head)
        await uw.drain()
        await pipe_bidirectional(cr, cw, ur, uw)
        uw.close()
    except Exception:
        pass
    finally:
        try:
            cw.close()
            await cw.wait_closed()
        except Exception:
            pass


async def run_server() -> None:
    cfg = load_config()
    port = int(cfg.get("smart_proxy_port", 17899))
    server = await asyncio.start_server(lambda r, w: handle_client(r, w, cfg), "127.0.0.1", port, reuse_address=True)
    stop_evt = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_evt.set)
        except NotImplementedError:
            pass
    print(f"[kuroshio-smart-proxy] listening on 127.0.0.1:{port} (hedge_port={cfg.get('hedged_escape_port')}, delay={cfg.get('hedge_delay_sec')}s)")
    async with server:
        await stop_evt.wait()


def main() -> int:
    asyncio.run(run_server())
    return 0


if __name__ == "__main__":
    sys.exit(main())
