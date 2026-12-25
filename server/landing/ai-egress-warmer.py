#!/usr/bin/env python3
"""Kuroshio AI Egress DNS & TLS 1.3 Session Warmer.

Warms local Unbound optimistic cache (127.0.0.1:5353) via lightweight stdlib UDP DNS
A queries when enabled, then warms TLS 1.3 paths concurrently for core AI APIs plus
user-learned third-party AI endpoints (/var/lib/kuroshio/learned-ai.json).
"""

import concurrent.futures
import ipaddress
import json
import os
import random
import socket
import ssl
import struct
import sys
import time
from pathlib import Path
from typing import Any, List, Optional, Set, Tuple

RUNTIME_CFG_PATH = Path(os.environ.get("KUROSHIO_RUNTIME_CONFIG", "/etc/kuroshio/cluster-runtime.json"))

CORE_AI_HOSTS = [
    "api.openai.com",
    "chatgpt.com",
    "api.anthropic.com",
    "claude.ai",
    "generativelanguage.googleapis.com",
    "aicode.googleapis.com",
    "cloudcode-pa.googleapis.com",
    "daily-cloudcode-pa.googleapis.com",
    "cloudaicompanion.googleapis.com",
    "jetski-webchannel.googleapis.com",
    "openrouter.ai",
    "api.x.ai",
    "api.github.com",
]


def load_json(path: Path, default: Any) -> Any:
    try:
        if path.is_file():
            return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        pass
    return default


def _build_dns_a_query(host: str, txid: int) -> bytes:
    header = struct.pack("!HHHHHH", txid & 0xFFFF, 0x0100, 1, 0, 0, 0)
    labels: List[bytes] = []
    for part in host.strip(".").split("."):
        raw = part.encode("idna")
        if not raw or len(raw) > 63:
            raise ValueError(f"invalid DNS label: {part!r}")
        labels.append(bytes([len(raw)]) + raw)
    qname = b"".join(labels) + b"\x00"
    question = qname + struct.pack("!HH", 1, 1)  # QTYPE=A, QCLASS=IN
    return header + question


def _skip_dns_name(packet: bytes, offset: int) -> int:
    length = len(packet)
    seen = 0
    while offset < length:
        if seen > length:
            raise ValueError("DNS name pointer loop")
        b = packet[offset]
        if b == 0:
            return offset + 1
        if (b & 0xC0) == 0xC0:
            if offset + 1 >= length:
                raise ValueError("truncated DNS compression pointer")
            return offset + 2
        if (b & 0xC0) != 0:
            raise ValueError("invalid DNS label flags")
        offset += 1 + b
        seen += 1 + b
    raise ValueError("unterminated DNS name")


def _parse_first_public_a(packet: bytes, expected_txid: int) -> Optional[str]:
    if len(packet) < 12:
        return None
    txid, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", packet[:12])
    if txid != (expected_txid & 0xFFFF):
        return None
    if (flags & 0x8000) == 0 or (flags & 0x000F) != 0:
        return None
    offset = 12
    for _ in range(qdcount):
        offset = _skip_dns_name(packet, offset) + 4
        if offset > len(packet):
            return None
    for _ in range(ancount):
        if offset >= len(packet):
            return None
        offset = _skip_dns_name(packet, offset)
        if offset + 10 > len(packet):
            return None
        rtype, rclass, _, rdlength = struct.unpack("!HHIH", packet[offset : offset + 10])
        offset += 10
        if offset + rdlength > len(packet):
            return None
        rdata = packet[offset : offset + rdlength]
        offset += rdlength
        if rtype == 1 and rclass == 1 and rdlength == 4:
            ip = ipaddress.IPv4Address(rdata)
            if ip.is_global:
                return str(ip)
    return None


def warm_unbound_dns(host: str, port: int = 5353, timeout: float = 2.0) -> Optional[str]:
    """Send a stdlib UDP DNS A query to local Unbound and return first public IPv4."""
    txid = random.randrange(0, 65536)
    try:
        query = _build_dns_a_query(host, txid)
    except Exception:
        return None

    deadline = time.monotonic() + max(0.1, float(timeout))
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.sendto(query, ("127.0.0.1", int(port)))
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None
                sock.settimeout(remaining)
                resp, _ = sock.recvfrom(4096)
                if len(resp) >= 12 and struct.unpack("!H", resp[:2])[0] == txid:
                    return _parse_first_public_a(resp, txid)
    except Exception:
        return None


def warm_host(
    host: str,
    timeout: float = 3.5,
    connect_ip: Optional[str] = None,
    ssl_ctx: Optional[ssl.SSLContext] = None,
) -> bool:
    ctx = ssl_ctx if ssl_ctx is not None else ssl.create_default_context()
    target = connect_ip if connect_ip else host
    try:
        with socket.create_connection((target, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host):
                return True
    except Exception:
        return False


def _warm_one(host: str, use_unbound: bool, ssl_ctx: ssl.SSLContext) -> Tuple[bool, bool]:
    resolved_ip: Optional[str] = None
    dns_ok = False
    if use_unbound:
        resolved_ip = warm_unbound_dns(host, port=5353, timeout=2.0)
        dns_ok = resolved_ip is not None
    tls_ok = warm_host(host, timeout=3.5, connect_ip=resolved_ip, ssl_ctx=ssl_ctx)
    return dns_ok, tls_ok


def main() -> int:
    rt = load_json(RUNTIME_CFG_PATH, {})
    state_dir = Path((rt.get("paths") or {}).get("state_dir", "/var/lib/kuroshio"))
    learned = load_json(state_dir / "learned-ai.json", {})
    use_unbound = bool((rt.get("landing") or {}).get("enable_unbound_dot", False))

    hosts: Set[str] = set(CORE_AI_HOSTS)
    for dom in (learned.get("domains") or {}).keys():
        if isinstance(dom, str) and "." in dom and len(dom) < 120:
            hosts.add(dom.strip().lower())

    targets = sorted(hosts)[:32]
    total = len(targets)
    ssl_ctx = ssl.create_default_context()
    dns_ok = 0
    tls_ok = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        results = list(ex.map(lambda h: _warm_one(h, use_unbound, ssl_ctx), targets))
    for d_ok, t_ok in results:
        if d_ok:
            dns_ok += 1
        if t_ok:
            tls_ok += 1
    print(f"kuroshio-ai-warmer: dns={dns_ok}/{total} tls={tls_ok}/{total}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
