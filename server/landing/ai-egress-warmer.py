#!/usr/bin/env python3
"""Kuroshio AI Egress DNS & TLS 1.3 Session Warmer.

Warms local Unbound optimistic cache (127.0.0.1:5353) and TLS 1.3 paths for
core AI APIs plus user-learned third-party AI endpoints (/var/lib/kuroshio/learned-ai.json).
"""

import json
import os
import socket
import ssl
import sys
from pathlib import Path
from typing import Any, List, Set

RUNTIME_CFG_PATH = Path(os.environ.get("KUROSHIO_RUNTIME_CONFIG", "/etc/kuroshio/cluster-runtime.json"))

CORE_AI_HOSTS = [
    "api.openai.com",
    "api.anthropic.com",
    "generativelanguage.googleapis.com",
    "openrouter.ai",
    "api.github.com",
]


def load_json(path: Path, default: Any) -> Any:
    try:
        if path.is_file():
            return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        pass
    return default


def warm_host(host: str, timeout: float = 3.5) -> bool:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host):
                return True
    except Exception:
        return False


def main() -> int:
    rt = load_json(RUNTIME_CFG_PATH, {})
    state_dir = Path((rt.get("paths") or {}).get("state_dir", "/var/lib/kuroshio"))
    learned = load_json(state_dir / "learned-ai.json", {})

    hosts: Set[str] = set(CORE_AI_HOSTS)
    for dom in (learned.get("domains") or {}).keys():
        if isinstance(dom, str) and "." in dom and len(dom) < 120:
            hosts.add(dom.strip().lower())

    ok_cnt = 0
    for h in sorted(hosts)[:32]:
        if warm_host(h):
            ok_cnt += 1
    print(f"kuroshio-ai-warmer: warmed {ok_cnt}/{min(len(hosts), 32)} AI hosts")
    return 0


if __name__ == "__main__":
    sys.exit(main())
