#!/usr/bin/env python3
"""Kuroshio Relay Loopback Probe & NIC Counter Agent (127.0.0.1:9449).

Proxied behind relay Nginx (:9443 -> :10443 REALITY self-steal).
Validates X-Kuroshio-Probe-Token in constant time; returns 404 on mismatch or unknown path.
Endpoints:
  GET /__kuroshio_quic_probe -> {"ok": true, "ts": ...}
  GET /__kuroshio_netstat    -> {"iface": "eth0", "rx_bytes": ..., "tx_bytes": ..., "ts": ...}
"""

import hmac
import http.server
import json
import os
import socketserver
import subprocess
import sys
import time
from pathlib import Path
from typing import Tuple

LISTEN_HOST = os.environ.get("KUROSHIO_PROBE_HOST", "127.0.0.1")
LISTEN_PORT = int(os.environ.get("KUROSHIO_PROBE_PORT", "9449"))


def load_token() -> str:
    cred_dir = os.environ.get("CREDENTIALS_DIRECTORY", "").strip()
    candidates = []
    if cred_dir:
        candidates.append(Path(cred_dir) / "probe_token")
    candidates.append(Path(os.environ.get("KUROSHIO_PROBE_TOKEN_FILE", "/etc/kuroshio/probe-token")))
    for p in candidates:
        if p.is_file():
            tok = p.read_text(encoding="utf-8").strip()
            if tok:
                return tok
    return ""


def detect_default_iface() -> str:
    override = os.environ.get("KUROSHIO_NET_IFACE", "").strip()
    if override and Path(f"/sys/class/net/{override}/statistics/rx_bytes").is_file():
        return override
    route_file = Path("/proc/net/route")
    if route_file.is_file():
        for line in route_file.read_text(encoding="utf-8", errors="ignore").splitlines()[1:]:
            cols = line.split()
            if len(cols) >= 2 and cols[1] == "00000000":
                return cols[0]
    net_dir = Path("/sys/class/net")
    if net_dir.is_dir():
        for entry in sorted(net_dir.iterdir()):
            if entry.name != "lo" and not entry.name.startswith(("docker", "veth", "br-")):
                return entry.name
    return "eth0"


def read_nic_counters() -> Tuple[str, int, int]:
    iface = detect_default_iface()
    base = Path(f"/sys/class/net/{iface}/statistics")
    rx = int((base / "rx_bytes").read_text().strip()) if (base / "rx_bytes").is_file() else 0
    tx = int((base / "tx_bytes").read_text().strip()) if (base / "tx_bytes").is_file() else 0
    return iface, rx, tx


def service_active(name: str) -> bool:
    try:
        r = subprocess.run(["systemctl", "is-active", "--quiet", name], timeout=2)
        return r.returncode == 0
    except Exception:
        return True


PROBE_TOKEN = load_token()


class ProbeHandler(http.server.BaseHTTPRequestHandler):
    server_version = "nginx"
    sys_version = ""

    def log_message(self, fmt: str, *args) -> None:  # silence access logs
        return

    def _send_404(self) -> None:
        self.send_response(404)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", "9")
        self.end_headers()
        self.wfile.write(b"Not Found")

    def _send_json(self, payload: dict) -> None:
        raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        supplied = (self.headers.get("X-Kuroshio-Probe-Token") or "").strip()
        if not PROBE_TOKEN or not hmac.compare_digest(supplied, PROBE_TOKEN):
            self._send_404()
            return

        if self.path == "/__kuroshio_quic_probe":
            ok = service_active("sing-box")
            self._send_json({"ok": ok, "ts": int(time.time())})
        elif self.path == "/__kuroshio_netstat":
            iface, rx, tx = read_nic_counters()
            self._send_json({"iface": iface, "rx_bytes": rx, "tx_bytes": tx, "ts": int(time.time())})
        else:
            self._send_404()


class ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def main() -> int:
    if not PROBE_TOKEN:
        print("ERROR: missing probe token", file=sys.stderr)
        return 1
    srv = ThreadedHTTPServer((LISTEN_HOST, LISTEN_PORT), ProbeHandler)
    srv.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
