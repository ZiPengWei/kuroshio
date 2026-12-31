#!/usr/bin/env python3
"""Kuroshio Tiered Relay Pool Watchdog & China 3-ISP Return RTT Probe.

Reads /etc/kuroshio/cluster-runtime.json (0..N relays).
- Probes each relay's TCP/TLS/QUIC reachability, loopback /__kuroshio_netstat NIC counters,
  and 4x384KB steady-state tail bandwidth with warm hysteresis (confirm_enter / confirm_exit).
- Probes configured China 3-ISP return targets (CT / CU / CM) via ICMP ping.
- Updates /run/kuroshio-probe/* sentinel files + nftables throttled_relay_udp sets.
- Synchronizes Cloudflare floating DNS A/AAAA records (Bearer Token or Global Key).
- Atomically writes /var/lib/kuroshio/relay-state.json & appends structured line to /var/log/relay-watchdog.log.
"""

import fcntl
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

RUNTIME_CFG_PATH = Path(os.environ.get("KUROSHIO_RUNTIME_CONFIG", "/etc/kuroshio/cluster-runtime.json"))
LOCK_PATH = Path("/run/lock/kuroshio-relay-watchdog.lock")
PROBE_FLAG_DIR = Path("/run/kuroshio-probe")
LOG_PATH = Path("/var/log/relay-watchdog.log")

CONFIRM_ENTER = 2
CONFIRM_EXIT = 2
HEALTHY_BW_INTERVAL_SEC = 600


def load_json(path: Path, default: Any) -> Any:
    try:
        if path.is_file():
            return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        pass
    return default


def atomic_write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def load_env(path: Path) -> Dict[str, str]:
    out: Dict[str, str] = {}
    if not path.is_file():
        return out
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def notify(rt: Dict[str, Any], title: str, body: str, level: str = "warn") -> None:
    script = rt.get("paths", {}).get("notify_script", "/usr/local/bin/kuroshio-notify.py")
    if os.path.isfile(script):
        try:
            subprocess.run([sys.executable, script, "--level", level, title, body], timeout=20, check=False)
        except Exception:
            pass


def tcp_rtt_ms(host: str, port: int, timeout: float = 3.0) -> Tuple[bool, float]:
    t0 = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True, round((time.monotonic() - t0) * 1000.0, 2)
    except Exception:
        return False, -1.0


def icmp_probe(host: str, ipv6: bool = False, count: int = 8) -> Tuple[Optional[float], Optional[float]]:
    if not host:
        return None, None
    flag = "-6" if ipv6 else "-4"
    try:
        res = subprocess.run(
            ["ping", flag, "-n", "-c", str(max(1, count)), "-i", "0.1", "-W", "1", host],
            capture_output=True,
            text=True,
            timeout=max(5, int(count * 0.25) + 3),
        )
        txt = res.stdout + "\n" + res.stderr
        loss_pct: Optional[float] = None
        m_loss = re.search(r"(\d+(?:\.\d+)?)%\s+packet loss", txt)
        if m_loss:
            loss_pct = round(float(m_loss.group(1)), 1)
        m_rtt = re.search(r"=\s*[\d.]+/([\d.]+)/[\d.]+", txt)
        if m_rtt and (loss_pct is None or loss_pct < 100.0):
            return round(float(m_rtt.group(1)), 1), (loss_pct if loss_pct is not None else 0.0)
        return None, (loss_pct if loss_pct is not None else 100.0)
    except Exception:
        return None, None


def https_get_relay(
    relay_ip: str,
    sni_host: str,
    port: int,
    path: str,
    token: str,
    timeout: float = 5.0,
) -> Tuple[int, bytes, float]:
    ctx = ssl.create_default_context()
    ctx.check_hostname = True
    t0 = time.monotonic()
    raw_sock = socket.create_connection((relay_ip, port), timeout=timeout)
    try:
        with ctx.wrap_socket(raw_sock, server_hostname=sni_host) as ssock:
            ssock.settimeout(timeout)
            req = (
                f"GET {path} HTTP/1.1\r\n"
                f"Host: {sni_host}\r\n"
                f"X-Kuroshio-Probe-Token: {token}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii")
            ssock.sendall(req)
            chunks: List[bytes] = []
            while True:
                buf = ssock.recv(65536)
                if not buf:
                    break
                chunks.append(buf)
            elapsed = max(0.001, time.monotonic() - t0)
            raw = b"".join(chunks)
            head, _, body = raw.partition(b"\r\n\r\n")
            first_line = head.split(b"\r\n", 1)[0].decode("ascii", errors="ignore")
            parts = first_line.split()
            status = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
            return status, body, elapsed
    finally:
        try:
            raw_sock.close()
        except Exception:
            pass


def local_egress_ok() -> bool:
    for host in ("one.one.one.one", "dns.google"):
        try:
            with socket.create_connection((host, 443), timeout=2.5):
                return True
        except OSError:
            continue
    return False


def _probe_bw_socket_keepalive(
    relay_ip: str, sni_host: str, port: int, token: str, chunks: int
) -> Tuple[Optional[float], str]:
    """Fallback single-connection TLS keep-alive steady-state probe when curl is absent."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = True
    try:
        raw_sock = socket.create_connection((relay_ip, port), timeout=5.0)
    except Exception as exc:
        return None, f"sock_err({type(exc).__name__})"
    samples: List[float] = []
    buf = bytearray()
    hdr_tok = f"X-Kuroshio-Probe-Token: {token}\r\n" if token else ""
    try:
        with ctx.wrap_socket(raw_sock, server_hostname=sni_host) as ssock:
            ssock.settimeout(10.0)
            for idx in range(1, chunks + 1):
                req = (
                    f"GET /bw-probe.bin?c={idx} HTTP/1.1\r\n"
                    f"Host: {sni_host}\r\n"
                    f"{hdr_tok}"
                    f"Connection: keep-alive\r\n\r\n"
                ).encode("ascii")
                t0 = time.monotonic()
                ssock.sendall(req)
                while b"\r\n\r\n" not in buf:
                    data = ssock.recv(65536)
                    if not data:
                        raise EOFError("header_eof")
                    buf.extend(data)
                sep = buf.index(b"\r\n\r\n")
                head = bytes(buf[:sep]).decode("ascii", errors="ignore")
                del buf[: sep + 4]
                lines = head.split("\r\n")
                parts = lines[0].split()
                code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
                cl = 0
                for ln in lines[1:]:
                    if ln.lower().startswith("content-length:"):
                        cl = int(ln.split(":", 1)[1].strip())
                        break
                if code != 200 or cl < 65536:
                    return None, f"sock_bad(code={code} cl={cl})"
                while len(buf) < cl:
                    data = ssock.recv(65536)
                    if not data:
                        raise EOFError("body_eof")
                    buf.extend(data)
                del buf[:cl]
                elapsed = max(0.02, time.monotonic() - t0)
                samples.append((cl * 8.0 / 1_000_000.0) / elapsed)
        if len(samples) == chunks:
            mbps = round(samples[-1], 2)
            return mbps, f"{chunks}x384K-sock ({mbps}Mbps)"
        return None, f"sock_short(rows={len(samples)})"
    except socket.timeout:
        if samples:
            return 0.60, f"{chunks}x384K-sock timeout"
        return None, "sock_timeout"
    except Exception as exc:
        return None, f"sock_exc({type(exc).__name__})"
    finally:
        try:
            raw_sock.close()
        except Exception:
            pass


def probe_steady_bandwidth_mbps(
    relay_ip: str, sni_host: str, port: int, token: str, chunks: int = 4
) -> Tuple[Optional[float], str]:
    """4x384KB steady-state tail probe over one reused HTTP/2 or TLS keep-alive connection.

    Chunks #1..#3 warm TCP cwnd past slow-start and drain any ~1MB burst token bucket;
    chunk #4 measures pure steady-state shaper throughput without handshake overhead.
    """
    curl_bin = "/usr/bin/curl" if os.path.isfile("/usr/bin/curl") else shutil.which("curl")
    if not curl_bin:
        return _probe_bw_socket_keepalive(relay_ip, sni_host, port, token, chunks)

    addr = f"[{relay_ip}]" if ":" in relay_ip and not relay_ip.startswith("[") else relay_ip
    max_time = "16" if chunks >= 4 else "10"
    sub_timeout = 20 if chunks >= 4 else 14
    cmd = [
        curl_bin,
        "-sS",
        "--max-time",
        max_time,
        "--connect-timeout",
        "4",
        "--resolve",
        f"{sni_host}:{port}:{addr}",
        "-w",
        "%{http_code} %{size_download} %{time_appconnect} %{time_total}\n",
    ]
    if token:
        cmd.extend(["-H", f"X-Kuroshio-Probe-Token: {token}"])
    for idx in range(1, chunks + 1):
        cmd.extend(["-o", "/dev/null", f"https://{sni_host}:{port}/bw-probe.bin?c={idx}"])

    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=sub_timeout)
        rows: List[Tuple[int, int, float, float]] = []
        for ln in res.stdout.strip().splitlines():
            parts = ln.strip().split()
            if len(parts) == 4:
                rows.append((int(parts[0]), int(float(parts[1])), float(parts[2]), float(parts[3])))

        if res.returncode == 0 and len(rows) == chunks and all(c == 200 and sz >= 65536 for c, sz, _, _ in rows):
            _, size, appconnect, tot = rows[-1]
            http_s = max(0.02, tot - min(appconnect, 0.25))
            mbps = round((size * 8.0 / 1_000_000.0) / http_s, 2)
            return mbps, f"{chunks}x384K tail={tot:.2f}s http={http_s:.2f}s ({mbps}Mbps)"

        if res.returncode == 28 and rows and rows[0][0] == 200:
            return 0.60, f"{chunks}x384K timeout(rc=28)"

        return None, f"err(rc={res.returncode} rows={len(rows)})"
    except Exception as exc:
        return None, f"exc({type(exc).__name__})"


def probe_cn_isp_targets(targets: Any) -> Dict[str, Dict[str, Any]]:
    out: Dict[str, Dict[str, Any]] = {}
    items: List[Tuple[str, Any]] = []
    if isinstance(targets, dict):
        items = [(str(k), v) for k, v in targets.items()]
    elif isinstance(targets, list):
        for idx, info in enumerate(targets):
            if isinstance(info, dict):
                key = str(info.get("id") or f"isp{idx + 1}").strip()
                items.append((key, info))
            elif isinstance(info, str) and info.strip():
                items.append((f"isp{idx + 1}", info.strip()))
    for key, info in items:
        if isinstance(info, dict):
            host = str(info.get("ip") or info.get("host") or "").strip()
            label = str(info.get("label") or key.upper())
        else:
            host = str(info).strip()
            label = key.upper()
        if not host:
            continue
        rtt_ms = -1.0
        loss_pct = 100.0
        ok = False
        try:
            res = subprocess.run(
                ["ping", "-n", "-c", "3", "-i", "0.25", "-W", "1", host],
                capture_output=True,
                text=True,
                timeout=6,
            )
            txt = res.stdout + "\n" + res.stderr
            m_loss = re.search(r"(\d+(?:\.\d+)?)%\s+packet loss", txt)
            if m_loss:
                loss_pct = float(m_loss.group(1))
            m_rtt = re.search(r"=\s*[\d.]+/([\d.]+)/[\d.]+", txt)
            if m_rtt:
                rtt_ms = round(float(m_rtt.group(1)), 1)
                ok = loss_pct < 100.0
        except Exception:
            pass
        out[key] = {
            "id": key,
            "label": label,
            "host": host,
            "ms": rtt_ms if ok else None,
            "rtt_ms": rtt_ms,
            "loss_pct": loss_pct,
            "ok": ok,
        }
    return out


def sync_nft_throttled_sets(relays: List[Dict[str, Any]], states: Dict[str, Dict[str, Any]]) -> None:
    if subprocess.run(["which", "nft"], capture_output=True).returncode != 0:
        return
    for r in relays:
        rid = r["id"]
        st = states[rid]
        blocked = (not st["ok"]) or st["throttled"]
        for family, set_name, ip_val in [
            ("v4", "throttled_relay_udp_v4", r.get("ipv4", "")),
            ("v6", "throttled_relay_udp_v6", r.get("ipv6", "")),
        ]:
            if not ip_val:
                continue
            action = "add" if blocked else "delete"
            subprocess.run(
                ["nft", action, "element", "inet", "filter", set_name, "{", ip_val, "}"],
                capture_output=True,
            )


def _relay_kind_blocked(relay: Dict[str, Any], st: Dict[str, Any], kind: str) -> bool:
    if not st["ok"]:
        return True
    if st["throttled"] and kind in ("relay", "ai"):
        return True
    if kind == "relay" and bool(relay.get("ai_exclusive", False)):
        return True
    if bool(st.get("high_loss", False)):
        if kind == "relay":
            return True
        eff = st.get("effective_loss_pct")
        if kind == "ai" and eff is not None and float(eff) >= 45.0:
            return True
    if kind == "relay":
        eff = st.get("effective_loss_pct")
        bw = st.get("bw_mbps")
        t_enter = float(relay.get("throttle_enter_mbps", st.get("throttle_enter_mbps", 3.0)) or 3.0)
        degrade_bw = max(t_enter * 1.6, 5.0)
        if (
            eff is not None
            and float(eff) >= 10.0
            and bw is not None
            and 0.0 < float(bw) < degrade_bw
        ):
            return True
    return False


def update_probe_sentinels(
    relays: List[Dict[str, Any]],
    states: Dict[str, Dict[str, Any]],
    active_relay: Optional[Dict[str, Any]] = None,
) -> None:
    PROBE_FLAG_DIR.mkdir(parents=True, exist_ok=True)
    now_txt = f"{int(time.time())}\n"
    for r in relays:
        rid = r["id"]
        st = states[rid]
        for kind in ("relay", "ai", "hedge"):
            fpath = PROBE_FLAG_DIR / f"block-{kind}-{rid}"
            if _relay_kind_blocked(r, st, kind):
                fpath.write_text(now_txt, encoding="utf-8")
            elif fpath.exists():
                fpath.unlink()

    if active_relay is not None and active_relay["id"] in states:
        ast = states[active_relay["id"]]
        for kind in ("relay", "ai", "hedge"):
            af = PROBE_FLAG_DIR / f"active-block-{kind}"
            if _relay_kind_blocked(active_relay, ast, kind):
                af.write_text(now_txt, encoding="utf-8")
            elif af.exists():
                af.unlink()


def sync_floating_dns(rt: Dict[str, Any], active_relay: Dict[str, Any]) -> str:
    env_path = Path(rt.get("paths", {}).get("cf_env", "/var/lib/kuroshio/cf-dns.env"))
    env = load_env(env_path)
    auth_mode = env.get("CF_AUTH_MODE", rt.get("cloudflare", {}).get("auth_mode", "token")).lower()
    zone_id = env.get("CF_ZONE_ID", "").strip()
    token = env.get("CF_API_TOKEN", "").strip()
    email = env.get("CF_EMAIL", "").strip()
    gkey = env.get("CF_API_KEY", "").strip()

    if not zone_id or (auth_mode == "token" and not token) or (auth_mode == "global_key" and (not email or not gkey)):
        return "skipped(no-cf-env)"

    headers = {"Content-Type": "application/json", "User-Agent": "Kuroshio-Watchdog/1.0"}
    if auth_mode == "global_key":
        headers["X-Auth-Email"] = email
        headers["X-Auth-Key"] = gkey
    else:
        headers["Authorization"] = f"Bearer {token}"

    def cf_req(method: str, path: str, body: Optional[dict] = None) -> dict:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(f"https://api.cloudflare.com/client/v4{path}", data=data, headers=headers, method=method)
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode("utf-8"))

    dom = rt["domains"]
    updates = [("A", dom["relay_floating_fqdn"], active_relay.get("ipv4", ""))]
    v6_fqdn = dom.get("relay_floating_v6_fqdn", "")
    active_v6 = str(active_relay.get("ipv6") or "").strip()
    if active_v6 and v6_fqdn:
        updates.append(("AAAA", v6_fqdn, active_v6))

    changed = False
    try:
        for rtype, rname, content in updates:
            if not rname or not content:
                continue
            existing = cf_req("GET", f"/zones/{zone_id}/dns_records?type={rtype}&name={rname}").get("result") or []
            if existing and existing[0].get("content") == content:
                continue
            payload = {"type": rtype, "name": rname, "content": content, "ttl": 60, "proxied": False}
            if existing:
                cf_req("PUT", f"/zones/{zone_id}/dns_records/{existing[0]['id']}", payload)
            else:
                cf_req("POST", f"/zones/{zone_id}/dns_records", payload)
            changed = True
        if v6_fqdn and not active_v6:
            stale_v6 = cf_req("GET", f"/zones/{zone_id}/dns_records?type=AAAA&name={v6_fqdn}").get("result") or []
            for rec in stale_v6:
                rec_id = rec.get("id")
                if rec_id:
                    cf_req("DELETE", f"/zones/{zone_id}/dns_records/{rec_id}")
                    changed = True
        return f"synced->{active_relay['id']}" if changed else f"unchanged({active_relay['id']})"
    except Exception as exc:
        return f"error({str(exc)[:60]})"


def _load_cn_isp_targets(rt: Dict[str, Any], state_dir: Path) -> Any:
    user_settings = load_json(state_dir / "user-settings.json", None)
    cn_targets = (rt.get("telemetry") or {}).get("cn_isp_targets") or {}
    if isinstance(user_settings, dict):
        tele_ov = user_settings.get("telemetry")
        if isinstance(tele_ov, dict) and isinstance(tele_ov.get("cn_isp_targets"), list) and tele_ov["cn_isp_targets"]:
            cn_targets = tele_ov["cn_isp_targets"]
    return cn_targets


def select_active_relay(
    relays: List[Dict[str, Any]],
    states: Dict[str, Dict[str, Any]],
    prev_active: str = "",
) -> Tuple[Dict[str, Any], str, bool]:
    """Select active relay from probe states.

    Returns (chosen_relay, relay_mode, all_down). When every relay is unreachable
    simultaneously (likely local egress jitter), keep prev_active and set all_down=True
    so callers skip DNS flipping and false failover alerts.
    """
    healthy_clean = [
        r for r in relays
        if states[r["id"]]["ok"] and not states[r["id"]]["throttled"] and not states[r["id"]]["high_loss"]
    ]
    healthy_fast = healthy_clean or [
        r for r in relays if states[r["id"]]["ok"] and not states[r["id"]]["throttled"]
    ]
    healthy_any = [r for r in relays if states[r["id"]]["ok"]]

    if healthy_fast:
        chosen = healthy_fast[0]
        relay_mode = "ai-exclusive" if bool(chosen.get("ai_exclusive", False)) else "normal"
        return chosen, relay_mode, False

    if healthy_any:
        chosen = max(
            healthy_any,
            key=lambda r: (float(states[r["id"]].get("bw_mbps") or 0.0), -int(r.get("priority", 10))),
        )
        return chosen, "throttled", False

    kept = next((r for r in relays if r["id"] == prev_active), relays[0])
    return kept, "throttled", True


def _append_watchdog_log(log_line: str) -> None:
    try:
        LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        with open(LOG_PATH, "a", encoding="utf-8") as lf:
            lf.write(log_line + "\n")
    except Exception:
        pass


def main() -> int:
    rt = load_json(RUNTIME_CFG_PATH, {})
    relays: List[Dict[str, Any]] = sorted(rt.get("relays") or [], key=lambda r: int(r.get("priority", 10)))

    LOCK_PATH.parent.mkdir(parents=True, exist_ok=True)
    lock_fd = open(LOCK_PATH, "w")
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return 0

    state_dir = Path(rt.get("paths", {}).get("state_dir", "/var/lib/kuroshio"))
    state_path = state_dir / "relay-state.json"
    now = int(time.time())

    if not relays:
        cn_targets = _load_cn_isp_targets(rt, state_dir)
        cn_isp_rtt = probe_cn_isp_targets(cn_targets)
        state_doc = {
            "ts": now,
            "updated_at": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now)),
            "active_relay": "",
            "active_host": "",
            "relay_mode": "solo",
            "floating_fqdn": "",
            "dns_sync": "solo",
            "icmp_v4_ms": None,
            "loss_v4_pct": None,
            "icmp_v6_ms": None,
            "loss_v6_pct": None,
            "bw_mbps": None,
            "bw_checked_at": "",
            "throttled": False,
            "high_loss": False,
            "relays": {},
            "relay_order": [],
            "cn_isp_rtt": cn_isp_rtt,
        }
        atomic_write_json(state_path, state_doc)
        isp_tokens = [f"{k}={v['rtt_ms']:.1f}" for k, v in cn_isp_rtt.items() if v.get("ok")]
        log_line = (
            f"{time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(now))} "
            "mode=solo"
            + (" cn_isp(" + " ".join(isp_tokens) + ")" if isp_tokens else "")
        )
        _append_watchdog_log(log_line)
        return 0

    prev_state = load_json(state_path, {})
    prev_relays = prev_state.get("relays") or {}
    token_path = Path(rt.get("paths", {}).get("probe_token", "/var/lib/kuroshio/probe-token"))
    probe_token = token_path.read_text(encoding="utf-8").strip() if token_path.is_file() else ""

    force_bw = ("--force-bw" in sys.argv) or (os.environ.get("FORCE_BW_PROBE") == "1")
    egress_cache: Dict[str, Optional[bool]] = {"val": None}

    def egress_ok() -> bool:
        if egress_cache["val"] is None:
            egress_cache["val"] = local_egress_ok()
        return bool(egress_cache["val"])

    new_relays: Dict[str, Dict[str, Any]] = {}

    for r in relays:
        rid = r["id"]
        ip4 = r.get("ipv4") or r["host"]
        sni = r["host"]
        probe_sni = (rt.get("domains") or {}).get("relay_floating_fqdn") or sni
        dport = int(r.get("direct_exit_port", 10443))
        prev_r = prev_relays.get(rid) or {}

        tcp443_ok, rtt_443 = tcp_rtt_ms(ip4, 443)
        tcp_dir_ok, rtt_dir = tcp_rtt_ms(ip4, dport)
        if not tcp443_ok or not tcp_dir_ok:
            time.sleep(1.0)
            if not tcp443_ok:
                tcp443_ok, rtt_443 = tcp_rtt_ms(ip4, 443)
            if not tcp_dir_ok:
                tcp_dir_ok, rtt_dir = tcp_rtt_ms(ip4, dport)
        rtt_ms = rtt_443 if tcp443_ok else rtt_dir

        quic_ok = False
        quic_rtt_ms: Optional[float] = None
        netstat: Dict[str, Any] = {}
        if tcp_dir_ok and probe_token:
            try:
                code, body, elapsed = https_get_relay(ip4, probe_sni, dport, "/__kuroshio_quic_probe", probe_token, timeout=5.0)
                if code == 200:
                    try:
                        qdata = json.loads(body.decode("utf-8", errors="ignore"))
                        quic_ok = bool(qdata.get("ok", True))
                    except Exception:
                        quic_ok = True
                    if quic_ok:
                        quic_rtt_ms = round(elapsed * 1000.0, 1)
            except Exception:
                quic_ok = False
            try:
                code, body, _ = https_get_relay(ip4, probe_sni, dport, "/__kuroshio_netstat", probe_token, timeout=5.0)
                if code == 200:
                    netstat = json.loads(body.decode("utf-8", errors="ignore"))
            except Exception:
                netstat = {}

        icmp_v4_ms, loss_v4_pct = icmp_probe(r.get("ipv4") or "", ipv6=False, count=10)
        icmp_v6_ms, loss_v6_pct = icmp_probe(r.get("ipv6") or "", ipv6=True, count=10)

        loss_enter = float(r.get("loss_enter_pct", 15.0))
        loss_exit = float(r.get("loss_exit_pct", 5.0))
        prev_high_loss = bool(prev_r.get("high_loss", False))
        use_v6_for_loss = bool(r.get("ipv6")) and icmp_v6_ms is not None and loss_v6_pct is not None
        if use_v6_for_loss:
            eff_loss = min(float(loss_v6_pct), float(loss_v4_pct) if loss_v4_pct is not None else 100.0)
        else:
            eff_loss = float(loss_v4_pct) if loss_v4_pct is not None else None
        high_loss = prev_high_loss
        if eff_loss is not None:
            if not prev_high_loss and eff_loss >= loss_enter:
                if egress_ok():
                    c_host = (r.get("ipv6") if use_v6_for_loss else r.get("ipv4")) or ""
                    _, c_loss = icmp_probe(c_host, ipv6=use_v6_for_loss, count=10)
                    if c_loss is not None:
                        avg_loss = round((eff_loss + float(c_loss)) / 2.0, 1)
                        eff_loss = avg_loss
                        if avg_loss >= loss_enter and float(c_loss) >= max(10.0, loss_enter * 0.6):
                            high_loss = True
            elif prev_high_loss and eff_loss <= loss_exit:
                c_host = (r.get("ipv6") if use_v6_for_loss else r.get("ipv4")) or ""
                _, c_loss = icmp_probe(c_host, ipv6=use_v6_for_loss, count=10)
                if c_loss is not None:
                    avg_loss = round((eff_loss + float(c_loss)) / 2.0, 1)
                    if avg_loss <= loss_exit and float(c_loss) <= max(loss_exit, 10.0):
                        eff_loss = avg_loss
                        high_loss = False

        ok = tcp443_ok and tcp_dir_ok

        # Bandwidth hysteresis & interval gating (in-run double 4x384KB confirmation on transitions)
        prev_thr = bool(prev_r.get("throttled", False))
        last_bw_ts = int(prev_r.get("last_bw_ts", 0))
        bw_mbps = prev_r.get("bw_mbps")
        bw_checked_at = str(prev_r.get("bw_checked_at", ""))
        bw_detail = str(prev_r.get("bw_detail", ""))
        t_enter = float(r.get("throttle_enter_mbps", 2.0))
        t_exit = float(r.get("throttle_exit_mbps", 6.0))
        bw_interval = int(r.get("throttled_bw_sec", 300)) if prev_thr else HEALTHY_BW_INTERVAL_SEC
        enter_hits = int(prev_r.get("throttle_enter_hits", 0))
        exit_hits = int(prev_r.get("throttle_exit_hits", 0))
        throttled = prev_thr

        if ok and (force_bw or now - last_bw_ts >= bw_interval or bw_mbps is None):
            measured, bw_note = probe_steady_bandwidth_mbps(ip4, probe_sni, dport, probe_token, chunks=4)
            if measured is not None:
                last_bw_ts = now
                bw_checked_at = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now))
                if not throttled and measured < t_enter:
                    if egress_ok():
                        time.sleep(1.0)
                        measured2, bw_note2 = probe_steady_bandwidth_mbps(ip4, probe_sni, dport, probe_token, chunks=4)
                        bw_mbps = measured2 if measured2 is not None else measured
                        throttled = bw_mbps < t_enter
                        bw_detail = f"confirm_enter({bw_note}; {bw_note2})"
                    else:
                        bw_mbps = measured
                        bw_detail = f"skip_local_jitter({bw_note})"
                elif throttled and measured >= t_exit:
                    time.sleep(1.0)
                    measured2, bw_note2 = probe_steady_bandwidth_mbps(ip4, probe_sni, dport, probe_token, chunks=4)
                    bw_mbps = min(measured, measured2) if measured2 is not None else measured
                    throttled = not (bw_mbps >= t_exit)
                    bw_detail = f"confirm_exit({bw_note}; {bw_note2})"
                else:
                    bw_mbps = measured
                    bw_detail = bw_note
                enter_hits = 0
                exit_hits = 0

        if not bw_checked_at and last_bw_ts:
            bw_checked_at = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(last_bw_ts))

        det_region = str(
            netstat.get("region") or prev_r.get("region") or r.get("region_code") or ""
        ).strip().upper()
        if det_region in ("AUTO", "XX", "T1") or len(det_region) != 2 or not det_region.isalpha():
            det_region = ""
        det_colo = str(netstat.get("colo") or prev_r.get("colo") or "").strip().upper()
        cfg_flag = str(r.get("flag_emoji") or "").strip()
        if cfg_flag in ("", "auto", "AUTO", "🌐", "🚅"):
            resolved_flag = (
                chr(0x1F1E6 + ord(det_region[0]) - ord("A")) + chr(0x1F1E6 + ord(det_region[1]) - ord("A"))
                if det_region
                else "🚅"
            )
        else:
            resolved_flag = cfg_flag

        new_relays[rid] = {
            "id": rid,
            "label": r.get("label", rid.upper()),
            "flag_emoji": resolved_flag,
            "region": det_region,
            "colo": det_colo,
            "host": sni,
            "ipv4": r.get("ipv4", ""),
            "ipv6": r.get("ipv6", ""),
            "priority": int(r.get("priority", 10)),
            "network_mode": r.get("network_mode", "dual_stack_dnat"),
            "quota_cycle": r.get("quota_cycle", "monthly"),
            "quota_gb": float(r.get("quota_gb", 0)),
            "ok": ok,
            "quic_ok": quic_ok,
            "quic_rtt_ms": quic_rtt_ms,
            "throttled": throttled,
            "high_loss": high_loss,
            "effective_loss_pct": eff_loss,
            "bw_mbps": bw_mbps if bw_mbps is not None else 0.0,
            "bw_checked_at": bw_checked_at,
            "bw_detail": bw_detail,
            "throttle_enter_mbps": t_enter,
            "throttle_exit_mbps": t_exit,
            "rtt_ms": rtt_ms,
            "rtt_443_ms": rtt_443 if tcp443_ok else None,
            "rtt_dir_ms": rtt_dir if tcp_dir_ok else None,
            "icmp_v4_ms": icmp_v4_ms,
            "loss_v4_pct": loss_v4_pct,
            "icmp_v6_ms": icmp_v6_ms,
            "loss_v6_pct": loss_v6_pct,
            "last_bw_ts": last_bw_ts,
            "throttle_enter_hits": enter_hits,
            "throttle_exit_hits": exit_hits,
            "iface": str(netstat.get("iface", prev_r.get("iface", ""))),
            "rx_bytes": int(netstat.get("rx_bytes", prev_r.get("rx_bytes", 0))),
            "tx_bytes": int(netstat.get("tx_bytes", prev_r.get("tx_bytes", 0))),
            "netstat_ts": int(netstat.get("ts", prev_r.get("netstat_ts", 0))),
        }

    prev_active = str(prev_state.get("active_relay") or "")
    prev_mode = prev_state.get("relay_mode")
    chosen, relay_mode, all_down = select_active_relay(relays, new_relays, prev_active=prev_active)
    active_id = chosen["id"]

    update_probe_sentinels(relays, new_relays, active_relay=chosen)
    sync_nft_throttled_sets(relays, new_relays)
    if all_down:
        dns_status = f"skipped(all-down;kept={active_id})"
    else:
        dns_status = sync_floating_dns(rt, chosen)

    cn_targets = _load_cn_isp_targets(rt, state_dir)
    cn_isp_rtt = probe_cn_isp_targets(cn_targets)

    if (not all_down) and prev_active and prev_active != active_id:
        notify(
            rt,
            f"中转主备切换: {prev_active} -> {active_id}",
            f"当前主力中转已切换至 **{chosen.get('label', active_id)}** (`{chosen['host']}`)\n模式: `{relay_mode}` | DNS 同步状态: `{dns_status}`",
            level="warn",
        )

    active_st = new_relays.get(active_id) or {}
    state_doc = {
        "ts": now,
        "updated_at": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now)),
        "active_relay": active_id,
        "active_host": chosen["host"],
        "relay_mode": relay_mode,
        "floating_fqdn": rt["domains"]["relay_floating_fqdn"],
        "dns_sync": dns_status,
        "icmp_v4_ms": active_st.get("icmp_v4_ms"),
        "loss_v4_pct": active_st.get("loss_v4_pct"),
        "icmp_v6_ms": active_st.get("icmp_v6_ms"),
        "loss_v6_pct": active_st.get("loss_v6_pct"),
        "bw_mbps": active_st.get("bw_mbps"),
        "bw_checked_at": active_st.get("bw_checked_at", ""),
        "throttled": bool(active_st.get("throttled", False)),
        "high_loss": bool(active_st.get("high_loss", False)),
        "relays": new_relays,
        "relay_order": [r["id"] for r in relays],
        "cn_isp_rtt": cn_isp_rtt,
    }
    atomic_write_json(state_path, state_doc)

    if (prev_active and prev_active != active_id) or (prev_mode and prev_mode != relay_mode):
        sub_script = rt.get("paths", {}).get("update_sub_script", "/usr/local/bin/update-cf-sub.py")
        if os.path.isfile(sub_script):
            try:
                subprocess.run([sys.executable, sub_script], timeout=60, check=False)
            except Exception:
                pass

    # Structured single-line log (also parsed by Rust telemetry_history.rs for 7d backfill)
    relay_tokens = []
    for r in relays:
        st = new_relays[r["id"]]
        relay_tokens.append(
            f"{r['id']}(ok={int(st['ok'])} bw={float(st['bw_mbps']):.2f} rtt={float(st['rtt_ms']):.1f} "
            f"quic={int(st['quic_ok'])} thr={int(st['throttled'])} loss={st.get('effective_loss_pct') if st.get('effective_loss_pct') is not None else '-'} hl={int(st['high_loss'])})"
        )
    isp_tokens = [f"{k}={v['rtt_ms']:.1f}" for k, v in cn_isp_rtt.items() if v.get("ok")]
    log_line = (
        f"{time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(now))} "
        f"active={active_id} dns={dns_status} "
        + " ".join(relay_tokens)
        + (" cn_isp(" + " ".join(isp_tokens) + ")" if isp_tokens else "")
    )
    _append_watchdog_log(log_line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
