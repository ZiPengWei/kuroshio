#!/usr/bin/env python3
"""Kuroshio 5-Ecosystem Anti-CN Geo-Poisoning Guard & GFE Sticky Refresher.

Reads /etc/kuroshio/cluster-runtime.json (100% config-driven, zero hardcoded credentials).
- Probes 5 major platform ecosystems (Google/Gemini, Meta/Instagram, Bing/Copilot,
  TikTok, OpenAI/Claude) plus Cloudflare trace and ipinfo over IPv4 with retry.
- Uses symmetric 2-of-2 confirmation per ecosystem against anti_cn.bad_regions.
- Verifies configured sing-box `warp-egress` WireGuard endpoint health via a temporary
  localhost sing-box instance, with backup endpoint failover and fail-open protection.
- Refreshes `sticky-hosts` GFE DNS entries when present in /etc/sing-box/config.json.
- Atomically persists /var/lib/kuroshio/anti-cn-state.json & /var/log/anti-cn-guard.log.
"""

import argparse
import contextlib
import copy
import fcntl
import grp
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

RUNTIME_CFG_PATH = Path(os.environ.get("KUROSHIO_RUNTIME_CONFIG", "/etc/kuroshio/cluster-runtime.json"))
SINGBOX_CFG_PATH = Path(os.environ.get("KUROSHIO_SINGBOX_CONFIG", "/etc/sing-box/config.json"))
LOCK_PATH = Path("/run/lock/kuroshio-singbox-ops.lock")
LOG_PATH = Path("/var/log/anti-cn-guard.log")

WARP_ENDPOINTS = ["162.159.192.1", "162.159.195.1", "162.159.193.1"]
UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:131.0) "
    "Gecko/20100101 Firefox/131.0"
)

ALWAYS_WARP_DOMAINS: List[str] = [
    "scholar.google.com",
    "scholar.google.com.hk",
    "scholar.googleusercontent.com",
]

DEFAULT_STICKY_GFE_HOSTS: List[str] = [
    "generativelanguage.googleapis.com",
    "aicode.googleapis.com",
    "cloudcode-pa.googleapis.com",
    "daily-cloudcode-pa.googleapis.com",
    "cloudaicompanion.googleapis.com",
    "jetski-webchannel.googleapis.com",
    "play.googleapis.com",
]

PLATFORM_META: List[Tuple[str, str]] = [
    ("google", "Google / Gemini"),
    ("meta", "Meta / Instagram"),
    ("bing_copilot", "Bing / Copilot"),
    ("tiktok", "TikTok"),
    ("cloudflare_ai", "OpenAI / Claude"),
]

PLATFORM_DOMAINS: Dict[str, List[str]] = {
    "google": [
        "1e100.net",
        "ai.google.dev",
        "aistudio.google.com",
        "antigravity.google",
        "deepmind.google",
        "gemini.google.com",
        "ggpht.com",
        "google.cn",
        "google.com",
        "google.dev",
        "googleapis.cn",
        "googleapis.com",
        "googlecnapps.cn",
        "googledownloads.cn",
        "googleusercontent.com",
        "googlevideo.com",
        "gstatic-cn.com",
        "gstatic.cn",
        "gstatic.com",
        "gvt1-cn.com",
        "gvt1.com",
        "gvt2-cn.com",
        "gvt2.com",
        "gvt3.com",
        "labs.google",
        "notebooklm.google",
        "notebooklm.google.com",
        "withgoogle.com",
        "youtu.be",
        "youtube.com",
        "ytimg.com",
    ],
    "meta": [
        "instagram.com",
        "cdninstagram.com",
        "ig.me",
        "facebook.com",
        "fb.com",
        "fbcdn.net",
        "messenger.com",
        "threads.net",
        "threads.com",
        "whatsapp.com",
        "whatsapp.net",
        "meta.com",
        "meta.ai",
        "oculus.com",
    ],
    "bing_copilot": [
        "bing.com",
        "bingapis.com",
        "copilot.microsoft.com",
        "copilot.com",
        "sydney.bing.com",
        "edgeservices.bing.com",
    ],
    "tiktok": [
        "tiktok.com",
        "tiktokv.com",
        "tiktokcdn.com",
        "musical.ly",
        "byteoversea.com",
        "ibytedtos.com",
    ],
    "cloudflare_ai": [
        "openai.com",
        "chatgpt.com",
        "oaistatic.com",
        "oaiusercontent.com",
        "sora.com",
        "anthropic.com",
        "claude.ai",
        "claudeusercontent.com",
        "grok.com",
        "x.ai",
        "perplexity.ai",
        "pplx.ai",
    ],
}

COUNTRY_NAME_MAP: Dict[str, str] = {
    "china": "CN",
    "hong kong": "HK",
    "macao": "MO",
    "macau": "MO",
    "taiwan": "TW",
    "singapore": "SG",
    "united states": "US",
    "united kingdom": "GB",
    "germany": "DE",
    "netherlands": "NL",
    "france": "FR",
    "canada": "CA",
    "australia": "AU",
    "south korea": "KR",
    "korea": "KR",
    "japan": "JP",
    "malaysia": "MY",
    "india": "IN",
    "switzerland": "CH",
    "sweden": "SE",
    "finland": "FI",
    "ireland": "IE",
}


def now_cst_str(ts: Optional[int] = None) -> str:
    t = time.time() if ts is None else float(ts)
    return time.strftime("%Y-%m-%d %H:%M:%S CST", time.gmtime(t + 8 * 3600))


def log(msg: str) -> None:
    line = f"[{now_cst_str()}] {msg}"
    print(line, flush=True)
    try:
        LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass


def trim_log(max_lines: int = 300) -> None:
    try:
        if not LOG_PATH.is_file():
            return
        lines = LOG_PATH.read_text(encoding="utf-8", errors="ignore").splitlines(keepends=True)
        if len(lines) > max_lines:
            atomic_write_text(LOG_PATH, "".join(lines[-max_lines:]), mode=0o640)
    except OSError:
        pass


def country_to_flag(code: str, fallback: str = "🌐") -> str:
    cc = str(code or "").strip().upper()
    if len(cc) == 2 and cc.isalpha() and cc not in ("XX", "T1"):
        return chr(0x1F1E6 + ord(cc[0]) - ord("A")) + chr(0x1F1E6 + ord(cc[1]) - ord("A"))
    return fallback


def load_json(path: Path, default: Any) -> Any:
    try:
        if path.is_file():
            return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        pass
    return default


def atomic_write_text(path: Path, content: str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.tmp.")
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, path)
    finally:
        if os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def atomic_write_json(path: Path, data: Any, mode: int = 0o644) -> None:
    atomic_write_text(path, json.dumps(data, indent=2, ensure_ascii=False) + "\n", mode=mode)


@contextlib.contextmanager
def file_lock(lock_path: Path, timeout: float = 45.0):
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(lock_path), os.O_RDWR | os.O_CREAT, 0o640)
    deadline = time.monotonic() + timeout
    acquired = False
    try:
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                acquired = True
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"failed to acquire {lock_path}")
                time.sleep(0.25)
        yield
    finally:
        if acquired:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        os.close(fd)


def curl_v4(url: str, extra_args: Optional[List[str]] = None, timeout: int = 8) -> Tuple[int, str, str]:
    curl_bin = "/usr/bin/curl" if os.path.isfile("/usr/bin/curl") else "curl"
    cmd = [curl_bin, "-4", "-sS", "-L", "--max-time", str(timeout), "-A", UA]
    if extra_args:
        cmd.extend(extra_args)
    cmd.append(url)
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 4)
        return res.returncode, res.stdout, res.stderr.strip()
    except FileNotFoundError:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body = resp.read(262144).decode("utf-8", errors="ignore")
                if extra_args and "-w" in extra_args:
                    body += f"\nFINAL_URL={resp.geturl()}"
                return 0, body, ""
        except Exception as exc:
            return -1, "", str(exc)[:80]
    except subprocess.TimeoutExpired:
        return -1, "", "timeout"
    except Exception as exc:
        return -1, "", str(exc)[:80]


def probe_google() -> Tuple[Optional[str], str]:
    rc, out, err = curl_v4("https://policies.google.com/terms?hl=en")
    if rc == 0 and out:
        txt = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", out))
        m = re.search(r"Country version:\s*([A-Za-z ]{2,30})", txt)
        if m:
            val = m.group(1).strip()
            low = val.lower()
            for name, iso in COUNTRY_NAME_MAP.items():
                if low.startswith(name):
                    return iso, f"policies:{val[:20]}"
            return "OK", f"policies:{val[:20]}"
    # Fallback: YouTube GL indicator
    rc2, out2, _ = curl_v4("https://www.youtube.com/robots.txt")
    if rc2 == 0 and out2:
        m2 = re.search(r'"GL":"([A-Z]{2})"', out2)
        if m2:
            return m2.group(1), f"yt_gl:{m2.group(1)}"
        return "OK", "yt:ok"
    return None, f"ERR:{err or rc}"


def probe_meta() -> Tuple[Optional[str], str]:
    rc, out, err = curl_v4("https://www.instagram.com/")
    if rc != 0 or not out:
        return None, f"ERR:{err or rc}"
    m = re.search(r'PolarisSiteData[^}]{0,120}"country_code":"([A-Z]{2})"', out)
    if not m:
        m = re.search(r'"country_code":"([A-Z]{2})"', out)
    if not m:
        return None, "ERR:no_country_code"
    code = m.group(1).upper()
    return code, f"ig:{code}"


def probe_bing_copilot() -> Tuple[Optional[str], str]:
    rc, out, err = curl_v4("https://www.bing.com/", extra_args=["-w", "\nFINAL_URL=%{url_effective}"])
    if rc != 0 or not out:
        return None, f"ERR:{err or rc}"
    m_url = re.search(r"FINAL_URL=(\S+)", out)
    final_url = m_url.group(1) if m_url else ""
    if "cn.bing.com" in final_url.lower():
        return "CN", "final:cn.bing.com"
    m_reg = re.search(r'"Region":"([A-Z]{2})"', out)
    if m_reg:
        code = m_reg.group(1).upper()
        return code, f"bing:{code}"
    m_mkt = re.search(r"mkt=([a-zA-Z]{2}-[a-zA-Z]{2})", out)
    if m_mkt:
        tail = m_mkt.group(1).split("-")[-1].upper()
        return tail, f"bing_mkt:{m_mkt.group(1)}"
    return None, "ERR:no_bing_region"


def probe_tiktok() -> Tuple[Optional[str], str]:
    rc, out, err = curl_v4("https://www.tiktok.com/api/v1/web-cookie-privacy/config?appId=1988")
    if rc != 0 or not out:
        return None, f"ERR:{err or rc}"
    try:
        data = json.loads(out)
        region = data.get("body", {}).get("appProps", {}).get("region")
        if isinstance(region, str) and len(region) == 2 and region.isalpha():
            code = region.upper()
            return code, f"tiktok:{code}"
    except Exception:
        pass
    m = re.search(r'"region":"([A-Z]{2})"', out)
    if m:
        code = m.group(1).upper()
        return code, f"tiktok:{code}"
    return None, "ERR:no_tiktok_region"


def probe_cloudflare_ai() -> Tuple[Optional[str], str]:
    rc, out, err = curl_v4("https://chatgpt.com/cdn-cgi/trace")
    if rc != 0 or not out:
        return None, f"ERR:{err or rc}"
    m = re.search(r"^loc=([A-Z]{2})$", out, re.M)
    if not m:
        return None, "ERR:no_cf_loc"
    code = m.group(1).upper()
    return code, f"chatgpt:{code}"


def probe_cloudflare_trace() -> Dict[str, Any]:
    rc, body, err = curl_v4("https://www.cloudflare.com/cdn-cgi/trace")
    if rc != 0 or not body:
        return {"ok": False, "loc": "ERR", "error": err[:80]}
    kv = dict(line.split("=", 1) for line in body.splitlines() if "=" in line)
    return {"ok": True, "loc": kv.get("loc", "??").upper(), "colo": kv.get("colo", ""), "ip": kv.get("ip", "")}


def probe_ipinfo() -> Dict[str, Any]:
    rc, body, err = curl_v4("https://ipinfo.io/json")
    if rc != 0 or not body:
        return {"ok": False, "loc": "ERR", "error": err[:80]}
    try:
        data = json.loads(body)
        return {"ok": True, "loc": str(data.get("country", "??")).upper(), "org": str(data.get("org", ""))[:60]}
    except Exception as exc:
        return {"ok": False, "loc": "ERR", "error": str(exc)[:80]}


PROBES = {
    "google": probe_google,
    "meta": probe_meta,
    "bing_copilot": probe_bing_copilot,
    "tiktok": probe_tiktok,
    "cloudflare_ai": probe_cloudflare_ai,
}


def run_probe_with_retry(fn) -> Tuple[Optional[str], str]:
    code, detail = fn()
    if code is None:
        time.sleep(1.2)
        code, detail = fn()
    return code, detail


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_tcp_ready(host: str, port: int, proc: subprocess.Popen, timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return False
        try:
            with socket.create_connection((host, port), timeout=0.25):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def _find_warp_endpoint(sb_cfg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    for ep in sb_cfg.get("endpoints") or []:
        if ep.get("tag") == "warp-egress" and ep.get("peers"):
            return ep
    return None


def _probe_warp_endpoint(base_cfg: Dict[str, Any], candidate_ip: str, bad_regions: set, use_unbound: bool) -> Tuple[bool, str, str, str]:
    warp_ep = _find_warp_endpoint(base_cfg)
    if not warp_ep:
        return False, "", "", "no_warp_endpoint"
    sb_bin = "/usr/bin/sing-box" if os.path.isfile("/usr/bin/sing-box") else "sing-box"
    ep_copy = copy.deepcopy(warp_ep)
    ep_copy["peers"][0]["address"] = candidate_ip
    port = _pick_free_port()
    dns_srv = (
        {"tag": "cf", "type": "udp", "server": "127.0.0.1", "server_port": 5353}
        if use_unbound
        else {"tag": "cf", "type": "udp", "server": "1.1.1.1", "server_port": 53}
    )
    probe_cfg = {
        "log": {"level": "error"},
        "dns": {"servers": [dns_srv], "strategy": "prefer_ipv4"},
        "inbounds": [{"type": "mixed", "listen": "127.0.0.1", "listen_port": port}],
        "endpoints": [ep_copy],
        "route": {"default_domain_resolver": "cf", "final": "warp-egress"},
    }
    fd, cfg_path = tempfile.mkstemp(prefix="kuroshio-warp-probe-", suffix=".json")
    proc = None
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(probe_cfg, f)
        proc = subprocess.Popen([sb_bin, "run", "-c", cfg_path], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        if not _wait_tcp_ready("127.0.0.1", port, proc, timeout=5.0):
            err = proc.stderr.read().strip()[:120] if proc.poll() is not None and proc.stderr else "not_ready"
            return False, "", "", f"temp_singbox:{err}"
        curl_bin = "/usr/bin/curl" if os.path.isfile("/usr/bin/curl") else "curl"
        res = subprocess.run(
            [curl_bin, "-x", f"http://127.0.0.1:{port}", "-fsS", "--max-time", "8", "https://www.cloudflare.com/cdn-cgi/trace"],
            capture_output=True,
            text=True,
            timeout=12,
        )
        if res.returncode != 0:
            return False, "", "", f"rc={res.returncode}"
        m_loc = re.search(r"^loc=([A-Z]{2})$", res.stdout, re.M)
        m_ip = re.search(r"^ip=(\S+)$", res.stdout, re.M)
        loc = m_loc.group(1) if m_loc else "?"
        ip = m_ip.group(1) if m_ip else ""
        warp_on = "warp=on" in res.stdout
        ok = warp_on and loc != "?" and loc not in bad_regions
        return ok, ip, loc, f"ip={ip} loc={loc} warp_on={warp_on}"
    except Exception as exc:
        return False, "", "", str(exc)[:80]
    finally:
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)
            if proc.stderr:
                try:
                    proc.stderr.close()
                except OSError:
                    pass
        try:
            os.remove(cfg_path)
        except OSError:
            pass


WARP_RETRY_SLEEP_SEC = 1.5
STICKY_HEALTHY_MS = 60.0
STICKY_SEVERE_MS = 100.0
STICKY_HYSTERESIS_MS = 15.0
STICKY_RETRY_SLEEP_SEC = 0.5


def _select_warp_endpoint(
    sb_cfg: Dict[str, Any], orig_ep: str, bad_regions: set, use_unbound: bool
) -> Tuple[bool, str, str, str, str]:
    """Probe current WARP endpoint with 2-of-2 confirmation before failing over."""
    w_ok, w_ip, w_loc, w_detail = _probe_warp_endpoint(sb_cfg, orig_ep, bad_regions, use_unbound)
    if w_ok:
        return True, w_ip, w_loc, w_detail, orig_ep

    time.sleep(WARP_RETRY_SLEEP_SEC)
    w_ok, w_ip, w_loc, w_detail = _probe_warp_endpoint(sb_cfg, orig_ep, bad_regions, use_unbound)
    if w_ok:
        return True, w_ip, w_loc, w_detail, orig_ep

    last_detail = w_detail
    for cand in WARP_ENDPOINTS:
        if cand == orig_ep:
            continue
        w_ok, w_ip, w_loc, w_detail = _probe_warp_endpoint(sb_cfg, cand, bad_regions, use_unbound)
        if w_ok:
            return True, w_ip, w_loc, w_detail, cand
        last_detail = w_detail
    return False, "", "", last_detail, orig_ep


def _probe_tls_ms(ip: str, host: str, timeout: float = 1.5) -> Optional[float]:
    ctx = ssl.create_default_context()
    t0 = time.monotonic()
    try:
        with socket.create_connection((ip, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host):
                return (time.monotonic() - t0) * 1000.0
    except Exception:
        return None


def _ensure_sticky_route_rule(sb_cfg: Dict[str, Any], hosts: List[str]) -> bool:
    if not hosts:
        return False
    desired_rule = {
        "domain": sorted(dict.fromkeys(hosts)),
        "action": "resolve",
        "server": "sticky-hosts",
        "strategy": "ipv4_only",
    }
    route = sb_cfg.setdefault("route", {})
    rules = list(route.get("rules") or [])
    orig_rules = copy.deepcopy(rules)

    filtered = [
        r for r in rules
        if not (isinstance(r, dict) and r.get("action") == "resolve" and r.get("server") == "sticky-hosts")
    ]
    insert_idx = len(filtered)
    for idx, r in enumerate(filtered):
        if isinstance(r, dict) and r.get("action") == "resolve" and r.get("server") == "local-unbound":
            insert_idx = idx
            break
    if insert_idx == len(filtered):
        for idx, r in enumerate(filtered):
            if isinstance(r, dict) and r.get("ip_is_private") is True:
                insert_idx = idx
                break
    filtered.insert(insert_idx, desired_rule)
    if filtered != orig_rules:
        route["rules"] = filtered
        return True
    return False


def _refresh_sticky_hosts(sb_cfg: Dict[str, Any]) -> Tuple[bool, str]:
    target_srv = None
    for srv in (sb_cfg.get("dns") or {}).get("servers") or []:
        if srv.get("tag") == "sticky-hosts" and srv.get("type") == "hosts":
            target_srv = srv
            break
    if not target_srv:
        return False, "none"
    predef = target_srv.get("predefined")
    if not isinstance(predef, dict):
        predef = {}
        target_srv["predefined"] = predef

    cold_start = len(predef) == 0
    probe_hosts = list(dict.fromkeys(list(DEFAULT_STICKY_GFE_HOSTS) + list(predef.keys())))
    changed = False
    summaries: List[str] = []
    for host in probe_hosts:
        cur_val = predef.get(host)
        cur_ip = cur_val[0] if isinstance(cur_val, list) and cur_val else (cur_val if isinstance(cur_val, str) else "")
        cur_ms = _probe_tls_ms(cur_ip, host) if cur_ip else None
        if not cold_start and cur_ip and (cur_ms is None or cur_ms >= STICKY_HEALTHY_MS):
            time.sleep(STICKY_RETRY_SLEEP_SEC)
            retry_ms = _probe_tls_ms(cur_ip, host)
            valid_ms = [v for v in (cur_ms, retry_ms) if v is not None]
            cur_ms = min(valid_ms) if valid_ms else None
        if not cold_start and cur_ms is not None and cur_ms < STICKY_HEALTHY_MS:
            summaries.append(f"{host.split('.')[0]}={cur_ip}({cur_ms:.0f}ms)")
            continue
        cands: List[str] = []
        try:
            for info in socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM):
                ip = info[4][0]
                if ip not in cands:
                    cands.append(ip)
        except Exception:
            pass
        best_ip, best_ms = None, 9999.0
        for ip in cands[:6]:
            ms = _probe_tls_ms(ip, host)
            if ms is not None and ms < best_ms:
                best_ip, best_ms = ip, ms
        should_switch = cold_start or (
            best_ip != cur_ip
            and (
                cur_ms is None
                or cur_ms >= STICKY_SEVERE_MS
                or best_ms + STICKY_HYSTERESIS_MS < cur_ms
            )
        )
        if best_ip and best_ms < 200.0 and should_switch:
            predef[host] = [best_ip]
            changed = True
            summaries.append(f"{host.split('.')[0]}={cur_ip or 'none'}->{best_ip}({best_ms:.0f}ms)")
        elif cur_ip and cur_ms is not None:
            summaries.append(f"{host.split('.')[0]}={cur_ip}({cur_ms:.0f}ms)")

    if predef:
        rule_changed = _ensure_sticky_route_rule(sb_cfg, list(predef.keys()))
        if rule_changed:
            changed = True
    elif cold_start:
        return False, "empty"

    return changed, ",".join(summaries[:8]) or "ok"


def _atomic_write_singbox(sb_cfg: Dict[str, Any]) -> Tuple[bool, str]:
    parent = SINGBOX_CFG_PATH.parent
    tmp_cfg = parent / f".config.tmp.{os.getpid()}.{int(time.time() * 1000)}"
    try:
        fd = os.open(str(tmp_cfg), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(sb_cfg, f, indent=2, ensure_ascii=False)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        sb_bin = "/usr/bin/sing-box" if os.path.isfile("/usr/bin/sing-box") else "sing-box"
        chk = subprocess.run([sb_bin, "check", "-c", str(tmp_cfg)], capture_output=True, text=True, timeout=15)
        if chk.returncode != 0 or chk.stderr.strip():
            return False, f"rc={chk.returncode} {chk.stderr.strip()[:160]}"
        try:
            gid = grp.getgrnam("sing-box").gr_gid
            os.chown(tmp_cfg, 0, gid)
        except KeyError:
            pass
        os.chmod(tmp_cfg, 0o640)
        os.replace(tmp_cfg, SINGBOX_CFG_PATH)
        return True, "ok"
    except Exception as exc:
        return False, str(exc)[:120]
    finally:
        if tmp_cfg.exists():
            try:
                tmp_cfg.unlink()
            except OSError:
                pass


def notify(rt: Dict[str, Any], title: str, body: str, level: str = "warn") -> None:
    script = (rt.get("paths") or {}).get("notify_script", "/usr/local/bin/kuroshio-notify.py")
    if os.path.isfile(script):
        try:
            subprocess.run([sys.executable, script, "--level", level, title, body], timeout=20, check=False)
        except Exception:
            pass


def _load_effective_anti_and_lan(rt: Dict[str, Any], state_dir: Path) -> Tuple[Dict[str, Any], List[str], bool]:
    """Merge optional /var/lib/kuroshio/user-settings.json onto runtime anti_cn & routing settings."""
    anti = copy.deepcopy(rt.get("anti_cn") or {})
    lan_suffixes = list((rt.get("routing") or {}).get("extra_lan_suffixes") or [])
    user_settings = load_json(state_dir / "user-settings.json", None)
    has_explicit_warp_domains = False
    if isinstance(user_settings, dict):
        anti_ov = user_settings.get("anti_cn")
        if isinstance(anti_ov, dict):
            for key in ("bad_regions", "enable_google_gfe_sticky", "warp_google_scholar"):
                if key in anti_ov:
                    anti[key] = copy.deepcopy(anti_ov[key])
            if "warp_domains" in anti_ov and isinstance(anti_ov["warp_domains"], list):
                anti["warp_domains"] = [str(d).strip().lower() for d in anti_ov["warp_domains"] if str(d).strip()]
                has_explicit_warp_domains = True
        routing_ov = user_settings.get("routing")
        if isinstance(routing_ov, dict) and isinstance(routing_ov.get("extra_lan_suffixes"), list):
            lan_suffixes = [str(s).strip().lower() for s in routing_ov["extra_lan_suffixes"] if str(s).strip()]
    return anti, lan_suffixes, has_explicit_warp_domains


def _sync_extra_lan_rule(sb_cfg: Dict[str, Any], lan_suffixes: List[str]) -> bool:
    """Update or remove the first LAN suffix reject rule in sing-box route.rules."""
    route = sb_cfg.setdefault("route", {})
    rules = list(route.get("rules") or [])
    orig = copy.deepcopy(rules)
    target_idx = None
    for idx, r in enumerate(rules):
        if (
            isinstance(r, dict)
            and r.get("action") == "reject"
            and isinstance(r.get("domain_suffix"), list)
            and "network" not in r
            and "port" not in r
            and "auth_user" not in r
        ):
            target_idx = idx
            break
    if lan_suffixes:
        new_rule = {"domain_suffix": list(dict.fromkeys(lan_suffixes)), "action": "reject"}
        if target_idx is not None:
            rules[target_idx] = new_rule
        else:
            insert_idx = 0
            for idx, r in enumerate(rules):
                if isinstance(r, dict) and (r.get("action") == "sniff" or r.get("protocol") == "dns"):
                    insert_idx = idx + 1
            rules.insert(insert_idx, new_rule)
    elif target_idx is not None:
        del rules[target_idx]
    if rules != orig:
        route["rules"] = rules
        return True
    return False


def _sync_settings_only(rt: Dict[str, Any], state_dir: Path) -> int:
    """Lightweight sync of user-settings.json (extra_lan_suffixes, warp_domains, scholar, sticky) into sing-box."""
    anti, lan_suffixes, has_explicit_warp_domains = _load_effective_anti_and_lan(rt, state_dir)
    if not SINGBOX_CFG_PATH.is_file():
        return 0
    prev = load_json(state_dir / "anti-cn-state.json", {})
    poisoned_sources = list(prev.get("poisoned_sources") or [])
    prev_warp_ok = bool((prev.get("warp_health") or {}).get("ok", False))
    static_warp_domains = [str(d).strip().lower() for d in (anti.get("warp_domains") or []) if str(d).strip()]
    include_scholar = bool(anti.get("warp_google_scholar", True))
    scholar_doms = list(ALWAYS_WARP_DOMAINS) if include_scholar else []

    try:
        with file_lock(LOCK_PATH, timeout=45.0):
            sb_cfg = load_json(SINGBOX_CFG_PATH, {})
            if not sb_cfg:
                return 0
            reload_reasons: List[str] = []
            if _sync_extra_lan_rule(sb_cfg, lan_suffixes):
                reload_reasons.append("lan_suffixes")

            warp_ep = _find_warp_endpoint(sb_cfg)
            if warp_ep:
                all_platform_domains = set()
                for doms in PLATFORM_DOMAINS.values():
                    all_platform_domains.update(doms)
                rules = (sb_cfg.get("route") or {}).get("rules") or []
                orig_rules = copy.deepcopy(rules)
                preserved_custom: List[str] = []
                if not has_explicit_warp_domains:
                    for r in rules:
                        if r.get("outbound") == "warp-egress" and isinstance(r.get("domain_suffix"), list):
                            for d in r["domain_suffix"]:
                                ds = str(d).strip().lower()
                                if ds and ds not in all_platform_domains:
                                    preserved_custom.append(ds)
                dynamic_domains: List[str] = []
                if prev_warp_ok:
                    for pid in poisoned_sources:
                        dynamic_domains.extend(PLATFORM_DOMAINS.get(pid, []))
                effective_static = sorted(set(scholar_doms + static_warp_domains + preserved_custom))
                desired_domains = sorted(set(effective_static + dynamic_domains))
                all_managed = set(effective_static) | all_platform_domains | set(ALWAYS_WARP_DOMAINS)
                base_rules = []
                for r in rules:
                    if r.get("auth_user") == ["kuroshio-warp"]:
                        continue
                    if r.get("outbound") == "warp-egress" and isinstance(r.get("domain_suffix"), list):
                        continue
                    if (
                        r.get("action") == "reject"
                        and r.get("network") == ["udp"]
                        and r.get("port") == [443]
                        and isinstance(r.get("domain_suffix"), list)
                        and r["domain_suffix"]
                        and set(r["domain_suffix"]).issubset(all_managed)
                    ):
                        continue
                    base_rules.append(r)
                new_rules = list(base_rules) + [
                    {"auth_user": ["kuroshio-warp"], "network": ["udp"], "port": [443], "action": "reject"},
                    {"auth_user": ["kuroshio-warp"], "outbound": "warp-egress"},
                ]
                if desired_domains:
                    new_rules.extend([
                        {"domain_suffix": desired_domains, "network": ["udp"], "port": [443], "action": "reject"},
                        {"domain_suffix": desired_domains, "outbound": "warp-egress"},
                    ])
                if new_rules != orig_rules:
                    sb_cfg.setdefault("route", {})["rules"] = new_rules
                    reload_reasons.append("warp_rules")

            if anti.get("enable_google_gfe_sticky", True):
                sticky_changed, _ = _refresh_sticky_hosts(sb_cfg)
                if sticky_changed:
                    reload_reasons.append("sticky")
            else:
                rules = list((sb_cfg.get("route") or {}).get("rules") or [])
                filtered = [
                    r for r in rules
                    if not (isinstance(r, dict) and r.get("action") == "resolve" and r.get("server") == "sticky-hosts")
                ]
                if filtered != rules:
                    sb_cfg.setdefault("route", {})["rules"] = filtered
                    reload_reasons.append("sticky_off")

            if reload_reasons:
                ok_w, err_w = _atomic_write_singbox(sb_cfg)
                if ok_w:
                    subprocess.run(["/usr/bin/systemctl", "reload", "sing-box"], capture_output=True, timeout=20, check=False)
                    log(f"RELOADED sing-box reasons={','.join(reload_reasons)} (sync-settings)")
                else:
                    log(f"ERROR sing-box write failed (sync-settings): {err_w}")
                    return 1
            else:
                log("OK sync-settings unchanged")
            trim_log(300)
            return 0
    except Exception as exc:
        log(f"ERROR sync-settings failed: {exc}")
        return 1


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Kuroshio Anti-CN Guard & sing-box Settings Sync")
    parser.add_argument("--sync-settings", action="store_true", help="Only sync user-settings.json rules into sing-box")
    parser.add_argument("--trigger-file", default="", help="Trigger file path to remove unconditionally on exit")
    args = parser.parse_args(argv)
    trigger_path = Path(args.trigger_file) if args.trigger_file else None

    try:
        rt = load_json(RUNTIME_CFG_PATH, {})
        state_dir = Path((rt.get("paths") or {}).get("state_dir", "/var/lib/kuroshio"))
        if args.sync_settings:
            return _sync_settings_only(rt, state_dir)

        anti, lan_suffixes, has_explicit_warp_domains = _load_effective_anti_and_lan(rt, state_dir)
        if not anti.get("enabled", True):
            return 0

        bad_regions = {str(r).upper() for r in (anti.get("bad_regions") or ["CN", "HK", "MO"])}
        state_path = state_dir / "anti-cn-state.json"
        prev = load_json(state_path, {})

        cf_chk = probe_cloudflare_trace()
        ip_chk = probe_ipinfo()

        detected_region = str(cf_chk.get("loc") or "").upper()
        if len(detected_region) != 2 or not detected_region.isalpha() or detected_region in ("XX", "T1", "OK"):
            detected_region = str(ip_chk.get("loc") or "").upper()
        if len(detected_region) != 2 or not detected_region.isalpha() or detected_region in ("XX", "T1", "OK"):
            detected_region = ""
        detected_colo = str(cf_chk.get("colo") or "").strip().upper()
        detected_flag = country_to_flag(detected_region, "🌐") if detected_region else "🌐"
        if detected_region and detected_colo:
            detected_badge = f"{detected_region} / {detected_colo}"
        else:
            detected_badge = detected_region or detected_colo

        cfg_expected = str((rt.get("landing") or {}).get("region_code") or "AUTO").strip().upper()
        expected_region = detected_region if cfg_expected in ("", "AUTO") and detected_region else (cfg_expected or "AUTO")

        prev_hits_map = dict(prev.get("platform_hits") or {})
        prev_poisoned_set = set(prev.get("poisoned_sources") or [])
        if not prev_poisoned_set and isinstance(prev.get("platforms"), list):
            prev_poisoned_set = {p["id"] for p in prev["platforms"] if isinstance(p, dict) and p.get("poisoned")}

        platforms: List[Dict[str, Any]] = []
        checks: Dict[str, Any] = {"cloudflare": cf_chk, "ipinfo": ip_chk}
        new_hits_map: Dict[str, int] = {}
        poisoned_sources: List[str] = []

        for pid, label in PLATFORM_META:
            code, detail = run_probe_with_retry(PROBES[pid])
            is_bad = bool(code and code in bad_regions)
            is_clean = bool(code and code not in bad_regions)
            was_poisoned = pid in prev_poisoned_set
            prev_h = int(prev_hits_map.get(pid, 0))
            if is_bad:
                hits = prev_h + 1 if prev_h >= 0 else 1
                poisoned = was_poisoned or hits >= 2
            elif is_clean:
                hits = prev_h - 1 if prev_h <= 0 else -1
                poisoned = False if (not was_poisoned or hits <= -2) else True
            else:
                hits = prev_h
                poisoned = was_poisoned
            new_hits_map[pid] = hits
            if poisoned:
                poisoned_sources.append(pid)
            disp_region = code if code else "UNKNOWN"
            checks[pid] = {"ok": code is not None, "loc": disp_region, "detail": detail, "poisoned": poisoned}
            platforms.append({
                "id": pid,
                "name": label,
                "region": disp_region,
                "route": "DIRECT",
                "poisoned": poisoned,
                "detail": detail,
            })

        if "cloudflare_ai" in checks:
            checks["openai"] = checks["cloudflare_ai"]

        warp_enabled = bool(anti.get("enable_warp_outbound", False))
        warp_health: Dict[str, Any] = {
            "enabled": warp_enabled,
            "ok": False,
            "ip": "",
            "loc": "",
            "endpoint": "",
            "detail": "disabled",
            "fail_open": False,
        }
        static_warp_domains = [str(d).strip().lower() for d in (anti.get("warp_domains") or []) if str(d).strip()]
        scholar_doms = list(ALWAYS_WARP_DOMAINS) if bool(anti.get("warp_google_scholar", True)) else []
        managed_domains_count = len(static_warp_domains)
        use_unbound = bool((rt.get("landing") or {}).get("enable_unbound_dot", True))

        if SINGBOX_CFG_PATH.is_file():
            try:
                with file_lock(LOCK_PATH, timeout=45.0):
                    sb_cfg = load_json(SINGBOX_CFG_PATH, {})
                    lan_changed = _sync_extra_lan_rule(sb_cfg, lan_suffixes)
                    warp_ep = _find_warp_endpoint(sb_cfg)
                    if warp_ep:
                        warp_enabled = True
                        warp_health["enabled"] = True
                        orig_ep = str(warp_ep["peers"][0].get("address") or WARP_ENDPOINTS[0])
                        w_ok, w_ip, w_loc, w_detail, chosen_ep = _select_warp_endpoint(
                            sb_cfg, orig_ep, bad_regions, use_unbound
                        )
                        ep_changed = w_ok and chosen_ep != orig_ep
                        if ep_changed:
                            warp_ep["peers"][0]["address"] = chosen_ep
                        fail_open = (not w_ok) and bool(poisoned_sources)
                        warp_health.update({
                            "ok": w_ok,
                            "ip": w_ip,
                            "loc": w_loc,
                            "endpoint": chosen_ep,
                            "detail": w_detail,
                            "fail_open": fail_open,
                        })

                        all_platform_domains = set()
                        for doms in PLATFORM_DOMAINS.values():
                            all_platform_domains.update(doms)

                        rules = (sb_cfg.get("route") or {}).get("rules") or []
                        orig_rules = copy.deepcopy(rules)
                        preserved_custom: List[str] = []
                        if not has_explicit_warp_domains:
                            for r in rules:
                                if r.get("outbound") == "warp-egress" and isinstance(r.get("domain_suffix"), list):
                                    for d in r["domain_suffix"]:
                                        ds = str(d).strip().lower()
                                        if ds and ds not in all_platform_domains:
                                            preserved_custom.append(ds)

                        dynamic_domains: List[str] = []
                        if w_ok:
                            for pid in poisoned_sources:
                                dynamic_domains.extend(PLATFORM_DOMAINS.get(pid, []))
                        effective_static = sorted(set(scholar_doms + static_warp_domains + preserved_custom))
                        desired_domains = sorted(set(effective_static + dynamic_domains))
                        managed_domains_count = len(desired_domains)

                        static_set = set(static_warp_domains)
                        for p in platforms:
                            if w_ok and (p["poisoned"] or bool(set(PLATFORM_DOMAINS.get(p["id"], [])) & static_set)):
                                p["route"] = "WARP"
                            else:
                                p["route"] = "DIRECT"

                        all_managed = set(effective_static) | all_platform_domains | set(ALWAYS_WARP_DOMAINS)
                        base_rules = []
                        for r in rules:
                            if r.get("auth_user") == ["kuroshio-warp"]:
                                continue
                            if r.get("outbound") == "warp-egress" and isinstance(r.get("domain_suffix"), list):
                                continue
                            if (
                                r.get("action") == "reject"
                                and r.get("network") == ["udp"]
                                and r.get("port") == [443]
                                and isinstance(r.get("domain_suffix"), list)
                                and r["domain_suffix"]
                                and set(r["domain_suffix"]).issubset(all_managed)
                            ):
                                continue
                            base_rules.append(r)

                        new_rules = list(base_rules) + [
                            {"auth_user": ["kuroshio-warp"], "network": ["udp"], "port": [443], "action": "reject"},
                            {"auth_user": ["kuroshio-warp"], "outbound": "warp-egress"},
                        ]
                        if desired_domains:
                            new_rules.extend([
                                {"domain_suffix": desired_domains, "network": ["udp"], "port": [443], "action": "reject"},
                                {"domain_suffix": desired_domains, "outbound": "warp-egress"},
                            ])

                        sb_cfg.setdefault("route", {})["rules"] = new_rules
                        sticky_changed, sticky_info = _refresh_sticky_hosts(sb_cfg) if anti.get("enable_google_gfe_sticky", True) else (False, "off")
                        reload_reasons: List[str] = []
                        if lan_changed:
                            reload_reasons.append("lan_suffixes")
                        if sb_cfg["route"]["rules"] != orig_rules:
                            reload_reasons.append("rules")
                        if ep_changed:
                            reload_reasons.append("warp_ep")
                        if sticky_changed:
                            reload_reasons.append("sticky")
                        if reload_reasons:
                            ok_w, err_w = _atomic_write_singbox(sb_cfg)
                            if ok_w:
                                subprocess.run(["/usr/bin/systemctl", "reload", "sing-box"], capture_output=True, timeout=20, check=False)
                                log(f"RELOADED sing-box reasons={','.join(reload_reasons)} poisoned={poisoned_sources} warp_ok={w_ok} ep={chosen_ep} domains={managed_domains_count} sticky={sticky_info}")
                            else:
                                log(f"ERROR sing-box write failed: {err_w}")
                    else:
                        sticky_changed, sticky_info = _refresh_sticky_hosts(sb_cfg) if anti.get("enable_google_gfe_sticky", True) else (False, "off")
                        reload_reasons_no_warp: List[str] = []
                        if lan_changed:
                            reload_reasons_no_warp.append("lan_suffixes")
                        if sticky_changed:
                            reload_reasons_no_warp.append("sticky")
                        if reload_reasons_no_warp:
                            ok_w, _ = _atomic_write_singbox(sb_cfg)
                            if ok_w:
                                subprocess.run(["/usr/bin/systemctl", "reload", "sing-box"], capture_output=True, timeout=20, check=False)
                                log(f"RELOADED sing-box reasons={','.join(reload_reasons_no_warp)} sticky={sticky_info}")
            except Exception as exc:
                log(f"WARN warp/sing-box guard step skipped: {exc}")

        poisoned_confirmed = bool(poisoned_sources)
        if poisoned_confirmed and set(poisoned_sources) != prev_poisoned_set:
            notify(
                rt,
                "Anti-CN 生态疑似送中告警",
                f"命中异常地区 (`{', '.join(poisoned_sources)}`)，WARP 状态: `{warp_health['ok']}` (`{warp_health['loc'] or '-'}`)。",
                level="warn" if warp_health["ok"] else "crit",
            )
        elif not poisoned_confirmed and prev_poisoned_set:
            notify(rt, "Anti-CN 生态已恢复原生", "5 大生态探针均已脱离异常归属区。", level="info")

        now = int(time.time())
        out = {
            "ts": now,
            "updated_at": now_cst_str(now),
            "expected_region": expected_region,
            "detected_region": detected_region,
            "detected_colo": detected_colo,
            "detected_flag": detected_flag,
            "detected_badge": detected_badge,
            "bad_regions": sorted(bad_regions),
            "poisoned": poisoned_confirmed,
            "poisoned_sources": poisoned_sources,
            "platform_hits": new_hits_map,
            "platforms": platforms,
            "checks": checks,
            "warp_enabled": warp_enabled,
            "warp_health": warp_health,
            "managed_domains_count": managed_domains_count,
        }
        atomic_write_json(state_path, out, mode=0o644)
        summary = " ".join(f"{p['id']}={p['region']}({p['route']})" for p in platforms)
        log(f"OK region={detected_badge or '?'} warp={warp_health['ok']}({warp_health['loc'] or '-'}) {summary}")
        trim_log(300)
        return 0
    finally:
        if trigger_path is not None and trigger_path.exists():
            try:
                trigger_path.unlink()
            except OSError:
                pass


if __name__ == "__main__":
    sys.exit(main())
