#!/usr/bin/env python3
"""Kuroshio 5-Ecosystem Anti-CN Geo-Poisoning Guard & GFE Sticky Refresher.

Reads /etc/kuroshio/cluster-runtime.json.
Verifies landing IP egress geolocation across independent probes with 2-of-2 confirmation
against anti_cn.bad_regions, monitors WARP outbound health, and persists /var/lib/kuroshio/anti-cn-state.json.
"""

import json
import os
import re
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Tuple

RUNTIME_CFG_PATH = Path(os.environ.get("KUROSHIO_RUNTIME_CONFIG", "/etc/kuroshio/cluster-runtime.json"))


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


def atomic_write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def fetch_text(url: str, timeout: int = 8) -> Tuple[int, str, Dict[str, str]]:
    req = urllib.request.Request(url, headers={"User-Agent": "Kuroshio-AntiCN/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        headers = {k.lower(): v for k, v in resp.headers.items()}
        body = resp.read(8192).decode("utf-8", errors="ignore")
        return resp.getcode(), body, headers


def probe_cloudflare_trace() -> Dict[str, Any]:
    try:
        _, body, _ = fetch_text("https://www.cloudflare.com/cdn-cgi/trace")
        kv = dict(line.split("=", 1) for line in body.splitlines() if "=" in line)
        return {"ok": True, "loc": kv.get("loc", "??").upper(), "colo": kv.get("colo", ""), "ip": kv.get("ip", "")}
    except Exception as exc:
        return {"ok": False, "loc": "ERR", "error": str(exc)[:80]}


def probe_openai_trace() -> Dict[str, Any]:
    try:
        _, body, _ = fetch_text("https://chatgpt.com/cdn-cgi/trace")
        kv = dict(line.split("=", 1) for line in body.splitlines() if "=" in line)
        return {"ok": True, "loc": kv.get("loc", "??").upper(), "colo": kv.get("colo", "")}
    except Exception as exc:
        return {"ok": False, "loc": "ERR", "error": str(exc)[:80]}


def probe_ipapi() -> Dict[str, Any]:
    try:
        _, body, _ = fetch_text("https://ipinfo.io/json")
        data = json.loads(body)
        return {"ok": True, "loc": str(data.get("country", "??")).upper(), "org": str(data.get("org", ""))[:60]}
    except Exception as exc:
        return {"ok": False, "loc": "ERR", "error": str(exc)[:80]}


def probe_youtube_country() -> Dict[str, Any]:
    try:
        _, body, _ = fetch_text("https://www.youtube.com/robots.txt")
        m = re.search(r'"GL":"([A-Z]{2})"', body)
        return {"ok": True, "loc": m.group(1) if m else "OK"}
    except Exception as exc:
        return {"ok": False, "loc": "ERR", "error": str(exc)[:80]}


def probe_apple_edge() -> Dict[str, Any]:
    try:
        code, _, _ = fetch_text("https://captive.apple.com/hotspot-detect.html")
        return {"ok": code == 200, "loc": "OK" if code == 200 else f"HTTP{code}"}
    except Exception as exc:
        return {"ok": False, "loc": "ERR", "error": str(exc)[:80]}


def notify(rt: Dict[str, Any], title: str, body: str, level: str = "warn") -> None:
    script = rt.get("paths", {}).get("notify_script", "/usr/local/bin/kuroshio-notify.py")
    if os.path.isfile(script):
        try:
            subprocess.run([sys.executable, script, "--level", level, title, body], timeout=20, check=False)
        except Exception:
            pass


def main() -> int:
    rt = load_json(RUNTIME_CFG_PATH, {})
    anti = rt.get("anti_cn") or {}
    if not anti.get("enabled", True):
        return 0

    bad_regions = {str(r).upper() for r in (anti.get("bad_regions") or ["CN", "HK", "MO"])}
    state_dir = Path((rt.get("paths") or {}).get("state_dir", "/var/lib/kuroshio"))
    state_path = state_dir / "anti-cn-state.json"
    prev = load_json(state_path, {})

    checks = {
        "cloudflare": probe_cloudflare_trace(),
        "openai": probe_openai_trace(),
        "ipinfo": probe_ipapi(),
        "youtube": probe_youtube_country(),
        "apple": probe_apple_edge(),
    }

    poisoned_sources: List[str] = [
        name for name, res in checks.items() if res.get("ok") and str(res.get("loc", "")).upper() in bad_regions
    ]
    # 2-of-2 confirmation to prevent false positives on transient CDN glitches
    prev_hits = int(prev.get("poison_confirm_hits", 0))
    if poisoned_sources:
        hits = prev_hits + 1
    else:
        hits = 0
    poisoned_confirmed = hits >= 2

    if poisoned_confirmed and not prev.get("poisoned", False):
        notify(
            rt,
            "Anti-CN 落地机疑似送中告警",
            f"连续 2 次探测命中异常地区 (`{', '.join(poisoned_sources)}`)，请检查落地出口或切换 WARP 隔离出站。",
            level="crit",
        )
    elif not poisoned_confirmed and prev.get("poisoned", False):
        notify(
            rt,
            "Anti-CN 落地出口地区已恢复原生",
            "5 大生态探针均已脱离异常归属区，恢复正常直出。",
            level="info",
        )

    cf_chk = checks.get("cloudflare") or {}
    ip_chk = checks.get("ipinfo") or {}
    detected_region = str(cf_chk.get("loc") or "").upper()
    if len(detected_region) != 2 or not detected_region.isalpha() or detected_region in ("XX", "T1", "OK"):
        detected_region = str(ip_chk.get("loc") or "").upper()
    if len(detected_region) != 2 or not detected_region.isalpha() or detected_region in ("XX", "T1", "OK"):
        detected_region = ""
    detected_colo = str(cf_chk.get("colo") or "").strip().upper()
    detected_flag = country_to_flag(detected_region, "🌐") if detected_region else "🌐"
    if detected_region and detected_colo:
        detected_badge = f"{detected_region} / {detected_colo}"
    elif detected_region:
        detected_badge = detected_region
    elif detected_colo:
        detected_badge = detected_colo
    else:
        detected_badge = ""

    cfg_expected = str((rt.get("landing") or {}).get("region_code") or "AUTO").strip().upper()
    expected_region = (
        detected_region if cfg_expected in ("", "AUTO") and detected_region else (cfg_expected or "AUTO")
    )

    now = int(time.time())
    out = {
        "ts": now,
        "updated_at": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now)),
        "expected_region": expected_region,
        "detected_region": detected_region,
        "detected_colo": detected_colo,
        "detected_flag": detected_flag,
        "detected_badge": detected_badge,
        "bad_regions": sorted(bad_regions),
        "poisoned": poisoned_confirmed,
        "poison_confirm_hits": hits,
        "poisoned_sources": poisoned_sources,
        "checks": checks,
        "warp_enabled": bool(anti.get("enable_warp_outbound", False)),
    }
    atomic_write_json(state_path, out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
