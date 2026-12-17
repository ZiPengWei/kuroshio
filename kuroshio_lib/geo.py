"""Zero-dependency VPS geolocation, flag emoji & Cloudflare colo auto-detection."""

import concurrent.futures
import json
import re
import subprocess
from typing import Any, Callable, Dict, List, Optional, Tuple

COUNTRY_NAMES_ZH: Dict[str, str] = {
    "AE": "阿联酋",
    "AT": "奥地利",
    "AU": "澳大利亚",
    "BE": "比利时",
    "BR": "巴西",
    "CA": "加拿大",
    "CH": "瑞士",
    "CN": "中国",
    "DE": "德国",
    "DK": "丹麦",
    "ES": "西班牙",
    "FI": "芬兰",
    "FR": "法国",
    "GB": "英国",
    "HK": "香港",
    "ID": "印尼",
    "IE": "爱尔兰",
    "IL": "以色列",
    "IN": "印度",
    "IT": "意大利",
    "JP": "日本",
    "KR": "韩国",
    "LU": "卢森堡",
    "MO": "澳门",
    "MX": "墨西哥",
    "MY": "马来西亚",
    "NL": "荷兰",
    "NO": "挪威",
    "NZ": "新西兰",
    "PH": "菲律宾",
    "PL": "波兰",
    "PT": "葡萄牙",
    "RU": "俄罗斯",
    "SE": "瑞典",
    "SG": "新加坡",
    "TH": "泰国",
    "TR": "土耳其",
    "TW": "台湾",
    "UA": "乌克兰",
    "US": "美国",
    "VN": "越南",
    "ZA": "南非",
}

COUNTRY_NAMES_EN: Dict[str, str] = {
    "AE": "UAE",
    "AT": "Austria",
    "AU": "Australia",
    "BE": "Belgium",
    "BR": "Brazil",
    "CA": "Canada",
    "CH": "Switzerland",
    "CN": "China",
    "DE": "Germany",
    "DK": "Denmark",
    "ES": "Spain",
    "FI": "Finland",
    "FR": "France",
    "GB": "UK",
    "HK": "Hong Kong",
    "ID": "Indonesia",
    "IE": "Ireland",
    "IL": "Israel",
    "IN": "India",
    "IT": "Italy",
    "JP": "Japan",
    "KR": "South Korea",
    "LU": "Luxembourg",
    "MO": "Macao",
    "MX": "Mexico",
    "MY": "Malaysia",
    "NL": "Netherlands",
    "NO": "Norway",
    "NZ": "New Zealand",
    "PH": "Philippines",
    "PL": "Poland",
    "PT": "Portugal",
    "RU": "Russia",
    "SE": "Sweden",
    "SG": "Singapore",
    "TH": "Thailand",
    "TR": "Turkey",
    "TW": "Taiwan",
    "UA": "Ukraine",
    "US": "United States",
    "VN": "Vietnam",
    "ZA": "South Africa",
}

_GENERIC_LANDING_LABELS = {
    "",
    "auto",
    "海外原生主力",
    "海外原生单机",
    "原生落地主力",
    "原生落地单机",
}
_AUTO_FLAGS = {"", "auto", "AUTO", "🌐", "🚅"}
_GENERIC_RELAY_PREFIXES = (
    "中转主力节点",
    "中转次主力节点",
    "中转保底节点",
    "中转专线节点",
)


def normalize_region_code(code: Any) -> str:
    s = str(code or "").strip().upper()
    if s in ("", "AUTO", "XX", "T1", "??", "ERR", "NONE", "NULL"):
        return "AUTO"
    if re.fullmatch(r"[A-Z]{2}", s):
        return s
    return "AUTO"


def country_to_flag(code: Any, fallback: str = "🌐") -> str:
    cc = normalize_region_code(code)
    if cc == "AUTO":
        return fallback
    return chr(0x1F1E6 + ord(cc[0]) - ord("A")) + chr(0x1F1E6 + ord(cc[1]) - ord("A"))


def format_region_badge(country_code: Any, colo: Any = "") -> str:
    cc = normalize_region_code(country_code)
    c = str(colo or "").strip().upper()
    if c in ("", "AUTO", "-", "NONE", "NULL"):
        c = ""
    if cc != "AUTO" and c:
        return f"{cc} / {c}"
    if cc != "AUTO":
        return cc
    if c:
        return c
    return "GLOBAL · AUTO"


def parse_cf_trace(text: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for line in str(text or "").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return {
        "ip": out.get("ip", ""),
        "loc": normalize_region_code(out.get("loc", "")),
        "colo": out.get("colo", "").strip().upper(),
    }


def build_geo_record(ip: str = "", region_code: str = "", colo: str = "", city: str = "") -> Dict[str, str]:
    cc = normalize_region_code(region_code)
    c = str(colo or "").strip().upper()
    if c in ("AUTO", "NONE", "NULL"):
        c = ""
    return {
        "ip": str(ip or "").strip(),
        "region_code": cc,
        "colo": c,
        "city": str(city or "").strip(),
        "flag_emoji": country_to_flag(cc, "🌐"),
        "country_zh": COUNTRY_NAMES_ZH.get(cc, cc if cc != "AUTO" else ""),
        "country_en": COUNTRY_NAMES_EN.get(cc, cc if cc != "AUTO" else ""),
    }


def probe_remote_node_geo(ssh_args: List[str], timeout: int = 12) -> Dict[str, str]:
    """Run a lightweight read-only geo probe on the target VPS over SSH."""
    remote_cmd = (
        "curl -fsSL -m 4 https://www.cloudflare.com/cdn-cgi/trace 2>/dev/null || true; "
        "echo '---IPINFO---'; "
        "curl -fsSL -m 4 https://ipinfo.io/json 2>/dev/null || true"
    )
    try:
        res = subprocess.run(
            list(ssh_args) + [remote_cmd],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except Exception:
        return build_geo_record()
    if res.returncode != 0 or not res.stdout:
        return build_geo_record()

    trace_part, _, ipinfo_part = res.stdout.partition("---IPINFO---")
    tr = parse_cf_trace(trace_part)
    ip = tr["ip"]
    cc = tr["loc"]
    colo = tr["colo"]
    city = ""

    raw_info = ipinfo_part.strip()
    if raw_info.startswith("{"):
        try:
            info = json.loads(raw_info)
            if cc == "AUTO":
                cc = normalize_region_code(info.get("country", ""))
            if not ip:
                ip = str(info.get("ip") or "").strip()
            city = str(info.get("city") or "").strip()
        except Exception:
            pass
    return build_geo_record(ip=ip, region_code=cc, colo=colo, city=city)


def apply_detected_geo_to_config(
    cfg: Dict[str, Any],
    landing_geo: Dict[str, str],
    relay_geos: Dict[str, Dict[str, str]],
) -> List[str]:
    """Fill AUTO/generic fields in cfg using detected geo records. Returns human-readable summary lines."""
    summary: List[str] = []
    proj = cfg.setdefault("project", {})
    cf = cfg.setdefault("cloudflare", {})
    land = cfg.setdefault("landing", {})

    l_cc = normalize_region_code(landing_geo.get("region_code", ""))
    l_colo = str(landing_geo.get("colo") or "").strip().upper()
    l_zh = COUNTRY_NAMES_ZH.get(l_cc, l_cc if l_cc != "AUTO" else "")
    l_flag = country_to_flag(l_cc, "🌐")

    if normalize_region_code(land.get("region_code")) == "AUTO" and l_cc != "AUTO":
        land["region_code"] = l_cc
    eff_l_cc = normalize_region_code(land.get("region_code"))
    if str(land.get("flag_emoji") or "").strip() in _AUTO_FLAGS and eff_l_cc != "AUTO":
        land["flag_emoji"] = country_to_flag(eff_l_cc, "🌐")

    cur_label = str(land.get("label") or "").strip()
    if cur_label.lower() in {x.lower() for x in _GENERIC_LANDING_LABELS} and l_zh:
        suffix = "原生单机" if "单机" in cur_label else "原生主力"
        land["label"] = f"{l_zh}{suffix}"

    cur_colo = str(cf.get("target_colo") or "").strip().upper()
    if cur_colo in ("", "AUTO") and l_colo:
        cf["target_colo"] = l_colo

    eff_colo = str(cf.get("target_colo") or "").strip().upper()
    cur_badge = str(proj.get("region_badge") or "").strip().upper()
    if cur_badge in ("", "AUTO", "GLOBAL · AUTO"):
        new_badge = format_region_badge(eff_l_cc, eff_colo if eff_colo != "AUTO" else "")
        if new_badge != "GLOBAL · AUTO":
            proj["region_badge"] = new_badge

    if l_cc != "AUTO" or l_colo:
        summary.append(
            f"[LANDING] {l_flag} {l_cc} ({l_zh or '-'}) · colo={l_colo or '-'} · ip={landing_geo.get('ip') or '-'} -> label={land.get('label')}"
        )

    for relay in cfg.get("relays") or []:
        rid = str(relay.get("id") or "")
        rg = relay_geos.get(rid) or {}
        r_cc = normalize_region_code(rg.get("region_code", ""))
        r_colo = str(rg.get("colo") or "").strip().upper()
        r_zh = COUNTRY_NAMES_ZH.get(r_cc, r_cc if r_cc != "AUTO" else "")
        r_flag = country_to_flag(r_cc, "🚅")

        if normalize_region_code(relay.get("region_code")) == "AUTO" and r_cc != "AUTO":
            relay["region_code"] = r_cc
        eff_r_cc = normalize_region_code(relay.get("region_code"))
        if str(relay.get("flag_emoji") or "").strip() in _AUTO_FLAGS and eff_r_cc != "AUTO":
            relay["flag_emoji"] = country_to_flag(eff_r_cc, "🚅")

        r_label = str(relay.get("label") or "").strip()
        if r_zh and any(r_label.startswith(pref) for pref in _GENERIC_RELAY_PREFIXES):
            relay["label"] = f"{r_zh}{r_label}"

        if r_cc != "AUTO" or r_colo:
            summary.append(
                f"[RELAY:{rid}] {r_flag} {r_cc} ({r_zh or '-'}) · colo={r_colo or '-'} · ip={rg.get('ip') or '-'} -> label={relay.get('label')}"
            )

    return summary


def detect_cluster_geo(
    cfg: Dict[str, Any],
    ssh_args_fn: Callable[[Dict[str, Any]], List[str]],
    only: str = "all",
    probe_fn: Optional[Callable[[List[str]], Dict[str, str]]] = None,
) -> Tuple[Dict[str, str], Dict[str, Dict[str, str]]]:
    """Probe landing and relay VPSs in parallel without aborting on individual failures."""
    runner = probe_fn or probe_remote_node_geo
    tasks: List[Tuple[str, Dict[str, Any]]] = []
    if only in ("all", "landing") and cfg.get("landing"):
        tasks.append(("__landing__", cfg["landing"]))
    if only in ("all", "relays"):
        for r in cfg.get("relays") or []:
            tasks.append((str(r["id"]), r))

    landing_geo: Dict[str, str] = {}
    relay_geos: Dict[str, Dict[str, str]] = {}
    if not tasks:
        return landing_geo, relay_geos

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(tasks))) as ex:
        fut_map = {ex.submit(runner, ssh_args_fn(node)): key for key, node in tasks}
        for fut in concurrent.futures.as_completed(fut_map):
            key = fut_map[fut]
            try:
                data = fut.result() or {}
            except Exception:
                data = {}
            if key == "__landing__":
                landing_geo = data
            else:
                relay_geos[key] = data
    return landing_geo, relay_geos
