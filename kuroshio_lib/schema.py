"""Cluster configuration defaults, normalization, and strict validation for Kuroshio."""

import copy
import ipaddress
import re
from typing import Any, Dict, List

from .crypto import (
    gen_alnum_secret,
    gen_hex,
    gen_uuid4,
    generate_reality_keypair,
)
from .geo import country_to_flag, format_region_badge, normalize_region_code

DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
NODE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,23}$")
SUBLABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
UPDATE_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")

DEFAULT_SEEDS_CT = [
    "172.64.229.50",
    "172.64.229.88",
    "172.64.229.156",
    "104.18.42.150",
]
DEFAULT_SEEDS_CMCC = [
    "104.17.213.216",
    "172.64.144.141",
    "104.18.38.98",
    "162.159.153.4",
]
DEFAULT_SEEDS_CU = [
    "172.64.229.97",
    "104.17.24.10",
    "172.66.44.10",
    "104.18.32.47",
]

DEFAULT_CN_ISP_TARGETS = [
    {"id": "ct", "label": "广东电信", "ip": "202.96.134.133"},
    {"id": "cu", "label": "华东联通", "ip": "221.12.1.227"},
    {"id": "cm", "label": "广东移动", "ip": "211.136.192.6"},
]


def make_default_config(
    domain: str = "example.com",
    relays_count: int = 0,
    brand_name: str = "Kuroshio",
    generate_secrets: bool = True,
) -> Dict[str, Any]:
    """Create a complete cluster config dictionary with optional freshly generated secrets."""
    if generate_secrets:
        l_priv, l_pub = generate_reality_keypair()
        r_priv, r_pub = generate_reality_keypair()
        secrets_block = {
            "vless_uuid": gen_uuid4(),
            "warp_uuid": gen_uuid4(),
            "hy2_password": gen_alnum_secret(24),
            "sub_token": gen_hex(16),
            "ws_path": "/ws-" + gen_hex(8),
            "landing_reality_private_key": l_priv,
            "landing_reality_public_key": l_pub,
            "landing_reality_short_id": gen_hex(8),
            "relay_reality_private_key": r_priv,
            "relay_reality_public_key": r_pub,
            "relay_reality_short_id": gen_hex(8),
            "probe_token": gen_hex(24),
            "ai_learner_token": gen_hex(24),
            "console_admin_user": "admin",
            "console_initial_password": gen_alnum_secret(16),
        }
    else:
        secrets_block = {
            "vless_uuid": "00000000-0000-4000-8000-000000000001",
            "warp_uuid": "00000000-0000-4000-8000-000000000002",
            "hy2_password": "REPLACE_WITH_DEPLOY_INIT_PASSWORD",
            "sub_token": "0123456789abcdef0123456789abcdef",
            "ws_path": "/ws-0123456789abcdef",
            "landing_reality_private_key": "REPLACE_BY_DEPLOY_INIT",
            "landing_reality_public_key": "REPLACE_BY_DEPLOY_INIT",
            "landing_reality_short_id": "0123456789abcdef",
            "relay_reality_private_key": "REPLACE_BY_DEPLOY_INIT",
            "relay_reality_public_key": "REPLACE_BY_DEPLOY_INIT",
            "relay_reality_short_id": "fedcba9876543210",
            "probe_token": "0123456789abcdef0123456789abcdef0123456789abcdef",
            "ai_learner_token": "fedcba9876543210fedcba9876543210fedcba9876543210",
            "console_admin_user": "admin",
            "console_initial_password": "REPLACE_BY_DEPLOY_INIT",
        }

    emblem = "".join(ch for ch in brand_name.upper() if ch.isalnum())[:2] or "KS"
    relays: List[Dict[str, Any]] = []
    presets = [
        ("relay1", "中转主力节点(1G·月流量包)", "relay1", "203.0.113.11", "2001:db8:1::11", "dual_stack_dnat", "monthly", 500.0, 50, 300, 8.0, 15.0, 3600, False),
        ("relay2", "中转次主力节点(200M·每日刷新)", "relay2", "203.0.113.12", "2001:db8:2::12", "dual_stack_dnat", "daily", 20.0, 45, 200, 8.0, 15.0, 600, False),
        ("relay3", "中转保底节点(30M·不限流量)", "relay3", "203.0.113.13", "", "ipv4_nat_bridge", "unlimited", 0.0, 25, 28, 3.0, 6.0, 600, False),
    ]
    for i in range(max(0, relays_count)):
        if i < len(presets):
            rid, label, sub, ip4, ip6, nmode, qmode, qgb, upm, dnm, ent, ext, tsec, ai_excl = presets[i]
        else:
            idx = i + 1
            rid = f"relay{idx}"
            label = f"中转专线节点#{idx}"
            sub = rid
            ip4 = f"203.0.113.{10 + idx}"
            ip6 = ""
            nmode = "auto"
            qmode = "monthly"
            qgb = 500.0
            upm, dnm = 40, 150
            ent, ext, tsec = 8.0, 15.0, 1800
            ai_excl = False
        relays.append({
            "id": rid,
            "label": label,
            "flag_emoji": "auto",
            "region_code": "AUTO",
            "subdomain": sub,
            "priority": i + 1,
            "ssh_host": ip4,
            "ssh_port": 22,
            "ssh_user": "root",
            "ssh_key": "~/.ssh/id_ed25519",
            "hardened_ssh_port": 45483,
            "public_ipv4": ip4,
            "public_ipv6": ip6,
            "network_mode": nmode,
            "direct_exit_port": 10443,
            "backup_v4_port": 11443,
            "hy2_up_mbps": upm,
            "hy2_down_mbps": dnm,
            "ai_exclusive": ai_excl,
            "quota_mode": qmode,
            "quota_gb": qgb,
            "quota_accounting": "both",
            "reset_day": 1,
            "reset_hour": 0,
            "throttle_enter_mbps": ent,
            "throttle_exit_mbps": ext,
            "throttled_probe_interval_sec": tsec,
        })

    return {
        "project": {
            "brand_name": brand_name,
            "brand_emblem": emblem,
            "sub_profile_name": f"{brand_name}-Edge",
            "region_badge": "AUTO",
            "update_repo": "ZiPengWei/kuroshio",
            "timezone": "Asia/Shanghai",
            "utc_offset_hours": 8,
        },
        "domains": {
            "base_domain": domain,
            "landing_sub": "node",
            "edge_sub": "edge",
            "ipv6_sub": "v6",
            "relay_floating_sub": "relay",
        },
        "cloudflare": {
            "auth_mode": "token",
            "api_token": "",
            "email": "",
            "api_key": "",
            "zone_id": "",
            "enable_authenticated_origin_pulls": True,
            "preferred_update_interval_hours": 4,
            "target_colo": "AUTO",
            "preferred_seeds_ct": list(DEFAULT_SEEDS_CT),
            "preferred_seeds_cmcc": list(DEFAULT_SEEDS_CMCC),
            "preferred_seeds_cu": list(DEFAULT_SEEDS_CU),
        },
        "secrets": secrets_block,
        "landing": {
            "id": "landing",
            "label": "海外原生主力",
            "flag_emoji": "auto",
            "region_code": "AUTO",
            "ssh_host": "198.51.100.10",
            "ssh_port": 22,
            "ssh_user": "root",
            "ssh_key": "~/.ssh/id_ed25519",
            "hardened_ssh_port": 45483,
            "public_ipv4": "198.51.100.10",
            "public_ipv6": "2001:db8::10",
            "hy2_port_hop_range": "20000-50000",
            "hy2_hop_interval_sec": 60,
            "hy2_up_mbps": 40,
            "hy2_down_mbps": 110,
            "quota_mode": "monthly",
            "quota_gb": 2000.0,
            "quota_accounting": "both",
            "reset_day": 1,
            "reset_hour": 0,
            "enable_kernel_tuning": True,
            "enable_unbound_dot": True,
            "enable_ai_egress_warmer": True,
        },
        "anti_cn": {
            "enabled": True,
            "check_interval_hours": 4,
            "bad_regions": ["CN", "HK", "MO"],
            "enable_warp_outbound": True,
            "warp_private_key": "",
            "warp_v4": "172.16.0.2/32",
            "warp_v6": "",
            "warp_reserved": [0, 0, 0],
            "enable_google_gfe_sticky": True,
            "warp_domains": [],
            "sticky_hosts": {},
        },
        "telemetry": {
            "cn_isp_targets": copy.deepcopy(DEFAULT_CN_ISP_TARGETS),
        },
        "routing": {
            "media_apps_via_landing": True,
            "quant_high_freq_via_landing": True,
            "solo_ai_primary": "reality",
            "relay_locked_domains": [
                "polymarket.com",
                "poly.market",
                "polymarket.io",
                "sunbreak.com",
                "fun.xyz",
                "magic.link",
                "magiclabs.com",
            ],
            "direct_bypass_domains": [],
            "landing_locked_domains": [],
            "extra_lan_suffixes": [
                ".local",
                ".lan",
                ".internal",
                ".home.arpa",
                ".corp",
                ".intranet",
            ],
        },
        "console": {
            "https_port": 9443,
            "loopback_port": 10090,
            "base_path": "/console",
        },
        "notify": {
            "provider": "none",
            "webhook_url": "",
            "telegram_bot_token": "",
            "telegram_chat_id": "",
        },
        "client": {
            "smart_proxy_port": 7898,
            "ai_accel_port": 7899,
            "hedged_escape_port": 7895,
            "hedge_delay_sec": 1.35,
            "tun_enable": False,
            "upstream_ports": [7897, 7890],
            "extra_no_proxy": [],
            "route_aliases": {
                "anthropic": "api.anthropic.com:443",
                "openai": "api.openai.com:443",
            },
        },
        "relays": relays,
    }


def _deep_merge(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
    out = copy.deepcopy(base)
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def normalize_and_validate(raw: Dict[str, Any]) -> Dict[str, Any]:
    """Merge defaults, compute derived FQDNs, and validate all fields strictly."""
    errors: List[str] = []
    defaults = make_default_config(generate_secrets=False)
    # Preserve raw relays list without mixing default empty relays
    raw_relays = raw.get("relays")
    cfg = _deep_merge(defaults, {k: v for k, v in raw.items() if k != "relays"})
    cfg["relays"] = []

    base_domain = str(cfg["domains"].get("base_domain", "")).strip().lower()
    if not DOMAIN_RE.match(base_domain):
        errors.append(f"domains.base_domain 无效: {base_domain!r}")
    cfg["domains"]["base_domain"] = base_domain

    for sub_key in ("landing_sub", "edge_sub", "ipv6_sub", "relay_floating_sub"):
        sub = str(cfg["domains"].get(sub_key, "")).strip().lower()
        if not SUBLABEL_RE.match(sub):
            errors.append(f"domains.{sub_key} 必须为合法子域标签: {sub!r}")
        cfg["domains"][sub_key] = sub

    cfg["domains"]["landing_fqdn"] = f"{cfg['domains']['landing_sub']}.{base_domain}"
    cfg["domains"]["edge_fqdn"] = f"{cfg['domains']['edge_sub']}.{base_domain}"
    cfg["domains"]["ipv6_fqdn"] = f"{cfg['domains']['ipv6_sub']}.{base_domain}"
    cfg["domains"]["relay_floating_fqdn"] = f"{cfg['domains']['relay_floating_sub']}.{base_domain}"
    cfg["domains"]["relay_floating_v6_fqdn"] = f"{cfg['domains']['relay_floating_sub']}-v6.{base_domain}"

    # Validate cloudflare auth_mode
    cf = cfg["cloudflare"]
    if cf.get("auth_mode") not in ("token", "global_key"):
        errors.append("cloudflare.auth_mode 必须为 'token' 或 'global_key'")

    # Validate landing
    landing = cfg["landing"]
    landing["region_code"] = normalize_region_code(landing.get("region_code"))
    l_flag = str(landing.get("flag_emoji") or "").strip()
    if l_flag.lower() in ("", "auto"):
        landing["flag_emoji"] = (
            country_to_flag(landing["region_code"], "🌐")
            if landing["region_code"] != "AUTO"
            else "🌐"
        )
    cf["target_colo"] = str(cf.get("target_colo") or "AUTO").strip().upper() or "AUTO"
    proj = cfg["project"]
    r_badge = str(proj.get("region_badge") or "").strip()
    if r_badge.upper() in ("", "AUTO"):
        if landing["region_code"] != "AUTO":
            proj["region_badge"] = format_region_badge(landing["region_code"], cf["target_colo"])
        else:
            proj["region_badge"] = "AUTO"
    update_repo = str(proj.get("update_repo", "ZiPengWei/kuroshio") or "ZiPengWei/kuroshio").strip()
    if not UPDATE_REPO_RE.fullmatch(update_repo) or ".." in update_repo:
        errors.append(f"project.update_repo 无效 (须为 owner/repo): {update_repo!r}")
    proj["update_repo"] = update_repo
    if landing.get("public_ipv4"):
        try:
            ipaddress.IPv4Address(str(landing["public_ipv4"]))
        except ValueError:
            errors.append(f"landing.public_ipv4 无效: {landing['public_ipv4']!r}")
    if landing.get("public_ipv6"):
        try:
            ipaddress.IPv6Address(str(landing["public_ipv6"]))
        except ValueError:
            errors.append(f"landing.public_ipv6 无效: {landing['public_ipv6']!r}")
    if not re.fullmatch(r"\d{2,5}-\d{2,5}", str(landing.get("hy2_port_hop_range", ""))):
        errors.append("landing.hy2_port_hop_range 需形如 '20000-50000'")
    if landing.get("quota_mode") not in ("monthly", "daily", "unlimited"):
        errors.append("landing.quota_mode 必须为 monthly / daily / unlimited")
    if landing.get("quota_accounting") not in ("both", "tx_only", "max_dir"):
        errors.append("landing.quota_accounting 必须为 both / tx_only / max_dir")

    # Validate secrets
    sec = cfg["secrets"]
    if not str(sec.get("ws_path", "")).startswith("/"):
        errors.append("secrets.ws_path 必须以 '/' 开头")
    if len(str(sec.get("sub_token", ""))) < 16:
        errors.append("secrets.sub_token 长度不得少于 16 字符")
    if len(str(sec.get("probe_token", ""))) < 16:
        errors.append("secrets.probe_token 长度不得少于 16 字符")

    # Validate notify
    notify = cfg["notify"]
    if notify.get("provider") not in ("none", "wecom", "telegram", "bark", "dingtalk", "feishu", "webhook"):
        errors.append(f"notify.provider 不受支持: {notify.get('provider')!r}")

    # Validate console
    con = cfg["console"]
    for pk in ("https_port", "loopback_port"):
        pv = int(con.get(pk, 0))
        if not (1024 <= pv <= 65535):
            errors.append(f"console.{pk} 必须在 1024..65535 之间")

    # Validate client
    cli = cfg["client"]
    for pk in ("smart_proxy_port", "ai_accel_port"):
        pv = int(cli.get(pk, 0))
        if not (1024 <= pv <= 65535):
            errors.append(f"client.{pk} 必须在 1024..65535 之间")
        cli[pk] = pv
    he_port = int(cli.get("hedged_escape_port", 0))
    if he_port != 0 and not (1024 <= he_port <= 65535):
        errors.append("client.hedged_escape_port 必须为 0 或在 1024..65535 之间")
    cli["hedged_escape_port"] = he_port
    cli["tun_enable"] = bool(cli.get("tun_enable", False))
    if not isinstance(cli.get("route_aliases"), dict):
        cli["route_aliases"] = {
            "anthropic": "api.anthropic.com:443",
            "openai": "api.openai.com:443",
        }

    # Validate anti_cn optional routing/sticky maps
    anti = cfg["anti_cn"]
    if not isinstance(anti.get("warp_domains"), list):
        anti["warp_domains"] = []
    else:
        anti["warp_domains"] = [str(d).strip().lower() for d in anti["warp_domains"] if str(d).strip()]
    if not isinstance(anti.get("sticky_hosts"), dict):
        anti["sticky_hosts"] = {}
    else:
        clean_sticky: Dict[str, Any] = {}
        for hk, hv in anti["sticky_hosts"].items():
            hks = str(hk).strip().lower()
            if not hks:
                continue
            if isinstance(hv, list):
                vals = [str(x).strip() for x in hv if str(x).strip()]
                if vals:
                    clean_sticky[hks] = vals[0] if len(vals) == 1 else vals
            elif str(hv).strip():
                clean_sticky[hks] = str(hv).strip()
        anti["sticky_hosts"] = clean_sticky

    # Validate routing options
    routing_cfg = cfg["routing"]
    solo_ai_primary = str(routing_cfg.get("solo_ai_primary", "reality") or "reality").strip().lower()
    if solo_ai_primary not in ("reality", "hysteria2"):
        errors.append(f"routing.solo_ai_primary 必须为 'reality' 或 'hysteria2': {solo_ai_primary!r}")
    routing_cfg["solo_ai_primary"] = solo_ai_primary

    # Validate relays (0..N)
    if raw_relays is not None:
        if not isinstance(raw_relays, list):
            errors.append("relays 必须为数组")
        else:
            seen_ids = {"landing", str(landing.get("id", "landing")).strip().lower() or "landing"}
            relay_defaults = {
                "flag_emoji": "auto",
                "region_code": "AUTO",
                "ssh_port": 22,
                "ssh_user": "root",
                "ssh_key": "~/.ssh/id_ed25519",
                "hardened_ssh_port": 45483,
                "public_ipv4": "",
                "public_ipv6": "",
                "network_mode": "auto",
                "direct_exit_port": 10443,
                "backup_v4_port": 11443,
                "hy2_up_mbps": 45,
                "hy2_down_mbps": 200,
                "ai_exclusive": False,
                "quota_mode": "monthly",
                "quota_gb": 500.0,
                "quota_accounting": "both",
                "reset_day": 1,
                "reset_hour": 0,
                "throttle_enter_mbps": 8.0,
                "throttle_exit_mbps": 15.0,
                "throttled_probe_interval_sec": 1800,
                "loss_enter_pct": 15.0,
                "loss_exit_pct": 5.0,
            }
            for idx, item in enumerate(raw_relays):
                if not isinstance(item, dict):
                    errors.append(f"relays[{idx}] 必须为对象")
                    continue
                r = _deep_merge(relay_defaults, item)
                rid = str(r.get("id", "")).strip().lower()
                if not NODE_ID_RE.match(rid):
                    errors.append(f"relays[{idx}].id 无效: {rid!r}")
                elif rid in seen_ids:
                    errors.append(f"relays[{idx}].id 重复: {rid!r}")
                seen_ids.add(rid)
                r["id"] = rid
                r.setdefault("label", rid.upper())
                r["region_code"] = normalize_region_code(r.get("region_code"))
                rf = str(r.get("flag_emoji") or "").strip()
                if rf.lower() in ("", "auto"):
                    r["flag_emoji"] = (
                        country_to_flag(r["region_code"], "🚅")
                        if r["region_code"] != "AUTO"
                        else "🚅"
                    )
                r["priority"] = int(r.get("priority", idx + 1))
                sub = str(r.get("subdomain", rid)).strip().lower()
                if not SUBLABEL_RE.match(sub):
                    errors.append(f"relays[{idx}].subdomain 无效: {sub!r}")
                r["subdomain"] = sub
                r["fqdn"] = f"{sub}.{base_domain}"
                r["v6_fqdn"] = f"{sub}-v6.{base_domain}" if r.get("public_ipv6") else ""
                if r.get("public_ipv4"):
                    try:
                        ipaddress.IPv4Address(str(r["public_ipv4"]))
                    except ValueError:
                        errors.append(f"relays[{idx}].public_ipv4 无效: {r['public_ipv4']!r}")
                if r.get("public_ipv6"):
                    try:
                        ipaddress.IPv6Address(str(r["public_ipv6"]))
                    except ValueError:
                        errors.append(f"relays[{idx}].public_ipv6 无效: {r['public_ipv6']!r}")
                if r.get("network_mode") not in ("auto", "dual_stack_dnat", "ipv4_nat_bridge"):
                    errors.append(f"relays[{idx}].network_mode 无效: {r.get('network_mode')!r}")
                if r.get("quota_mode") not in ("monthly", "daily", "unlimited"):
                    errors.append(f"relays[{idx}].quota_mode 无效")
                if r.get("quota_accounting") not in ("both", "tx_only", "max_dir"):
                    errors.append(f"relays[{idx}].quota_accounting 无效")
                r["ai_exclusive"] = bool(r.get("ai_exclusive", False))
                cfg["relays"].append(r)
            cfg["relays"].sort(key=lambda x: (int(x["priority"]), x["id"]))

    if errors:
        raise ValueError("配置校验失败:\n- " + "\n- ".join(errors))
    return cfg
