"""Declarative artifact renderer for Kuroshio (Landing + 0..N Relays + Console + Client)."""

import json
import uuid
from pathlib import Path
from typing import Any, Dict, List

from . import __version__
from .schema import extract_personal_settings


def _derive_mux_uuid(vless_uuid: str) -> str:
    """Derive a deterministic RFC 4122 UUIDv5 for persistent h2mux relay bridge sessions."""
    return str(uuid.uuid5(uuid.NAMESPACE_DNS, f"kuroshio-mux:{vless_uuid}"))


def _write_text(path: Path, content: str, executable: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    if executable:
        path.chmod(0o755)


def _write_json(path: Path, data: Any) -> None:
    _write_text(path, json.dumps(data, indent=2, ensure_ascii=False) + "\n")


def render_cluster_runtime_json(cfg: Dict[str, Any]) -> Dict[str, Any]:
    """Runtime contract read by all Python landing daemons (/etc/kuroshio/cluster-runtime.json)."""
    dom = cfg["domains"]
    sec = cfg["secrets"]
    land = cfg["landing"]
    cf = cfg["cloudflare"]
    anti = cfg["anti_cn"]
    tele = cfg["telemetry"]
    con = cfg["console"]
    proj = cfg["project"]
    routing = cfg["routing"]

    sub_dir = f"/var/www/kuroshio-site/sub/{sec['sub_token']}"
    relays_rt = []
    for idx, r in enumerate(cfg["relays"]):
        relays_rt.append({
            "id": r["id"],
            "label": r["label"],
            "flag_emoji": r["flag_emoji"],
            "region_code": r.get("region_code", "AUTO"),
            "host": r["fqdn"],
            "ipv4": r["public_ipv4"],
            "ipv6": r["public_ipv6"],
            "priority": r["priority"],
            "network_mode": r["network_mode"],
            "direct_exit_port": r["direct_exit_port"],
            "backup_v4_port": r["backup_v4_port"],
            "hy2_up_mbps": r["hy2_up_mbps"],
            "hy2_down_mbps": r["hy2_down_mbps"],
            "ai_exclusive": bool(r.get("ai_exclusive", False)),
            "quota_cycle": r["quota_mode"],
            "quota_gb": r["quota_gb"],
            "quota_accounting": r["quota_accounting"],
            "reset_day": r["reset_day"],
            "reset_hour": r["reset_hour"],
            "throttle_enter_mbps": r["throttle_enter_mbps"],
            "throttle_exit_mbps": r["throttle_exit_mbps"],
            "loss_enter_pct": float(r.get("loss_enter_pct", 15.0)),
            "loss_exit_pct": float(r.get("loss_exit_pct", 5.0)),
            "throttled_bw_sec": r["throttled_probe_interval_sec"],
            "quic_http_fallback": r["network_mode"] == "ipv4_nat_bridge",
            "probe_port": 9450 + idx,
        })

    return {
        "brand_name": proj["brand_name"],
        "sub_profile_name": proj["sub_profile_name"],
        "update_repo": proj.get("update_repo", "ZiPengWei/kuroshio"),
        "utc_offset_hours": proj["utc_offset_hours"],
        "domains": {
            "base_domain": dom["base_domain"],
            "landing_fqdn": dom["landing_fqdn"],
            "edge_fqdn": dom["edge_fqdn"],
            "ipv6_fqdn": dom["ipv6_fqdn"],
            "relay_floating_fqdn": dom["relay_floating_fqdn"],
            "relay_floating_v6_fqdn": dom["relay_floating_v6_fqdn"],
        },
        "landing": {
            "id": land["id"],
            "label": land["label"],
            "flag_emoji": land["flag_emoji"],
            "region_code": land["region_code"],
            "ipv4": land["public_ipv4"],
            "ipv6": land["public_ipv6"],
            "hy2_port_hop_range": land["hy2_port_hop_range"],
            "hy2_hop_interval_sec": land["hy2_hop_interval_sec"],
            "hy2_up_mbps": land["hy2_up_mbps"],
            "hy2_down_mbps": land["hy2_down_mbps"],
            "enable_unbound_dot": land["enable_unbound_dot"],
        },
        "secrets": {
            "vless_uuid": sec["vless_uuid"],
            "warp_uuid": sec["warp_uuid"],
            "hy2_password": sec["hy2_password"],
            "sub_token": sec["sub_token"],
            "ws_path": sec["ws_path"],
            "landing_reality_public_key": sec["landing_reality_public_key"],
            "landing_reality_short_id": sec["landing_reality_short_id"],
            "relay_reality_public_key": sec["relay_reality_public_key"],
            "relay_reality_short_id": sec["relay_reality_short_id"],
        },
        "cloudflare": {
            "auth_mode": cf["auth_mode"],
            "target_colo": cf["target_colo"],
            "preferred_seeds_ct": cf["preferred_seeds_ct"],
            "preferred_seeds_cmcc": cf["preferred_seeds_cmcc"],
            "preferred_seeds_cu": cf["preferred_seeds_cu"],
        },
        "anti_cn": {
            "enabled": anti["enabled"],
            "bad_regions": anti["bad_regions"],
            "enable_warp_outbound": anti["enable_warp_outbound"],
            "enable_google_gfe_sticky": anti["enable_google_gfe_sticky"],
            "warp_google_scholar": bool(anti.get("warp_google_scholar", True)),
            "warp_domains": list(anti.get("warp_domains") or []),
        },
        "routing": {
            "extra_lan_suffixes": list(routing.get("extra_lan_suffixes") or []),
        },
        "telemetry": {
            "cn_isp_targets": tele["cn_isp_targets"],
        },
        "paths": {
            "state_dir": "/var/lib/kuroshio",
            "sub_dir": sub_dir,
            "clash_template": "/etc/sing-box/clash-template.yaml",
            "singbox_config": "/etc/sing-box/config.json",
            "probe_token": "/var/lib/kuroshio/probe-token",
            "cf_env": "/var/lib/kuroshio/cf-dns.env",
            "notify_script": "/usr/local/bin/kuroshio-notify.py",
            "update_sub_script": "/usr/local/bin/update-cf-sub.py",
            "console_loopback_port": con["loopback_port"],
        },
        "relays": relays_rt,
    }


def render_console_config_json(cfg: Dict[str, Any]) -> Dict[str, Any]:
    """Runtime config read by pure-Rust kuroshio-console (/etc/kuroshio/console-config.json)."""
    dom = cfg["domains"]
    sec = cfg["secrets"]
    land = cfg["landing"]
    proj = cfg["project"]
    con = cfg["console"]

    services = ["sing-box", "nginx"]
    if land["enable_unbound_dot"]:
        services.append("unbound")
    services.extend(["nftables", "systemd-timesyncd", "kuroshio-console", "fail2ban"])

    ledger_nodes = [{
        "id": land["id"],
        "label": land["label"],
        "mode": land["quota_mode"],
        "quota_gb": land["quota_gb"],
        "accounting": land["quota_accounting"],
        "reset_day": land["reset_day"],
        "reset_hour_cst": land["reset_hour"],
    }]
    for r in cfg["relays"]:
        ledger_nodes.append({
            "id": r["id"],
            "label": r["label"],
            "mode": r["quota_mode"],
            "quota_gb": r["quota_gb"],
            "accounting": r["quota_accounting"],
            "reset_day": r["reset_day"],
            "reset_hour_cst": r["reset_hour"],
        })

    return {
        "version": __version__,
        "update_repo": proj.get("update_repo", "ZiPengWei/kuroshio"),
        "brand_name": proj["brand_name"],
        "brand_emblem": proj["brand_emblem"],
        "sub_profile_name": proj["sub_profile_name"],
        "region_badge": proj["region_badge"],
        "listen_addr": f"127.0.0.1:{con['loopback_port']}",
        "https_port": int(con["https_port"]),
        "landing_has_ipv6": bool(str(land.get("public_ipv6") or "").strip()),
        "hy2_port_hop_range": str(land.get("hy2_port_hop_range") or ""),
        "hy2_up_mbps": int(land.get("hy2_up_mbps") or 0),
        "hy2_down_mbps": int(land.get("hy2_down_mbps") or 0),
        "static_index": "/usr/local/share/kuroshio-console/index.html",
        "base_domain": dom["base_domain"],
        "landing_host": dom["landing_fqdn"],
        "edge_host": dom["edge_fqdn"],
        "ipv6_host": dom["ipv6_fqdn"],
        "relay_floating_host": dom["relay_floating_fqdn"],
        "allowed_hosts": [dom["edge_fqdn"], dom["landing_fqdn"], dom["ipv6_fqdn"]],
        "sub_token": sec["sub_token"],
        "sub_dir": f"/var/www/kuroshio-site/sub/{sec['sub_token']}",
        "cert_path": "/etc/sing-box/cert/fullchain.pem",
        "state_dir": "/var/lib/kuroshio",
        "notify_script": "/usr/local/bin/kuroshio-notify.py",
        "notify_env_path": "/var/lib/kuroshio/notify.env",
        "update_sub_script": "/usr/local/bin/update-cf-sub.py",
        "watchdog_log_path": "/var/log/relay-watchdog.log",
        "relays_configured": len(cfg["relays"]),
        "monitored_services": services,
        "ledger_nodes": ledger_nodes,
        "default_settings": extract_personal_settings(cfg),
        "hub": {
            "enabled": bool((cfg.get("hub") or {}).get("enabled", False)),
            "url": str((cfg.get("hub") or {}).get("url") or ""),
            "cluster_id": str((cfg.get("hub") or {}).get("cluster_id") or ""),
            "token_file": "/var/lib/kuroshio/hub-agent-token",
            "client_profile_file": "/etc/kuroshio/hub-client-profile.json",
            "sub_fallback_dir": "/var/lib/kuroshio/hub-sub-fallback",
            "heartbeat_sec": int((cfg.get("hub") or {}).get("heartbeat_sec", 30)),
        },
    }


def render_hub_client_profile(cfg: Dict[str, Any]) -> Dict[str, Any]:
    """Minimal client connection credentials uploaded to Hub D1 (AES-256-GCM at rest).

    Strictly excludes all server private keys, admin passwords, SSH keys, WARP private keys,
    and internal operator tokens.
    """
    dom = cfg["domains"]
    sec = cfg["secrets"]
    land = cfg["landing"]
    cli = cfg.get("client") or {}
    anti = cfg.get("anti_cn") or {}
    proj = cfg["project"]
    hub = cfg.get("hub") or {}

    relays_out: List[Dict[str, Any]] = []
    for r in cfg.get("relays") or []:
        relays_out.append({
            "id": str(r["id"]),
            "label": str(r.get("label") or r["id"]),
            "flag_emoji": str(r.get("flag_emoji") or "auto"),
            "region_code": str(r.get("region_code") or "AUTO"),
            "priority": int(r.get("priority", 1)),
            "fqdn": str(r.get("fqdn") or ""),
            "v6_fqdn": str(r.get("v6_fqdn") or ""),
            "public_ipv4": str(r.get("public_ipv4") or ""),
            "public_ipv6": str(r.get("public_ipv6") or ""),
            "network_mode": str(r.get("network_mode") or "auto"),
            "direct_exit_port": int(r.get("direct_exit_port", 10443)),
            "backup_v4_port": int(r.get("backup_v4_port", 11443)),
            "hy2_up_mbps": int(r.get("hy2_up_mbps", 45)),
            "hy2_down_mbps": int(r.get("hy2_down_mbps", 200)),
            "ai_exclusive": bool(r.get("ai_exclusive", False)),
        })

    return {
        "schema_version": 1,
        "cluster_id": str(hub.get("cluster_id") or "").strip().lower(),
        "brand_name": str(proj.get("brand_name") or "Kuroshio"),
        "sub_profile_name": str(proj.get("sub_profile_name") or "Kuroshio-Edge"),
        "region_badge": str(proj.get("region_badge") or "AUTO"),
        "domains": {
            "base_domain": str(dom["base_domain"]),
            "landing_fqdn": str(dom["landing_fqdn"]),
            "ipv6_fqdn": str(dom.get("ipv6_fqdn") or ""),
            "edge_fqdn": str(dom["edge_fqdn"]),
            "relay_floating_fqdn": str(dom.get("relay_floating_fqdn") or ""),
            "relay_floating_v6_fqdn": str(dom.get("relay_floating_v6_fqdn") or ""),
        },
        "landing": {
            "id": str(land.get("id") or "landing"),
            "label": str(land.get("label") or "Landing"),
            "flag_emoji": str(land.get("flag_emoji") or "auto"),
            "region_code": str(land.get("region_code") or "AUTO"),
            "public_ipv4": str(land.get("public_ipv4") or ""),
            "public_ipv6": str(land.get("public_ipv6") or ""),
            "hy2_port_hop_range": str(land.get("hy2_port_hop_range") or "20000-40000"),
            "hy2_hop_interval_sec": int(land.get("hy2_hop_interval_sec", 30)),
            "hy2_up_mbps": int(land.get("hy2_up_mbps", 40)),
            "hy2_down_mbps": int(land.get("hy2_down_mbps", 110)),
        },
        "relays": relays_out,
        "client_credentials": {
            "vless_uuid": str(sec["vless_uuid"]),
            "warp_uuid": str(sec.get("warp_uuid") or ""),
            "hy2_password": str(sec["hy2_password"]),
            "ws_path": str(sec["ws_path"]),
            "landing_reality_public_key": str(sec["landing_reality_public_key"]),
            "landing_reality_short_id": str(sec["landing_reality_short_id"]),
            "relay_reality_public_key": str(sec.get("relay_reality_public_key") or ""),
            "relay_reality_short_id": str(sec.get("relay_reality_short_id") or ""),
        },
        "client": {
            "upstream_ports": list(cli.get("upstream_ports") or [7897]),
            "hedged_escape_port": int(cli.get("hedged_escape_port", 7895)),
            "tun_enable": bool(cli.get("tun_enable", False)),
        },
        "anti_cn": {
            "enable_warp_outbound": bool(anti.get("enable_warp_outbound", False)),
        },
    }


def render_landing_singbox_config(cfg: Dict[str, Any]) -> Dict[str, Any]:
    dom = cfg["domains"]
    sec = cfg["secrets"]
    land = cfg["landing"]
    anti = cfg["anti_cn"]
    routing = cfg["routing"]

    dns_servers: List[Dict[str, Any]] = []
    sticky_hosts = dict(anti.get("sticky_hosts") or {})
    if anti["enable_google_gfe_sticky"]:
        dns_servers.append({
            "tag": "sticky-hosts",
            "type": "hosts",
            "predefined": sticky_hosts,
        })
    if land["enable_unbound_dot"]:
        dns_servers.append({
            "tag": "local-unbound",
            "type": "udp",
            "server": "127.0.0.1",
            "server_port": 5353,
        })
    dns_servers.extend([
        {"tag": "cf-doh", "type": "https", "server": "1.1.1.1"},
        {"tag": "google-doh", "type": "https", "server": "8.8.8.8"},
    ])
    final_dns = "local-unbound" if land["enable_unbound_dot"] else "cf-doh"

    endpoints: List[Dict[str, Any]] = []
    if anti["enable_warp_outbound"] and anti.get("warp_private_key"):
        addr = [anti.get("warp_v4") or "172.16.0.2/32"]
        if anti.get("warp_v6"):
            addr.append(anti["warp_v6"])
        endpoints.append({
            "type": "wireguard",
            "tag": "warp-egress",
            "address": addr,
            "private_key": anti["warp_private_key"],
            "peers": [{
                "address": "162.159.192.1",
                "port": 2408,
                "public_key": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
                "allowed_ips": ["0.0.0.0/0", "::/0"],
                "reserved": anti.get("warp_reserved") or [0, 0, 0],
            }],
            "mtu": 1280,
        })

    route_rules: List[Dict[str, Any]] = [
        {"action": "sniff"},
        {"protocol": "dns", "action": "hijack-dns"},
    ]
    lan_suffixes = list(routing.get("extra_lan_suffixes") or [])
    if lan_suffixes:
        route_rules.append({"domain_suffix": lan_suffixes, "action": "reject"})
    route_rules.extend([
        {"domain_suffix": [".invalid"], "action": "reject"},
        {"domain": ["xpui.app.spotify.com", "pl.scdn.co"], "action": "reject"},
    ])
    # Loopback hairpin route rules so inner-tunnel HTTPS probes to landing_fqdn:443
    # hit per-relay Nginx SSL probe lanes (9450+idx) or landing_hy2 (9447) / direct (9443).
    for idx, r in enumerate(cfg.get("relays") or []):
        cidrs: List[str] = []
        if r.get("public_ipv4"):
            cidrs.append(f"{r['public_ipv4']}/32")
        if r.get("public_ipv6"):
            cidrs.append(f"{r['public_ipv6']}/128")
        if cidrs:
            route_rules.append({
                "source_ip_cidr": cidrs,
                "domain": [dom["landing_fqdn"]],
                "network": ["tcp"],
                "port": [443],
                "action": "route",
                "outbound": "direct",
                "override_address": "127.0.0.1",
                "override_port": 9450 + idx,
            })
    route_rules.extend([
        {
            "inbound": ["hy2-in"],
            "domain": [dom["landing_fqdn"]],
            "network": ["tcp"],
            "port": [443],
            "action": "route",
            "outbound": "direct",
            "override_address": "127.0.0.1",
            "override_port": 9447,
        },
        {
            "domain": [dom["landing_fqdn"]],
            "network": ["tcp"],
            "port": [443],
            "action": "route",
            "outbound": "direct",
            "override_address": "127.0.0.1",
            "override_port": cfg["console"]["https_port"],
        },
    ])
    if anti["enable_google_gfe_sticky"] and sticky_hosts:
        route_rules.append({
            "domain": list(sticky_hosts.keys()),
            "action": "resolve",
            "server": "sticky-hosts",
            "strategy": "ipv4_only",
        })
    if land["enable_unbound_dot"]:
        route_rules.append({
            "domain_suffix": [
                "googleapis.com",
                "google.com",
                "antigravity.google",
                "gemini.google.com",
                "aistudio.google.com",
                "openai.com",
                "chatgpt.com",
                "oaistatic.com",
                "oaiusercontent.com",
                "anthropic.com",
                "claude.ai",
                "claude.com",
                "cursor.sh",
                "cursor.com",
                "github.com",
                "githubusercontent.com",
                "githubcopilot.com",
                "openrouter.ai",
                "perplexity.ai",
                "poe.com",
                "deepseek.com",
                "mistral.ai",
                "cohere.com",
                "groq.com",
                "together.xyz",
                "fireworks.ai",
                "cerebras.ai",
                "replicate.com",
                "vercel.ai",
                "windsurf.com",
                "codeium.com",
                "x.ai",
                "grok.com",
                "huggingface.co",
                "hf.co",
            ],
            "action": "resolve",
            "server": "local-unbound",
            "strategy": "ipv4_only",
        })
    route_rules.extend([
        {"ip_is_private": True, "action": "reject"},
        {"ip_cidr": ["198.18.0.0/15"], "action": "reject"},
        {"port": [25, 143, 585], "action": "reject"},
    ])
    if endpoints:
        route_rules.extend([
            {"auth_user": ["kuroshio-warp"], "network": ["udp"], "port": [443], "action": "reject"},
            {"auth_user": ["kuroshio-warp"], "outbound": "warp-egress"},
        ])
        warp_domains = list(anti.get("warp_domains") or [])
        if warp_domains:
            route_rules.extend([
                {"domain_suffix": warp_domains, "network": ["udp"], "port": [443], "action": "reject"},
                {"domain_suffix": warp_domains, "outbound": "warp-egress"},
            ])

    sb: Dict[str, Any] = {
        "log": {"level": "warn", "timestamp": True},
        "dns": {
            "servers": dns_servers,
            "final": final_dns,
            "strategy": "prefer_ipv4",
            "cache_capacity": 8192,
        },
        "inbounds": [
            {
                "type": "vless",
                "tag": "vless-reality-in",
                "listen": "::",
                "listen_port": 443,
                "tcp_fast_open": True,
                "tcp_keep_alive": "15s",
                "tcp_keep_alive_interval": "10s",
                "udp_timeout": "5m",
                "users": [
                    {"name": "kuroshio", "uuid": sec["vless_uuid"], "flow": "xtls-rprx-vision"},
                    {"name": "kuroshio-warp", "uuid": sec["warp_uuid"], "flow": "xtls-rprx-vision"},
                    {"name": "kuroshio-mux", "uuid": _derive_mux_uuid(sec["vless_uuid"])},
                ],
                "multiplex": {"enabled": True, "padding": True},
                "tls": {
                    "enabled": True,
                    "server_name": dom["landing_fqdn"],
                    "reality": {
                        "enabled": True,
                        "handshake": {"server": "127.0.0.1", "server_port": cfg["console"]["https_port"]},
                        "private_key": sec["landing_reality_private_key"],
                        "short_id": [sec["landing_reality_short_id"]],
                        "max_time_difference": "3m",
                    },
                },
            },
            {
                "type": "hysteria2",
                "tag": "hy2-in",
                "listen": "::",
                "listen_port": 443,
                "udp_timeout": "5m",
                "users": [{"name": "kuroshio", "password": sec["hy2_password"]}],
                "tls": {
                    "enabled": True,
                    "server_name": dom["landing_fqdn"],
                    "alpn": ["h3"],
                    "certificate_path": "/etc/sing-box/cert/fullchain.pem",
                    "key_path": "/etc/sing-box/cert/privkey.pem",
                },
                "masquerade": "http://127.0.0.1:9080",
            },
            {
                "type": "vless",
                "tag": "vless-ws-in",
                "listen": "127.0.0.1",
                "listen_port": 10086,
                "tcp_keep_alive": "15s",
                "tcp_keep_alive_interval": "10s",
                "users": [
                    {"name": "kuroshio", "uuid": sec["vless_uuid"]},
                    {"name": "kuroshio-warp", "uuid": sec["warp_uuid"]},
                ],
                "transport": {"type": "ws", "path": sec["ws_path"]},
            },
        ],
        "outbounds": [
            {
                "type": "direct",
                "tag": "direct",
                "tcp_keep_alive": "15s",
                "tcp_keep_alive_interval": "10s",
                "tcp_fast_open": True,
            }
        ],
        "route": {
            "default_domain_resolver": {"server": final_dns, "strategy": "prefer_ipv4"},
            "rules": route_rules,
            "final": "direct",
        },
    }
    if endpoints:
        sb["endpoints"] = endpoints
    return sb


def render_default_isp_geo_snippet() -> str:
    """Fallback ISP geo snippet when no full CIDR table exists on a fresh landing VPS."""
    return """# Default Kuroshio ISP geo variable map (replaced automatically if full CIDR table is present)
map $ssl_client_verify $trusted_sub_client_ip {
    "SUCCESS" $http_cf_connecting_ip;
    default   "";
}

geo $trusted_sub_client_ip $detected_isp {
    default "default";
}

map $arg_isp $explicit_isp {
    "ct"         "ct";
    "cmcc"       "cmcc";
    "cu"         "cu";
    "~^default$" "default";
    default      "";
}

map "$explicit_isp:$detected_isp" $effective_sub_isp {
    "~^ct:"      "ct";
    "~^cmcc:"    "cmcc";
    "~^cu:"      "cu";
    "~^default:" "default";
    ":ct"        "ct";
    ":cmcc"      "cmcc";
    ":cu"        "cu";
    default      "default";
}

map $effective_sub_isp $sub_isp_suffix {
    "ct"    "-ct";
    "cmcc"  "-cmcc";
    "cu"    "-cu";
    default "";
}
"""


def _render_console_locations(
    base_path: str,
    trusted_ip_expr: str,
    expose_console: bool,
    allow_legacy_client_api: bool = True,
) -> str:
    if expose_console:
        return f"""    location = {base_path} {{
        return 301 {base_path}/;
    }}

    location = {base_path}/api/login {{
        limit_req zone=kuroshio_login burst=10 nodelay;
        limit_req_status 429;
        proxy_pass http://kuroshio_console;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Trusted-Client-IP {trusted_ip_expr};
        proxy_set_header X-Kuroshio-ISP $effective_sub_isp;
        proxy_buffering off;
        proxy_read_timeout 60s;
    }}

    location ^~ {base_path}/ {{
        proxy_pass http://kuroshio_console;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Trusted-Client-IP {trusted_ip_expr};
        proxy_set_header X-Kuroshio-ISP $effective_sub_isp;
        proxy_buffering off;
        proxy_read_timeout 60s;
    }}"""

    if not allow_legacy_client_api:
        # 彻底关闭公网 /console/（含全部旧版客户端/规则集接口），仅留 127.0.0.1 回环应急
        return f"""    location = {base_path} {{
        return 404;
    }}

    location ^~ {base_path}/ {{
        return 404;
    }}"""

    # Hub 纳管且关闭公网 /console/：仅放行供现有客户端/规则集使用的 5 条 Token/Bearer 接口
    proxy_headers = f"""        proxy_pass http://kuroshio_console;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Trusted-Client-IP {trusted_ip_expr};
        proxy_set_header X-Kuroshio-ISP $effective_sub_isp;
        proxy_buffering off;
        proxy_read_timeout 60s;"""

    return f"""    location = {base_path}/api/ai-routes/list {{
{proxy_headers}
    }}

    location = {base_path}/api/ai-routes/report {{
{proxy_headers}
    }}

    location = {base_path}/api/cf-telemetry {{
{proxy_headers}
    }}

    location = {base_path}/api/traffic-ledger/summary {{
{proxy_headers}
    }}

    location ^~ {base_path}/rules/ {{
{proxy_headers}
    }}

    location = {base_path} {{
        return 404;
    }}

    location ^~ {base_path}/ {{
        return 404;
    }}"""


def render_landing_nginx_conf(cfg: Dict[str, Any], modern_http2: bool = False) -> str:
    dom = cfg["domains"]
    sec = cfg["secrets"]
    con = cfg["console"]
    cf = cfg["cloudflare"]
    hub_cfg = cfg.get("hub") or {}
    expose_console = (not bool(hub_cfg.get("enabled", False))) or bool(hub_cfg.get("expose_local_console", False))
    allow_legacy_api = bool(hub_cfg.get("allow_legacy_client_api", True))
    brand = cfg["project"]["sub_profile_name"]
    sub_tok = sec["sub_token"]
    ws_path = sec["ws_path"]
    https_port = int(con["https_port"])
    direct_console_locations = _render_console_locations(con["base_path"], '""', expose_console, allow_legacy_api)
    edge_console_locations = _render_console_locations(con["base_path"], "$trusted_sub_client_ip", expose_console, allow_legacy_api)

    h2_suffix = "" if modern_http2 else " http2"
    h2_directive = "    http2 on;\n" if modern_http2 else ""

    mtls_block = ""
    if cf["enable_authenticated_origin_pulls"]:
        mtls_block = """    ssl_client_certificate /etc/nginx/cloudflare-origin-pull-ca.pem;
    ssl_verify_client on;
"""

    lane_lines = ['    default "direct";', '    9447    "landing_hy2";']
    listen_default_lines = [
        f"    listen 127.0.0.1:{https_port} ssl{h2_suffix} default_server;",
        f"    listen 127.0.0.1:9447 ssl{h2_suffix} default_server;",
    ]
    listen_direct_lines = [
        f"    listen 127.0.0.1:{https_port} ssl{h2_suffix};",
        f"    listen 127.0.0.1:9447 ssl{h2_suffix};",
    ]
    for idx, r in enumerate(cfg["relays"]):
        pport = 9450 + idx
        rid = r["id"]
        lane_lines.append(f'    {pport}    "{rid}";')
        listen_default_lines.append(f"    listen 127.0.0.1:{pport} ssl{h2_suffix} default_server;")
        listen_direct_lines.append(f"    listen 127.0.0.1:{pport} ssl{h2_suffix};")

    lane_map_body = "\n".join(lane_lines)
    listen_default_body = "\n".join(listen_default_lines)
    listen_direct_body = "\n".join(listen_direct_lines)

    sub_locations = f"""    location = /sub/{sub_tok}/clash.yaml {{
        default_type text/yaml;
        charset utf-8;
        add_header Cache-Control "no-store, no-cache, must-revalidate, max-age=0" always;
        add_header Content-Disposition "attachment; filename={brand}.yaml" always;
        add_header profile-update-interval "4" always;
        add_header X-Kuroshio-ISP $effective_sub_isp always;
        try_files /sub/{sub_tok}/clash$sub_isp_suffix.yaml /sub/{sub_tok}/clash.yaml =404;
    }}

    location = /sub/{sub_tok}/nodes.txt {{
        default_type text/plain;
        charset utf-8;
        add_header Cache-Control "no-store, no-cache, must-revalidate, max-age=0" always;
        add_header Content-Disposition "attachment; filename={brand}-nodes.txt" always;
        add_header profile-update-interval "4" always;
        add_header X-Kuroshio-ISP $effective_sub_isp always;
        try_files /sub/{sub_tok}/nodes$sub_isp_suffix.txt /sub/{sub_tok}/nodes.txt =404;
    }}"""

    return f"""include /etc/nginx/snippets/china-isp-geo.conf;

map $server_port $kuroshio_probe_lane {{
{lane_map_body}
}}

map $trusted_sub_client_ip $kuroshio_login_rl_key {{
    ""      $remote_addr;
    default $trusted_sub_client_ip;
}}

limit_req_zone $kuroshio_login_rl_key zone=kuroshio_login:2m rate=10r/m;

ssl_session_cache shared:SSL:30m;
ssl_session_timeout 15m;
ssl_session_tickets off;

upstream singbox_ws {{
    server 127.0.0.1:10086;
}}

upstream kuroshio_console {{
    server 127.0.0.1:{con['loopback_port']};
}}

server {{
    listen 127.0.0.1:9080 default_server;
    server_name _;
    access_log off;
    return 444;
}}

server {{
    listen 127.0.0.1:9080;
    server_name {dom['landing_fqdn']} {dom['ipv6_fqdn']} {dom['edge_fqdn']};
    server_tokens off;
    access_log off;
    root /var/www/kuroshio-site;
    index index.html;

    location = / {{ try_files /index.html =404; }}
    location = /robots.txt {{ try_files /robots.txt =404; }}
{sub_locations}
    location / {{ return 404; }}
}}

server {{
{listen_default_body}
{h2_directive}    server_name _;
    access_log off;
    error_log /dev/null;
    ssl_reject_handshake on;
}}

server {{
{listen_direct_body}
{h2_directive}    server_name {dom['landing_fqdn']} {dom['ipv6_fqdn']};
    server_tokens off;
    absolute_redirect off;
    port_in_redirect off;
    access_log off;
    error_log /dev/null;

    ssl_certificate /etc/sing-box/cert/fullchain.pem;
    ssl_certificate_key /etc/sing-box/cert/privkey.pem;
    ssl_protocols TLSv1.3;

    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "DENY" always;
    add_header Referrer-Policy "no-referrer" always;
    add_header Alt-Svc 'h3=":443"; ma=86400' always;

    root /var/www/kuroshio-site;
    index index.html;

    location = /probe/relay-204 {{
        add_header Cache-Control "no-store" always;
        add_header X-Kuroshio-Lane $kuroshio_probe_lane always;
        if (-f /run/kuroshio-probe/block-relay-$kuroshio_probe_lane) {{ return 444; }}
        if (-f /run/kuroshio-probe/active-block-relay) {{ return 503; }}
        return 204;
    }}

    location = /probe/ai-204 {{
        add_header Cache-Control "no-store" always;
        add_header X-Kuroshio-Lane $kuroshio_probe_lane always;
        if (-f /run/kuroshio-probe/block-ai-$kuroshio_probe_lane) {{ return 444; }}
        if (-f /run/kuroshio-probe/active-block-ai) {{ return 503; }}
        return 204;
    }}

    location = /probe/hedge-204 {{
        add_header Cache-Control "no-store" always;
        add_header X-Kuroshio-Lane $kuroshio_probe_lane always;
        if (-f /run/kuroshio-probe/block-hedge-$kuroshio_probe_lane) {{ return 444; }}
        if (-f /run/kuroshio-probe/active-block-hedge) {{ return 503; }}
        return 204;
    }}

{sub_locations}

{direct_console_locations}

    location = / {{ try_files /index.html =404; }}
    location = /robots.txt {{ try_files /robots.txt =404; }}
    location / {{ return 404; }}
}}

server {{
    listen 127.0.0.1:{https_port} ssl{h2_suffix};
{h2_directive}    server_name {dom['edge_fqdn']};
    server_tokens off;
    absolute_redirect off;
    port_in_redirect off;
    access_log off;
    error_log /var/log/nginx/error.log crit;

    ssl_certificate /etc/sing-box/cert/fullchain.pem;
    ssl_certificate_key /etc/sing-box/cert/privkey.pem;
    ssl_protocols TLSv1.3;
    ssl_session_cache off;
{mtls_block}
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "DENY" always;
    add_header Referrer-Policy "no-referrer" always;

    root /var/www/kuroshio-site;
    index index.html;

    location = {ws_path} {{
        if ($http_x_kuroshio_probe = "1") {{
            add_header Cache-Control "no-store" always;
            return 204;
        }}
        proxy_pass http://singbox_ws;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP 127.0.0.1;
        proxy_set_header X-Forwarded-For "";
        proxy_set_header CF-Connecting-IP "";
        proxy_buffering off;
        tcp_nodelay on;
        proxy_read_timeout 900s;
        proxy_send_timeout 900s;
    }}

{sub_locations}

{edge_console_locations}

    location = / {{ try_files /index.html =404; }}
    location = /robots.txt {{ try_files /robots.txt =404; }}
    location / {{ return 404; }}
}}
"""


def render_landing_nftables(cfg: Dict[str, Any]) -> str:
    land = cfg["landing"]
    ssh_port = int(land["hardened_ssh_port"])
    hop_start, hop_end = str(land["hy2_port_hop_range"]).split("-")

    counters = []
    counter_rules = []
    for r in cfg["relays"]:
        rid = r["id"]
        counters.append(f"    counter {rid}_rx {{}}")
        if r.get("public_ipv4"):
            counter_rules.append(f'        ip saddr {r["public_ipv4"]} tcp dport 443 counter name "{rid}_rx"')
            counter_rules.append(f'        ip saddr {r["public_ipv4"]} udp dport 443 counter name "{rid}_rx"')
        if r.get("public_ipv6"):
            counter_rules.append(f'        ip6 saddr {r["public_ipv6"]} tcp dport 443 counter name "{rid}_rx"')
            counter_rules.append(f'        ip6 saddr {r["public_ipv6"]} udp dport 443 counter name "{rid}_rx"')

    counters_block = "\n".join(counters)
    counter_rules_block = "\n".join(counter_rules)

    return f"""#!/usr/sbin/nft -f
table inet raw
flush table inet raw
table inet filter
flush table inet filter
table inet nat
flush table inet nat

table inet raw {{
    chain prerouting {{
        type filter hook prerouting priority raw; policy accept;
        iifname "lo" notrack
    }}
    chain output {{
        type filter hook output priority raw; policy accept;
        oifname "lo" notrack
    }}
}}

table inet filter {{
    set throttled_relay_udp_v4 {{
        type ipv4_addr
    }}
    set throttled_relay_udp_v6 {{
        type ipv6_addr
    }}
    set ssh_rl_v4 {{
        type ipv4_addr
        size 4096
        flags dynamic,timeout
        timeout 2m
    }}
    set ssh_rl_v6 {{
        type ipv6_addr
        size 4096
        flags dynamic,timeout
        timeout 2m
    }}
{counters_block}

    chain input {{
        type filter hook input priority 0; policy drop;
        iifname "lo" accept
        meta nfproto ipv4 tcp dport {{ {ssh_port}, 443 }} tcp flags syn / syn,rst tcp option maxseg size > 1360 tcp option maxseg size set 1360
        meta nfproto ipv6 tcp dport {{ {ssh_port}, 443 }} tcp flags syn / syn,rst tcp option maxseg size > 1340 tcp option maxseg size set 1340
        meta nfproto ipv4 tcp flags syn / syn,rst tcp option maxseg size > 1420 tcp option maxseg size set 1420
        meta nfproto ipv6 tcp flags syn / syn,rst tcp option maxseg size > 1400 tcp option maxseg size set 1400
{counter_rules_block}
        udp dport 443 @th,72,32 0x1a2a3a4a accept
        ip saddr @throttled_relay_udp_v4 udp dport 443 reject with icmpx type port-unreachable
        ip6 saddr @throttled_relay_udp_v6 udp dport 443 reject with icmpx type port-unreachable
        ct state established,related accept
        ct state invalid drop
        ip protocol icmp icmp type echo-request limit rate 20/second burst 40 packets accept
        ip protocol icmp icmp type echo-request drop
        ip protocol icmp accept
        ip6 nexthdr ipv6-icmp icmpv6 type echo-request limit rate 20/second burst 40 packets accept
        ip6 nexthdr ipv6-icmp icmpv6 type echo-request drop
        ip6 nexthdr ipv6-icmp accept
        meta nfproto ipv4 tcp dport {ssh_port} ct state new add @ssh_rl_v4 {{ ip saddr limit rate over 10/minute burst 15 packets }} drop
        meta nfproto ipv6 tcp dport {ssh_port} ct state new add @ssh_rl_v6 {{ ip6 saddr limit rate over 10/minute burst 15 packets }} drop
        tcp dport {ssh_port} accept
        tcp dport 443 accept
        udp dport 443 accept
        udp dport {hop_start}-{hop_end} accept
    }}

    chain forward {{
        type filter hook forward priority 0; policy drop;
    }}

    chain output {{
        type filter hook output priority 0; policy accept;
    }}

    chain mss_clamp {{
        type filter hook postrouting priority mangle; policy accept;
        oifname != "lo" meta nfproto ipv4 tcp flags syn / syn,rst tcp sport {{ {ssh_port}, 443 }} tcp option maxseg size > 1360 tcp option maxseg size set 1360
        oifname != "lo" meta nfproto ipv6 tcp flags syn / syn,rst tcp sport {{ {ssh_port}, 443 }} tcp option maxseg size > 1340 tcp option maxseg size set 1340
        oifname != "lo" meta nfproto ipv4 tcp flags syn / syn,rst tcp option maxseg size > 1420 tcp option maxseg size set 1420
        oifname != "lo" meta nfproto ipv6 tcp flags syn / syn,rst tcp option maxseg size > 1400 tcp option maxseg size set 1400
    }}
}}

table inet nat {{
    chain prerouting {{
        type nat hook prerouting priority dstnat; policy accept;
        udp dport {hop_start}-{hop_end} redirect to :443
    }}
}}
"""


def render_clash_template(cfg: Dict[str, Any]) -> str:
    """Render an adaptive Clash / Mihomo YAML template supporting both 0 relays and N relays."""
    dom = cfg["domains"]
    sec = cfg["secrets"]
    land = cfg["landing"]
    cf = cfg["cloudflare"]
    routing = cfg["routing"]
    con = cfg["console"]
    has_relays = len(cfg["relays"]) > 0

    flag_l = land["flag_emoji"]
    r_flag = cfg["relays"][0]["flag_emoji"] if has_relays else flag_l
    r_up = cfg["relays"][0]["hy2_up_mbps"] if has_relays else land["hy2_up_mbps"]
    r_down = cfg["relays"][0]["hy2_down_mbps"] if has_relays else land["hy2_down_mbps"]
    r_direct_port = cfg["relays"][0]["direct_exit_port"] if has_relays else 10443
    r_backup_port = cfg["relays"][0]["backup_v4_port"] if has_relays else 11443
    seeds = (cf["preferred_seeds_ct"] + ["172.64.229.50", "172.64.229.88", "172.64.229.156", "104.18.42.150"])[:4]

    proxies_lines: List[str] = ["proxies:"]
    if has_relays:
        proxies_lines.extend([
            f'  - name: "{flag_l} 落地原生 · 中转GIA主力 (TCP:443)"',
            "    type: vless",
            f"    server: {dom['relay_floating_fqdn']}",
            "    port: 443",
            f"    uuid: {sec['vless_uuid']}",
            "    network: tcp",
            "    tls: true",
            "    udp: true",
            "    packet-encoding: xudp",
            "    flow: xtls-rprx-vision",
            f"    servername: {dom['landing_fqdn']}",
            "    reality-opts:",
            f"      public-key: {sec['landing_reality_public_key']}",
            f"      short-id: {sec['landing_reality_short_id']}",
            "    client-fingerprint: safari",
            f'  - name: "{flag_l} 落地原生 · 中转GIA备线 (TCP:{r_backup_port})"',
            "    type: vless",
            f"    server: {dom['relay_floating_fqdn']}",
            f"    port: {r_backup_port}",
            f"    uuid: {sec['vless_uuid']}",
            "    network: tcp",
            "    tls: true",
            "    udp: true",
            "    packet-encoding: xudp",
            "    flow: xtls-rprx-vision",
            f"    servername: {dom['landing_fqdn']}",
            "    reality-opts:",
            f"      public-key: {sec['landing_reality_public_key']}",
            f"      short-id: {sec['landing_reality_short_id']}",
            "    client-fingerprint: safari",
            f'  - name: "🚅 落地原生 · 中转GIA高速 (Hysteria2)"',
            "    type: hysteria2",
            f"    server: {dom['relay_floating_fqdn']}",
            "    port: 443",
            f'    password: "{sec["hy2_password"]}"',
            f'    auth: "{sec["hy2_password"]}"',
            f'    up: "{r_up} Mbps"',
            f'    down: "{r_down} Mbps"',
            f"    sni: {dom['landing_fqdn']}",
            "    alpn: [h3]",
            "    skip-cert-verify: false",
            "    initial-stream-receive-window: 8388608",
            "    max-stream-receive-window: 16777216",
            "    initial-connection-receive-window: 20971520",
            "    max-connection-receive-window: 33554432",
            f'  - name: "{r_flag} 中转精品 · Hysteria2 极速直出"',
            "    type: hysteria2",
            f"    server: {dom['relay_floating_fqdn']}",
            f"    port: {r_direct_port}",
            f'    password: "{sec["hy2_password"]}"',
            f'    auth: "{sec["hy2_password"]}"',
            f'    up: "{r_up} Mbps"',
            f'    down: "{r_down} Mbps"',
            f"    sni: {dom['relay_floating_fqdn']}",
            "    alpn: [h3]",
            "    skip-cert-verify: false",
            "    initial-stream-receive-window: 8388608",
            "    max-stream-receive-window: 16777216",
            "    initial-connection-receive-window: 20971520",
            "    max-connection-receive-window: 33554432",
            f'  - name: "{r_flag} 中转精品 · Reality 极稳直出"',
            "    type: vless",
            f"    server: {dom['relay_floating_fqdn']}",
            f"    port: {r_direct_port}",
            f"    uuid: {sec['vless_uuid']}",
            "    network: tcp",
            "    tls: true",
            "    udp: true",
            "    packet-encoding: xudp",
            "    flow: xtls-rprx-vision",
            f"    servername: {dom['relay_floating_fqdn']}",
            "    reality-opts:",
            f"      public-key: {sec['relay_reality_public_key']}",
            f"      short-id: {sec['relay_reality_short_id']}",
            "    client-fingerprint: safari",
        ])

    for i, sip in enumerate(seeds, 1):
        tag = "自动更新·WS" if i <= 2 else "极速保底·WS"
        proxies_lines.extend([
            f'  - name: "{flag_l} 落地原生 · CF优选{i} ({tag})"',
            "    type: vless",
            f"    server: {sip}",
            "    port: 443",
            f"    uuid: {sec['vless_uuid']}",
            "    network: ws",
            "    tls: true",
            "    udp: true",
            f"    servername: {dom['edge_fqdn']}",
            "    client-fingerprint: safari",
            "    ws-opts:",
            f"      path: {sec['ws_path']}",
            "      headers:",
            f"        Host: {dom['edge_fqdn']}",
        ])

    proxies_lines.extend([
        f'  - name: "{flag_l} 落地原生 · Reality 极稳 (TCP直连)"',
        "    type: vless",
        f"    server: {dom['landing_fqdn']}",
        "    port: 443",
        f"    uuid: {sec['vless_uuid']}",
        "    network: tcp",
        "    tls: true",
        "    udp: true",
        "    packet-encoding: xudp",
        "    flow: xtls-rprx-vision",
        f"    servername: {dom['landing_fqdn']}",
        "    reality-opts:",
        f"      public-key: {sec['landing_reality_public_key']}",
        f"      short-id: {sec['landing_reality_short_id']}",
        "    client-fingerprint: safari",
        f'  - name: "{flag_l} 落地原生 · Hysteria2 极速 (UDP直连)"',
        "    type: hysteria2",
        f"    server: {dom['landing_fqdn']}",
        "    port: 443",
        f'    ports: "{land["hy2_port_hop_range"]}"',
        f"    hop-interval: {land['hy2_hop_interval_sec']}",
        f'    password: "{sec["hy2_password"]}"',
        f'    auth: "{sec["hy2_password"]}"',
        f'    up: "{land["hy2_up_mbps"]} Mbps"',
        f'    down: "{land["hy2_down_mbps"]} Mbps"',
        f"    sni: {dom['landing_fqdn']}",
        "    alpn: [h3]",
        "    skip-cert-verify: false",
        "    initial-stream-receive-window: 8388608",
        "    max-stream-receive-window: 16777216",
        "    initial-connection-receive-window: 20971520",
        "    max-connection-receive-window: 33554432",
    ])
    if land.get("public_ipv6"):
        proxies_lines.extend([
            f'  - name: "{flag_l} 落地原生 · IPv6原生直连"',
            "    type: vless",
            f'    server: "{land["public_ipv6"]}"',
            "    port: 443",
            f"    uuid: {sec['vless_uuid']}",
            "    network: tcp",
            "    tls: true",
            "    udp: true",
            "    packet-encoding: xudp",
            "    flow: xtls-rprx-vision",
            f"    servername: {dom['landing_fqdn']}",
            "    reality-opts:",
            f"      public-key: {sec['landing_reality_public_key']}",
            f"      short-id: {sec['landing_reality_short_id']}",
            "    client-fingerprint: safari",
        ])

    cf_names = [
        f'"{flag_l} 落地原生 · CF优选1 (自动更新·WS)"',
        f'"{flag_l} 落地原生 · CF优选2 (自动更新·WS)"',
        f'"{flag_l} 落地原生 · CF优选3 (极速保底·WS)"',
        f'"{flag_l} 落地原生 · CF优选4 (极速保底·WS)"',
    ]
    landing_reality = f'"{flag_l} 落地原生 · Reality 极稳 (TCP直连)"'
    landing_hy2 = f'"{flag_l} 落地原生 · Hysteria2 极速 (UDP直连)"'
    relay_tcp_names = (
        [
            f'"{flag_l} 落地原生 · 中转GIA主力 (TCP:443)"',
            f'"{flag_l} 落地原生 · 中转GIA备线 (TCP:{r_backup_port})"',
        ]
        if has_relays
        else []
    )
    relay_auto_names = (
        [
            f'"{flag_l} 落地原生 · 中转GIA主力 (TCP:443)"',
            '"🚅 落地原生 · 中转GIA高速 (Hysteria2)"',
            f'"{flag_l} 落地原生 · 中转GIA备线 (TCP:{r_backup_port})"',
        ]
        if has_relays
        else []
    )
    solo_ai_hy2 = (not has_relays) and (
        str(routing.get("solo_ai_primary", "reality")).strip().lower() == "hysteria2"
    )
    auto_pool = relay_auto_names + [landing_hy2, landing_reality] + cf_names
    ai_pool = (
        [landing_hy2, landing_reality]
        if solo_ai_hy2
        else relay_tcp_names + [landing_reality, landing_hy2]
    )
    landing_direct_pool = cf_names + [landing_reality, landing_hy2]
    hedge_pool = (
        [landing_reality, landing_hy2]
        if solo_ai_hy2
        else [landing_hy2] + relay_tcp_names + [landing_reality]
    )
    realtime_pool = (
        [
            f'"{r_flag} 中转精品 · Reality 极稳直出"',
            f'"{r_flag} 中转精品 · Hysteria2 极速直出"',
            f'"{flag_l} 落地原生 · 中转GIA主力 (TCP:443)"',
            landing_reality,
            landing_hy2,
        ]
        if has_relays
        else [landing_reality, landing_hy2]
    )

    groups_lines = [
        "proxy-groups:",
        '  - name: "🚀 节点选择"',
        "    type: select",
        "    proxies:",
        '      - "⚡ 自动最优"',
        '      - "⚡ CF优选自动选最快"',
        '      - "🛡️ AI 零丢包自动容灾"',
    ]
    if has_relays:
        groups_lines.extend([
            f'      - "🚅 落地原生 · 中转GIA高速 (Hysteria2)"',
            f'      - "{flag_l} 落地原生 · 中转GIA主力 (TCP:443)"',
        ])
    groups_lines.extend([
        f'      - "{flag_l} 落地原生 · Reality 极稳 (TCP直连)"',
        f'      - "{flag_l} 落地原生 · Hysteria2 极速 (UDP直连)"',
        '  - name: "🤖 AI 服务"',
        "    type: select",
        "    proxies:",
        '      - "🛡️ AI 零丢包自动容灾"',
        '      - "⚡ CF优选自动选最快"',
        f'      - "{flag_l} 落地原生 · Reality 极稳 (TCP直连)"',
        f'      - "{flag_l} 落地原生 · Hysteria2 极速 (UDP直连)"',
        '  - name: "📺 视频与大流量分流"',
        "    type: select",
        "    proxies:",
        '      - "📺 视频大流量自动选快"',
        '      - "⚡ CF优选自动选最快"',
        '      - "🧭 落地直连极速容灾"',
        '      - "🚀 节点选择"',
        f'      - "{flag_l} 落地原生 · Reality 极稳 (TCP直连)"',
        f'      - "{flag_l} 落地原生 · Hysteria2 极速 (UDP直连)"',
    ])
    if has_relays:
        groups_lines.extend([
            f'  - name: "{r_flag} 中转直出专线"',
            "    type: select",
            "    proxies:",
            f'      - "{r_flag} 中转精品 · Reality 极稳直出"',
            f'      - "{r_flag} 中转精品 · Hysteria2 极速直出"',
            '  - name: "🛡️ AI 中转直出容灾"',
            "    type: fallback",
            "    hidden: true",
            "    url: https://www.gstatic.com/generate_204",
            "    interval: 45",
            "    timeout: 2200",
            "    max-failed-times: 2",
            "    proxies:",
            f'      - "{r_flag} 中转精品 · Reality 极稳直出"',
            f'      - "{r_flag} 中转精品 · Hysteria2 极速直出"',
            f'      - "{flag_l} 落地原生 · 中转GIA主力 (TCP:443)"',
            f'      - "{flag_l} 落地原生 · Reality 极稳 (TCP直连)"',
            f'      - "{flag_l} 落地原生 · Hysteria2 极速 (UDP直连)"',
        ])

    probe_relay_url = f"https://{dom['landing_fqdn']}/probe/relay-204" if has_relays else "https://www.gstatic.com/generate_204"
    probe_ai_url = f"https://{dom['landing_fqdn']}/probe/ai-204" if has_relays else "https://www.gstatic.com/generate_204"
    probe_hedge_url = f"https://{dom['landing_fqdn']}/probe/hedge-204" if has_relays else "https://www.gstatic.com/generate_204"

    groups_lines.extend([
        '  - name: "⚡ 自动最优"',
        "    type: fallback",
        f"    url: {probe_relay_url}",
        "    interval: 30",
        "    timeout: 3800",
        "    max-failed-times: 2",
        "    lazy: false",
        "    proxies:",
    ] + [f"      - {p}" for p in auto_pool] + [
        '  - name: "🛡️ AI 零丢包自动容灾"',
        "    type: fallback",
        "    hidden: true",
        "    lazy: false",
        f"    url: {probe_ai_url}",
        "    interval: 30",
        "    timeout: 3800",
        "    max-failed-times: 2",
        "    proxies:",
    ] + [f"      - {p}" for p in ai_pool] + [
        '  - name: "🛡️ AI 异构逃生专组"',
        "    type: fallback",
        "    hidden: true",
        "    lazy: false",
        f"    url: {probe_hedge_url}",
        "    interval: 45",
        "    timeout: 1800",
        "    max-failed-times: 1",
        "    proxies:",
    ] + [f"      - {p}" for p in hedge_pool] + [
        '  - name: "⚡ 实时远程直出"',
        "    type: fallback",
        "    hidden: true",
        "    lazy: false",
        "    url: https://www.gstatic.com/generate_204",
        "    interval: 20",
        "    timeout: 1500",
        "    max-failed-times: 1",
        "    proxies:",
    ] + [f"      - {p}" for p in realtime_pool] + [
        '  - name: "⚡ CF优选自动选最快"',
        "    type: url-test",
        "    url: https://www.gstatic.com/generate_204",
        "    interval: 90",
        "    timeout: 1800",
        "    tolerance: 25",
        "    max-failed-times: 1",
        "    proxies:",
    ] + [f"      - {p}" for p in cf_names] + [
        '  - name: "📺 视频大流量自动选快"',
        "    type: url-test",
        "    hidden: true",
        "    url: https://www.gstatic.com/generate_204",
        "    interval: 90",
        "    timeout: 1800",
        "    tolerance: 25",
        "    max-failed-times: 1",
        "    proxies:",
    ] + [f"      - {p}" for p in cf_names] + [
        '  - name: "🧭 落地直连极速容灾"',
        "    type: fallback",
        "    hidden: true",
        "    lazy: false",
        "    url: https://www.gstatic.com/generate_204",
        "    interval: 45",
        "    timeout: 2200",
        "    max-failed-times: 2",
        "    proxies:",
    ] + [f"      - {p}" for p in landing_direct_pool])

    rule_providers_base = f"https://{dom['edge_fqdn']}{con['base_path']}/rules/{sec['sub_token']}"
    rules_lines = [
        "rule-providers:",
        "  learned-ai-landing:",
        "    type: http",
        "    behavior: domain",
        "    format: yaml",
        f"    url: {rule_providers_base}/landing_first",
        "    path: ./ruleset/kuroshio-ai-landing.yaml",
        "    interval: 300",
        "  learned-ai-relay:",
        "    type: http",
        "    behavior: domain",
        "    format: yaml",
        f"    url: {rule_providers_base}/relay_direct",
        "    path: ./ruleset/kuroshio-ai-relay.yaml",
        "    interval: 300",
        "  learned-ai-cf:",
        "    type: http",
        "    behavior: domain",
        "    format: yaml",
        f"    url: {rule_providers_base}/cf_opt",
        "    path: ./ruleset/kuroshio-ai-cf.yaml",
        "    interval: 300",
        "  learned-ai-direct:",
        "    type: http",
        "    behavior: domain",
        "    format: yaml",
        f"    url: {rule_providers_base}/direct",
        "    path: ./ruleset/kuroshio-ai-direct.yaml",
        "    interval: 300",
        "  telegramcidr:",
        "    type: http",
        "    behavior: ipcidr",
        "    format: yaml",
        "    url: https://fastly.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/telegramcidr.txt",
        "    path: ./ruleset/telegramcidr.yaml",
        "    interval: 86400",
        "  apple:",
        "    type: http",
        "    behavior: domain",
        "    format: yaml",
        "    url: https://fastly.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/apple.txt",
        "    path: ./ruleset/apple.yaml",
        "    interval: 86400",
        "  direct:",
        "    type: http",
        "    behavior: domain",
        "    format: yaml",
        "    url: https://fastly.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/direct.txt",
        "    path: ./ruleset/direct.yaml",
        "    interval: 86400",
        "  proxy:",
        "    type: http",
        "    behavior: domain",
        "    format: yaml",
        "    url: https://fastly.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/proxy.txt",
        "    path: ./ruleset/proxy.yaml",
        "    interval: 86400",
        "  cncidr:",
        "    type: http",
        "    behavior: ipcidr",
        "    format: yaml",
        "    url: https://fastly.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/cncidr.txt",
        "    path: ./ruleset/cncidr.yaml",
        "    interval: 86400",
        "",
        "rules:",
    ]
    cluster_fqdns_raw: List[str] = [dom["edge_fqdn"], dom["landing_fqdn"]]
    if cfg["landing"].get("public_ipv6"):
        cluster_fqdns_raw.append(dom["ipv6_fqdn"])
    if has_relays:
        cluster_fqdns_raw.append(dom["relay_floating_fqdn"])
        if any(r.get("public_ipv6") for r in cfg["relays"]):
            cluster_fqdns_raw.append(dom["relay_floating_v6_fqdn"])
        for r in cfg["relays"]:
            if r.get("fqdn"):
                cluster_fqdns_raw.append(r["fqdn"])
            if r.get("v6_fqdn"):
                cluster_fqdns_raw.append(r["v6_fqdn"])
    cluster_fqdns = list(dict.fromkeys(str(h).strip().lower() for h in cluster_fqdns_raw if str(h).strip()))
    for fqdn in cluster_fqdns:
        rules_lines.append(f"  - DOMAIN,{fqdn},DIRECT")
    node_v4_ips = list(dict.fromkeys(
        str(n.get("public_ipv4") or "").strip()
        for n in [cfg["landing"]] + list(cfg.get("relays") or [])
        if str(n.get("public_ipv4") or "").strip()
    ))
    node_v6_ips = list(dict.fromkeys(
        str(n.get("public_ipv6") or "").strip()
        for n in [cfg["landing"]] + list(cfg.get("relays") or [])
        if str(n.get("public_ipv6") or "").strip()
    ))
    rules_lines.extend([
        "  - AND,((IN-TYPE,TUN),(PROCESS-NAME,kuroshio-gatewayd)),DIRECT",
        "  - AND,((IN-TYPE,TUN),(PROCESS-NAME,verge-mihomo)),DIRECT",
        "  - AND,((IN-TYPE,TUN),(PROCESS-NAME,mihomo-alpha)),DIRECT",
        "  - AND,((IN-TYPE,TUN),(PROCESS-NAME,mihomo-smart)),DIRECT",
        "  - AND,((IN-TYPE,TUN),(PROCESS-NAME,mihomo)),DIRECT",
    ])
    for ip in node_v4_ips:
        rules_lines.append(f"  - IP-CIDR,{ip}/32,DIRECT,no-resolve")
    for ip in node_v6_ips:
        rules_lines.append(f"  - IP-CIDR6,{ip}/128,DIRECT,no-resolve")
    for d in routing.get("direct_bypass_domains") or []:
        rules_lines.append(f"  - DOMAIN-SUFFIX,{d},DIRECT")
    rules_lines.extend([
        "  - DOMAIN,dns.alidns.com,DIRECT",
        "  - DOMAIN,doh.pub,DIRECT",
        "  - IP-CIDR,223.5.5.5/32,DIRECT,no-resolve",
        "  - IP-CIDR,119.29.29.29/32,DIRECT,no-resolve",
        "  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
        "  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
        "  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
        "  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
        "  - IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
        "  - IP-CIDR,169.254.0.0/16,DIRECT,no-resolve",
        "  - IP-CIDR,224.0.0.0/4,DIRECT,no-resolve",
        "  - IP-CIDR6,::1/128,DIRECT,no-resolve",
        "  - IP-CIDR6,fc00::/7,DIRECT,no-resolve",
        "  - IP-CIDR6,fe80::/10,DIRECT,no-resolve",
        "  - IP-CIDR6,ff00::/8,DIRECT,no-resolve",
        "  - IP-CIDR,1.1.1.1/32,⚡ 自动最优,no-resolve",
        "  - IP-CIDR,8.8.8.8/32,⚡ 自动最优,no-resolve",
        "  - DOMAIN,captive.apple.com,DIRECT",
        "  - DOMAIN,connectivitycheck.gstatic.com,DIRECT",
        "  - DOMAIN-SUFFIX,msftconnecttest.com,DIRECT",
        "  - DOMAIN-SUFFIX,msftncsi.com,DIRECT",
        "  - DOMAIN-SUFFIX,invalid,REJECT",
        "  - DOMAIN,xpui.app.spotify.com,REJECT",
        "  - DOMAIN,pl.scdn.co,REJECT",
        "  - RULE-SET,learned-ai-direct,DIRECT",
        "  - DOMAIN-SUFFIX,release-assets.githubusercontent.com,🚀 节点选择",
        "  - DOMAIN-SUFFIX,objects.githubusercontent.com,🚀 节点选择",
        "  - DOMAIN-SUFFIX,codeload.github.com,🚀 节点选择",
        "  - AND,((NETWORK,UDP),(DST-PORT,443),(RULE-SET,learned-ai-landing)),REJECT",
        "  - AND,((NETWORK,UDP),(DST-PORT,443),(RULE-SET,learned-ai-relay)),REJECT",
        "  - AND,((NETWORK,UDP),(DST-PORT,443),(RULE-SET,learned-ai-cf)),REJECT",
        "  - RULE-SET,learned-ai-landing,🤖 AI 服务",
        f"  - RULE-SET,learned-ai-relay,{'🛡️ AI 中转直出容灾' if has_relays else '🤖 AI 服务'}",
        "  - RULE-SET,learned-ai-cf,⚡ CF优选自动选最快",
        "  - DOMAIN-SUFFIX,turns.goog,⚡ 实时远程直出",
        "  - DOMAIN,stun.l.google.com,⚡ 实时远程直出",
        "  - DOMAIN,stun1.l.google.com,⚡ 实时远程直出",
        "  - DOMAIN,stun2.l.google.com,⚡ 实时远程直出",
        "  - DOMAIN,stun3.l.google.com,⚡ 实时远程直出",
        "  - DOMAIN,stun4.l.google.com,⚡ 实时远程直出",
        "  - AND,((RULE-SET,proxy),(DST-PORT,3478)),⚡ 实时远程直出",
        "  - AND,((RULE-SET,proxy),(DST-PORT,5349)),⚡ 实时远程直出",
        "  - AND,((RULE-SET,proxy),(DST-PORT,19302-19309)),⚡ 实时远程直出",
        "  - AND,((PROCESS-NAME,language_server),(DST-PORT,3478)),⚡ 实时远程直出",
        "  - AND,((PROCESS-NAME,language_server),(DST-PORT,5349)),⚡ 实时远程直出",
        "  - AND,((PROCESS-NAME,language_server),(DST-PORT,19302-19309)),⚡ 实时远程直出",
        "  - AND,((NETWORK,UDP),(DST-PORT,443),(RULE-SET,proxy)),REJECT",
    ])
    seen_quic_doms = set()
    for d in routing.get("landing_locked_domains") or []:
        if d not in seen_quic_doms:
            rules_lines.append(f"  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,{d})),REJECT")
            seen_quic_doms.add(d)
        rules_lines.append(f"  - DOMAIN-SUFFIX,{d},🤖 AI 服务")
    if has_relays:
        for d in routing.get("relay_locked_domains") or []:
            if d not in seen_quic_doms:
                rules_lines.append(f"  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,{d})),REJECT")
                seen_quic_doms.add(d)
            rules_lines.append(f"  - DOMAIN-SUFFIX,{d},{r_flag} 中转直出专线")
    for d in routing.get("proxy_force_domains") or []:
        rules_lines.append(f"  - DOMAIN-SUFFIX,{d},🚀 节点选择")
    for d in routing.get("media_offload_domains") or []:
        rules_lines.append(f"  - DOMAIN-SUFFIX,{d},📺 视频与大流量分流")
    if routing.get("media_apps_via_landing", True):
        # Pre-position bulk binary & AI model weight CDN offload (plus UDP:443 QUIC block)
        # BEFORE AI service rules so `*.cdn.hf.co` / `*.xethub.hf.co` bypass low-bandwidth AI relays.
        for quic_dom in (
            "cdn.hf.co",
            "xethub.hf.co",
            "r2.cloudflarestorage.com",
            "civitai.com",
            "replicate.delivery",
            "fal.media",
            "youtube.com",
            "googlevideo.com",
            "ytimg.com",
            "x.com",
            "twitter.com",
            "twimg.com",
            "instagram.com",
            "cdninstagram.com",
            "tiktok.com",
            "tiktokv.com",
            "tiktokcdn.com",
            "discord.com",
            "discordapp.com",
            "reddit.com",
            "netflix.com",
            "nflxvideo.net",
            "ttvnw.net",
            "drive.google.com",
            "photos.google.com",
            "dropbox.com",
            "downloads.claude.ai",
            "dl.google.com",
        ):
            if quic_dom not in seen_quic_doms:
                rules_lines.append(f"  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,{quic_dom})),REJECT")
                seen_quic_doms.add(quic_dom)
        for bulk_rule in (
            "DOMAIN-SUFFIX,cdn.hf.co",
            "DOMAIN-SUFFIX,xethub.hf.co",
            "DOMAIN-KEYWORD,cdn-lfs",
            "DOMAIN-SUFFIX,r2.cloudflarestorage.com",
            "DOMAIN-SUFFIX,civitai.com",
            "DOMAIN-SUFFIX,replicate.delivery",
            "DOMAIN-SUFFIX,fal.media",
            "DOMAIN-SUFFIX,oaistatic.com",
            "DOMAIN-SUFFIX,oaiusercontent.com",
            "DOMAIN-SUFFIX,ghcr.io",
            "DOMAIN-SUFFIX,pkg-containers.githubusercontent.com",
            "DOMAIN-SUFFIX,registry-1.docker.io",
            "DOMAIN-SUFFIX,production.cloudflare.docker.com",
            "DOMAIN-SUFFIX,downloads.claude.ai",
            "DOMAIN-SUFFIX,dl.google.com",
            "DOMAIN-SUFFIX,vscode.download.prss.microsoft.com",
            "DOMAIN-SUFFIX,download.visualstudio.microsoft.com",
            "DOMAIN-SUFFIX,drive.google.com",
            "DOMAIN-SUFFIX,photos.google.com",
            "DOMAIN-SUFFIX,dropbox.com",
            "DOMAIN-SUFFIX,dropboxusercontent.com",
            "DOMAIN-SUFFIX,mega.nz",
            "DOMAIN-SUFFIX,files.pythonhosted.org",
            "DOMAIN-SUFFIX,static.crates.io",
            "DOMAIN-SUFFIX,static.rust-lang.org",
            "DOMAIN-SUFFIX,storage.googleapis.com",
            "DOMAIN-SUFFIX,s3.amazonaws.com",
            "DOMAIN-SUFFIX,blob.core.windows.net",
            "DOMAIN-SUFFIX,backblazeb2.com",
            "DOMAIN-SUFFIX,wasabisys.com",
            "DOMAIN-SUFFIX,digitaloceanspaces.com",
            "DOMAIN-SUFFIX,download.pytorch.org",
            "DOMAIN-SUFFIX,dl.fbaipublicfiles.com",
            "DOMAIN-SUFFIX,repo.anaconda.com",
            "DOMAIN-SUFFIX,conda.anaconda.org",
            "DOMAIN-SUFFIX,registry.npmjs.org",
            "DOMAIN-SUFFIX,registry.yarnpkg.com",
            "DOMAIN-SUFFIX,sourceforge.net",
            "DOMAIN-SUFFIX,releases.ubuntu.com",
            "DOMAIN-SUFFIX,dl.fedoraproject.org",
            "PROCESS-NAME,aria2c",
            "PROCESS-NAME,axel",
            "PROCESS-NAME,Motrix",
            "PROCESS-NAME,Thunder",
            "PROCESS-NAME,Folx",
            "PROCESS-NAME,Downie",
            "PROCESS-NAME,Transmission",
            "PROCESS-NAME,qBittorrent",
            "PROCESS-NAME,fdm",
            "PROCESS-NAME,yt-dlp",
        ):
            rules_lines.append(f"  - {bulk_rule},📺 视频与大流量分流")
    ai_service_suffixes = (
        "openai.com",
        "chatgpt.com",
        "sora.com",
        "anthropic.com",
        "claude.ai",
        "claude.com",
        "claudeusercontent.com",
        "clau.de",
        "googleapis.com",
        "antigravity.google",
        "gemini.google.com",
        "aistudio.google.com",
        "makersuite.google.com",
        "ai.dev",
        "google.dev",
        "deepmind.google",
        "labs.google",
        "notebooklm.google",
        "cursor.sh",
        "cursor.com",
        "cursorapi.com",
        "cursor-cdn.com",
        "githubcopilot.com",
        "copilot.github.com",
        "codeium.com",
        "windsurf.com",
        "x.ai",
        "grok.com",
        "perplexity.ai",
        "pplx.ai",
        "openrouter.ai",
        "groq.com",
        "mistral.ai",
        "cohere.com",
        "together.ai",
        "fireworks.ai",
        "cerebras.ai",
        "poe.com",
        "replicate.com",
        "huggingface.co",
        "hf.co",
    )
    rules_lines.extend([
        "  - DOMAIN,youtubei.googleapis.com,📺 视频与大流量分流",
        "  - DOMAIN,youtube.googleapis.com,📺 视频与大流量分流",
    ])
    for d in ai_service_suffixes:
        if d not in seen_quic_doms:
            rules_lines.append(f"  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,{d})),REJECT")
            seen_quic_doms.add(d)
    for d in ai_service_suffixes:
        rules_lines.append(f"  - DOMAIN-SUFFIX,{d},🤖 AI 服务")
    if routing.get("media_apps_via_landing", True):
        rules_lines.extend([
            "  - RULE-SET,telegramcidr,📺 视频与大流量分流,no-resolve",
            "  - DOMAIN-SUFFIX,t.me,📺 视频与大流量分流",
            "  - DOMAIN-SUFFIX,telegram.org,📺 视频与大流量分流",
            "  - DOMAIN-SUFFIX,discord.com,📺 视频与大流量分流",
            "  - DOMAIN-SUFFIX,discordapp.com,📺 视频与大流量分流",
            "  - DOMAIN-SUFFIX,discord.gg,📺 视频与大流量分流",
            "  - DOMAIN-SUFFIX,discord.media,📺 视频与大流量分流",
            "  - DOMAIN-SUFFIX,discordapp.net,📺 视频与大流量分流",
            "  - DOMAIN-SUFFIX,youtube.com,📺 视频与大流量分流",
            "  - DOMAIN-SUFFIX,googlevideo.com,📺 视频与大流量分流",
            "  - DOMAIN-SUFFIX,ytimg.com,📺 视频与大流量分流",
            "  - DOMAIN-SUFFIX,x.com,📺 视频与大流量分流",
            "  - DOMAIN-SUFFIX,twitter.com,📺 视频与大流量分流",
            "  - DOMAIN-SUFFIX,twimg.com,📺 视频与大流量分流",
            "  - DOMAIN-SUFFIX,instagram.com,📺 视频与大流量分流",
            "  - DOMAIN-SUFFIX,cdninstagram.com,📺 视频与大流量分流",
            "  - DOMAIN-SUFFIX,tiktok.com,📺 视频与大流量分流",
            "  - DOMAIN-SUFFIX,tiktokv.com,📺 视频与大流量分流",
            "  - DOMAIN-SUFFIX,tiktokcdn.com,📺 视频与大流量分流",
            "  - DOMAIN-SUFFIX,muscdn.com,📺 视频与大流量分流",
            "  - DOMAIN-SUFFIX,reddit.com,📺 视频与大流量分流",
            "  - DOMAIN-SUFFIX,netflix.com,📺 视频与大流量分流",
            "  - DOMAIN-SUFFIX,nflxvideo.net,📺 视频与大流量分流",
            "  - DOMAIN-SUFFIX,nflximg.net,📺 视频与大流量分流",
            "  - DOMAIN-SUFFIX,nflxso.net,📺 视频与大流量分流",
            "  - DOMAIN-SUFFIX,twitch.tv,📺 视频与大流量分流",
            "  - DOMAIN-SUFFIX,ttvnw.net,📺 视频与大流量分流",
            "  - DOMAIN-SUFFIX,disneyplus.com,📺 视频与大流量分流",
            "  - DOMAIN-SUFFIX,dssott.com,📺 视频与大流量分流",
            "  - DOMAIN-SUFFIX,bamgrid.com,📺 视频与大流量分流",
            "  - DOMAIN-SUFFIX,vimeo.com,📺 视频与大流量分流",
            "  - DOMAIN-SUFFIX,vimeocdn.com,📺 视频与大流量分流",
        ])
    google_play_proxy_suffixes = (
        "googleapis.cn",
        "google.cn",
        "gstatic.cn",
        "googlecnapps.cn",
        "googledownloads.cn",
        "gvt1-cn.com",
        "gvt2-cn.com",
        "xn--ngstr-lra8j.com",
        "gvt1.com",
        "gvt2.com",
        "ggpht.com",
    )
    for d in google_play_proxy_suffixes:
        if d not in seen_quic_doms:
            rules_lines.append(f"  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,{d})),REJECT")
            seen_quic_doms.add(d)
        rules_lines.append(f"  - DOMAIN-SUFFIX,{d},🚀 节点选择")
    apple_direct_suffixes = (
        "push.apple.com",
        "itunes.apple.com",
        "apps.apple.com",
        "mzstatic.com",
        "phobos.apple.com",
        "updates.cdn-apple.com",
        "updates-http.cdn-apple.com",
        "swcdn.apple.com",
        "appldnld.apple.com",
        "oscdn.apple.com",
        "cds.apple.com",
        "cdsassets.apple.com",
        "download.developer.apple.com",
        "adcdownload.apple.com",
    )
    for d in apple_direct_suffixes:
        rules_lines.append(f"  - DOMAIN-SUFFIX,{d},DIRECT")
    rules_lines.extend([
        "  - RULE-SET,apple,DIRECT",
        "  - RULE-SET,direct,DIRECT",
        "  - RULE-SET,proxy,🚀 节点选择",
        "  - RULE-SET,cncidr,DIRECT,no-resolve",
        "  - GEOIP,CN,DIRECT",
        "  - DST-PORT,3478,⚡ 实时远程直出",
        "  - DST-PORT,5349,⚡ 实时远程直出",
        "  - DST-PORT,19302-19309,⚡ 实时远程直出",
        "  - AND,((NETWORK,UDP),(NOT,((DST-PORT,443))),(IP-CIDR,74.125.0.0/16,no-resolve)),⚡ 实时远程直出",
        "  - AND,((NETWORK,UDP),(NOT,((DST-PORT,443))),(IP-CIDR,142.250.0.0/15,no-resolve)),⚡ 实时远程直出",
        "  - AND,((PROCESS-NAME,language_server),(NETWORK,UDP),(NOT,((DST-PORT,443)))),⚡ 实时远程直出",
        "  - AND,((NETWORK,UDP),(DST-PORT,443)),REJECT",
        "  - MATCH,🚀 节点选择",
    ])

    hedge_port = int((cfg.get("client") or {}).get("hedged_escape_port", 7895))
    listeners_block = ""
    if hedge_port > 0:
        listeners_block = f"""listeners:
  - name: kuroshio-ai-hedge
    type: mixed
    port: {hedge_port}
    listen: 127.0.0.1
    proxy: "🛡️ AI 异构逃生专组"
"""
    tun_enable = bool((cfg.get("client") or {}).get("tun_enable", False))
    tun_enable_yaml = "true" if tun_enable else "false"
    tun_excludes = list(dict.fromkeys(
        [
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "100.64.0.0/10",
            "169.254.0.0/16",
            "224.0.0.0/4",
            "fc00::/7",
            "fe80::/10",
            "ff00::/8",
        ]
        + [f"{ip}/32" for ip in node_v4_ips]
        + [f"{ip}/128" for ip in node_v6_ips]
    ))
    tun_excludes_yaml = "\n".join(f"    - {cidr}" for cidr in tun_excludes)
    bypass_plus = [f"+.{d.lstrip('.')}" for d in (routing.get("direct_bypass_domains") or []) if d]
    lan_plus = [f"+.{s.lstrip('.')}" for s in (routing.get("extra_lan_suffixes") or []) if s]
    lan_set = {s.lower() for s in lan_plus}
    public_bypass_plus: List[str] = []
    lan_bypass_plus: List[str] = []
    for entry in bypass_plus:
        entry_low = entry.lower()
        if entry_low in lan_set:
            continue
        bare = entry[2:]
        if "." in bare:
            public_bypass_plus.append(entry)
        else:
            lan_bypass_plus.append(entry)
    direct_node_fqdns = [d for d in cluster_fqdns if d != dom["edge_fqdn"]]
    skip_domains = list(dict.fromkeys(["Mijia Cloud", "+.push.apple.com"] + direct_node_fqdns))
    fake_ip_filters = list(dict.fromkeys(
        ["+.lan", "+.local", "+.home.arpa", "+.internal", "+.ts.net", "time.*.com", "time.*.apple.com", "time.*.gov", "time.*.edu.cn", "+.ntp.org.cn", "pool.ntp.org", "ntp.*.com"]
        + cluster_fqdns
        + lan_bypass_plus
        + lan_plus
        + [
            "+.msftconnecttest.com",
            "+.msftncsi.com",
            "captive.apple.com",
            "connectivitycheck.gstatic.com",
            "+.stun.*.*",
            "+.stun.*.*.*",
            "stun.*.*",
            "stun.*.*.*",
            "turn.*.*",
            "turn.*.*.*",
            "+.turn.*.*",
            "+.turn.*.*.*",
            "+.turns.goog",
            "stun.l.google.com",
            "stun1.l.google.com",
            "stun2.l.google.com",
            "stun3.l.google.com",
            "stun4.l.google.com",
            "dns.alidns.com",
            "doh.pub",
            "dns.google",
            "cloudflare-dns.com",
            "localhost.ptlogin2.qq.com",
            "localhost.sec.qq.com",
            "localhost.work.weixin.qq.com",
        ]
    ))
    skip_domains_yaml = "\n".join(f'    - "{d}"' for d in skip_domains)
    fake_ip_yaml = "\n".join(f'    - "{d}"' for d in fake_ip_filters)
    ns_policy_overseas_lines = [
        f'    "+.{d}":\n      - https://1.1.1.1/dns-query\n      - https://8.8.8.8/dns-query'
        for d in google_play_proxy_suffixes
    ]
    ns_policy_keys = list(dict.fromkeys(
        ["rule-set:apple", "rule-set:direct", "rule-set:learned-ai-direct"]
        + cluster_fqdns
        + [
            "captive.apple.com",
            "connectivitycheck.gstatic.com",
            "+.msftconnecttest.com",
            "+.msftncsi.com",
        ]
        + [f"+.{d}" for d in apple_direct_suffixes]
        + public_bypass_plus
    ))
    ns_policy_domestic_lines = [
        f'    "{k}":\n      - https://dns.alidns.com/dns-query\n      - https://doh.pub/dns-query'
        for k in ns_policy_keys
    ]
    nameserver_policy_yaml = "\n".join(ns_policy_overseas_lines + ns_policy_domestic_lines)

    rules_hdr_idx = rules_lines.index("rules:")
    deduped_rules = list(dict.fromkeys(rules_lines[rules_hdr_idx + 1 :]))
    rules_lines = rules_lines[: rules_hdr_idx + 1] + deduped_rules

    upstreams = (cfg.get("client") or {}).get("upstream_ports") or [7897]
    default_mixed_port = int(upstreams[0]) if upstreams else 7897
    header = f"""# {cfg['project']['sub_profile_name']} Clash / Mihomo Subscription Template
# Kuroshio-Relay-Mode: {'normal' if has_relays else 'solo'}
# Mode: {'Multi-Relay Pool (' + str(len(cfg['relays'])) + ' relays)' if has_relays else 'Single Landing Node'}
mixed-port: {default_mixed_port}
allow-lan: false
mode: rule
log-level: warning
ipv6: true
unified-delay: true
tcp-concurrent: true
keep-alive-idle: 12
keep-alive-interval: 10
geodata-loader: memconservative
quic-go-disable-ecn: true
quic-go-disable-gso: true
tun:
  enable: {tun_enable_yaml}
  stack: mixed
  auto-route: true
  auto-detect-interface: true
  strict-route: false
  endpoint-independent-nat: true
  dns-hijack:
    - any:53
    - tcp://any:53
  route-exclude-address:
{tun_excludes_yaml}
{listeners_block}
sniffer:
  enable: true
  parse-pure-ip: true
  override-destination: false
  sniff:
    HTTP:
      ports: [80, 8080-8880]
      override-destination: true
    TLS:
      ports: [443, 8443]
      override-destination: true
    QUIC:
      ports: [443, 8443]
  skip-domain:
{skip_domains_yaml}

dns:
  enable: true
  ipv6: false
  enhanced-mode: fake-ip
  cache-algorithm: arc
  respect-rules: true
  follow-rule: true
  direct-nameserver-follow-policy: true
  default-nameserver:
    - 223.5.5.5
    - 119.29.29.29
  proxy-server-nameserver:
    - https://dns.alidns.com/dns-query
    - https://doh.pub/dns-query
  direct-nameserver:
    - https://dns.alidns.com/dns-query
    - https://doh.pub/dns-query
  nameserver:
    - https://1.1.1.1/dns-query
    - https://8.8.8.8/dns-query
  nameserver-policy:
{nameserver_policy_yaml}
  fake-ip-filter:
{fake_ip_yaml}
"""
    return header + "\n" + "\n".join(proxies_lines) + "\n\n" + "\n".join(groups_lines) + "\n\n" + "\n".join(rules_lines) + "\n"


def render_relay_artifacts(cfg: Dict[str, Any], relay: Dict[str, Any], out_dir: Path) -> None:
    dom = cfg["domains"]
    sec = cfg["secrets"]
    land = cfg["landing"]
    rid = relay["id"]
    is_nat_bridge = relay["network_mode"] == "ipv4_nat_bridge"
    land_v6 = land.get("public_ipv6")
    primary_remote = f"[{land_v6}]:443" if (land_v6 and not is_nat_bridge and relay.get("public_ipv6")) else f"{land['public_ipv4']}:443"

    # 1. realm config (pure TCP zero-copy relay)
    listen_bind = "[::]" if relay.get("public_ipv6") else "0.0.0.0"
    realm_cfg = {
        "log": {"level": "warn"},
        "network": {
            "no_tcp": False,
            "use_udp": False,
            "zero_copy": True,
            "fast_open": False,
            "tcp_timeout": 5,
            "tcp_keepalive": 15,
            "tcp_keepalive_probe": 3,
        },
        "endpoints": (
            []
            if is_nat_bridge
            else [
                {"listen": f"{listen_bind}:443", "remote": primary_remote},
                {"listen": f"{listen_bind}:{relay['backup_v4_port']}", "remote": f"{land['public_ipv4']}:443"},
            ]
        ),
    }
    _write_json(out_dir / "etc/kuroshio-relay/realm.json", realm_cfg)

    # 2. relay sing-box config (:10443 direct exit + optional :443/udp hy2->landing bridge for IPv4 NAT relays)
    inbounds: List[Dict[str, Any]] = [
        {
            "type": "vless",
            "tag": "relay-reality-in",
            "listen": "::",
            "listen_port": relay["direct_exit_port"],
            "tcp_fast_open": True,
            "tcp_keep_alive": "15s",
            "tcp_keep_alive_interval": "10s",
            "udp_timeout": "5m",
            "users": [{"name": "kuroshio", "uuid": sec["vless_uuid"], "flow": "xtls-rprx-vision"}],
            "tls": {
                "enabled": True,
                "server_name": dom["relay_floating_fqdn"],
                "reality": {
                    "enabled": True,
                    "handshake": {"server": "127.0.0.1", "server_port": 9443},
                    "private_key": sec["relay_reality_private_key"],
                    "short_id": [sec["relay_reality_short_id"]],
                    "max_time_difference": "3m",
                },
            },
        },
        {
            "type": "hysteria2",
            "tag": "relay-hy2-in",
            "listen": "::",
            "listen_port": relay["direct_exit_port"],
            "udp_timeout": "5m",
            "users": [{"name": "kuroshio", "password": sec["hy2_password"]}],
            "tls": {
                "enabled": True,
                "server_name": dom["relay_floating_fqdn"],
                "alpn": ["h3"],
                "certificate_path": "/etc/sing-box/cert/fullchain.pem",
                "key_path": "/etc/sing-box/cert/privkey.pem",
            },
        },
    ]
    outbounds: List[Dict[str, Any]] = [{"type": "direct", "tag": "direct", "tcp_fast_open": True}]
    rules: List[Dict[str, Any]] = [{"port": [25, 143, 585], "action": "reject"}]

    if is_nat_bridge:
        bridge_users = [
            {"name": "kuroshio", "uuid": sec["vless_uuid"], "flow": "xtls-rprx-vision"},
            {"name": "kuroshio-warp", "uuid": sec["warp_uuid"], "flow": "xtls-rprx-vision"},
        ]
        bridge_tls = {
            "enabled": True,
            "server_name": dom["landing_fqdn"],
            "reality": {
                "enabled": True,
                "handshake": {"server": "127.0.0.1", "server_port": 9443},
                "private_key": sec["landing_reality_private_key"],
                "short_id": [sec["landing_reality_short_id"]],
                "max_time_difference": "3m",
            },
        }
        bridge_inbounds = ["relay-vless-bridge-in", "relay-hy2-bridge-in"]
        inbounds.append({
            "type": "vless",
            "tag": "relay-vless-bridge-in",
            "listen": "0.0.0.0",
            "listen_port": 443,
            "tcp_fast_open": True,
            "tcp_keep_alive": "15s",
            "tcp_keep_alive_interval": "10s",
            "udp_timeout": "5m",
            "users": bridge_users,
            "tls": bridge_tls,
        })
        backup_port = int(relay["backup_v4_port"])
        if backup_port != 443:
            bridge_inbounds.append("relay-vless-backup-bridge-in")
            inbounds.append({
                "type": "vless",
                "tag": "relay-vless-backup-bridge-in",
                "listen": "0.0.0.0",
                "listen_port": backup_port,
                "tcp_fast_open": True,
                "tcp_keep_alive": "15s",
                "tcp_keep_alive_interval": "10s",
                "udp_timeout": "5m",
                "users": bridge_users,
                "tls": bridge_tls,
            })
        inbounds.append({
            "type": "hysteria2",
            "tag": "relay-hy2-bridge-in",
            "listen": "0.0.0.0",
            "listen_port": 443,
            "udp_timeout": "5m",
            "users": [{"name": "kuroshio", "password": sec["hy2_password"]}],
            "tls": {
                "enabled": True,
                "server_name": dom["landing_fqdn"],
                "alpn": ["h3"],
                "certificate_path": "/etc/sing-box/cert/landing-fullchain.pem",
                "key_path": "/etc/sing-box/cert/landing-privkey.pem",
            },
        })
        outbounds.append({
            "type": "vless",
            "tag": "landing-reality-out",
            "server": land["public_ipv4"],
            "server_port": 443,
            "uuid": sec["vless_uuid"],
            "flow": "xtls-rprx-vision",
            "tcp_fast_open": False,
            "tcp_keep_alive": "15s",
            "tcp_keep_alive_interval": "10s",
            "tls": {
                "enabled": True,
                "server_name": dom["landing_fqdn"],
                "utls": {"enabled": True, "fingerprint": "safari"},
                "reality": {
                    "enabled": True,
                    "public_key": sec["landing_reality_public_key"],
                    "short_id": sec["landing_reality_short_id"],
                },
            },
        })
        rules.insert(0, {"inbound": bridge_inbounds, "outbound": "landing-reality-out"})

    _write_json(out_dir / "etc/sing-box/config.json", {
        "log": {"level": "warn", "timestamp": True},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {"rules": rules, "final": "direct"},
    })

    # 3. loopback nginx (9443) for REALITY self-steal + /bw-probe.bin + /__kuroshio_netstat
    relay_server_names = {dom["relay_floating_fqdn"], relay["fqdn"], dom["relay_floating_v6_fqdn"]}
    landing_sni_block = ""
    if is_nat_bridge and dom["landing_fqdn"] not in relay_server_names:
        landing_sni_block = f"""
server {{
    listen 127.0.0.1:9443 ssl http2;
    server_name {dom['landing_fqdn']};
    ssl_certificate /etc/sing-box/cert/landing-fullchain.pem;
    ssl_certificate_key /etc/sing-box/cert/landing-privkey.pem;
    ssl_protocols TLSv1.3;
    access_log off;

    root /var/www/kuroshio-relay;
    index index.html;

    location / {{ try_files $uri $uri/ /index.html; }}
}}
"""
    _write_text(out_dir / "etc/nginx/conf.d/relay-local.conf", f"""server {{
    listen 127.0.0.1:9443 ssl http2 default_server;
    server_name _;
    ssl_reject_handshake on;
}}

server {{
    listen 127.0.0.1:9443 ssl http2;
    server_name {dom['relay_floating_fqdn']} {relay['fqdn']} {dom['relay_floating_v6_fqdn']};
    ssl_certificate /etc/sing-box/cert/fullchain.pem;
    ssl_certificate_key /etc/sing-box/cert/privkey.pem;
    ssl_protocols TLSv1.3;
    access_log off;

    root /var/www/kuroshio-relay;
    index index.html;

    location = /bw-probe.bin {{
        gzip off;
        add_header Cache-Control "no-store, no-cache, must-revalidate, max-age=0" always;
        try_files /bw-probe.bin =404;
    }}

    location = /__kuroshio_quic_probe {{
        proxy_pass http://127.0.0.1:9449;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_read_timeout 5s;
    }}

    location = /__kuroshio_netstat {{
        proxy_pass http://127.0.0.1:9449;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_read_timeout 5s;
    }}

    location / {{ try_files $uri $uri/ /index.html; }}
}}
{landing_sni_block}""")

    # 4. relay nftables (UDP 443 DNAT to landing for dual-stack relays, pure accept for NAT bridge)
    nat_block = ""
    if not is_nat_bridge:
        dnat_rules = [f"        ip daddr != 127.0.0.0/8 udp dport 443 dnat ip to {land['public_ipv4']}:443"]
        if land_v6 and relay.get("public_ipv6"):
            dnat_rules.append(f"        ip6 daddr != ::1 udp dport 443 dnat ip6 to [{land_v6}]:443")
        nat_block = f"""
table inet nat {{
    chain prerouting {{
        type nat hook prerouting priority dstnat; policy accept;
{chr(10).join(dnat_rules)}
    }}
    chain postrouting {{
        type nat hook postrouting priority srcnat; policy accept;
        udp dport 443 masquerade
    }}
}}
"""
    nat_flush = "table inet nat\nflush table inet nat\n" if not is_nat_bridge else ""
    forward_rules = (
        "        type filter hook forward priority 0; policy drop;\n"
        if is_nat_bridge
        else (
            "        type filter hook forward priority 0; policy drop;\n"
            "        ct state established,related accept\n"
            "        ct state invalid drop\n"
            "        ct status dnat meta l4proto udp th dport 443 accept\n"
        )
    )
    _write_text(out_dir / "etc/nftables.conf", f"""#!/usr/sbin/nft -f
# Relay node: {rid} (mode={relay['network_mode']})
table inet raw
flush table inet raw
table inet filter
flush table inet filter
{nat_flush}
table inet raw {{
    chain prerouting {{
        type filter hook prerouting priority raw; policy accept;
        iifname "lo" notrack
    }}
    chain output {{
        type filter hook output priority raw; policy accept;
        oifname "lo" notrack
    }}
}}

table inet filter {{
    set ssh_rl_v4 {{
        type ipv4_addr
        size 4096
        flags dynamic,timeout
        timeout 2m
    }}
    set ssh_rl_v6 {{
        type ipv6_addr
        size 4096
        flags dynamic,timeout
        timeout 2m
    }}

    chain input {{
        type filter hook input priority 0; policy drop;
        iifname "lo" accept
        meta nfproto ipv4 tcp flags syn / syn,rst tcp option maxseg size > 1360 tcp option maxseg size set 1360
        meta nfproto ipv6 tcp flags syn / syn,rst tcp option maxseg size > 1340 tcp option maxseg size set 1340
        ct state established,related accept
        ct state invalid drop
        ip protocol icmp icmp type echo-request limit rate 20/second burst 40 packets accept
        ip protocol icmp icmp type echo-request drop
        ip protocol icmp accept
        ip6 nexthdr ipv6-icmp icmpv6 type echo-request limit rate 20/second burst 40 packets accept
        ip6 nexthdr ipv6-icmp icmpv6 type echo-request drop
        ip6 nexthdr ipv6-icmp accept
        meta nfproto ipv4 tcp dport {int(relay['hardened_ssh_port'])} ct state new add @ssh_rl_v4 {{ ip saddr limit rate over 10/minute burst 15 packets }} drop
        meta nfproto ipv6 tcp dport {int(relay['hardened_ssh_port'])} ct state new add @ssh_rl_v6 {{ ip6 saddr limit rate over 10/minute burst 15 packets }} drop
        tcp dport {int(relay['hardened_ssh_port'])} accept
        tcp dport {{ 443, {int(relay['direct_exit_port'])}, {int(relay['backup_v4_port'])} }} accept
        udp dport {{ 443, {int(relay['direct_exit_port'])} }} accept
    }}
    chain forward {{
{forward_rules}    }}
    chain output {{
        type filter hook output priority 0; policy accept;
        oifname "lo" accept
        meta nfproto ipv4 tcp flags syn / syn,rst tcp option maxseg size > 1360 tcp option maxseg size set 1360
        meta nfproto ipv6 tcp flags syn / syn,rst tcp option maxseg size > 1340 tcp option maxseg size set 1340
    }}
}}
{nat_block}""")
    exec_stop_nat = "; /usr/sbin/nft delete table inet nat 2>/dev/null || true" if not is_nat_bridge else ""
    _write_text(out_dir / "etc/systemd/system/ssh.service.d/oom.conf", """[Service]
OOMScoreAdjust=-1000
""")
    _write_text(out_dir / "etc/systemd/system/nftables.service.d/override.conf", f"""[Unit]
OnFailure=vps-alert@%N.service

[Service]
ExecStop=
ExecStop=/bin/sh -c "/usr/sbin/nft delete table inet raw 2>/dev/null || true; /usr/sbin/nft delete table inet filter 2>/dev/null || true{exec_stop_nat}"
""")
    _write_text(out_dir / "etc/fail2ban/jail.d/99-kuroshio-sshd.conf", f"""[sshd]
enabled = true
port = {int(relay['hardened_ssh_port'])}
backend = systemd
journalmatch = _SYSTEMD_UNIT=ssh.service + _COMM=sshd + _COMM=sshd-session
""")
    _write_text(out_dir / "etc/sysctl.d/99-zz-kuroshio-relay.conf", """net.ipv4.tcp_mtu_probing = 0
net.ipv4.tcp_reordering = 40
""")
    if not relay.get("public_ipv6"):
        _write_text(out_dir / "etc/systemd/system/systemd-networkd-wait-online.service.d/99-kuroshio-ipv4.conf", """[Service]
ExecStart=
ExecStart=/lib/systemd/systemd-networkd-wait-online --any --operational-state=routable
""")


    # 5. systemd units for relay Realm, sing-box, and loopback probe agent
    _write_text(out_dir / "etc/systemd/system/kuroshio-relay.service", """[Unit]
Description=Kuroshio Pure-TCP Zero-Copy Relay (Realm)
Wants=network-online.target nftables.service
After=network-online.target nftables.service

[Service]
Type=simple
DynamicUser=yes
ExecStart=/usr/local/bin/realm -c /etc/kuroshio-relay/realm.json
Restart=always
RestartSec=2s
OOMScoreAdjust=-900
LimitNOFILE=1048576
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX

[Install]
WantedBy=multi-user.target
""")
    _write_text(out_dir / "etc/systemd/system/kuroshio-singbox.service", """[Unit]
Description=Kuroshio Relay sing-box Direct Exit & Bridge
Wants=network-online.target nftables.service
After=network-online.target nftables.service

[Service]
Type=simple
User=sing-box
Group=sing-box
ExecStart=/usr/local/bin/sing-box run -c /etc/sing-box/config.json
Restart=always
RestartSec=2s
OOMScoreAdjust=-700
LimitNOFILE=1048576
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
LogFilterPatterns=~(REALITY: processed invalid connection|canceled by remote with error code 0|mux connection closed: read frame header: EOF|connection upload closed: (unexpected EOF|ws closed:|stream error: stream ID [0-9]+; NO_ERROR))

[Install]
WantedBy=multi-user.target
""")
    _write_text(out_dir / "etc/systemd/system/kuroshio-relay-probe.service", """[Unit]
Description=Kuroshio Relay Loopback Probe & NIC Counter Agent
After=network.target

[Service]
Type=simple
User=kuroshio-probe
Group=kuroshio-probe
ExecStart=/usr/bin/python3 /usr/local/bin/kuroshio-relay-probe.py
LoadCredential=probe_token:/etc/kuroshio/probe-token
Restart=always
RestartSec=2s
OOMScoreAdjust=-100
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX

[Install]
WantedBy=multi-user.target
""")


def render_client_config_json(cfg: Dict[str, Any]) -> Dict[str, Any]:
    dom = cfg["domains"]
    sec = cfg["secrets"]
    cli = cfg["client"]
    con = cfg["console"]
    hub_cfg = cfg.get("hub") or {}
    out: Dict[str, Any] = {
        "brand_name": cfg["project"]["brand_name"],
        "cluster_label": cfg["landing"]["label"],
        "base_domain": dom["base_domain"],
        "edge_host": dom["edge_fqdn"],
        "landing_host": dom["landing_fqdn"],
        "console_base_url": f"https://{dom['edge_fqdn']}{con['base_path']}",
        "console_urls": [
            f"https://{dom['edge_fqdn']}{con['base_path']}",
            f"https://{dom['landing_fqdn']}{con['base_path']}",
        ],
        "sub_url_cf": f"https://{dom['edge_fqdn']}/sub/{sec['sub_token']}/clash.yaml",
        "sub_url_direct": f"https://{dom['landing_fqdn']}/sub/{sec['sub_token']}/clash.yaml",
        "api_bearer_token": sec["ai_learner_token"],
        "smart_proxy_port": cli["smart_proxy_port"],
        "ai_accel_port": cli["ai_accel_port"],
        "hedged_escape_port": cli["hedged_escape_port"],
        "hedge_delay_sec": cli["hedge_delay_sec"],
        "tun_enable": bool(cli.get("tun_enable", False)),
        "upstream_ports": cli["upstream_ports"],
        "extra_no_proxy": cli["extra_no_proxy"],
        "route_aliases": dict(cli.get("route_aliases") or {
            "anthropic": "api.anthropic.com:443",
            "openai": "api.openai.com:443",
        }),
        "cf_probe_seeds": list(dict.fromkeys(
            cfg["cloudflare"]["preferred_seeds_ct"]
            + cfg["cloudflare"]["preferred_seeds_cmcc"]
            + cfg["cloudflare"]["preferred_seeds_cu"]
        )),
    }
    if hub_cfg.get("enabled") and hub_cfg.get("url"):
        out["hub_url"] = str(hub_cfg["url"])
    return out


def render_all(cfg: Dict[str, Any], out_root: Path) -> Dict[str, Any]:
    """Render complete Landing, 0..N Relays, Console, and Client config trees."""
    landing_dir = out_root / "landing"
    runtime_cfg = render_cluster_runtime_json(cfg)
    console_cfg = render_console_config_json(cfg)

    _write_json(landing_dir / "etc/kuroshio/cluster-runtime.json", runtime_cfg)
    _write_json(landing_dir / "etc/kuroshio/console-config.json", console_cfg)
    if (cfg.get("hub") or {}).get("enabled"):
        _write_json(landing_dir / "etc/kuroshio/hub-client-profile.json", render_hub_client_profile(cfg))
    _write_json(landing_dir / "etc/sing-box/config.json", render_landing_singbox_config(cfg))
    _write_text(landing_dir / "etc/sing-box/clash-template.yaml", render_clash_template(cfg))
    _write_text(landing_dir / "etc/nginx/conf.d/kuroshio-landing.conf", render_landing_nginx_conf(cfg))
    _write_text(landing_dir / "etc/nginx/snippets/china-isp-geo.conf", render_default_isp_geo_snippet())
    _write_text(landing_dir / "etc/nftables.conf", render_landing_nftables(cfg))
    _write_text(landing_dir / "etc/systemd/system/ssh.service.d/oom.conf", """[Service]
OOMScoreAdjust=-1000
""")
    _write_text(landing_dir / "etc/systemd/system/sing-box.service.d/oom.conf", """[Unit]
OnFailure=vps-alert@%N.service

[Service]
OOMScoreAdjust=-800
LimitNOFILE=1048576
MemoryHigh=1024M
MemoryMax=1400M
LogFilterPatterns=~(REALITY: processed invalid connection|canceled by remote with error code 0|mux connection closed: read frame header: EOF|inbound/vless\\[vless-ws-in\\]: process connection from .*: (unexpected )?EOF$|connection upload closed: (unexpected EOF|ws closed:|stream error: stream ID [0-9]+; NO_ERROR))
""")
    _write_text(landing_dir / "etc/systemd/system/unbound.service.d/oom.conf", """[Unit]
OnFailure=vps-alert@%N.service

[Service]
OOMScoreAdjust=-600
MemoryHigh=96M
MemoryMax=160M
""")
    _write_text(landing_dir / "etc/systemd/system/nginx.service.d/oom.conf", """[Unit]
OnFailure=vps-alert@%N.service

[Service]
OOMScoreAdjust=-500
MemoryHigh=256M
MemoryMax=384M
""")
    _write_text(landing_dir / "etc/systemd/system/fail2ban.service.d/oom.conf", """[Service]
OOMScoreAdjust=-300
MemoryHigh=128M
MemoryMax=256M
""")
    _write_text(landing_dir / "etc/systemd/system/vps-alert@.service", """[Unit]
Description=Kuroshio Systemd Failure Alert Handler (%i)
After=network-online.target

[Service]
Type=oneshot
TimeoutStartSec=55s
ExecStart=/usr/bin/python3 -c 'import os,subprocess,sys; u=sys.argv[1][:-8] if sys.argv[1].endswith(".service") else sys.argv[1]; s="/usr/local/bin/kuroshio-notify.py"; os.path.isfile(s) and subprocess.run([sys.executable,s,"--level","crit",f"服务异常: {u}",f"systemd unit {u} entered failed state."],check=False); sys.exit(0)' "%i"
""")
    _write_text(landing_dir / "etc/systemd/system/nftables.service.d/override.conf", """[Unit]
OnFailure=vps-alert@%N.service

[Service]
ExecStop=
ExecStop=/bin/sh -c "/usr/sbin/nft delete table inet raw 2>/dev/null || true; /usr/sbin/nft delete table inet filter 2>/dev/null || true; /usr/sbin/nft delete table inet nat 2>/dev/null || true"
""")

    # Sysctl turbo & hardening
    landing_ssh_port = int(cfg["landing"]["hardened_ssh_port"])
    _write_text(landing_dir / "etc/sysctl.d/99-kuroshio-turbo.conf", f"""net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.core.rmem_default = 1048576
net.core.wmem_default = 1048576
net.core.netdev_max_backlog = 16384
net.core.somaxconn = 8192
net.core.netdev_budget = 600
net.core.netdev_budget_usecs = 8000
net.core.rps_sock_flow_entries = 32768
net.core.optmem_max = 65536
net.ipv4.tcp_rmem = 4096 262144 16777216
net.ipv4.tcp_wmem = 4096 131072 16777216
net.ipv4.udp_rmem_min = 16384
net.ipv4.udp_wmem_min = 16384
net.ipv4.tcp_fastopen = 3
net.ipv4.tcp_mtu_probing = 0
net.ipv4.tcp_base_mss = 1360
net.ipv4.tcp_slow_start_after_idle = 0
net.ipv4.tcp_thin_linear_timeouts = 1
net.ipv4.tcp_ecn = 2
net.ipv4.tcp_recovery = 1
net.ipv4.tcp_sack = 1
net.ipv4.tcp_dsack = 1
net.ipv4.tcp_early_retrans = 3
net.ipv4.tcp_reordering = 40
net.ipv4.tcp_retries2 = 15
net.ipv4.tcp_syn_retries = 3
net.ipv4.tcp_synack_retries = 2
net.ipv4.tcp_fin_timeout = 15
net.ipv4.tcp_max_syn_backlog = 8192
net.ipv4.ip_local_port_range = 10240 65535
net.ipv4.ip_local_reserved_ports = {landing_ssh_port}
net.ipv4.tcp_notsent_lowat = 131072
net.ipv4.tcp_autocorking = 0
net.ipv4.tcp_no_metrics_save = 1
net.ipv4.tcp_keepalive_time = 20
net.ipv4.tcp_keepalive_intvl = 10
net.ipv4.tcp_keepalive_probes = 3
net.netfilter.nf_conntrack_max = 131072
net.netfilter.nf_conntrack_tcp_timeout_established = 3600
net.netfilter.nf_conntrack_tcp_timeout_time_wait = 30
net.netfilter.nf_conntrack_tcp_timeout_close_wait = 30
net.netfilter.nf_conntrack_tcp_timeout_fin_wait = 30
net.netfilter.nf_conntrack_udp_timeout = 60
net.netfilter.nf_conntrack_udp_timeout_stream = 180
vm.swappiness = 10
vm.vfs_cache_pressure = 50
vm.stat_interval = 10
""")
    _write_text(landing_dir / "etc/sysctl.d/99-kuroshio-hardening.conf", """net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0
net.ipv4.tcp_rfc1337 = 1
kernel.kptr_restrict = 1
kernel.yama.ptrace_scope = 1
net.core.bpf_jit_harden = 2
""")
    _write_text(landing_dir / "etc/fail2ban/jail.d/99-kuroshio-sshd.conf", f"""[sshd]
enabled = true
port = {landing_ssh_port}
backend = systemd
journalmatch = _SYSTEMD_UNIT=ssh.service + _COMM=sshd + _COMM=sshd-session
""")

    if cfg["landing"]["enable_unbound_dot"]:
        _write_text(landing_dir / "etc/unbound/unbound.conf.d/99-kuroshio.conf", """server:
    interface: 127.0.0.1
    port: 5353
    num-threads: 2
    so-reuseport: yes
    so-rcvbuf: 4m
    so-sndbuf: 4m
    num-queries-per-thread: 4096
    outgoing-range: 8192
    outgoing-num-tcp: 128
    incoming-num-tcp: 128
    tcp-idle-timeout: 120000
    max-reuse-tcp-queries: 200
    aggressive-nsec: yes
    infra-keep-probing: yes
    do-ip4: yes
    do-ip6: yes
    do-udp: yes
    do-tcp: yes
    prefetch: yes
    prefetch-key: yes
    cache-min-ttl: 300
    serve-expired: yes
    serve-expired-ttl: 86400
    serve-expired-reply-ttl: 30
    serve-expired-client-timeout: 0
    minimal-responses: yes
    harden-glue: yes
    hide-identity: yes
    hide-version: yes
    msg-cache-size: 32m
    rrset-cache-size: 64m
    tls-cert-bundle: /etc/ssl/certs/ca-certificates.crt

forward-zone:
    name: "."
    forward-tls-upstream: yes
    forward-addr: 1.1.1.1@853#cloudflare-dns.com
    forward-addr: 1.0.0.1@853#cloudflare-dns.com
    forward-addr: 8.8.4.4@853#dns.google
    forward-addr: 9.9.9.9@853#dns.quad9.net
""")

    # Console systemd unit
    _write_text(landing_dir / "etc/systemd/system/kuroshio-console.service", f"""[Unit]
Description={cfg['project']['brand_name']} Ops Console (Pure-Rust Static Loopback Backend)
After=network.target

[Service]
Type=simple
Environment=KUROSHIO_CONSOLE_CONFIG=/etc/kuroshio/console-config.json
ExecStart=/usr/local/bin/kuroshio-console
Restart=always
RestartSec=2s
OOMScoreAdjust=-200
MemoryHigh=32M
MemoryMax=64M
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=read-only
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
ReadWritePaths=/var/lib/kuroshio /run/lock -/run/kuroshio-probe /var/log /var/www/kuroshio-site

[Install]
WantedBy=multi-user.target
""")

    # Privileged root oneshot updater triggered via PathExists
    _write_text(landing_dir / "etc/systemd/system/kuroshio-self-update.service", """[Unit]
Description=Kuroshio Self-Updater (Root Privileged One-Shot)
After=network-online.target
Wants=network-online.target
OnFailure=vps-alert@%N.service

[Service]
Type=oneshot
TimeoutStartSec=300s
ExecStart=/usr/bin/python3 /usr/local/bin/kuroshio-self-update.py --apply --trigger-file /var/lib/kuroshio/update-trigger.json
""")
    _write_text(landing_dir / "etc/systemd/system/kuroshio-self-update.path", """[Unit]
Description=Watch Kuroshio Console Online Update Trigger

[Path]
PathExists=/var/lib/kuroshio/update-trigger.json
Unit=kuroshio-self-update.service

[Install]
WantedBy=multi-user.target
""")

    # Privileged root oneshot settings sync triggered via PathExists
    _write_text(landing_dir / "etc/systemd/system/kuroshio-settings-sync.service", """[Unit]
Description=Kuroshio Personal Settings sing-box Sync (Root One-Shot)
After=network-online.target
Wants=network-online.target
OnFailure=vps-alert@%N.service

[Service]
Type=oneshot
TimeoutStartSec=45s
ExecStart=/usr/bin/python3 /usr/local/bin/anti-cn-guard.py --sync-settings --trigger-file /var/lib/kuroshio/settings-sync.trigger
""")
    _write_text(landing_dir / "etc/systemd/system/kuroshio-settings-sync.path", """[Unit]
Description=Watch Kuroshio Console Personal Settings Sync Trigger

[Path]
PathExists=/var/lib/kuroshio/settings-sync.trigger
Unit=kuroshio-settings-sync.service

[Install]
WantedBy=multi-user.target
""")

    _write_text(landing_dir / "etc/tmpfiles.d/kuroshio.conf", "d /run/kuroshio-probe 0755 root root -\n")

    # Timers & services for landing agents (runs in solo mode too for China 3-ISP return RTT probes)
    _write_text(landing_dir / "etc/systemd/system/relay-watchdog.service", """[Unit]
Description=Kuroshio Tiered Relay Pool Watchdog & 3-ISP Return RTT Probe
After=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 /usr/local/bin/relay-watchdog.py
TimeoutStartSec=180s
OOMScoreAdjust=300
RuntimeDirectory=kuroshio-probe
RuntimeDirectoryPreserve=yes
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ReadWritePaths=/var/lib/kuroshio /var/log /run/lock -/run/kuroshio-probe /var/www/kuroshio-site
""")
    _write_text(landing_dir / "etc/systemd/system/relay-watchdog.timer", """[Unit]
Description=Run Kuroshio Relay Watchdog every 2 minutes

[Timer]
OnBootSec=90s
OnUnitActiveSec=2min
RandomizedDelaySec=10s
Persistent=true

[Install]
WantedBy=timers.target
""")

    cf_hours = max(1, int(cfg["cloudflare"]["preferred_update_interval_hours"]))
    _write_text(landing_dir / "etc/systemd/system/update-cf-sub.service", """[Unit]
Description=Kuroshio 3-ISP Cloudflare Preferred IP & Subscription Updater
After=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 /usr/local/bin/update-cf-sub.py
TimeoutStartSec=240s
""")
    _write_text(landing_dir / "etc/systemd/system/update-cf-sub.timer", f"""[Unit]
Description=Run Kuroshio CF Preferred Updater every {cf_hours}h

[Timer]
OnBootSec=3min
OnUnitActiveSec={cf_hours}h
Persistent=true

[Install]
WantedBy=timers.target
""")

    if cfg["anti_cn"]["enabled"]:
        ac_h = max(1, int(cfg["anti_cn"]["check_interval_hours"]))
        _write_text(landing_dir / "etc/systemd/system/anti-cn-guard.service", """[Unit]
Description=Kuroshio Anti-CN Geo-Poisoning Guard
After=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 /usr/local/bin/anti-cn-guard.py
TimeoutStartSec=120s
""")
        _write_text(landing_dir / "etc/systemd/system/anti-cn-guard.timer", f"""[Unit]
Description=Run Kuroshio Anti-CN Guard every {ac_h}h

[Timer]
OnBootSec=2min
OnUnitActiveSec={ac_h}h
Persistent=true

[Install]
WantedBy=timers.target
""")

    if cfg["landing"].get("enable_ai_egress_warmer", True):
        _write_text(landing_dir / "etc/systemd/system/ai-egress-warmer.service", """[Unit]
Description=Kuroshio AI Egress DNS & TLS 1.3 Session Warmer
After=network-online.target
OnFailure=vps-alert@%N.service

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 /usr/local/bin/ai-egress-warmer.py
TimeoutStartSec=60s
OOMScoreAdjust=300
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ReadOnlyPaths=/etc/kuroshio /var/lib/kuroshio
""")
        _write_text(landing_dir / "etc/systemd/system/ai-egress-warmer.timer", """[Unit]
Description=Run Kuroshio AI Egress Warmer every 150s

[Timer]
OnBootSec=60s
OnUnitActiveSec=150s
RandomizedDelaySec=5s
AccuracySec=5s
Persistent=true

[Install]
WantedBy=timers.target
""")

    for relay in cfg["relays"]:
        render_relay_artifacts(cfg, relay, out_root / "relays" / relay["id"])

    _write_json(out_root / "client/client-config.json", render_client_config_json(cfg))

    return {
        "out_root": str(out_root),
        "mode": "multi-relay" if cfg["relays"] else "single-node",
        "relay_ids": [r["id"] for r in cfg["relays"]],
    }
