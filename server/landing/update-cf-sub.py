#!/usr/bin/env python3
"""Kuroshio 3-ISP Cloudflare Preferred IP Selector & Atomic Subscription Publisher.

Reads /etc/kuroshio/cluster-runtime.json and /etc/sing-box/clash-template.yaml.
Works cleanly in BOTH 0-relay (Single Landing) and 1..N-relay (Multi-Relay Pool) modes.
Publishes 8 atomic files under paths.sub_dir:
  clash.yaml, clash-ct.yaml, clash-cmcc.yaml, clash-cu.yaml
  nodes.txt,  nodes-ct.txt,  nodes-cmcc.txt,  nodes-cu.txt
"""

import argparse
import base64
import concurrent.futures
import fcntl
import json
import os
import re
import socket
import ssl
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

RUNTIME_CFG_PATH = Path(os.environ.get("KUROSHIO_RUNTIME_CONFIG", "/etc/kuroshio/cluster-runtime.json"))
LOCK_PATH = Path(os.environ.get("KUROSHIO_LOCK_PATH", "/run/lock/kuroshio-update-cf-sub.lock"))
LIB_DIR = Path(os.environ.get("KUROSHIO_LIB_DIR", "/usr/local/lib/kuroshio"))
TELEMETRY_TTL_SEC = 86400


def load_json(path: Path, default: Any) -> Any:
    try:
        if path.is_file():
            return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        pass
    return default


def atomic_write_text(path: Path, content: str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(content, encoding="utf-8")
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def probe_cf_edge_ip(ip: str, edge_fqdn: str, ws_path: str, timeout: float = 3.0) -> Tuple[bool, float]:
    """Verify IP serves our edge origin via X-Kuroshio-Probe: 1 -> 204."""
    ctx = ssl.create_default_context()
    t0 = time.monotonic()
    try:
        with socket.create_connection((ip, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=edge_fqdn) as ssock:
                ssock.settimeout(timeout)
                req = (
                    f"GET {ws_path} HTTP/1.1\r\n"
                    f"Host: {edge_fqdn}\r\n"
                    f"X-Kuroshio-Probe: 1\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii")
                ssock.sendall(req)
                first = ssock.recv(256).decode("ascii", errors="ignore").splitlines()
                rtt = round((time.monotonic() - t0) * 1000.0, 1)
                if first and (" 204 " in first[0] or " 200 " in first[0]):
                    return True, rtt
                return False, rtt
    except Exception:
        return False, 9999.0


def prefix_16(ip: str) -> str:
    parts = ip.split(".")
    return ".".join(parts[:2]) if len(parts) == 4 else ip


MAX_VALID_CLIENT_RTT_MS = float(os.environ.get("KUROSHIO_MAX_CLIENT_RTT_MS", "1200.0"))
UNVERIFIED_SEED_PENALTY_MS = 350.0


def score_cf_candidates(
    candidates: List[str],
    probe_cache: Dict[str, Tuple[bool, float]],
    client_rtt: Dict[str, float],
) -> List[Tuple[str, float]]:
    """Rank reachable Cloudflare IPs, always preferring healthy client-verified latency over origin-only seeds."""
    valid_client_rtt: Dict[str, float] = {}
    for ip, rtt in (client_rtt or {}).items():
        try:
            rv = float(rtt)
        except (TypeError, ValueError):
            continue
        if 0 < rv <= MAX_VALID_CLIENT_RTT_MS:
            valid_client_rtt[ip] = rv
    has_client = bool(valid_client_rtt)
    scored: List[Tuple[str, float]] = []
    for ip in list(dict.fromkeys(list(valid_client_rtt.keys()) + list(candidates))):
        ok, origin_rtt = probe_cache.get(ip, (False, 9999.0))
        if not ok:
            continue
        if ip in valid_client_rtt:
            score = valid_client_rtt[ip]
        elif has_client:
            score = UNVERIFIED_SEED_PENALTY_MS + float(origin_rtt)
        else:
            score = float(origin_rtt)
        scored.append((ip, score))
    return scored


def pick_4_diverse_slots(scored: List[Tuple[str, float]], fallback_seeds: List[str]) -> List[Dict[str, Any]]:
    """Select S1-S3 fastest + S4 cross-/16 backup slot."""
    ordered = [ip for ip, _ in sorted(scored, key=lambda x: x[1])]
    rtt_map = {ip: rtt for ip, rtt in scored}
    pool = list(dict.fromkeys(ordered + fallback_seeds))
    while len(pool) < 4:
        pool.append(fallback_seeds[0] if fallback_seeds else "172.64.229.50")

    slots: List[str] = pool[:3]
    used_p16 = {prefix_16(ip) for ip in slots}
    s4 = next((ip for ip in pool[3:] if prefix_16(ip) not in used_p16), pool[3])
    slots.append(s4)

    labels = ["优选主力 1", "优选主力 2", "优选保底 3", "跨 /16 BGP 灾备 4"]
    return [
        {"slot": f"S{i+1}", "ip": ip, "rtt_ms": rtt_map.get(ip, -1.0), "label": labels[i]}
        for i, ip in enumerate(slots)
    ]


def substitute_cf_slots_in_yaml(template_yaml: str, ips: List[str]) -> str:
    """Replace the 4 CF preferred WS proxy server IPs sequentially in template YAML."""
    out_lines: List[str] = []
    cf_idx = 0
    expect_server = False
    for line in template_yaml.splitlines():
        if "CF优选" in line and "name:" in line:
            expect_server = True
            out_lines.append(line)
            continue
        if expect_server and re.match(r"^\s+server:\s+", line) and cf_idx < len(ips):
            indent = line[: len(line) - len(line.lstrip())]
            out_lines.append(f"{indent}server: {ips[cf_idx]}")
            cf_idx += 1
            expect_server = False
            continue
        out_lines.append(line)
    return "\n".join(out_lines) + "\n"


def substitute_relay_tier_in_yaml(
    yaml_text: str,
    relay_floating_fqdn: str,
    active_relay: Optional[Dict[str, Any]],
    relay_mode: str,
) -> str:
    """Update # Kuroshio-Relay-Mode header and active relay Hysteria2 Brutal up/down rates."""
    if re.search(r"(?m)^#\s*Kuroshio-Relay-Mode:.*$", yaml_text):
        yaml_text = re.sub(
            r"(?m)^#\s*Kuroshio-Relay-Mode:.*$",
            f"# Kuroshio-Relay-Mode: {relay_mode}",
            yaml_text,
            count=1,
        )
    else:
        yaml_text = f"# Kuroshio-Relay-Mode: {relay_mode}\n" + yaml_text

    if not active_relay or not relay_floating_fqdn:
        return yaml_text

    r_up = int(active_relay.get("hy2_up_mbps", 40))
    r_down = int(active_relay.get("hy2_down_mbps", 100))

    lines = yaml_text.splitlines()
    out: List[str] = []
    in_proxies = False
    cur_type = ""
    cur_server = ""
    for line in lines:
        if line.startswith("proxies:"):
            in_proxies = True
            cur_type = ""
            cur_server = ""
            out.append(line)
            continue
        if in_proxies and line and not line.startswith(" ") and not line.startswith("#"):
            in_proxies = False
            cur_type = ""
            cur_server = ""
            out.append(line)
            continue
        if in_proxies:
            if re.match(r"^\s{2}-\s+name:\s*", line):
                cur_type = ""
                cur_server = ""
                out.append(line)
                continue
            m_type = re.match(r"^\s+type:\s*(\S+)", line)
            if m_type:
                cur_type = m_type.group(1).strip().strip("\"'").lower()
                out.append(line)
                continue
            m_srv = re.match(r"^\s+server:\s*(\S+)", line)
            if m_srv:
                cur_server = m_srv.group(1).strip().strip("\"'").lower()
                out.append(line)
                continue
            if cur_type == "hysteria2" and cur_server == relay_floating_fqdn.lower():
                m_up = re.match(r"^(\s+up:\s*).*$", line)
                if m_up:
                    out.append(f'{m_up.group(1)}"{r_up} Mbps"')
                    continue
                m_dn = re.match(r"^(\s+down:\s*).*$", line)
                if m_dn:
                    out.append(f'{m_dn.group(1)}"{r_down} Mbps"')
                    continue
        out.append(line)
    return "\n".join(out) + "\n"


def resolve_active_relay(rt: Dict[str, Any], state_dir: Path) -> Tuple[Optional[Dict[str, Any]], str]:
    relays = rt.get("relays") or []
    if not relays:
        return None, "solo"
    rstate = load_json(state_dir / "relay-state.json", {})
    active_id = str(rstate.get("active_relay") or "").strip()
    active = next((r for r in relays if r.get("id") == active_id), relays[0])
    mode = str(rstate.get("relay_mode") or "").strip()
    if not mode:
        mode = "ai-exclusive" if bool(active.get("ai_exclusive", False)) else "normal"
    return active, mode


def _country_to_flag(code: str, fallback: str) -> str:
    cc = str(code or "").strip().upper()
    if len(cc) == 2 and cc.isalpha() and cc not in ("XX", "T1"):
        return chr(0x1F1E6 + ord(cc[0]) - ord("A")) + chr(0x1F1E6 + ord(cc[1]) - ord("A"))
    return fallback


def _resolve_runtime_geo(state_dir: Path, rt: Dict[str, Any], active_relay: Optional[Dict[str, Any]]) -> Tuple[str, str, str]:
    """Return (landing_flag, relay_flag, target_colo) combining static config & runtime geo detection."""
    land = rt.get("landing") or {}
    cf = rt.get("cloudflare") or {}
    anti = load_json(state_dir / "anti-cn-state.json", {})
    rstate = load_json(state_dir / "relay-state.json", {})

    det_reg = str(anti.get("detected_region") or "").strip().upper()
    det_colo = str(anti.get("detected_colo") or "").strip().upper()
    det_flag = str(anti.get("detected_flag") or "").strip()

    cfg_colo = str(cf.get("target_colo") or "AUTO").strip().upper()
    cfg_l_flag = str(land.get("flag_emoji") or "auto").strip()
    if (cfg_colo in ("", "AUTO") and not det_colo) or (cfg_l_flag in ("", "auto", "AUTO", "🌐") and not det_reg):
        try:
            req = urllib.request.Request(
                "https://www.cloudflare.com/cdn-cgi/trace",
                headers={"User-Agent": "Kuroshio-Sub/1.2"},
            )
            with urllib.request.urlopen(req, timeout=3) as resp:
                kv = dict(
                    ln.split("=", 1)
                    for ln in resp.read(2048).decode("utf-8", errors="ignore").splitlines()
                    if "=" in ln
                )
            if not det_reg:
                det_reg = kv.get("loc", "").strip().upper()
            if not det_colo:
                det_colo = kv.get("colo", "").strip().upper()
            if not det_flag and det_reg:
                det_flag = _country_to_flag(det_reg, "🌐")
        except Exception:
            pass

    if cfg_l_flag in ("", "auto", "AUTO", "🌐"):
        flag_l = det_flag if det_flag and det_flag != "🌐" else _country_to_flag(det_reg or land.get("region_code", ""), "🌐")
    else:
        flag_l = cfg_l_flag

    target_colo = cfg_colo if cfg_colo not in ("", "AUTO") else (det_colo or "-")

    r_flag = "🚅"
    if active_relay:
        cfg_rf = str(active_relay.get("flag_emoji") or "auto").strip()
        rid = str(active_relay.get("id") or "")
        st_r = (rstate.get("relays") or {}).get(rid) or {}
        st_rf = str(st_r.get("flag_emoji") or "").strip()
        st_reg = str(st_r.get("region") or active_relay.get("region_code") or "").strip().upper()
        if cfg_rf in ("", "auto", "AUTO", "🌐", "🚅"):
            r_flag = st_rf if st_rf and st_rf not in ("🌐", "🚅") else _country_to_flag(st_reg, "🚅")
        else:
            r_flag = cfg_rf

    return flag_l, r_flag, target_colo


def build_base64_nodes(
    rt: Dict[str, Any],
    cf_ips: List[str],
    active_relay: Optional[Dict[str, Any]] = None,
    landing_flag: Optional[str] = None,
    relay_flag: Optional[str] = None,
) -> str:
    dom = rt["domains"]
    sec = rt["secrets"]
    land = rt["landing"]
    relays = rt.get("relays") or []
    flag_l = landing_flag or land.get("flag_emoji", "🌐")
    if flag_l in ("", "auto", "AUTO"):
        flag_l = _country_to_flag(land.get("region_code", ""), "🌐")
    ws_q = urllib.parse.quote(sec["ws_path"], safe="")
    links: List[str] = []

    if relays:
        r0 = active_relay or relays[0]
        r_flag = relay_flag or r0.get("flag_emoji", "🚅")
        if r_flag in ("", "auto", "AUTO"):
            r_flag = _country_to_flag(r0.get("region_code", ""), "🚅")
        r_up = int(r0.get("hy2_up_mbps", land.get("hy2_up_mbps", 40)))
        r_down = int(r0.get("hy2_down_mbps", land.get("hy2_down_mbps", 110)))
        links.append(
            f"vless://{sec['vless_uuid']}@{dom['relay_floating_fqdn']}:443?encryption=none&flow=xtls-rprx-vision"
            f"&security=reality&sni={dom['landing_fqdn']}&fp=safari&pbk={sec['landing_reality_public_key']}"
            f"&sid={sec['landing_reality_short_id']}&type=tcp#{urllib.parse.quote(f'{flag_l} 落地·中转GIA主力')}"
        )
        links.append(
            f"hysteria2://{urllib.parse.quote(sec['hy2_password'])}@{dom['relay_floating_fqdn']}:443"
            f"?sni={dom['landing_fqdn']}&alpn=h3&upmbps={r_up}&downmbps={r_down}#{urllib.parse.quote('🚅 落地·中转GIA高速Hy2')}"
        )
        links.append(
            f"vless://{sec['vless_uuid']}@{dom['relay_floating_fqdn']}:{r0['direct_exit_port']}?encryption=none&flow=xtls-rprx-vision"
            f"&security=reality&sni={dom['relay_floating_fqdn']}&fp=safari&pbk={sec['relay_reality_public_key']}"
            f"&sid={sec['relay_reality_short_id']}&type=tcp#{urllib.parse.quote(f'{r_flag} 中转精品直出')}"
        )

    for idx, ip in enumerate(cf_ips, 1):
        links.append(
            f"vless://{sec['vless_uuid']}@{ip}:443?encryption=none&security=tls&sni={dom['edge_fqdn']}"
            f"&fp=safari&type=ws&host={dom['edge_fqdn']}&path={ws_q}#{urllib.parse.quote(f'{flag_l} 落地·CF优选{idx}')}"
        )

    links.append(
        f"vless://{sec['vless_uuid']}@{dom['landing_fqdn']}:443?encryption=none&flow=xtls-rprx-vision"
        f"&security=reality&sni={dom['landing_fqdn']}&fp=safari&pbk={sec['landing_reality_public_key']}"
        f"&sid={sec['landing_reality_short_id']}&type=tcp#{urllib.parse.quote(f'{flag_l} 落地·Reality直连')}"
    )
    land_up = int(land.get("hy2_up_mbps", 40))
    land_down = int(land.get("hy2_down_mbps", 110))
    links.append(
        f"hysteria2://{urllib.parse.quote(sec['hy2_password'])}@{dom['landing_fqdn']}:443"
        f"?mport={land['hy2_port_hop_range']}&sni={dom['landing_fqdn']}&alpn=h3&upmbps={land_up}&downmbps={land_down}#{urllib.parse.quote(f'{flag_l} 落地·Hy2直连')}"
    )
    return base64.b64encode(("\n".join(links) + "\n").encode("utf-8")).decode("ascii") + "\n"


def _render_effective_template(state_dir: Path, user_settings: Dict[str, Any]) -> Optional[str]:
    render_cfg_raw = os.environ.get("KUROSHIO_RENDER_CONFIG", "").strip()
    render_cfg_path = Path(render_cfg_raw) if render_cfg_raw else (state_dir / "render-config.json")
    if not render_cfg_path.is_file():
        return None
    if LIB_DIR.is_dir() and str(LIB_DIR) not in sys.path:
        sys.path.insert(0, str(LIB_DIR))
    try:
        from kuroshio_lib.renderer import render_clash_template
        from kuroshio_lib.schema import apply_user_settings_overlay

        base_cfg = load_json(render_cfg_path, {})
        if not isinstance(base_cfg, dict) or not base_cfg:
            return None
        merged = apply_user_settings_overlay(base_cfg, user_settings)
        rendered = render_clash_template(merged)
        if rendered.strip() and "proxies:" in rendered and "proxy-groups:" in rendered:
            try:
                atomic_write_text(state_dir / "clash-template.effective.yaml", rendered, mode=0o644)
            except OSError:
                pass
            return rendered
    except Exception as exc:
        print(f"WARN: failed to render effective clash template from user-settings: {exc}", file=sys.stderr)
    return None


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Kuroshio 3-ISP Cloudflare Preferred IP & Subscription Updater")
    parser.add_argument("--fast", action="store_true", help="Reuse cached CF preferred IPs when available")
    args = parser.parse_args(argv)

    rt = load_json(RUNTIME_CFG_PATH, {})
    if not rt:
        print(f"ERROR: missing {RUNTIME_CFG_PATH}", file=sys.stderr)
        return 1

    LOCK_PATH.parent.mkdir(parents=True, exist_ok=True)
    lock_fd = open(LOCK_PATH, "w")
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return 0

    paths = rt["paths"]
    state_dir = Path(paths["state_dir"])
    sub_dir = Path(paths["sub_dir"])
    tmpl_path = Path(paths["clash_template"])

    user_settings = load_json(state_dir / "user-settings.json", None)
    if isinstance(user_settings, dict):
        cf_ov = user_settings.get("cloudflare")
        if isinstance(cf_ov, dict):
            cf_rt = rt.setdefault("cloudflare", {})
            for key in ("target_colo", "preferred_seeds_ct", "preferred_seeds_cmcc", "preferred_seeds_cu"):
                if key in cf_ov and cf_ov[key] not in (None, "", []):
                    if key == "target_colo":
                        ov_colo = str(cf_ov[key]).strip().upper()
                        rt_colo = str(cf_rt.get("target_colo") or "").strip().upper()
                        if ov_colo == "AUTO" and rt_colo and rt_colo != "AUTO":
                            continue
                    cf_rt[key] = cf_ov[key]

    template_yaml: Optional[str] = None
    if isinstance(user_settings, dict):
        template_yaml = _render_effective_template(state_dir, user_settings)
    if template_yaml is None:
        if not tmpl_path.is_file():
            print(f"ERROR: missing clash template {tmpl_path}", file=sys.stderr)
            return 1
        template_yaml = tmpl_path.read_text(encoding="utf-8")

    cf = rt["cloudflare"]
    dom = rt["domains"]
    sec = rt["secrets"]
    telemetry = load_json(state_dir / "cf-client-telemetry.json", {})
    prev_cf_state = load_json(state_dir / "cf-preferred-state.json", {})
    now = int(time.time())

    isp_seeds = {
        "ct": list(cf.get("preferred_seeds_ct") or []),
        "cmcc": list(cf.get("preferred_seeds_cmcc") or []),
        "cu": list(cf.get("preferred_seeds_cu") or []),
    }
    isp_seeds["default"] = list(dict.fromkeys(isp_seeds["ct"] + isp_seeds["cu"] + isp_seeds["cmcc"]))

    active_relay, relay_mode = resolve_active_relay(rt, state_dir)
    cached_by_isp = prev_cf_state.get("by_isp") if isinstance(prev_cf_state, dict) else None
    can_fast = (
        bool(args.fast)
        and isinstance(cached_by_isp, dict)
        and all(
            isinstance(cached_by_isp.get(k), list)
            and len(cached_by_isp[k]) >= 4
            and all(isinstance(s, dict) and s.get("ip") for s in cached_by_isp[k][:4])
            for k in ("default", "ct", "cmcc", "cu")
        )
    )

    if can_fast:
        cfg_colo = str(cf.get("target_colo") or "AUTO").strip().upper()
        anti_st = load_json(state_dir / "anti-cn-state.json", {})
        rstate = load_json(state_dir / "relay-state.json", {})
        det_reg = str(anti_st.get("detected_region") or "").strip().upper()
        det_colo = str(anti_st.get("detected_colo") or "").strip().upper()
        det_flag = str(anti_st.get("detected_flag") or "").strip()
        cfg_l_flag = str((rt.get("landing") or {}).get("flag_emoji") or "auto").strip()
        if cfg_l_flag in ("", "auto", "AUTO", "🌐"):
            flag_l = det_flag if det_flag and det_flag != "🌐" else _country_to_flag(det_reg or (rt.get("landing") or {}).get("region_code", ""), "🌐")
        else:
            flag_l = cfg_l_flag
        resolved_colo = cfg_colo if cfg_colo not in ("", "AUTO") else (det_colo or str(prev_cf_state.get("target_colo") or "-"))
        r_flag = "🚅"
        if active_relay:
            cfg_rf = str(active_relay.get("flag_emoji") or "auto").strip()
            rid = str(active_relay.get("id") or "")
            st_r = (rstate.get("relays") or {}).get(rid) or {}
            st_rf = str(st_r.get("flag_emoji") or "").strip()
            st_reg = str(st_r.get("region") or active_relay.get("region_code") or "").strip().upper()
            if cfg_rf in ("", "auto", "AUTO", "🌐", "🚅"):
                r_flag = st_rf if st_rf and st_rf not in ("🌐", "🚅") else _country_to_flag(st_reg, "🚅")
            else:
                r_flag = cfg_rf
        by_isp_slots = {k: list(cached_by_isp[k][:4]) for k in ("default", "ct", "cmcc", "cu")}
    else:
        # Probe union of candidate IPs once
        all_candidates = set(isp_seeds["default"])
        for isp_key, bucket in (telemetry.get("by_isp") or {}).items():
            if isinstance(bucket, dict) and now - int(bucket.get("updated_at", 0)) <= TELEMETRY_TTL_SEC:
                for rec in bucket.get("samples") or []:
                    if isinstance(rec, dict) and rec.get("ip"):
                        try:
                            rtt_chk = float(rec.get("rtt_ms", 0))
                        except (TypeError, ValueError):
                            continue
                        if 0 < rtt_chk <= MAX_VALID_CLIENT_RTT_MS:
                            all_candidates.add(str(rec["ip"]))

        probe_cache: Dict[str, Tuple[bool, float]] = {}
        cand_list = sorted(all_candidates)
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            for ip, res in zip(
                cand_list,
                ex.map(lambda item: probe_cf_edge_ip(item, dom["edge_fqdn"], sec["ws_path"]), cand_list),
            ):
                probe_cache[ip] = res

        flag_l, r_flag, resolved_colo = _resolve_runtime_geo(state_dir, rt, active_relay)

        fresh_by_isp: Dict[str, Dict[str, float]] = {}
        merged_all_client_rtt: Dict[str, float] = {}
        for isp_key, bucket in (telemetry.get("by_isp") or {}).items():
            if isinstance(bucket, dict) and now - int(bucket.get("updated_at", 0)) <= TELEMETRY_TTL_SEC:
                cmap: Dict[str, float] = {}
                for rec in bucket.get("samples") or []:
                    if isinstance(rec, dict) and rec.get("ip"):
                        try:
                            rtt_v = float(rec.get("rtt_ms", 0))
                        except (TypeError, ValueError):
                            continue
                        if 0 < rtt_v <= MAX_VALID_CLIENT_RTT_MS:
                            ip_s = str(rec["ip"])
                            cmap[ip_s] = min(cmap.get(ip_s, rtt_v), rtt_v)
                            merged_all_client_rtt[ip_s] = min(merged_all_client_rtt.get(ip_s, rtt_v), rtt_v)
                if cmap:
                    fresh_by_isp[str(isp_key).lower()] = cmap

        by_isp_slots = {}
        for isp in ("default", "ct", "cmcc", "cu"):
            if isp == "default":
                client_rtt = fresh_by_isp.get("default") or merged_all_client_rtt
            else:
                client_rtt = fresh_by_isp.get(isp, {})
            scored = score_cf_candidates(isp_seeds[isp], probe_cache, client_rtt)
            by_isp_slots[isp] = pick_4_diverse_slots(scored, isp_seeds[isp] or isp_seeds["default"])

    if flag_l and flag_l != "🌐":
        template_yaml = template_yaml.replace("🌐 落地", f"{flag_l} 落地")
    if r_flag and r_flag != "🚅":
        template_yaml = template_yaml.replace("🚅 中转", f"{r_flag} 中转")
    template_yaml = substitute_relay_tier_in_yaml(
        template_yaml,
        dom.get("relay_floating_fqdn", ""),
        active_relay,
        relay_mode,
    )

    for isp in ("default", "ct", "cmcc", "cu"):
        slots = by_isp_slots[isp]
        ips = [s["ip"] for s in slots]

        yaml_body = substitute_cf_slots_in_yaml(template_yaml, ips)
        b64_body = build_base64_nodes(
            rt,
            ips,
            active_relay=active_relay,
            landing_flag=flag_l,
            relay_flag=r_flag,
        )
        if isp == "default":
            atomic_write_text(sub_dir / "clash.yaml", yaml_body)
            atomic_write_text(sub_dir / "nodes.txt", b64_body)
        else:
            atomic_write_text(sub_dir / f"clash-{isp}.yaml", yaml_body)
            atomic_write_text(sub_dir / f"nodes-{isp}.txt", b64_body)

    state_out = {
        "ts": now,
        "updated_at": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now)),
        "target_colo": resolved_colo,
        "slots": by_isp_slots["default"],
        "by_isp": by_isp_slots,
    }
    atomic_write_json(state_dir / "cf-preferred-state.json", state_out)
    return 0


def atomic_write_json(path: Path, data: Any) -> None:
    atomic_write_text(path, json.dumps(data, indent=2, ensure_ascii=False) + "\n", mode=0o644)


if __name__ == "__main__":
    sys.exit(main())
