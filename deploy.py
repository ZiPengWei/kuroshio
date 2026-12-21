#!/usr/bin/env python3
"""Kuroshio (黑潮) — Zero-Dependency Declarative Cluster Orchestrator CLI.

Commands:
  ./deploy.py init      Generate cluster.toml with fresh X25519 Reality keys, UUIDs & tokens
  ./deploy.py detect    Auto-detect VPS country/region, flag emoji & Cloudflare colo over SSH
  ./deploy.py validate  Strictly validate cluster.toml / cluster.json
  ./deploy.py render    Render all Landing, Relay, Console, Clash & Client artifacts locally
  ./deploy.py apply     Idempotently deploy to Landing + 0..N Relay VPSs over SSH
  ./deploy.py doctor    Run single-screen cluster-wide health check across all nodes
  ./deploy.py backup    Stream AES-256-CBC (PBKDF2 600k) zero-plaintext encrypted backups
"""

import argparse
import hashlib
import json
import os
import shlex
import subprocess
import sys
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional

REPO_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(REPO_ROOT))

from kuroshio_lib import __version__
from kuroshio_lib.geo import apply_detected_geo_to_config, detect_cluster_geo
from kuroshio_lib.renderer import render_all
from kuroshio_lib.schema import make_default_config, normalize_and_validate
from kuroshio_lib.toml_compat import load_config_file, render_cluster_toml


def _ssh_base_args(node: Dict[str, Any]) -> List[str]:
    args = [
        "ssh",
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=12",
        "-o", "StrictHostKeyChecking=accept-new",
        "-p", str(node.get("ssh_port", 22)),
    ]
    key = str(node.get("ssh_key", "")).strip()
    if key:
        args.extend(["-i", os.path.expanduser(key)])
    args.append(f"{node.get('ssh_user', 'root')}@{node['ssh_host']}")
    return args


def _scp_file(node: Dict[str, Any], local_path: Path, remote_path: str) -> None:
    args = [
        "scp",
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=12",
        "-o", "StrictHostKeyChecking=accept-new",
        "-P", str(node.get("ssh_port", 22)),
    ]
    key = str(node.get("ssh_key", "")).strip()
    if key:
        args.extend(["-i", os.path.expanduser(key)])
    args.extend([str(local_path), f"{node.get('ssh_user', 'root')}@{node['ssh_host']}:{remote_path}"])
    subprocess.run(args, check=True)


def _cf_api_request(cf: Dict[str, Any], method: str, path: str, payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    headers = {"Content-Type": "application/json", "User-Agent": f"Kuroshio-CLI/{__version__}"}
    if cf.get("auth_mode") == "global_key":
        headers["X-Auth-Email"] = cf["email"]
        headers["X-Auth-Key"] = cf["api_key"]
    else:
        headers["Authorization"] = f"Bearer {cf['api_token']}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(f"https://api.cloudflare.com/client/v4{path}", data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))


def sync_cloudflare_dns(cfg: Dict[str, Any], dry_run: bool = False) -> None:
    cf = cfg["cloudflare"]
    has_creds = bool(cf.get("api_token")) if cf.get("auth_mode") == "token" else bool(cf.get("email") and cf.get("api_key"))
    if not has_creds:
        print("[CF] 未填写 Cloudflare 凭据，跳过自动 DNS/mTLS 编排（请手动配置解析或填入凭据后重跑 apply）。")
        return

    dom = cfg["domains"]
    land = cfg["landing"]
    records = [
        ("A", dom["landing_fqdn"], land["public_ipv4"], False),
        ("A", dom["edge_fqdn"], land["public_ipv4"], True),
    ]
    if land.get("public_ipv6"):
        records.append(("AAAA", dom["ipv6_fqdn"], land["public_ipv6"], False))
        records.append(("AAAA", dom["edge_fqdn"], land["public_ipv6"], True))
    if cfg["relays"]:
        first = cfg["relays"][0]
        records.append(("A", dom["relay_floating_fqdn"], first["public_ipv4"], False))
        if first.get("public_ipv6"):
            records.append(("AAAA", dom["relay_floating_v6_fqdn"], first["public_ipv6"], False))
        for r in cfg["relays"]:
            records.append(("A", r["fqdn"], r["public_ipv4"], False))
            if r.get("public_ipv6"):
                records.append(("AAAA", r["v6_fqdn"], r["public_ipv6"], False))

    if dry_run:
        print(f"[DRY-RUN][CF] 将同步 {len(records)} 条 DNS 记录:")
        for rtype, rname, content, proxied in records:
            print(f"  {rtype:4s} {rname:32s} -> {content} (proxied={proxied})")
        return

    zone_id = cf.get("zone_id")
    if not zone_id:
        res = _cf_api_request(cf, "GET", f"/zones?name={dom['base_domain']}")
        zones = res.get("result") or []
        if not zones:
            raise RuntimeError(f"无法在 Cloudflare 找到域名 {dom['base_domain']} 对应的 Zone")
        zone_id = zones[0]["id"]
        cf["zone_id"] = zone_id

    relay_v4_map = {str(r["public_ipv4"]): r for r in cfg["relays"] if r.get("public_ipv4")}
    active_floating_relay = None
    for rtype, rname, content, proxied in records:
        if not content:
            continue
        existing = _cf_api_request(cf, "GET", f"/zones/{zone_id}/dns_records?type={rtype}&name={rname}").get("result") or []
        if rtype == "A" and rname == dom.get("relay_floating_fqdn") and existing:
            cur_ip = str(existing[0].get("content") or "")
            if cur_ip in relay_v4_map:
                active_floating_relay = relay_v4_map[cur_ip]
                print(f"[CF] 保留浮动入口 {rname} -> {cur_ip} (当前活跃节点 {active_floating_relay['id']}，由 watchdog 托管)")
                continue
        if rtype == "AAAA" and rname == dom.get("relay_floating_v6_fqdn") and active_floating_relay is not None:
            if not active_floating_relay.get("public_ipv6"):
                print(f"[CF] 跳过 {rname} AAAA 写入（当前活跃节点 {active_floating_relay['id']} 为纯 IPv4）")
                continue
        body = {"type": rtype, "name": rname, "content": content, "ttl": 60 if not proxied else 1, "proxied": proxied}
        if existing:
            _cf_api_request(cf, "PUT", f"/zones/{zone_id}/dns_records/{existing[0]['id']}", body)
        else:
            _cf_api_request(cf, "POST", f"/zones/{zone_id}/dns_records", body)
        print(f"[CF] 已同步 {rtype:4s} {rname} -> {content} (proxied={proxied})")


def cmd_init(args: argparse.Namespace) -> int:
    out_path = Path(args.output)
    if out_path.exists() and not args.force:
        print(f"ERROR: 目标文件已存在: {out_path}（如需覆盖请追加 --force）", file=sys.stderr)
        return 1

    domain = args.domain
    relays_cnt = args.relays
    brand = args.brand
    if not args.non_interactive and sys.stdin.isatty():
        inp_dom = input(f"主域名 [默认 {domain}]: ").strip()
        if inp_dom:
            domain = inp_dom
        inp_rel = input(f"中转节点数量 (0=纯单机落地, 1-5=阶梯中转池) [默认 {relays_cnt}]: ").strip()
        if inp_rel.isdigit():
            relays_cnt = int(inp_rel)
        inp_brand = input(f"项目/管制台显示名 [默认 {brand}]: ").strip()
        if inp_brand:
            brand = inp_brand

    cfg = make_default_config(domain=domain, relays_count=relays_cnt, brand_name=brand, generate_secrets=True)
    toml_txt = render_cluster_toml(cfg)
    out_path.write_text(toml_txt, encoding="utf-8")
    os.chmod(out_path, 0o600)
    print(f"✅ 已生成集群配置文件: {out_path} (权限 0600)")
    print(f"   模式: {'纯单机落地 (0 中转)' if relays_cnt == 0 else f'1 落地 + {relays_cnt} 阶梯中转'}")
    print("   已离线自动派生: VLESS/WARP 双 UUID、两组 RFC 7748 X25519 Reality 公私钥、Hysteria2 密码及全套鉴权 Token")
    print(f"   下一步: 编辑 {out_path} 填入你的 VPS IP、SSH 密钥与 Cloudflare API Token，然后运行:")
    print(f"     ./deploy.py validate -c {out_path}")
    print(f"     ./deploy.py render -c {out_path}")
    print(f"     ./deploy.py apply -c {out_path}")
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    cfg_path = Path(args.config)
    raw = load_config_file(cfg_path)
    cfg = normalize_and_validate(raw)
    print(f"✅ 配置校验通过: {cfg_path}")
    print(f"   品牌/域名 : {cfg['project']['brand_name']} ({cfg['domains']['base_domain']})")
    print(f"   落地节点  : {cfg['landing']['label']} -> {cfg['domains']['landing_fqdn']} ({cfg['landing']['public_ipv4'] or '待自动探测'})")
    print(f"   中转节点  : {len(cfg['relays'])} 台" + (f" ({', '.join(r['id'] for r in cfg['relays'])})" if cfg["relays"] else " (纯单机落地模式)"))
    print(f"   告警渠道  : {cfg['notify']['provider']}")
    return 0


def cmd_render(args: argparse.Namespace) -> int:
    cfg = normalize_and_validate(load_config_file(Path(args.config)))
    out_dir = Path(args.output)
    summary = render_all(cfg, out_dir)
    print(f"✅ 渲染完成: {summary['out_root']} (模式={summary['mode']}, relays={summary['relay_ids']})")
    return 0


def _deploy_landing(cfg: Dict[str, Any], rendered: Path, dry_run: bool) -> None:
    node = cfg["landing"]
    print(f"\n=== 部署落地节点: {node['label']} ({node['ssh_host']}) ===")
    if dry_run:
        print("  [DRY-RUN] 将同步 /etc/kuroshio/*、/etc/sing-box/*、/etc/nginx/conf.d/*、server/landing/* 与 kuroshio-console")
        return

    lroot = rendered / "landing"
    subprocess.run(
        _ssh_base_args(node) + [
            "mkdir -p /etc/kuroshio /etc/sing-box/cert /etc/nginx/conf.d /etc/nginx/snippets "
            "/var/lib/kuroshio /var/www/kuroshio-site/sub /usr/local/share/kuroshio-console /run/kuroshio-probe"
        ],
        check=True,
    )
    # Write probe_token, ai_learner_token, cf-dns.env, and initial notify.env via stdin (never via CLI args)
    sec = cfg["secrets"]
    cf = cfg["cloudflare"]
    ntf = cfg["notify"]
    secrets_payload = {
        "probe": sec["probe_token"],
        "learner": sec["ai_learner_token"],
        "cf_env": "\n".join([
            f"CF_AUTH_MODE={cf.get('auth_mode', 'token')}",
            f"CF_ZONE_ID={cf.get('zone_id', '')}",
            f"CF_API_TOKEN={cf.get('api_token', '')}",
            f"CF_EMAIL={cf.get('email', '')}",
            f"CF_API_KEY={cf.get('api_key', '')}",
        ]) + "\n",
        "notify_env": "\n".join([
            f"NOTIFY_PROVIDER={ntf.get('provider', 'none')}",
            f"WECOM_WEBHOOK={ntf.get('wecom_webhook', '')}",
            f"TG_BOT_TOKEN={ntf.get('telegram_bot_token', '')}",
            f"TG_CHAT_ID={ntf.get('telegram_chat_id', '')}",
            f"BARK_URL={ntf.get('bark_url', '')}",
            f"DINGTALK_WEBHOOK={ntf.get('dingtalk_webhook', '')}",
            f"DINGTALK_SECRET={ntf.get('dingtalk_secret', '')}",
            f"FEISHU_WEBHOOK={ntf.get('feishu_webhook', '')}",
            f"FEISHU_SECRET={ntf.get('feishu_secret', '')}",
            f"WEBHOOK_URL={ntf.get('webhook_url', '')}",
        ]) + "\n",
    }
    token_script = (
        "umask 077 && mkdir -p /var/lib/kuroshio && "
        "python3 -c 'import json,os,sys; d=json.load(sys.stdin); "
        "open(\"/var/lib/kuroshio/probe-token\",\"w\").write(d[\"probe\"]+\"\\n\"); "
        "open(\"/var/lib/kuroshio/ai-learner-token\",\"w\").write(d[\"learner\"]+\"\\n\"); "
        "open(\"/var/lib/kuroshio/cf-dns.env\",\"w\").write(d[\"cf_env\"]); "
        "(not os.path.exists(\"/var/lib/kuroshio/notify.env\") and open(\"/var/lib/kuroshio/notify.env\",\"w\").write(d[\"notify_env\"]))' && "
        "chmod 0600 /var/lib/kuroshio/probe-token /var/lib/kuroshio/ai-learner-token /var/lib/kuroshio/cf-dns.env /var/lib/kuroshio/notify.env"
    )
    subprocess.run(
        _ssh_base_args(node) + [token_script],
        input=json.dumps(secrets_payload),
        text=True,
        check=True,
    )

    # Push rendered configs
    for rel in [
        "etc/kuroshio/cluster-runtime.json",
        "etc/kuroshio/console-config.json",
        "etc/sing-box/config.json",
        "etc/sing-box/clash-template.yaml",
        "etc/nginx/conf.d/kuroshio-landing.conf",
        "etc/nftables.conf",
        "etc/sysctl.d/99-kuroshio-turbo.conf",
        "etc/sysctl.d/99-kuroshio-hardening.conf",
        "etc/systemd/system/kuroshio-console.service",
        "etc/systemd/system/ssh.service.d/oom.conf",
        "etc/systemd/system/nftables.service.d/override.conf",
        "etc/systemd/system/update-cf-sub.service",
        "etc/systemd/system/update-cf-sub.timer",
    ]:
        fp = lroot / rel
        if fp.exists():
            _scp_file(node, fp, f"/{rel}")

    # Only upload fallback china-isp-geo.conf when missing on remote (preserves full CIDR tables)
    geo_fp = lroot / "etc/nginx/snippets/china-isp-geo.conf"
    if geo_fp.exists():
        has_geo = subprocess.run(
            _ssh_base_args(node) + ["test -f /etc/nginx/snippets/china-isp-geo.conf"],
            check=False,
        ).returncode == 0
        if not has_geo:
            _scp_file(node, geo_fp, "/etc/nginx/snippets/china-isp-geo.conf")

    for optional in [
        "etc/unbound/unbound.conf.d/99-kuroshio.conf",
        "etc/systemd/system/relay-watchdog.service",
        "etc/systemd/system/relay-watchdog.timer",
        "etc/systemd/system/anti-cn-guard.service",
        "etc/systemd/system/anti-cn-guard.timer",
    ]:
        fp = lroot / optional
        if fp.exists():
            _scp_file(node, fp, f"/{optional}")

    # Push landing Python agents
    for script in sorted((REPO_ROOT / "server/landing").iterdir()):
        if script.is_file():
            _scp_file(node, script, f"/usr/local/bin/{script.name}")

    # Push console frontend + prebuilt binary if present (supports x86_64 & aarch64)
    _scp_file(node, REPO_ROOT / "console-rs/index.html", "/usr/local/share/kuroshio-console/index.html")
    arch_res = subprocess.run(_ssh_base_args(node) + ["uname -m"], capture_output=True, text=True)
    raw_arch = arch_res.stdout.strip().lower() if arch_res.returncode == 0 else "x86_64"
    arch = "aarch64" if raw_arch in ("aarch64", "arm64") else "x86_64"
    candidates = [
        REPO_ROOT / f"console-rs/target/{arch}-unknown-linux-musl/release/kuroshio-console",
        REPO_ROOT / f"kuroshio-console-linux-{arch}",
    ]
    local_bin = next((p for p in candidates if p.exists()), None)
    if local_bin is not None:
        _scp_file(node, local_bin, "/usr/local/bin/kuroshio-console.new")
        subprocess.run(_ssh_base_args(node) + ["chmod 0755 /usr/local/bin/kuroshio-console.new && mv -f /usr/local/bin/kuroshio-console.new /usr/local/bin/kuroshio-console"], check=True)
    else:
        print(
            f"  [提示] 未发现本地预编译 kuroshio-console ({arch})。"
            f"请运行 ./scripts/build_musl.sh {arch}-unknown-linux-musl "
            f"或从 https://github.com/ZiPengWei/kuroshio/releases/latest 下载 kuroshio-console-linux-{arch} 放置于仓库根目录。"
        )

    sub_tok = sec["sub_token"]
    subprocess.run(
        _ssh_base_args(node) + [
            "chmod 0755 /usr/local/bin/*.py /usr/local/bin/reload-certs.sh 2>/dev/null || true; "
            f"mkdir -p /var/www/kuroshio-site/sub/{shlex.quote(sub_tok)}; "
            "test -f /var/www/kuroshio-site/index.html || printf '<!doctype html><title>OK</title>\\n' > /var/www/kuroshio-site/index.html; "
            "test -f /var/www/kuroshio-site/robots.txt || printf 'User-agent: *\\nDisallow: /\\n' > /var/www/kuroshio-site/robots.txt; "
            "sysctl --system >/dev/null && "
            "(! command -v sing-box >/dev/null 2>&1 || sing-box check -c /etc/sing-box/config.json) && "
            "(! command -v nft >/dev/null 2>&1 || nft -c -f /etc/nftables.conf) && "
            "(! command -v nginx >/dev/null 2>&1 || nginx -t) && "
            "(! command -v nft >/dev/null 2>&1 || nft -f /etc/nftables.conf) && "
            "systemctl daemon-reload && "
            "(systemctl list-unit-files unbound.service --no-legend 2>/dev/null | grep -q . && systemctl restart unbound || true) && "
            "(systemctl list-unit-files sing-box.service --no-legend 2>/dev/null | grep -q . && systemctl restart sing-box || true) && "
            "(systemctl list-unit-files nginx.service --no-legend 2>/dev/null | grep -q . && systemctl reload-or-restart nginx || true) && "
            "(systemctl is-active --quiet fail2ban && systemctl reload fail2ban || true) && "
            "systemctl enable --now update-cf-sub.timer && "
            "(test -f /etc/systemd/system/relay-watchdog.timer && systemctl enable --now relay-watchdog.timer || true) && "
            "(test -f /etc/systemd/system/anti-cn-guard.timer && systemctl enable --now anti-cn-guard.timer || true) && "
            "(test -x /usr/local/bin/kuroshio-console && systemctl enable kuroshio-console.service && systemctl restart kuroshio-console.service || true) && "
            f"(test -f /var/www/kuroshio-site/sub/{shlex.quote(sub_tok)}/clash.yaml || /usr/bin/python3 /usr/local/bin/update-cf-sub.py || true)"
        ],
        check=True,
    )
    print(f"✅ 落地节点 {node['label']} 配置与守护部署完成")


def _deploy_relay(cfg: Dict[str, Any], relay: Dict[str, Any], rendered: Path, dry_run: bool) -> None:
    rid = relay["id"]
    print(f"\n=== 部署中转节点: {relay['label']} ({relay['ssh_host']}, mode={relay['network_mode']}) ===")
    if dry_run:
        print(f"  [DRY-RUN] 将同步 relays/{rid} 的 realm/sing-box/nginx/nftables 及 kuroshio-relay-probe.py")
        return

    rroot = rendered / "relays" / rid
    subprocess.run(
        _ssh_base_args(relay) + [
            "mkdir -p /etc/kuroshio /etc/kuroshio-relay /etc/sing-box/cert /etc/nginx/conf.d /var/www/kuroshio-relay && "
            "test -f /var/www/kuroshio-relay/bw-probe.bin || dd if=/dev/urandom of=/var/www/kuroshio-relay/bw-probe.bin bs=1024 count=384 status=none"
        ],
        check=True,
    )
    subprocess.run(
        _ssh_base_args(relay) + ["umask 077 && cat > /etc/kuroshio/probe-token && chmod 0600 /etc/kuroshio/probe-token"],
        input=cfg["secrets"]["probe_token"] + "\n",
        text=True,
        check=True,
    )
    if relay.get("network_mode") == "ipv4_nat_bridge":
        has_cert = subprocess.run(
            _ssh_base_args(relay) + ["test -f /etc/sing-box/cert/landing-fullchain.pem && test -f /etc/sing-box/cert/landing-privkey.pem"],
            check=False,
        ).returncode == 0
        if not has_cert:
            copied_local = subprocess.run(
                _ssh_base_args(relay) + [
                    "test -f /etc/sing-box/cert-jp/fullchain.pem && test -f /etc/sing-box/cert-jp/privkey.pem && "
                    "cp /etc/sing-box/cert-jp/fullchain.pem /etc/sing-box/cert/landing-fullchain.pem && "
                    "cp /etc/sing-box/cert-jp/privkey.pem /etc/sing-box/cert/landing-privkey.pem && "
                    "chmod 0644 /etc/sing-box/cert/landing-fullchain.pem && chmod 0640 /etc/sing-box/cert/landing-privkey.pem"
                ],
                check=False,
            ).returncode == 0
            if not copied_local:
                fc = subprocess.run(_ssh_base_args(cfg["landing"]) + ["cat /etc/sing-box/cert/fullchain.pem"], capture_output=True, check=True).stdout
                pk = subprocess.run(_ssh_base_args(cfg["landing"]) + ["cat /etc/sing-box/cert/privkey.pem"], capture_output=True, check=True).stdout
                subprocess.run(_ssh_base_args(relay) + ["umask 033 && cat > /etc/sing-box/cert/landing-fullchain.pem && chmod 0644 /etc/sing-box/cert/landing-fullchain.pem"], input=fc, check=True)
                subprocess.run(_ssh_base_args(relay) + ["umask 077 && cat > /etc/sing-box/cert/landing-privkey.pem && chmod 0640 /etc/sing-box/cert/landing-privkey.pem"], input=pk, check=True)
                print(f"  [CERT] 已将落地机 TLS 证书同步至 {rid}:/etc/sing-box/cert/landing-*.pem")

    for rel in [
        "etc/kuroshio-relay/realm.json",
        "etc/sing-box/config.json",
        "etc/nginx/conf.d/relay-local.conf",
        "etc/nftables.conf",
        "etc/systemd/system/kuroshio-relay.service",
        "etc/systemd/system/kuroshio-singbox.service",
        "etc/systemd/system/kuroshio-relay-probe.service",
        "etc/systemd/system/ssh.service.d/oom.conf",
        "etc/systemd/system/nftables.service.d/override.conf",
    ]:
        fp = rroot / rel
        if fp.exists():
            _scp_file(relay, fp, f"/{rel}")
    _scp_file(relay, REPO_ROOT / "server/relay/kuroshio-relay-probe.py", "/usr/local/bin/kuroshio-relay-probe.py")
    is_nat_bridge = relay.get("network_mode") == "ipv4_nat_bridge"
    if is_nat_bridge:
        svc_cmd = (
            "systemctl disable --now kuroshio-relay.service 2>/dev/null || true; "
            "systemctl enable kuroshio-singbox.service kuroshio-relay-probe.service && "
            "systemctl restart kuroshio-singbox.service kuroshio-relay-probe.service && "
        )
    else:
        svc_cmd = (
            "systemctl enable kuroshio-relay.service kuroshio-singbox.service kuroshio-relay-probe.service && "
            "systemctl restart kuroshio-relay.service kuroshio-singbox.service kuroshio-relay-probe.service && "
        )
    subprocess.run(
        _ssh_base_args(relay) + [
            "chmod 0755 /usr/local/bin/kuroshio-relay-probe.py && "
            "test -x /usr/local/bin/realm || (test -x /usr/bin/realm && ln -sf /usr/bin/realm /usr/local/bin/realm || true); "
            "test -f /var/www/kuroshio-relay/index.html || printf '<!doctype html><title>OK</title>\\n' > /var/www/kuroshio-relay/index.html; "
            "test -f /var/www/kuroshio-relay/robots.txt || printf 'User-agent: *\\nDisallow: /\\n' > /var/www/kuroshio-relay/robots.txt; "
            "(! command -v sing-box >/dev/null 2>&1 || sing-box check -c /etc/sing-box/config.json) && "
            "(! command -v nft >/dev/null 2>&1 || nft -c -f /etc/nftables.conf) && "
            "nginx -t && "
            "(! command -v nft >/dev/null 2>&1 || nft -f /etc/nftables.conf) && "
            "systemctl daemon-reload && "
            + svc_cmd
            + "systemctl reload-or-restart nginx && "
            + "(systemctl is-active --quiet fail2ban && systemctl reload fail2ban || true)"
        ],
        check=True,
    )
    print(f"✅ 中转节点 {rid} 部署完成")


def cmd_detect(args: argparse.Namespace) -> int:
    cfg_path = Path(args.config)
    raw = load_config_file(cfg_path)
    cfg = normalize_and_validate(raw)
    print(f"正在通过 SSH 探测节点出口地区与最近 Cloudflare 机房: {cfg_path}")
    landing_geo, relay_geos = detect_cluster_geo(cfg, _ssh_base_args, only="all")
    if args.write:
        target = raw
        lines = apply_detected_geo_to_config(target, landing_geo, relay_geos)
        if lines:
            for ln in lines:
                print(f"  {ln}")
            toml_txt = render_cluster_toml(target)
            cfg_path.write_text(toml_txt, encoding="utf-8")
            os.chmod(cfg_path, 0o600)
            print(f"✅ 已将识别结果写回 {cfg_path} (权限 0600)")
        else:
            print("⚠️  未能探测到有效地域信息，未修改配置文件。")
    else:
        lines = apply_detected_geo_to_config(cfg, landing_geo, relay_geos)
        if lines:
            for ln in lines:
                print(f"  {ln}")
            print("提示：如需自动写回 cluster.toml，请追加 --write。")
        else:
            print("⚠️  未能探测到有效地域信息（请检查 SSH 连通性）。")
    return 0


def cmd_apply(args: argparse.Namespace) -> int:
    cfg_path = Path(args.config)
    raw = load_config_file(cfg_path)
    cfg = normalize_and_validate(raw)
    if not args.dry_run and args.only in ("all", "landing", "relays"):
        try:
            landing_geo, relay_geos = detect_cluster_geo(cfg, _ssh_base_args, only=args.only)
            lines = apply_detected_geo_to_config(cfg, landing_geo, relay_geos)
            if lines:
                print("=== 自动识别节点地域信息 ===")
                for ln in lines:
                    print(f"  {ln}")
                cfg = normalize_and_validate(cfg)
        except Exception as exc:
            print(f"[提示] 自动地域识别跳过（回退默认配置）: {exc}")
    out_dir = REPO_ROOT / "dist" / "rendered"
    render_all(cfg, out_dir)
    if args.only in ("all", "dns"):
        sync_cloudflare_dns(cfg, dry_run=args.dry_run)
    if args.only in ("all", "landing"):
        _deploy_landing(cfg, out_dir, dry_run=args.dry_run)
    if args.only in ("all", "relays"):
        for r in cfg["relays"]:
            _deploy_relay(cfg, r, out_dir, dry_run=args.dry_run)

    dom = cfg["domains"]
    sec = cfg["secrets"]
    con = cfg["console"]
    print("\n" + "=" * 66)
    print(f"  {cfg['project']['brand_name']} 部署汇总 {'[DRY-RUN]' if args.dry_run else '[APPLIED]'}")
    print("=" * 66)
    print(f"  管制台入口 (CF 加速) : https://{dom['edge_fqdn']}{con['base_path']}/")
    print(f"  管制台入口 (直连)    : https://{dom['landing_fqdn']}{con['base_path']}/")
    print(f"  Clash 在线订阅       : https://{dom['edge_fqdn']}/sub/{sec['sub_token']}/clash.yaml")
    print(f"  Base64 节点订阅      : https://{dom['edge_fqdn']}/sub/{sec['sub_token']}/nodes.txt")
    print(f"  客户端加速配置       : {out_dir / 'client/client-config.json'}")
    print("=" * 66)
    return 0


def cmd_doctor(args: argparse.Namespace) -> int:
    cfg = normalize_and_validate(load_config_file(Path(args.config)))
    nodes = [("LANDING", cfg["landing"])] + [(f"RELAY:{r['id']}", r) for r in cfg["relays"]]
    probe_cmd = (
        "echo \"  kernel : $(uname -r) | uptime: $(uptime -p)\"; "
        "free -h | awk 'NR==2 {printf \"  memory : %s / %s (avail %s)\\n\", $3, $2, $7}'; "
        "df -h / | awk 'NR==2 {printf \"  disk / : %s / %s (%s)\\n\", $3, $2, $5}'; "
        "echo \"  failed : $(systemctl --failed --no-legend --plain | wc -l)\"; "
        "for s in sing-box nginx unbound nftables fail2ban kuroshio-console kuroshio-relay kuroshio-singbox kuroshio-relay-probe; do "
        "  systemctl list-unit-files \"${s}.service\" --no-legend 2>/dev/null | grep -q . && "
        "  printf \"  %-22s : %s\\n\" \"$s\" \"$(systemctl is-active \"$s\" 2>/dev/null || echo inactive)\"; "
        "done; true"
    )
    for role, node in nodes:
        print(f"\n=== [{role}] {node['label']} ({node['ssh_host']}) ===")
        res = subprocess.run(_ssh_base_args(node) + [probe_cmd], capture_output=True, text=True)
        if res.returncode == 0:
            print(res.stdout.rstrip())
        else:
            print(f"  ERROR: SSH 检查失败 (rc={res.returncode}): {res.stderr.strip()}")
    return 0


def cmd_backup(args: argparse.Namespace) -> int:
    cfg = normalize_and_validate(load_config_file(Path(args.config)))
    backup_dir = Path(args.output_dir)
    backup_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(backup_dir, 0o700)

    key_seed = os.path.expanduser(str(cfg["landing"].get("ssh_key", "")))
    if key_seed and os.path.isfile(key_seed):
        passphrase = hashlib.sha256(Path(key_seed).read_bytes()).hexdigest()
    else:
        passphrase = hashlib.sha256(cfg["secrets"]["probe_token"].encode("utf-8")).hexdigest()

    enc_args = ["openssl", "enc", "-aes-256-cbc", "-pbkdf2", "-iter", "600000", "-md", "sha256", "-salt", "-pass", "env:KUROSHIO_BAK_PASS"]
    env = dict(os.environ, KUROSHIO_BAK_PASS=passphrase)

    if args.list_file:
        p = subprocess.Popen(enc_args + ["-d", "-in", args.list_file], stdout=subprocess.PIPE, env=env)
        tar = subprocess.run(["tar", "-tzf", "-"], stdin=p.stdout, check=True)
        p.wait()
        return tar.returncode

    if args.decrypt_to:
        out_t = Path(args.decrypt_to)
        out_t.mkdir(parents=True, exist_ok=True)
        os.chmod(out_t, 0o700)
        p = subprocess.Popen(enc_args + ["-d", "-in", args.in_file], stdout=subprocess.PIPE, env=env)
        subprocess.run(["tar", "-xzf", "-", "-C", str(out_t)], stdin=p.stdout, check=True)
        p.wait()
        print(f"✅ 已解密解压至 {out_t} (权限 0700)")
        return 0

    targets = [("landing", cfg["landing"], "etc/kuroshio etc/sing-box etc/nginx etc/nftables.conf var/lib/kuroshio")]
    for r in cfg["relays"]:
        targets.append((r["id"], r, "etc/kuroshio etc/kuroshio-relay etc/sing-box etc/nginx etc/nftables.conf"))

    for tid, node, paths in targets:
        enc_file = backup_dir / f"{tid}-backup-latest.tar.gz.enc"
        remote_tar = f"EXISTING=(); for p in {paths}; do [ -e \"/$p\" ] && EXISTING+=(\"$p\"); done; tar -C / --warning=no-file-changed -czf - \"${{EXISTING[@]}}\""
        ssh_p = subprocess.Popen(_ssh_base_args(node) + [remote_tar], stdout=subprocess.PIPE)
        with open(enc_file, "wb") as out_f:
            enc_p = subprocess.Popen(enc_args, stdin=ssh_p.stdout, stdout=out_f, env=env)
            enc_p.wait()
        ssh_p.wait()
        if enc_p.returncode != 0 or ssh_p.returncode != 0:
            raise RuntimeError(f"{tid} 加密备份失败")
        os.chmod(enc_file, 0o600)
        print(f"✅ {tid} 强加密备份完成: {enc_file} ({enc_file.stat().st_size} B, 0600)")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="deploy.py", description="Kuroshio (黑潮) 全栈代理集群声明式编排 CLI")
    p.add_argument("--version", action="version", version=f"kuroshio {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init", help="生成带全套离线派生密钥的 cluster.toml")
    p_init.add_argument("-o", "--output", default="cluster.toml")
    p_init.add_argument("--domain", default="example.com")
    p_init.add_argument("--brand", default="Kuroshio")
    p_init.add_argument("--relays", type=int, default=0, help="中转节点数 (0=单机落地, 1..N=阶梯中转池)")
    p_init.add_argument("--non-interactive", action="store_true")
    p_init.add_argument("--force", action="store_true")
    p_init.set_defaults(func=cmd_init)

    p_det = sub.add_parser("detect", help="通过 SSH 自动识别各 VPS 出口国家/地区、国旗与 Cloudflare 机房")
    p_det.add_argument("-c", "--config", default="cluster.toml")
    p_det.add_argument("--write", action="store_true", help="将识别结果写回配置文件 (0600)")
    p_det.set_defaults(func=cmd_detect)

    p_val = sub.add_parser("validate", help="严格校验 cluster.toml / cluster.json")
    p_val.add_argument("-c", "--config", default="cluster.toml")
    p_val.set_defaults(func=cmd_validate)

    p_ren = sub.add_parser("render", help="本地干跑渲染全部节点配置与模板至 dist/rendered")
    p_ren.add_argument("-c", "--config", default="cluster.toml")
    p_ren.add_argument("-o", "--output", default="dist/rendered")
    p_ren.set_defaults(func=cmd_render)

    p_app = sub.add_parser("apply", help="通过 SSH 幂等部署到 Landing + 0..N Relay 节点")
    p_app.add_argument("-c", "--config", default="cluster.toml")
    p_app.add_argument("--only", choices=["all", "dns", "landing", "relays"], default="all")
    p_app.add_argument("--dry-run", action="store_true")
    p_app.set_defaults(func=cmd_apply)

    p_doc = sub.add_parser("doctor", help="全集群一键健康体检")
    p_doc.add_argument("-c", "--config", default="cluster.toml")
    p_doc.set_defaults(func=cmd_doctor)

    p_bak = sub.add_parser("backup", help="流式 AES-256-CBC 强加密灾备（零明文落盘）")
    p_bak.add_argument("-c", "--config", default="cluster.toml")
    p_bak.add_argument("-o", "--output-dir", default="backups")
    p_bak.add_argument("--list", dest="list_file", default="")
    p_bak.add_argument("--decrypt-to", default="")
    p_bak.add_argument("--in-file", default="")
    p_bak.set_defaults(func=cmd_backup)
    return p


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    try:
        return int(args.func(args))
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
