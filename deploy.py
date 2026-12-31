#!/usr/bin/env python3
"""Kuroshio (黑潮) — Zero-Dependency Declarative Cluster Orchestrator CLI.

Commands:
  ./deploy.py init      Generate cluster.toml with fresh X25519 Reality keys, UUIDs & tokens
  ./deploy.py detect    Auto-detect VPS country/region, flag emoji & Cloudflare colo over SSH
  ./deploy.py validate  Strictly validate cluster.toml / cluster.json
  ./deploy.py render    Render all Landing, Relay, Console, Clash & Client artifacts locally
  ./deploy.py apply     Idempotently deploy to Landing + 0..N Relay VPSs over SSH
  ./deploy.py doctor    Run single-screen cluster-wide health check across all nodes
  ./deploy.py update    Check or apply landing VPS self-update over SSH
  ./deploy.py backup    Stream AES-256-CBC (PBKDF2 600k) zero-plaintext encrypted backups
"""

import argparse
import gzip
import hashlib
import io
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(REPO_ROOT))

from kuroshio_lib import __version__
from kuroshio_lib.geo import apply_detected_geo_to_config, detect_cluster_geo
from kuroshio_lib.renderer import render_all, render_landing_nginx_conf
from kuroshio_lib.schema import make_default_config, normalize_and_validate
from kuroshio_lib.toml_compat import load_config_file, render_cluster_toml


def _ssh_base_args(node: Dict[str, Any]) -> List[str]:
    args = [
        "ssh",
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=12",
        "-o", "ServerAliveInterval=10",
        "-o", "ServerAliveCountMax=6",
        "-o", "StrictHostKeyChecking=accept-new",
        "-p", str(node.get("ssh_port", 22)),
    ]
    proxy_cmd = str(os.environ.get("KUROSHIO_SSH_PROXY_CMD", "")).strip()
    if proxy_cmd:
        args.extend(["-o", f"ProxyCommand={proxy_cmd}"])
    bind_addr = str(os.environ.get("KUROSHIO_SSH_BIND_ADDR", "")).strip()
    if bind_addr:
        args.extend(["-b", bind_addr])
    key = str(node.get("ssh_key", "")).strip()
    if key:
        args.extend(["-i", os.path.expanduser(key)])
    args.append(f"{node.get('ssh_user', 'root')}@{node['ssh_host']}")
    return args


def _push_binary_atomic(node: Dict[str, Any], local_path: Path, remote_path: str) -> None:
    """Push a binary over gzip-compressed SSH stdin with SHA-256 skip + unique temp name verification."""
    data = local_path.read_bytes()
    local_sha = hashlib.sha256(data).hexdigest()
    q_dst = shlex.quote(remote_path)
    probe = subprocess.run(
        _ssh_base_args(node) + [f"sha256sum {q_dst} 2>/dev/null | awk '{{print $1}}' || true"],
        capture_output=True,
        text=True,
        check=False,
    )
    if probe.returncode == 0 and probe.stdout.strip() == local_sha:
        print(f"  [SKIP] 远端 {remote_path} SHA-256 已一致，跳过重复上传")
        return
    gz_data = gzip.compress(data, compresslevel=6)
    tmp_remote = f"{remote_path}.new.{os.getpid()}.{int(time.time())}"
    q_tmp = shlex.quote(tmp_remote)
    cmd = (
        f"set -e; "
        f"trap 'rm -f {q_tmp}' EXIT; "
        f"gunzip -c > {q_tmp}; "
        f"chmod 0755 {q_tmp}; "
        f"REMOTE_SHA=$(sha256sum {q_tmp} | awk '{{print $1}}'); "
        f"test \"$REMOTE_SHA\" = {shlex.quote(local_sha)}; "
        f"mv -f {q_tmp} {q_dst}; "
        f"trap - EXIT"
    )
    subprocess.run(_ssh_base_args(node) + [cmd], input=gz_data, check=True)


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


def parse_nginx_version(text: str) -> Optional[Tuple[int, int, int]]:
    m = re.search(r"nginx/(\d+)\.(\d+)\.(\d+)", text or "")
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def is_modern_nginx_http2(text: str) -> bool:
    ver = parse_nginx_version(text)
    return ver is not None and ver >= (1, 25, 1)


def parse_systemd_version(text: str) -> Optional[int]:
    m = re.search(r"\bsystemd\s+(\d+)\b", text or "")
    return int(m.group(1)) if m else None


def strip_log_filter_patterns(content: str) -> str:
    kept = [ln for ln in content.splitlines() if not ln.strip().startswith("LogFilterPatterns=")]
    return "\n".join(kept) + "\n"


def _build_tar_bundle_bytes(
    files: List[Tuple[Path, str]],
    text_overrides: Optional[Dict[str, str]] = None,
) -> bytes:
    overrides: Dict[str, str] = {}
    if text_overrides:
        for k, v in text_overrides.items():
            overrides[k.lstrip("/")] = v

    now_ts = int(time.time())
    mode_by_arc: Dict[str, int] = {}
    buf = io.BytesIO()
    seen_arcs = set()
    with tarfile.open(fileobj=buf, mode="w:gz", format=tarfile.PAX_FORMAT) as tf:
        for local_path, remote_path in files:
            arcname = remote_path.lstrip("/")
            if not arcname or ".." in Path(arcname).parts:
                raise ValueError(f"非法远端路径: {remote_path!r}")
            st = local_path.stat()
            raw_mode = stat.S_IMODE(st.st_mode)
            if arcname == "etc/sing-box/config.json":
                mode = 0o600
            elif arcname.endswith((".py", ".sh")):
                mode = 0o755
            else:
                mode = raw_mode or 0o644
            mode_by_arc[arcname] = mode
            if arcname in overrides:
                data = overrides[arcname].encode("utf-8")
            else:
                data = local_path.read_bytes()
            ti = tarfile.TarInfo(name=arcname)
            ti.size = len(data)
            ti.mode = mode
            ti.mtime = int(st.st_mtime)
            ti.uid = 0
            ti.gid = 0
            ti.uname = "root"
            ti.gname = "root"
            tf.addfile(ti, io.BytesIO(data))
            seen_arcs.add(arcname)

        for arcname, text in overrides.items():
            if arcname in seen_arcs:
                continue
            if not arcname or ".." in Path(arcname).parts:
                raise ValueError(f"非法远端覆写路径: {arcname!r}")
            data = text.encode("utf-8")
            ti = tarfile.TarInfo(name=arcname)
            ti.size = len(data)
            ti.mode = 0o600 if arcname == "etc/sing-box/config.json" else mode_by_arc.get(arcname, 0o644)
            ti.mtime = now_ts
            ti.uid = 0
            ti.gid = 0
            ti.uname = "root"
            ti.gname = "root"
            tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def _push_tar_bundle(
    node: Dict[str, Any],
    files: List[Tuple[Path, str]],
    text_overrides: Optional[Dict[str, str]] = None,
) -> None:
    if not files and not text_overrides:
        return
    payload = _build_tar_bundle_bytes(files, text_overrides=text_overrides)
    subprocess.run(
        _ssh_base_args(node) + [
            "tar --no-same-owner -xzf - -C / && "
            "(if [ -f /etc/sing-box/config.json ] && getent group sing-box >/dev/null 2>&1; then "
            "chown root:sing-box /etc/sing-box/config.json && chmod 0640 /etc/sing-box/config.json; fi)"
        ],
        input=payload,
        check=True,
    )


def build_remote_backup_cmd(paths: List[str]) -> str:
    joined = " ".join(paths)
    return (
        f'cd / && EXISTING=(); for p in {joined}; do [ -e "$p" ] && EXISTING+=("$p"); done; '
        'if [ "${#EXISTING[@]}" -eq 0 ]; then exit 1; fi; '
        'tar -C / --warning=no-file-changed -czf - "${EXISTING[@]}"'
    )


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
        "render_cfg": json.dumps(cfg, indent=2, ensure_ascii=False) + "\n",
    }
    token_script = (
        "umask 077 && mkdir -p /var/lib/kuroshio && "
        "python3 -c 'import json,os,sys; d=json.load(sys.stdin); "
        "open(\"/var/lib/kuroshio/probe-token\",\"w\").write(d[\"probe\"]+\"\\n\"); "
        "open(\"/var/lib/kuroshio/ai-learner-token\",\"w\").write(d[\"learner\"]+\"\\n\"); "
        "open(\"/var/lib/kuroshio/cf-dns.env\",\"w\").write(d[\"cf_env\"]); "
        "open(\"/var/lib/kuroshio/render-config.json\",\"w\").write(d[\"render_cfg\"]); "
        "(not os.path.exists(\"/var/lib/kuroshio/notify.env\") and open(\"/var/lib/kuroshio/notify.env\",\"w\").write(d[\"notify_env\"]))' && "
        "chmod 0600 /var/lib/kuroshio/probe-token /var/lib/kuroshio/ai-learner-token /var/lib/kuroshio/cf-dns.env /var/lib/kuroshio/render-config.json /var/lib/kuroshio/notify.env"
    )
    subprocess.run(
        _ssh_base_args(node) + [token_script],
        input=json.dumps(secrets_payload),
        text=True,
        check=True,
    )

    # Probe remote Nginx & systemd versions for feature compatibility
    probe_res = subprocess.run(
        _ssh_base_args(node) + [
            "echo \"__NGX__=$(nginx -v 2>&1 || true)\"; "
            "echo \"__SYS__=$(systemctl --version 2>/dev/null | head -n 1 || true)\"; "
            "echo \"__GEO__=$(test -f /etc/nginx/snippets/china-isp-geo.conf && echo yes || echo no)\"; "
            "echo \"__ARCH__=$(uname -m 2>/dev/null || echo x86_64)\""
        ],
        capture_output=True,
        text=True,
    )
    ngx_ver_txt = ""
    sys_ver_txt = ""
    has_geo = False
    raw_arch = "x86_64"
    if probe_res.returncode == 0:
        for ln in probe_res.stdout.splitlines():
            if ln.startswith("__NGX__="):
                ngx_ver_txt = ln[len("__NGX__="):]
            elif ln.startswith("__SYS__="):
                sys_ver_txt = ln[len("__SYS__="):]
            elif ln.startswith("__GEO__="):
                has_geo = ln[len("__GEO__="):].strip() == "yes"
            elif ln.startswith("__ARCH__="):
                raw_arch = ln[len("__ARCH__="):].strip().lower() or "x86_64"

    modern_h2 = is_modern_nginx_http2(ngx_ver_txt)
    sys_ver = parse_systemd_version(sys_ver_txt)
    text_overrides: Dict[str, str] = {}
    if modern_h2:
        text_overrides["etc/nginx/conf.d/kuroshio-landing.conf"] = render_landing_nginx_conf(cfg, modern_http2=True)
    singbox_oom_fp = lroot / "etc/systemd/system/sing-box.service.d/oom.conf"
    if singbox_oom_fp.exists() and (sys_ver is None or sys_ver < 253):
        text_overrides["etc/systemd/system/sing-box.service.d/oom.conf"] = strip_log_filter_patterns(
            singbox_oom_fp.read_text(encoding="utf-8")
        )

    # Bundle rendered configs, agents, and console frontend into a single atomic tar pipe
    bundle_files: List[Tuple[Path, str]] = []
    for rel in [
        "etc/kuroshio/cluster-runtime.json",
        "etc/kuroshio/console-config.json",
        "etc/sing-box/config.json",
        "etc/sing-box/clash-template.yaml",
        "etc/nginx/conf.d/kuroshio-landing.conf",
        "etc/nftables.conf",
        "etc/tmpfiles.d/kuroshio.conf",
        "etc/sysctl.d/99-kuroshio-turbo.conf",
        "etc/sysctl.d/99-kuroshio-hardening.conf",
        "etc/fail2ban/jail.d/99-kuroshio-sshd.conf",
        "etc/systemd/system/kuroshio-console.service",
        "etc/systemd/system/kuroshio-self-update.service",
        "etc/systemd/system/kuroshio-self-update.path",
        "etc/systemd/system/kuroshio-settings-sync.service",
        "etc/systemd/system/kuroshio-settings-sync.path",
        "etc/systemd/system/vps-alert@.service",
        "etc/systemd/system/ssh.service.d/oom.conf",
        "etc/systemd/system/sing-box.service.d/oom.conf",
        "etc/systemd/system/unbound.service.d/oom.conf",
        "etc/systemd/system/nginx.service.d/oom.conf",
        "etc/systemd/system/fail2ban.service.d/oom.conf",
        "etc/systemd/system/nftables.service.d/override.conf",
        "etc/systemd/system/update-cf-sub.service",
        "etc/systemd/system/update-cf-sub.timer",
    ]:
        fp = lroot / rel
        if fp.exists():
            bundle_files.append((fp, f"/{rel}"))

    # Only upload fallback china-isp-geo.conf when missing on remote (preserves full CIDR tables)
    geo_fp = lroot / "etc/nginx/snippets/china-isp-geo.conf"
    if geo_fp.exists() and not has_geo:
        bundle_files.append((geo_fp, "/etc/nginx/snippets/china-isp-geo.conf"))

    for optional in [
        "etc/unbound/unbound.conf.d/99-kuroshio.conf",
        "etc/systemd/system/relay-watchdog.service",
        "etc/systemd/system/relay-watchdog.timer",
        "etc/systemd/system/anti-cn-guard.service",
        "etc/systemd/system/anti-cn-guard.timer",
        "etc/systemd/system/ai-egress-warmer.service",
        "etc/systemd/system/ai-egress-warmer.timer",
    ]:
        fp = lroot / optional
        if fp.exists():
            bundle_files.append((fp, f"/{optional}"))

    # Landing Python/shell agents
    for script in sorted((REPO_ROOT / "server/landing").iterdir()):
        if script.is_file():
            bundle_files.append((script, f"/usr/local/bin/{script.name}"))

    # kuroshio_lib for live Clash template rerendering from user-settings.json
    for lib_file in sorted((REPO_ROOT / "kuroshio_lib").glob("*.py")):
        if lib_file.is_file():
            bundle_files.append((lib_file, f"/usr/local/lib/kuroshio/kuroshio_lib/{lib_file.name}"))

    # Console frontend
    bundle_files.append((REPO_ROOT / "console-rs/index.html", "/usr/local/share/kuroshio-console/index.html"))
    _push_tar_bundle(node, bundle_files, text_overrides=text_overrides)

    # Push Hub agent token & minimal client profile via stdin only (never expose in CLI args or tar bundle)
    hub_cfg = cfg.get("hub") or {}
    if hub_cfg.get("enabled") and hub_cfg.get("agent_token"):
        subprocess.run(
            _ssh_base_args(node) + [
                "umask 077 && mkdir -p /var/lib/kuroshio/hub-sub-fallback && "
                "chmod 0750 /var/lib/kuroshio/hub-sub-fallback && "
                "cat > /var/lib/kuroshio/hub-agent-token && "
                "chmod 0600 /var/lib/kuroshio/hub-agent-token"
            ],
            input=(str(hub_cfg["agent_token"]).strip() + "\n").encode("utf-8"),
            check=True,
        )
        profile_fp = lroot / "etc/kuroshio/hub-client-profile.json"
        if profile_fp.exists():
            subprocess.run(
                _ssh_base_args(node) + [
                    "umask 077 && mkdir -p /etc/kuroshio && "
                    "cat > /etc/kuroshio/hub-client-profile.json && "
                    "chmod 0600 /etc/kuroshio/hub-client-profile.json"
                ],
                input=profile_fp.read_bytes(),
                check=True,
            )

    # Push prebuilt binary via .new -> chmod -> mv -f to prevent ETXTBSY (supports x86_64 & aarch64)
    arch = "aarch64" if raw_arch in ("aarch64", "arm64") else "x86_64"
    candidates = [
        REPO_ROOT / f"console-rs/target/{arch}-unknown-linux-musl/release/kuroshio-console",
        REPO_ROOT / f"kuroshio-console-linux-{arch}",
    ]
    local_bin = next((p for p in candidates if p.exists()), None)
    if local_bin is not None:
        _push_binary_atomic(node, local_bin, "/usr/local/bin/kuroshio-console")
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
            "if [ -f /etc/sing-box/config.json ]; then "
            "  if getent group sing-box >/dev/null 2>&1; then "
            "    chown root:sing-box /etc/sing-box/config.json && chmod 0640 /etc/sing-box/config.json; "
            "  else "
            "    chmod 0600 /etc/sing-box/config.json; "
            "  fi; "
            "fi; "
            "for d in sing-box unbound nginx fail2ban; do "
            "  test -f /etc/systemd/system/${d}.service.d/override.conf && "
            "  echo \"[提示] 检测到旧 ${d}.service.d/override.conf，请核查是否与 oom.conf 冲突\" || true; "
            "done; "
            f"mkdir -p /var/www/kuroshio-site/sub/{shlex.quote(sub_tok)}; "
            "test -f /var/www/kuroshio-site/index.html || printf '<!doctype html><title>OK</title>\\n' > /var/www/kuroshio-site/index.html; "
            "test -f /var/www/kuroshio-site/robots.txt || printf 'User-agent: *\\nDisallow: /\\n' > /var/www/kuroshio-site/robots.txt; "
            "rm -f /etc/sysctl.d/99-proxy-turbo.conf /etc/sysctl.d/99-sec-hardening.conf /etc/sysctl.d/99-zz-vps-optimizer.conf && "
            "sysctl --system >/dev/null && "
            "(! command -v sing-box >/dev/null 2>&1 || sing-box check -c /etc/sing-box/config.json) && "
            "(! command -v nft >/dev/null 2>&1 || nft -c -f /etc/nftables.conf) && "
            "(! command -v nginx >/dev/null 2>&1 || nginx -t) && "
            "(! command -v nft >/dev/null 2>&1 || nft -f /etc/nftables.conf) && "
            "(test -f /etc/tmpfiles.d/kuroshio.conf && systemd-tmpfiles --create /etc/tmpfiles.d/kuroshio.conf || true) && "
            "systemctl daemon-reload && "
            "(if [ -f /etc/sing-box/config.json ] && id -u sing-box >/dev/null 2>&1; then su -s /bin/sh sing-box -c 'test -r /etc/sing-box/config.json'; fi) && "
            "(systemctl list-unit-files unbound.service --no-legend 2>/dev/null | grep -q . && systemctl restart unbound || true) && "
            "(if systemctl list-unit-files sing-box.service --no-legend 2>/dev/null | grep -q .; then systemctl restart sing-box && sleep 1 && systemctl is-active --quiet sing-box; fi) && "
            "(systemctl list-unit-files nginx.service --no-legend 2>/dev/null | grep -q . && systemctl reload-or-restart nginx || true) && "
            "(systemctl is-active --quiet fail2ban && systemctl restart fail2ban || true) && "
            "systemctl enable --now update-cf-sub.timer && "
            "(test -f /etc/systemd/system/kuroshio-self-update.path && systemctl enable --now kuroshio-self-update.path || true) && "
            "(test -f /etc/systemd/system/kuroshio-settings-sync.path && systemctl enable --now kuroshio-settings-sync.path || true) && "
            "(test -f /etc/systemd/system/relay-watchdog.timer && systemctl enable --now relay-watchdog.timer || true) && "
            "(test -f /etc/systemd/system/anti-cn-guard.timer && systemctl enable --now anti-cn-guard.timer || true) && "
            "(test -f /etc/systemd/system/ai-egress-warmer.timer && systemctl enable --now ai-egress-warmer.timer || true) && "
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

    relay_sys_probe = subprocess.run(
        _ssh_base_args(relay) + ["systemctl --version 2>/dev/null | head -n 1 || true"],
        capture_output=True,
        text=True,
    )
    relay_sys_ver = parse_systemd_version(relay_sys_probe.stdout) if relay_sys_probe.returncode == 0 else None
    relay_overrides: Dict[str, str] = {}
    relay_sb_unit_fp = rroot / "etc/systemd/system/kuroshio-singbox.service"
    if relay_sb_unit_fp.exists() and (relay_sys_ver is None or relay_sys_ver < 253):
        relay_overrides["etc/systemd/system/kuroshio-singbox.service"] = strip_log_filter_patterns(
            relay_sb_unit_fp.read_text(encoding="utf-8")
        )

    bundle_files: List[Tuple[Path, str]] = []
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
        "etc/fail2ban/jail.d/99-kuroshio-sshd.conf",
        "etc/sysctl.d/99-zz-kuroshio-relay.conf",
        "etc/systemd/system/systemd-networkd-wait-online.service.d/99-kuroshio-ipv4.conf",
    ]:
        fp = rroot / rel
        if fp.exists():
            bundle_files.append((fp, f"/{rel}"))
    bundle_files.append((REPO_ROOT / "server/relay/kuroshio-relay-probe.py", "/usr/local/bin/kuroshio-relay-probe.py"))
    _push_tar_bundle(relay, bundle_files, text_overrides=relay_overrides)
    is_nat_bridge = relay.get("network_mode") == "ipv4_nat_bridge"
    if is_nat_bridge:
        svc_cmd = (
            "systemctl disable --now kuroshio-relay.service 2>/dev/null || true; "
            "systemctl enable kuroshio-singbox.service kuroshio-relay-probe.service && "
            "systemctl restart kuroshio-singbox.service kuroshio-relay-probe.service && "
            "sleep 1 && systemctl is-active --quiet kuroshio-singbox.service && "
        )
    else:
        svc_cmd = (
            "systemctl enable kuroshio-relay.service kuroshio-singbox.service kuroshio-relay-probe.service && "
            "systemctl restart kuroshio-relay.service kuroshio-singbox.service kuroshio-relay-probe.service && "
            "sleep 1 && systemctl is-active --quiet kuroshio-singbox.service && "
        )
    subprocess.run(
        _ssh_base_args(relay) + [
            "chmod 0755 /usr/local/bin/kuroshio-relay-probe.py && "
            "test -x /usr/local/bin/realm || (test -x /usr/bin/realm && ln -sf /usr/bin/realm /usr/local/bin/realm || true); "
            "test -f /var/www/kuroshio-relay/index.html || printf '<!doctype html><title>OK</title>\\n' > /var/www/kuroshio-relay/index.html; "
            "test -f /var/www/kuroshio-relay/robots.txt || printf 'User-agent: *\\nDisallow: /\\n' > /var/www/kuroshio-relay/robots.txt; "
            "(id -u sing-box >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin sing-box) && "
            "(id -u kuroshio-probe >/dev/null 2>&1 || useradd --system --user-group --no-create-home --shell /usr/sbin/nologin kuroshio-probe) && "
            "mkdir -p /etc/sing-box/cert && "
            "chown root:sing-box /etc/sing-box /etc/sing-box/config.json && "
            "chmod 0750 /etc/sing-box && chmod 0640 /etc/sing-box/config.json && "
            "su -s /bin/sh sing-box -c 'test -r /etc/sing-box/config.json' && "
            "chown -R root:sing-box /etc/sing-box/cert && chmod 0750 /etc/sing-box/cert && "
            "find /etc/sing-box/cert -maxdepth 1 -type f -name '*privkey*' -exec chmod 0640 {} + && "
            "(! command -v sing-box >/dev/null 2>&1 || sing-box check -c /etc/sing-box/config.json) && "
            "(! command -v nft >/dev/null 2>&1 || nft -c -f /etc/nftables.conf) && "
            "nginx -t && "
            "(! command -v nft >/dev/null 2>&1 || nft -f /etc/nftables.conf) && "
            "(sysctl --system >/dev/null 2>&1 || true) && "
            "systemctl daemon-reload && "
            + svc_cmd
            + "systemctl reload-or-restart nginx && "
            + "(systemctl is-active --quiet fail2ban && systemctl restart fail2ban || true)"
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
    saved_client_cfg = REPO_ROOT / "dist" / "rendered" / "client" / "client-config.json"
    with tempfile.TemporaryDirectory(prefix="kuroshio-apply-") as td:
        out_dir = Path(td)
        render_all(cfg, out_dir)
        if args.only in ("all", "dns"):
            sync_cloudflare_dns(cfg, dry_run=args.dry_run)
        if args.only in ("all", "landing"):
            _deploy_landing(cfg, out_dir, dry_run=args.dry_run)
        if args.only in ("all", "relays"):
            for r in cfg["relays"]:
                _deploy_relay(cfg, r, out_dir, dry_run=args.dry_run)
        src_client_cfg = out_dir / "client" / "client-config.json"
        if src_client_cfg.exists():
            saved_client_cfg.parent.mkdir(parents=True, exist_ok=True)
            tmp_client = saved_client_cfg.with_suffix(".json.tmp")
            shutil.copy2(src_client_cfg, tmp_client)
            tmp_client.replace(saved_client_cfg)

    dom = cfg["domains"]
    sec = cfg["secrets"]
    con = cfg["console"]
    hub = cfg.get("hub") or {}
    print("\n" + "=" * 66)
    print(f"  {cfg['project']['brand_name']} 部署汇总 {'[DRY-RUN]' if args.dry_run else '[APPLIED]'}")
    print("=" * 66)
    if hub.get("enabled") and not hub.get("expose_local_console", False):
        print(f"  统一总控台 (Hub)     : {hub['url']}")
        print(f"  本地公网 /console/   : 已关闭（仅保留 127.0.0.1:{con['loopback_port']} 回环应急）")
    else:
        print(f"  管制台入口 (CF 加速) : https://{dom['edge_fqdn']}{con['base_path']}/")
        print(f"  管制台入口 (直连)    : https://{dom['landing_fqdn']}{con['base_path']}/")
    print(f"  Clash 在线订阅       : https://{dom['edge_fqdn']}/sub/{sec['sub_token']}/clash.yaml")
    print(f"  Base64 节点订阅      : https://{dom['edge_fqdn']}/sub/{sec['sub_token']}/nodes.txt")
    print(f"  客户端加速配置       : {saved_client_cfg}")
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


def cmd_update(args: argparse.Namespace) -> int:
    cfg = normalize_and_validate(load_config_file(Path(args.config)))
    node = cfg["landing"]
    ver = (args.version or "").strip()
    if ver and not re.fullmatch(r"v\d+\.\d+\.\d+(?:-[A-Za-z0-9.]+)?", ver):
        print(f"ERROR: 目标版本号格式非法: {ver!r}（示例: v1.3.8）", file=sys.stderr)
        return 1

    parts = ["python3", "/usr/local/bin/kuroshio-self-update.py"]
    if args.apply:
        parts.append("--apply")
        if ver:
            parts.extend(["--version", ver])
        if args.force:
            parts.append("--force")
    else:
        parts.append("--check")
    parts.append("--json")
    remote_cmd = " ".join(shlex.quote(p) for p in parts)

    action_label = "在线自更新" if args.apply else "检查更新"
    print(f"=== 落地节点{action_label}: {node['label']} ({node['ssh_host']}) ===")
    res = subprocess.run(_ssh_base_args(node) + [remote_cmd], capture_output=True, text=True)
    raw_out = (res.stdout or "").strip()
    payload: Optional[Dict[str, Any]] = None
    if raw_out:
        try:
            payload = json.loads(raw_out.splitlines()[-1])
        except json.JSONDecodeError:
            payload = None

    if payload is None:
        print(f"  ERROR: 远端执行异常 (rc={res.returncode})")
        if res.stderr.strip():
            print(f"  stderr: {res.stderr.strip()}")
        if raw_out:
            print(f"  stdout: {raw_out}")
        return 1

    st = payload.get("state", "-")
    cur = payload.get("current_version", "-")
    lat = payload.get("latest_version", "-")
    msg = payload.get("message", "")
    print(f"  状态     : {st}")
    print(f"  当前版本 : {cur}")
    if lat and lat != "-":
        print(f"  最新版本 : {lat}")
    if payload.get("published_at"):
        print(f"  发布时间 : {payload['published_at']}")
    if "has_server_bundle" in payload:
        print(f"  脚本包   : {'包含' if payload.get('has_server_bundle') else '未包含（仅二进制）'}")
    if msg:
        print(f"  详情     : {msg}")
    if payload.get("error"):
        print(f"  错误原因 : {payload['error']}", file=sys.stderr)
    if payload.get("notes_preview") and not args.apply:
        print("  更新说明 :")
        for ln in str(payload["notes_preview"]).splitlines()[:20]:
            print(f"    {ln}")
    if not args.apply and payload.get("has_update"):
        print(f"\n  可执行升级: ./deploy.py update -c {args.config} --apply")
    return 0 if res.returncode == 0 else 1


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

    landing_backup_paths = [
        "etc/kuroshio",
        "etc/sing-box",
        "etc/nginx",
        "etc/nftables.conf",
        "etc/unbound/unbound.conf.d",
        "etc/tmpfiles.d/kuroshio.conf",
        "etc/sysctl.d",
        "etc/logrotate.d/kuroshio",
        "etc/systemd/system/vps-alert@.service",
        "etc/systemd/system/ai-egress-warmer.service",
        "etc/systemd/system/ai-egress-warmer.timer",
        "usr/local/bin/update-isp-geo.py",
        "etc/systemd/system/*-fq.service",
        "etc/systemd/system/*.service.d",
        "var/lib/kuroshio",
    ]
    targets = [("landing", cfg["landing"], landing_backup_paths)]
    for r in cfg["relays"]:
        targets.append((r["id"], r, [
            "etc/kuroshio",
            "etc/kuroshio-relay",
            "etc/sing-box",
            "etc/nginx",
            "etc/nftables.conf",
        ]))

    for tid, node, paths in targets:
        enc_file = backup_dir / f"{tid}-backup-latest.tar.gz.enc"
        remote_tar = build_remote_backup_cmd(paths)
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

    p_upd = sub.add_parser("update", help="检查或执行落地 VPS 一键自更新")
    p_upd.add_argument("-c", "--config", default="cluster.toml")
    upd_mode = p_upd.add_mutually_exclusive_group()
    upd_mode.add_argument("--check", action="store_true", help="检查最新 Release（默认）")
    upd_mode.add_argument("--apply", action="store_true", help="触发远端校验、原子替换、重启与自动回滚")
    p_upd.add_argument("--version", default="", help="指定目标版本 tag（如 v1.3.8）")
    p_upd.add_argument("--force", action="store_true", help="强制重装目标版本")
    p_upd.set_defaults(func=cmd_update)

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
