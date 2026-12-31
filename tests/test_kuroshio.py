"""Unit & integration tests for Kuroshio CLI, crypto, TOML compat, schema, and renderer."""

import base64
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from kuroshio_lib.crypto import generate_reality_keypair, x25519_scalar_mult
from kuroshio_lib.geo import (
    apply_detected_geo_to_config,
    build_geo_record,
    country_to_flag,
    parse_cf_trace,
)
from kuroshio_lib.renderer import render_all, render_client_config_json
from kuroshio_lib.schema import make_default_config, normalize_and_validate
from kuroshio_lib.toml_compat import load_config_file, parse_toml_fallback, render_cluster_toml


class TestKuroshioCrypto(unittest.TestCase):
    def test_rfc7748_x25519_vector_1(self) -> None:
        # RFC 7748 Section 6.1 Test Vector 1
        scalar = bytes.fromhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4")
        u_coord = bytes.fromhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
        expected = bytes.fromhex("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")
        self.assertEqual(x25519_scalar_mult(scalar, u_coord), expected)

    def test_generate_reality_keypair_format(self) -> None:
        priv, pub = generate_reality_keypair()
        self.assertEqual(len(priv), 43)
        self.assertEqual(len(pub), 43)
        self.assertNotIn("=", priv)
        self.assertNotIn("=", pub)
        self.assertNotEqual(priv, pub)


class TestTomlCompatAndSchema(unittest.TestCase):
    def test_fallback_parser_roundtrip_multi_relay(self) -> None:
        cfg = make_default_config(domain="example.org", relays_count=3, brand_name="TestKuroshio", generate_secrets=True)
        toml_text = render_cluster_toml(cfg)
        parsed = parse_toml_fallback(toml_text)
        validated = normalize_and_validate(parsed)
        self.assertEqual(validated["domains"]["base_domain"], "example.org")
        self.assertEqual(validated["domains"]["landing_fqdn"], "node.example.org")
        self.assertEqual(len(validated["relays"]), 3)
        self.assertEqual([r["id"] for r in validated["relays"]], ["relay1", "relay2", "relay3"])

    def test_single_node_example_renders_cleanly(self) -> None:
        raw = load_config_file(REPO_ROOT / "examples/single-node.toml")
        cfg = normalize_and_validate(raw)
        self.assertEqual(len(cfg["relays"]), 0)
        with tempfile.TemporaryDirectory() as td:
            out = Path(td)
            summary = render_all(cfg, out)
            self.assertEqual(summary["mode"], "single-node")
            self.assertTrue((out / "landing/etc/kuroshio/console-config.json").is_file())
            self.assertTrue((out / "landing/etc/sing-box/clash-template.yaml").is_file())
            self.assertTrue((out / "landing/etc/systemd/system/relay-watchdog.service").is_file())
            self.assertTrue((out / "landing/etc/systemd/system/relay-watchdog.timer").is_file())
            ccfg = json.loads((out / "landing/etc/kuroshio/console-config.json").read_text(encoding="utf-8"))
            self.assertEqual(ccfg["relays_configured"], 0)
            self.assertEqual(len(ccfg["ledger_nodes"]), 1)
            for key in ("https_port", "landing_has_ipv6", "hy2_port_hop_range", "hy2_up_mbps", "hy2_down_mbps"):
                self.assertIn(key, ccfg)
            self.assertEqual(ccfg["https_port"], 9443)
            self.assertIsInstance(ccfg["landing_has_ipv6"], bool)

    def test_multi_relay_example_renders_all_relays(self) -> None:
        raw = load_config_file(REPO_ROOT / "examples/multi-relay-pool.toml")
        cfg = normalize_and_validate(raw)
        self.assertEqual(len(cfg["relays"]), 3)
        with tempfile.TemporaryDirectory() as td:
            out = Path(td)
            summary = render_all(cfg, out)
            self.assertEqual(summary["mode"], "multi-relay")
            self.assertEqual(len(summary["relay_ids"]), 3)
            self.assertTrue((out / "landing/etc/systemd/system/relay-watchdog.timer").is_file())
            tmpf = (out / "landing/etc/tmpfiles.d/kuroshio.conf").read_text(encoding="utf-8")
            self.assertIn("d /run/kuroshio-probe 0755 root root -", tmpf)
            rw_svc = (out / "landing/etc/systemd/system/relay-watchdog.service").read_text(encoding="utf-8")
            self.assertIn("RuntimeDirectory=kuroshio-probe", rw_svc)
            self.assertIn("RuntimeDirectoryPreserve=yes", rw_svc)
            self.assertIn("-/run/kuroshio-probe", rw_svc)
            deploy_src = (REPO_ROOT / "deploy.py").read_text(encoding="utf-8")
            self.assertIn("etc/tmpfiles.d/kuroshio.conf", deploy_src)
            console_unit = (out / "landing/etc/systemd/system/kuroshio-console.service").read_text(encoding="utf-8")
            self.assertIn("/var/www/kuroshio-site", console_unit)
            for rid in summary["relay_ids"]:
                self.assertTrue((out / "relays" / rid / "etc/kuroshio-relay/realm.json").is_file())
                self.assertTrue((out / "relays" / rid / "etc/nginx/conf.d/relay-local.conf").is_file())
                self.assertTrue((out / "relays" / rid / "etc/systemd/system/kuroshio-relay-probe.service").is_file())
            ccfg = json.loads((out / "landing/etc/kuroshio/console-config.json").read_text(encoding="utf-8"))
            self.assertEqual(ccfg["relays_configured"], 3)
            self.assertEqual(len(ccfg["ledger_nodes"]), 4)


class TestDeployCli(unittest.TestCase):
    def test_cli_init_validate_render_solo_and_multi(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            for count in (0, 2):
                cfg_file = Path(td) / f"cluster-{count}.toml"
                out_dir = Path(td) / f"out-{count}"
                r1 = subprocess.run(
                    [sys.executable, str(REPO_ROOT / "deploy.py"), "init", "--non-interactive",
                     "--domain", "example.net", "--relays", str(count), "-o", str(cfg_file)],
                    capture_output=True, text=True,
                )
                self.assertEqual(r1.returncode, 0, r1.stderr)
                r2 = subprocess.run(
                    [sys.executable, str(REPO_ROOT / "deploy.py"), "validate", "-c", str(cfg_file)],
                    capture_output=True, text=True,
                )
                self.assertEqual(r2.returncode, 0, r2.stderr)
                r3 = subprocess.run(
                    [sys.executable, str(REPO_ROOT / "deploy.py"), "render", "-c", str(cfg_file), "-o", str(out_dir)],
                    capture_output=True, text=True,
                )
                self.assertEqual(r3.returncode, 0, r3.stderr)
                self.assertTrue((out_dir / "client/client-config.json").is_file())


class TestRelayTierRoutingAndClientConfig(unittest.TestCase):
    def test_relay3_preset_and_client_config_defaults(self) -> None:
        raw = load_config_file(REPO_ROOT / "examples/multi-relay-pool.toml")
        cfg = normalize_and_validate(raw)
        relays_by_id = {r["id"]: r for r in cfg["relays"]}
        relay3 = relays_by_id["relay3"]
        self.assertEqual(relay3["hy2_up_mbps"], 25)
        self.assertEqual(relay3["hy2_down_mbps"], 28)
        self.assertFalse(relay3["ai_exclusive"])
        self.assertFalse(relays_by_id["relay1"]["ai_exclusive"])

        default_cfg = make_default_config(domain="example.org", relays_count=3)
        self.assertFalse(default_cfg["relays"][2]["ai_exclusive"])

        # Explicit ai_exclusive = True remains supported and validated
        raw_explicit = load_config_file(REPO_ROOT / "examples/multi-relay-pool.toml")
        for r in raw_explicit["relays"]:
            if r["id"] == "relay3":
                r["ai_exclusive"] = True
        cfg_explicit = normalize_and_validate(raw_explicit)
        relay3_explicit = next(r for r in cfg_explicit["relays"] if r["id"] == "relay3")
        self.assertTrue(relay3_explicit["ai_exclusive"])

        with tempfile.TemporaryDirectory() as td:
            out = Path(td)
            render_all(cfg, out)
            client_cfg = json.loads((out / "client/client-config.json").read_text(encoding="utf-8"))
            self.assertEqual(client_cfg["smart_proxy_port"], 7898)
            self.assertEqual(client_cfg["ai_accel_port"], 7899)
            self.assertEqual(client_cfg["hedged_escape_port"], 7895)
            self.assertIn("anthropic", client_cfg["route_aliases"])
            self.assertIn("openai", client_cfg["route_aliases"])

    def test_multi_relay_clash_template_probes_and_cdn_offload_order(self) -> None:
        raw = load_config_file(REPO_ROOT / "examples/multi-relay-pool.toml")
        cfg = normalize_and_validate(raw)
        with tempfile.TemporaryDirectory() as td:
            out = Path(td)
            render_all(cfg, out)
            yaml_txt = (out / "landing/etc/sing-box/clash-template.yaml").read_text(encoding="utf-8")
            self.assertIn("# Kuroshio-Relay-Mode: normal", yaml_txt)
            self.assertIn("/probe/relay-204", yaml_txt)
            self.assertIn("/probe/ai-204", yaml_txt)
            self.assertEqual(cfg["domains"]["landing_fqdn"], "node.example.com")
            self.assertIn("learned-ai-landing", yaml_txt)
            self.assertIn("learned-ai-relay", yaml_txt)
            self.assertIn("proxy-server-nameserver:", yaml_txt)
            self.assertIn("port: 7895", yaml_txt)
            self.assertNotIn("learned-ai-jp", yaml_txt)
            self.assertNotIn("learned-ai-hk", yaml_txt)
            hf_ai_pos = yaml_txt.find("DOMAIN-SUFFIX,hf.co,🤖 AI 服务")
            self.assertNotEqual(hf_ai_pos, -1, "Missing hf.co AI service rule")
            for cdn_dom in ("cdn.hf.co", "xethub.hf.co", "r2.cloudflarestorage.com", "storage.googleapis.com", "download.pytorch.org"):
                cdn_pos = yaml_txt.find(cdn_dom)
                self.assertNotEqual(cdn_pos, -1, f"Missing CDN offload rule for {cdn_dom}")
                self.assertLess(cdn_pos, hf_ai_pos, f"{cdn_dom} must appear before hf.co AI rule")
            self.assertIn("PROCESS-NAME,aria2c,📺 视频与大流量分流", yaml_txt)

            def group_block(name: str) -> str:
                marker = f'  - name: "{name}"\n'
                start = yaml_txt.find(marker)
                self.assertNotEqual(start, -1, f"Missing proxy-group {name}")
                nxt = yaml_txt.find('\n  - name: "', start + len(marker))
                end_sec = yaml_txt.find("\nrule-providers:", start)
                end = min(x for x in (nxt, end_sec, len(yaml_txt)) if x != -1)
                return yaml_txt[start:end]

            auto_blk = group_block("⚡ 自动最优")
            self.assertIn("    type: fallback", auto_blk)
            self.assertLess(auto_blk.find("中转GIA主力"), auto_blk.find("中转GIA高速 (Hysteria2)"))
            self.assertLess(auto_blk.find("中转GIA高速 (Hysteria2)"), auto_blk.find("Hysteria2 极速 (UDP直连)"))
            self.assertLess(auto_blk.find("Hysteria2 极速 (UDP直连)"), auto_blk.find("Reality 极稳 (TCP直连)"))
            self.assertLess(auto_blk.find("Reality 极稳 (TCP直连)"), auto_blk.find("CF优选1"))

            ai_blk = group_block("🛡️ AI 零丢包自动容灾")
            self.assertNotIn("CF优选", ai_blk)
            hedge_blk = group_block("🛡️ AI 异构逃生专组")
            self.assertNotIn("CF优选", hedge_blk)

            learned_ai_cf_pos = yaml_txt.find("  - RULE-SET,learned-ai-cf,")
            self.assertNotEqual(learned_ai_cf_pos, -1, "Missing RULE-SET,learned-ai-cf")
            for gh_dom in ("release-assets.githubusercontent.com", "objects.githubusercontent.com", "codeload.github.com"):
                gh_rule = f"  - DOMAIN-SUFFIX,{gh_dom},🚀 节点选择"
                gh_pos = yaml_txt.find(gh_rule)
                self.assertNotEqual(gh_pos, -1, f"Missing GitHub download rule for {gh_dom}")
                self.assertLess(gh_pos, learned_ai_cf_pos, f"{gh_dom} rule must precede RULE-SET,learned-ai-cf")

            self.assertIn("  apple:\n", yaml_txt)
            self.assertIn("https://fastly.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/apple.txt", yaml_txt)
            direct_rs_pos = yaml_txt.find("  - RULE-SET,direct,DIRECT")
            self.assertNotEqual(direct_rs_pos, -1, "Missing RULE-SET,direct,DIRECT")
            apple_rs_pos = yaml_txt.find("  - RULE-SET,apple,DIRECT")
            self.assertNotEqual(apple_rs_pos, -1, "Missing RULE-SET,apple,DIRECT")
            self.assertLess(apple_rs_pos, direct_rs_pos, "RULE-SET,apple,DIRECT must precede RULE-SET,direct,DIRECT")
            for apple_dom in (
                "itunes.apple.com",
                "apps.apple.com",
                "mzstatic.com",
                "updates.cdn-apple.com",
                "swcdn.apple.com",
            ):
                rule_line = f"  - DOMAIN-SUFFIX,{apple_dom},DIRECT"
                dom_pos = yaml_txt.find(rule_line)
                self.assertNotEqual(dom_pos, -1, f"Missing Apple direct rule for {apple_dom}")
                self.assertLess(dom_pos, direct_rs_pos, f"{apple_dom} rule must precede RULE-SET,direct,DIRECT")
            self.assertIn("  nameserver-policy:\n", yaml_txt)
            self.assertIn('    "rule-set:apple":\n      - https://dns.alidns.com/dns-query', yaml_txt)
            self.assertIn('    "rule-set:direct":\n      - https://dns.alidns.com/dns-query', yaml_txt)
            self.assertIn('    "+.itunes.apple.com":\n      - https://dns.alidns.com/dns-query', yaml_txt)
            self.assertIn('    "+.googleapis.cn":\n      - https://1.1.1.1/dns-query', yaml_txt)
            for gplay_dom in (
                "googleapis.cn",
                "googlecnapps.cn",
                "googledownloads.cn",
                "xn--ngstr-lra8j.com",
                "gvt1.com",
            ):
                gp_rule = f"  - DOMAIN-SUFFIX,{gplay_dom},🚀 节点选择"
                gp_pos = yaml_txt.find(gp_rule)
                self.assertNotEqual(gp_pos, -1, f"Missing Google Play proxy rule for {gplay_dom}")
                self.assertLess(gp_pos, direct_rs_pos, f"{gplay_dom} rule must precede RULE-SET,direct,DIRECT")
            proxy_rs_pos = yaml_txt.find("  - RULE-SET,proxy,🚀 节点选择")
            cncidr_rs_pos = yaml_txt.find("  - RULE-SET,cncidr,DIRECT,no-resolve")
            self.assertNotEqual(proxy_rs_pos, -1, "Missing RULE-SET,proxy,🚀 节点选择")
            self.assertLess(direct_rs_pos, proxy_rs_pos, "RULE-SET,proxy must follow RULE-SET,direct")
            self.assertLess(proxy_rs_pos, cncidr_rs_pos, "RULE-SET,proxy must precede RULE-SET,cncidr")

            self.assertIn("sniffer:\n  enable: true", yaml_txt)
            self.assertIn("    TLS:\n      ports: [443, 8443]\n      override-destination: true", yaml_txt)
            self.assertNotIn(f"  - DOMAIN-SUFFIX,{cfg['domains']['base_domain']},DIRECT", yaml_txt)
            self.assertNotIn(f"+.{cfg['domains']['base_domain']}", yaml_txt)
            expected_cluster_fqdns = [
                cfg["domains"]["edge_fqdn"],
                cfg["domains"]["landing_fqdn"],
                cfg["domains"]["ipv6_fqdn"],
                cfg["domains"]["relay_floating_fqdn"],
                cfg["domains"]["relay_floating_v6_fqdn"],
            ]
            for r in cfg["relays"]:
                expected_cluster_fqdns.append(r["fqdn"])
                if r.get("v6_fqdn"):
                    expected_cluster_fqdns.append(r["v6_fqdn"])
            expected_cluster_fqdns = list(dict.fromkeys(expected_cluster_fqdns))
            skip_pos = yaml_txt.find("  skip-domain:\n")
            dns_pos = yaml_txt.find("\ndns:\n")
            self.assertNotEqual(skip_pos, -1, "Missing sniffer skip-domain")
            skip_blk = yaml_txt[skip_pos:dns_pos]
            nsp_pos = yaml_txt.find("  nameserver-policy:\n")
            fip_pos = yaml_txt.find("  fake-ip-filter:\n")
            proxies_pos = yaml_txt.find("\nproxies:\n")
            nsp_blk = yaml_txt[nsp_pos:fip_pos]
            fip_blk = yaml_txt[fip_pos:proxies_pos]
            rules_pos = yaml_txt.find("\nrules:\n")
            rule_lines = [ln for ln in yaml_txt[rules_pos:].splitlines()[1:] if ln.strip().startswith("- ")]
            self.assertEqual(len(rule_lines), len(set(rule_lines)), f"Duplicate rules detected: {[ln for ln in rule_lines if rule_lines.count(ln) > 1]}")
            for fqdn in expected_cluster_fqdns:
                self.assertIn(f"  - DOMAIN,{fqdn},DIRECT", yaml_txt, f"Missing exact cluster rule: {fqdn}")
                if fqdn == cfg["domains"]["edge_fqdn"]:
                    self.assertNotIn(f'    - "{fqdn}"', skip_blk, f"edge_fqdn must not be in skip-domain so TUN can sniff SNI: {fqdn}")
                else:
                    self.assertIn(f'    - "{fqdn}"', skip_blk, f"Missing cluster fqdn in skip-domain: {fqdn}")
                self.assertIn(f'    - "{fqdn}"', fip_blk, f"Missing cluster fqdn in fake-ip-filter: {fqdn}")
                self.assertIn(f'    "{fqdn}":\n      - https://dns.alidns.com/dns-query', nsp_blk, f"Missing cluster fqdn in nameserver-policy: {fqdn}")
            for ns_key in (
                "rule-set:learned-ai-direct",
                "captive.apple.com",
                "connectivitycheck.gstatic.com",
                "+.msftconnecttest.com",
                "+.msftncsi.com",
            ):
                self.assertIn(f'    "{ns_key}":\n      - https://dns.alidns.com/dns-query', nsp_blk, f"Missing domestic nameserver-policy key: {ns_key}")
            learned_direct_pos = yaml_txt.find("  - RULE-SET,learned-ai-direct,DIRECT")
            for antiloop_rule in (
                "  - AND,((IN-TYPE,TUN),(PROCESS-NAME,kuroshio-gatewayd)),DIRECT",
                "  - AND,((IN-TYPE,TUN),(PROCESS-NAME,verge-mihomo)),DIRECT",
                "  - AND,((IN-TYPE,TUN),(PROCESS-NAME,mihomo-alpha)),DIRECT",
                "  - AND,((IN-TYPE,TUN),(PROCESS-NAME,mihomo-smart)),DIRECT",
                "  - AND,((IN-TYPE,TUN),(PROCESS-NAME,mihomo)),DIRECT",
            ):
                ar_pos = yaml_txt.find(antiloop_rule)
                self.assertNotEqual(ar_pos, -1, f"Missing TUN anti-loop rule: {antiloop_rule}")
                self.assertLess(ar_pos, learned_direct_pos, f"{antiloop_rule} must precede learned-ai-direct")
            tun_hdr_pos = yaml_txt.find("tun:\n")
            sniffer_pos = yaml_txt.find("\nsniffer:\n")
            tun_blk = yaml_txt[tun_hdr_pos:sniffer_pos]
            for ip in (cfg["landing"]["public_ipv4"], cfg["relays"][0]["public_ipv4"]):
                self.assertIn(f"    - {ip}/32", tun_blk, f"Missing node IP exclude in tun: {ip}")
                self.assertIn(f"  - IP-CIDR,{ip}/32,DIRECT,no-resolve", yaml_txt, f"Missing node IP DIRECT rule: {ip}")
            push_pos = yaml_txt.find("  - DOMAIN-SUFFIX,push.apple.com,DIRECT")
            self.assertNotEqual(push_pos, -1, "Missing push.apple.com direct rule")
            self.assertLess(push_pos, direct_rs_pos, "push.apple.com rule must precede RULE-SET,direct,DIRECT")
            for tun_snippet in (
                "tun:\n  enable: false",
                "  stack: mixed",
                "  auto-route: true",
                "  strict-route: false",
                "    - any:53",
                "    - tcp://any:53",
                "    - 10.0.0.0/8",
                "    - 192.168.0.0/16",
                "    - 224.0.0.0/4",
                "    - fc00::/7",
                "    - ff00::/8",
            ):
                self.assertIn(tun_snippet, yaml_txt, f"Missing TUN snippet: {tun_snippet}")
            dns_1111_pos = yaml_txt.find("  - IP-CIDR,1.1.1.1/32,⚡ 自动最优,no-resolve")
            for local_cidr_rule in (
                "  - IP-CIDR,169.254.0.0/16,DIRECT,no-resolve",
                "  - IP-CIDR,224.0.0.0/4,DIRECT,no-resolve",
                "  - IP-CIDR6,::1/128,DIRECT,no-resolve",
                "  - IP-CIDR6,fc00::/7,DIRECT,no-resolve",
                "  - IP-CIDR6,fe80::/10,DIRECT,no-resolve",
                "  - IP-CIDR6,ff00::/8,DIRECT,no-resolve",
            ):
                lc_pos = yaml_txt.find(local_cidr_rule)
                self.assertNotEqual(lc_pos, -1, f"Missing local CIDR rule: {local_cidr_rule}")
                self.assertLess(lc_pos, dns_1111_pos, f"{local_cidr_rule} must precede 1.1.1.1/32")
            for fip_dom in (
                "+.home.arpa",
                "+.internal",
                "+.ts.net",
                "time.*.apple.com",
                "time.*.gov",
                "time.*.edu.cn",
                "+.ntp.org.cn",
                "pool.ntp.org",
                "stun.*.*.*",
                "+.turn.*.*",
                "+.turns.goog",
                "stun.l.google.com",
                "stun1.l.google.com",
                "stun2.l.google.com",
                "stun3.l.google.com",
                "stun4.l.google.com",
                "dns.alidns.com",
                "doh.pub",
                "localhost.sec.qq.com",
                "localhost.work.weixin.qq.com",
            ):
                self.assertIn(f'    - "{fip_dom}"', yaml_txt, f"Missing fake-ip-filter entry: {fip_dom}")
            self.assertIn("  endpoint-independent-nat: true", tun_blk)
            rt_blk = group_block("⚡ 实时远程直出")
            self.assertIn("    type: fallback", rt_blk)
            self.assertIn("    hidden: true", rt_blk)
            self.assertIn("    max-failed-times: 1", rt_blk)
            self.assertIn("中转精品 · Hysteria2 极速直出", rt_blk)
            self.assertNotIn("CF优选", rt_blk)
            rt_order = [
                rt_blk.find("中转精品 · Reality 极稳直出"),
                rt_blk.find("中转精品 · Hysteria2 极速直出"),
                rt_blk.find("落地原生 · 中转GIA主力 (TCP:443)"),
                rt_blk.find("Reality 极稳 (TCP直连)"),
                rt_blk.find("Hysteria2 极速 (UDP直连)"),
            ]
            self.assertTrue(all(p != -1 for p in rt_order), f"Missing realtime candidate in: {rt_blk}")
            self.assertEqual(rt_order, sorted(rt_order), f"Unexpected realtime candidate order: {rt_order}")

            land_sb = json.loads((out / "landing/etc/sing-box/config.json").read_text(encoding="utf-8"))
            land_ibs = {ib["tag"]: ib for ib in land_sb["inbounds"]}
            self.assertEqual(land_ibs["vless-reality-in"].get("udp_timeout"), "5m")
            self.assertEqual(land_ibs["hy2-in"].get("udp_timeout"), "5m")
            for rname in ("relay1", "relay3"):
                r_sb = json.loads((out / f"relays/{rname}/etc/sing-box/config.json").read_text(encoding="utf-8"))
                r_ibs = {ib["tag"]: ib for ib in r_sb["inbounds"]}
                self.assertEqual(r_ibs["relay-reality-in"].get("udp_timeout"), "5m")
                self.assertEqual(r_ibs["relay-reality-in"].get("tcp_keep_alive"), "15s")
                self.assertEqual(r_ibs["relay-hy2-in"].get("udp_timeout"), "5m")
                if rname == "relay3":
                    self.assertEqual(r_ibs["relay-vless-bridge-in"].get("udp_timeout"), "5m")
                    self.assertEqual(r_ibs["relay-vless-backup-bridge-in"].get("udp_timeout"), "5m")
                    self.assertEqual(r_ibs["relay-hy2-bridge-in"].get("udp_timeout"), "5m")
            learned_ai_pos = yaml_txt.find("  - RULE-SET,learned-ai-landing,🤖 AI 服务")
            for lai_rs in ("learned-ai-landing", "learned-ai-relay", "learned-ai-cf"):
                lq_rule = f"  - AND,((NETWORK,UDP),(DST-PORT,443),(RULE-SET,{lai_rs})),REJECT"
                lq_pos = yaml_txt.find(lq_rule)
                self.assertNotEqual(lq_pos, -1, f"Missing learned AI QUIC REJECT rule: {lq_rule}")
                self.assertLess(lq_pos, learned_ai_pos, f"{lq_rule} must precede learned-ai-landing")
            quic_proxy_pos = yaml_txt.find("  - AND,((NETWORK,UDP),(DST-PORT,443),(RULE-SET,proxy)),REJECT")
            for rt_rule in (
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
            ):
                pos = yaml_txt.find(rt_rule)
                self.assertNotEqual(pos, -1, f"Missing realtime rule: {rt_rule}")
                self.assertLess(pos, quic_proxy_pos, f"Realtime rule must precede proxy UDP:443 REJECT: {rt_rule}")
            geo_cn_pos = yaml_txt.find("  - GEOIP,CN,DIRECT")
            udp443_reject_pos = yaml_txt.find("  - AND,((NETWORK,UDP),(DST-PORT,443)),REJECT")
            match_pos = yaml_txt.find("  - MATCH,🚀 节点选择")
            self.assertNotEqual(udp443_reject_pos, -1, "Missing fallback UDP:443 REJECT rule")
            for xplat_rule in (
                "  - DST-PORT,3478,⚡ 实时远程直出",
                "  - DST-PORT,5349,⚡ 实时远程直出",
                "  - DST-PORT,19302-19309,⚡ 实时远程直出",
                "  - AND,((NETWORK,UDP),(NOT,((DST-PORT,443))),(IP-CIDR,74.125.0.0/16,no-resolve)),⚡ 实时远程直出",
                "  - AND,((NETWORK,UDP),(NOT,((DST-PORT,443))),(IP-CIDR,142.250.0.0/15,no-resolve)),⚡ 实时远程直出",
                "  - AND,((PROCESS-NAME,language_server),(NETWORK,UDP),(NOT,((DST-PORT,443)))),⚡ 实时远程直出",
            ):
                xp_pos = yaml_txt.find(xplat_rule)
                self.assertNotEqual(xp_pos, -1, f"Missing cross-platform realtime rule: {xplat_rule}")
                self.assertGreater(xp_pos, geo_cn_pos, f"Rule must follow GEOIP,CN,DIRECT: {xplat_rule}")
                self.assertLess(xp_pos, udp443_reject_pos, f"Rule must precede UDP:443 REJECT: {xplat_rule}")
                self.assertLess(xp_pos, match_pos, f"Rule must precede MATCH: {xplat_rule}")
            self.assertIn("  - DOMAIN-SUFFIX,googleapis.com,🤖 AI 服务", yaml_txt)
            self.assertLess(
                yaml_txt.find("  - DOMAIN,youtubei.googleapis.com,📺 视频与大流量分流"),
                yaml_txt.find("  - DOMAIN-SUFFIX,googleapis.com,🤖 AI 服务"),
            )
            self.assertLess(
                yaml_txt.find("  - DOMAIN-SUFFIX,downloads.claude.ai,📺 视频与大流量分流"),
                yaml_txt.find("  - DOMAIN-SUFFIX,claude.ai,🤖 AI 服务"),
            )
            for ai_dom in ("sora.com", "claudeusercontent.com", "clau.de", "cursor.com", "windsurf.com", "grok.com", "perplexity.ai", "mistral.ai", "poe.com", "replicate.com"):
                self.assertIn(f"  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,{ai_dom})),REJECT", yaml_txt)
                self.assertIn(f"  - DOMAIN-SUFFIX,{ai_dom},🤖 AI 服务", yaml_txt)
            for bulk_dom in ("pkg-containers.githubusercontent.com", "static.rust-lang.org"):
                self.assertIn(f"  - DOMAIN-SUFFIX,{bulk_dom},📺 视频与大流量分流", yaml_txt)
            for media_dom in ("ytimg.com", "nflxvideo.net", "cdninstagram.com", "tiktokv.com", "tiktokcdn.com", "muscdn.com", "discord.gg", "twitch.tv", "ttvnw.net", "disneyplus.com", "vimeo.com"):
                self.assertIn(f"  - DOMAIN-SUFFIX,{media_dom},📺 视频与大流量分流", yaml_txt)
            for media_quic in ("nflxvideo.net", "tiktokv.com", "tiktokcdn.com", "cdninstagram.com", "ttvnw.net", "ytimg.com"):
                self.assertIn(f"  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,{media_quic})),REJECT", yaml_txt)
            self.assertNotIn("  - DOMAIN-SUFFIX,turns.goog,🤖 AI 服务", yaml_txt)
            self.assertNotIn("  - DOMAIN,stun.l.google.com,🤖 AI 服务", yaml_txt)
            client_cfg = json.loads((out / "client/client-config.json").read_text(encoding="utf-8"))
            self.assertFalse(client_cfg["tun_enable"])

            cfg_tun = normalize_and_validate({
                **raw,
                "client": {**raw.get("client", {}), "tun_enable": True},
                "routing": {
                    **raw.get("routing", {}),
                    "direct_bypass_domains": ["corp.example.cn", "intranet", "portal.example.com", "git.example.net"],
                },
            })
            with tempfile.TemporaryDirectory() as td_tun:
                out_tun = Path(td_tun)
                render_all(cfg_tun, out_tun)
                yaml_tun = (out_tun / "landing/etc/sing-box/clash-template.yaml").read_text(encoding="utf-8")
                cli_tun = json.loads((out_tun / "client/client-config.json").read_text(encoding="utf-8"))
                self.assertIn("tun:\n  enable: true", yaml_tun)
                self.assertTrue(cli_tun["tun_enable"])

                hyb_rule_pos = yaml_tun.find("  - DOMAIN-SUFFIX,portal.example.com,DIRECT")
                tun_learned_direct_pos = yaml_tun.find("  - RULE-SET,learned-ai-direct,DIRECT")
                self.assertNotEqual(hyb_rule_pos, -1, "Missing DIRECT rule for portal.example.com")
                self.assertLess(hyb_rule_pos, tun_learned_direct_pos, "portal.example.com DIRECT rule must precede learned-ai-direct")

                tun_skip_pos = yaml_tun.find("  skip-domain:\n")
                tun_dns_pos = yaml_tun.find("\ndns:\n")
                tun_skip_blk = yaml_tun[tun_skip_pos:tun_dns_pos]
                self.assertNotIn(f'    - "+.{cfg_tun["domains"]["base_domain"]}"', tun_skip_blk)
                self.assertNotIn(f'    - "{cfg_tun["domains"]["edge_fqdn"]}"', tun_skip_blk)
                self.assertIn(f'    - "{cfg_tun["domains"]["landing_fqdn"]}"', tun_skip_blk)
                for pub_dom in ("+.portal.example.com", "+.corp.example.cn", "+.git.example.net"):
                    self.assertNotIn(f'    - "{pub_dom}"', tun_skip_blk, f"Public bypass domain must not be in skip-domain: {pub_dom}")

                tun_fip_pos = yaml_tun.find("  fake-ip-filter:\n")
                tun_proxies_pos = yaml_tun.find("\nproxies:\n")
                tun_fip_blk = yaml_tun[tun_fip_pos:tun_proxies_pos]
                self.assertNotIn(f'    - "+.{cfg_tun["domains"]["base_domain"]}"', tun_fip_blk)
                self.assertIn(f'    - "{cfg_tun["domains"]["edge_fqdn"]}"', tun_fip_blk)
                self.assertIn(f'    - "{cfg_tun["domains"]["landing_fqdn"]}"', tun_fip_blk)
                self.assertIn('    - "+.intranet"', tun_fip_blk)
                for pub_dom in ("+.portal.example.com", "+.corp.example.cn", "+.git.example.net"):
                    self.assertNotIn(f'    - "{pub_dom}"', tun_fip_blk, f"Public bypass domain must not be in fake-ip-filter: {pub_dom}")

                tun_nsp_pos = yaml_tun.find("  nameserver-policy:\n")
                tun_nsp_blk = yaml_tun[tun_nsp_pos:tun_fip_pos]
                self.assertIn('    "+.portal.example.com":\n      - https://dns.alidns.com/dns-query', tun_nsp_blk)
                self.assertIn('    "+.corp.example.cn":\n      - https://dns.alidns.com/dns-query', tun_nsp_blk)
                self.assertNotIn('    "+.intranet":', tun_nsp_blk)

            self.assertIn("IP-CIDR,10.0.0.0/8,DIRECT,no-resolve", yaml_txt)
            self.assertIn("AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,youtube.com)),REJECT", yaml_txt)
            self.assertNotIn("AND,((NETWORK,UDP),(DST-PORT,443),(RULE-SET,telegramcidr))", yaml_txt)

            direct_blk = group_block("🧭 落地直连极速容灾")
            self.assertIn("    type: fallback", direct_blk)
            self.assertIn("    lazy: false", direct_blk)
            self.assertLess(direct_blk.find("CF优选1"), direct_blk.find("Reality 极稳 (TCP直连)"))
            self.assertLess(direct_blk.find("Reality 极稳 (TCP直连)"), direct_blk.find("Hysteria2 极速 (UDP直连)"))

            ai_relay_blk = group_block("🛡️ AI 中转直出容灾")
            self.assertNotIn("CF优选", ai_relay_blk)
            self.assertIn("    type: fallback", ai_relay_blk)
            self.assertIn("中转精品 · Reality 极稳直出", ai_relay_blk)
            self.assertIn("落地原生 · Reality 极稳 (TCP直连)", ai_relay_blk)

            self.assertIn("  - DOMAIN-SUFFIX,invalid,REJECT", yaml_txt)
            self.assertIn("  - DOMAIN,xpui.app.spotify.com,REJECT", yaml_txt)
            self.assertIn("  - DOMAIN,pl.scdn.co,REJECT", yaml_txt)

            vid_blk = group_block("📺 视频与大流量分流")
            self.assertLess(vid_blk.find("📺 视频大流量自动选快"), vid_blk.find("🧭 落地直连极速容灾"))
            self.assertIn('"🚀 节点选择"', vid_blk)

            land_nft = (out / "landing/etc/nftables.conf").read_text(encoding="utf-8")
            self.assertNotIn("flush ruleset", land_nft)
            self.assertIn("table inet raw", land_nft)
            self.assertIn("maxseg size set 1360", land_nft)
            self.assertIn('oifname != "lo" meta nfproto ipv4 tcp flags syn / syn,rst tcp sport { ', land_nft)
            self.assertIn('oifname != "lo" meta nfproto ipv6 tcp flags syn / syn,rst tcp sport { ', land_nft)
            self.assertIn("maxseg size > 1420 tcp option maxseg size set 1420", land_nft)
            self.assertIn("maxseg size > 1400 tcp option maxseg size set 1400", land_nft)
            self.assertIn("set ssh_rl_v4", land_nft)
            self.assertIn("set ssh_rl_v6", land_nft)
            self.assertIn("echo-request limit rate 20/second burst 40 packets accept", land_nft)
            self.assertIn("add @ssh_rl_v4", land_nft)
            self.assertIn("add @ssh_rl_v6", land_nft)
            unbound_conf = (out / "landing/etc/unbound/unbound.conf.d/99-kuroshio.conf").read_text(encoding="utf-8")
            self.assertIn("outgoing-num-tcp: 128", unbound_conf)
            self.assertIn("aggressive-nsec: yes", unbound_conf)
            self.assertNotIn("8.8.8.8@853", unbound_conf)
            f2b_jail = (out / "landing/etc/fail2ban/jail.d/99-kuroshio-sshd.conf").read_text(encoding="utf-8")
            self.assertIn("_SYSTEMD_UNIT=ssh.service", f2b_jail)
            sb_cfg = json.loads((out / "landing/etc/sing-box/config.json").read_text(encoding="utf-8"))
            ipv4_rules = [r for r in sb_cfg["route"]["rules"] if r.get("strategy") == "ipv4_only" and r.get("server") == "local-unbound"]
            self.assertTrue(ipv4_rules and "cursor.sh" in ipv4_rules[0]["domain_suffix"] and "github.com" in ipv4_rules[0]["domain_suffix"])
            self.assertTrue(any(r.get("action") == "reject" and ".invalid" in (r.get("domain_suffix") or []) for r in sb_cfg["route"]["rules"]))
            self.assertTrue(any(r.get("action") == "reject" and "xpui.app.spotify.com" in (r.get("domain") or []) for r in sb_cfg["route"]["rules"]))
            self.assertTrue((out / "landing/etc/systemd/system/ssh.service.d/oom.conf").is_file())
            self.assertTrue((out / "landing/etc/systemd/system/nftables.service.d/override.conf").is_file())

            r1_nft = (out / "relays/relay1/etc/nftables.conf").read_text(encoding="utf-8")
            self.assertNotIn("flush ruleset", r1_nft)
            self.assertIn("table inet raw", r1_nft)
            self.assertIn("policy drop", r1_nft)
            self.assertIn("ct status dnat meta l4proto udp th dport 443 accept", r1_nft)
            self.assertIn("maxseg size set 1360", r1_nft)
            self.assertIn("set ssh_rl_v4", r1_nft)
            self.assertIn("set ssh_rl_v6", r1_nft)
            self.assertIn("echo-request limit rate 20/second burst 40 packets accept", r1_nft)
            self.assertIn("add @ssh_rl_v4", r1_nft)
            self.assertIn("add @ssh_rl_v6", r1_nft)
            r1_f2b = (out / "relays/relay1/etc/fail2ban/jail.d/99-kuroshio-sshd.conf").read_text(encoding="utf-8")
            self.assertIn("_SYSTEMD_UNIT=ssh.service + _COMM=sshd + _COMM=sshd-session", r1_f2b)
            self.assertTrue((out / "relays/relay1/etc/systemd/system/ssh.service.d/oom.conf").is_file())
            self.assertTrue((out / "relays/relay1/etc/systemd/system/nftables.service.d/override.conf").is_file())

    def test_update_cf_sub_dynamic_brutal_rewrite_and_base64_nodes(self) -> None:
        spec = importlib.util.spec_from_file_location(
            "kuroshio_update_cf_sub",
            REPO_ROOT / "server/landing/update-cf-sub.py",
        )
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)  # type: ignore[union-attr]

        raw = load_config_file(REPO_ROOT / "examples/multi-relay-pool.toml")
        cfg = normalize_and_validate(raw)
        with tempfile.TemporaryDirectory() as td:
            out = Path(td)
            render_all(cfg, out)
            yaml_txt = (out / "landing/etc/sing-box/clash-template.yaml").read_text(encoding="utf-8")
            rt = json.loads((out / "landing/etc/kuroshio/cluster-runtime.json").read_text(encoding="utf-8"))
            relay3 = next(r for r in rt["relays"] if r["id"] == "relay3")
            relay_fqdn = rt["domains"]["relay_floating_fqdn"]
            land_up = int(rt["landing"]["hy2_up_mbps"])
            land_down = int(rt["landing"]["hy2_down_mbps"])

            rewritten = mod.substitute_relay_tier_in_yaml(yaml_txt, relay_fqdn, relay3, "ai-exclusive")
            self.assertIn("# Kuroshio-Relay-Mode: ai-exclusive", rewritten)
            self.assertIn('up: "25 Mbps"', rewritten)
            self.assertIn('down: "28 Mbps"', rewritten)
            self.assertIn(f'up: "{land_up} Mbps"', rewritten)
            self.assertIn(f'down: "{land_down} Mbps"', rewritten)

            b64 = mod.build_base64_nodes(rt, ["104.16.1.1"], active_relay=relay3)
            decoded = base64.b64decode(b64).decode("utf-8")
            self.assertIn("upmbps=25&downmbps=28", decoded)
            self.assertIn(f"upmbps={land_up}&downmbps={land_down}", decoded)


class TestGeoAutoDetectAndReleaseNotes(unittest.TestCase):
    def test_country_to_flag_and_cf_trace(self) -> None:
        self.assertEqual(country_to_flag("SG"), "🇸🇬")
        self.assertEqual(country_to_flag("us"), "🇺🇸")
        self.assertEqual(country_to_flag("AUTO"), "🌐")
        self.assertEqual(country_to_flag("AUTO", "🚅"), "🚅")

        parsed = parse_cf_trace("ip=198.51.100.10\nloc=de\ncolo=fra\n")
        self.assertEqual(parsed["loc"], "DE")
        self.assertEqual(parsed["colo"], "FRA")
        self.assertEqual(parsed["ip"], "198.51.100.10")

    def test_apply_detected_geo_and_explicit_region_normalization(self) -> None:
        cfg = make_default_config(domain="example.org", relays_count=2)
        apply_detected_geo_to_config(
            cfg,
            build_geo_record(ip="198.51.100.20", region_code="SG", colo="SIN"),
            {"relay1": build_geo_record(ip="198.51.100.21", region_code="HK", colo="HKG")},
        )
        self.assertEqual(cfg["landing"]["region_code"], "SG")
        self.assertEqual(cfg["landing"]["flag_emoji"], "🇸🇬")
        self.assertEqual(cfg["landing"]["label"], "新加坡原生主力")
        self.assertEqual(cfg["cloudflare"]["target_colo"], "SIN")
        self.assertEqual(cfg["project"]["region_badge"], "SG / SIN")
        relay1 = next(r for r in cfg["relays"] if r["id"] == "relay1")
        self.assertEqual(relay1["flag_emoji"], "🇭🇰")
        self.assertTrue(relay1["label"].startswith("香港"))

        raw = make_default_config(domain="example.org", relays_count=0)
        raw["landing"]["region_code"] = "US"
        raw["landing"]["flag_emoji"] = "auto"
        validated = normalize_and_validate(raw)
        self.assertEqual(validated["landing"]["flag_emoji"], "🇺🇸")
        self.assertEqual(validated["project"]["region_badge"], "US")

    def test_extract_release_notes_bilingual(self) -> None:
        script = REPO_ROOT / "scripts/extract_release_notes.py"
        for tag in ("v1.4.0", "v1.3.13", "v1.3.12", "v1.3.11", "v1.3.10", "v1.3.9", "v1.3.8", "v1.3.7", "v1.3.6", "v1.3.5", "v1.3.4", "v1.3.3", "v1.3.2", "v1.3.1", "v1.3.0", "v1.2.0", "v1.1.0", "v1.0.0"):
            res = subprocess.run(
                [sys.executable, str(script), tag],
                capture_output=True, text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("简体中文", res.stdout, f"{tag} missing Chinese section")
            self.assertIn("English", res.stdout, f"{tag} missing English section")
            if tag == "v1.4.0":
                self.assertIn("Kuroshio-Desktop-macOS-arm64.dmg", res.stdout, f"{tag} missing Desktop DMG link")
                self.assertIn("Kuroshio-Desktop-macOS-arm64.zip", res.stdout, f"{tag} missing Desktop ZIP link")
                self.assertIn("Kuroshio-Desktop-Windows-x64-setup.exe", res.stdout, f"{tag} missing Windows setup link")
                self.assertNotIn("Kuroshio-Gateway-macOS-arm64.dmg", res.stdout, f"{tag} should not list legacy Gateway DMG")
            elif tag in ("v1.3.13", "v1.3.12", "v1.3.11", "v1.3.10", "v1.3.9", "v1.3.8", "v1.3.7", "v1.3.6", "v1.3.5", "v1.3.4", "v1.3.3", "v1.3.2", "v1.3.1", "v1.3.0", "v1.2.0", "v1.1.0"):
                self.assertIn("Kuroshio-Gateway-macOS-arm64.dmg", res.stdout, f"{tag} missing DMG link")

    def test_relay_watchdog_list_targets_and_nginx_relay_units(self) -> None:
        from unittest import mock

        spec = importlib.util.spec_from_file_location(
            "kuroshio_relay_watchdog",
            REPO_ROOT / "server/landing/relay-watchdog.py",
        )
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)  # type: ignore[union-attr]

        fake_proc = mock.Mock(returncode=0, stdout="0% packet loss\nrtt min/avg/max/mdev = 30.0/35.5/40.0/1.0 ms\n", stderr="")
        with mock.patch.object(mod.subprocess, "run", return_value=fake_proc):
            res = mod.probe_cn_isp_targets([{"id": "ct", "label": "CT", "ip": "202.96.134.133"}])
        self.assertIn("ct", res)
        self.assertTrue(res["ct"]["ok"])
        self.assertEqual(res["ct"]["ms"], 35.5)

        cfg = make_default_config(domain="example.org", relays_count=3)
        cfg["anti_cn"]["warp_domains"] = ["meta.com"]
        cfg["anti_cn"]["sticky_hosts"] = {"api.example.net": "198.51.100.7"}
        cfg["anti_cn"]["warp_private_key"] = "dummy-key-placeholder"
        toml_txt = render_cluster_toml(cfg)
        reparsed = normalize_and_validate(parse_toml_fallback(toml_txt))
        self.assertEqual(reparsed["anti_cn"]["sticky_hosts"]["api.example.net"], "198.51.100.7")

        with tempfile.TemporaryDirectory() as td:
            out = Path(td)
            render_all(reparsed, out)
            ng = (out / "landing/etc/nginx/conf.d/kuroshio-landing.conf").read_text(encoding="utf-8")
            self.assertIn("$effective_sub_isp", ng)
            self.assertIn("$kuroshio_probe_lane", ng)
            self.assertNotIn("$resolved_isp", ng)
            self.assertIn("limit_req_zone $kuroshio_login_rl_key zone=kuroshio_login:2m rate=10r/m;", ng)
            self.assertEqual(ng.count("limit_req zone=kuroshio_login burst=10 nodelay;"), 2)
            self.assertEqual(ng.count("limit_req_status 429;"), 2)
            self.assertTrue((out / "landing/etc/nginx/snippets/china-isp-geo.conf").is_file())
            self.assertTrue((out / "relays/relay1/etc/systemd/system/kuroshio-relay.service").is_file())
            self.assertTrue((out / "relays/relay1/etc/systemd/system/kuroshio-singbox.service").is_file())
            r1_sb_unit = (out / "relays/relay1/etc/systemd/system/kuroshio-singbox.service").read_text(encoding="utf-8")
            self.assertIn("LogFilterPatterns=", r1_sb_unit)
            self.assertIn("User=sing-box", r1_sb_unit)
            self.assertIn("Group=sing-box", r1_sb_unit)
            r1_probe_unit = (out / "relays/relay1/etc/systemd/system/kuroshio-relay-probe.service").read_text(encoding="utf-8")
            self.assertIn("User=kuroshio-probe", r1_probe_unit)
            self.assertIn("Group=kuroshio-probe", r1_probe_unit)
            self.assertNotIn("DynamicUser=yes", r1_probe_unit)
            self.assertIn("RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX", r1_probe_unit)
            self.assertIn("kuroshio-probe", (REPO_ROOT / "deploy.py").read_text(encoding="utf-8"))
            sb = json.loads((out / "landing/etc/sing-box/config.json").read_text(encoding="utf-8"))
            self.assertTrue(any(r.get("override_port") == 9450 for r in sb["route"]["rules"]))

            # Verify h2mux persistent bridge rendering for ipv4_nat_bridge (relay3) vs dual_stack_dnat (relay1)
            land_in = next(ib for ib in sb["inbounds"] if ib["tag"] == "vless-reality-in")
            self.assertTrue(land_in.get("multiplex", {}).get("enabled"))
            self.assertTrue(land_in.get("multiplex", {}).get("padding"))
            mux_user = next(u for u in land_in["users"] if u["name"] == "kuroshio-mux")
            self.assertNotIn("flow", mux_user)

            r1_realm = json.loads((out / "relays/relay1/etc/kuroshio-relay/realm.json").read_text(encoding="utf-8"))
            self.assertTrue(len(r1_realm["endpoints"]) >= 1)
            r1_ng = (out / "relays/relay1/etc/nginx/conf.d/relay-local.conf").read_text(encoding="utf-8")
            self.assertNotIn("landing-fullchain.pem", r1_ng)

            r3_realm = json.loads((out / "relays/relay3/etc/kuroshio-relay/realm.json").read_text(encoding="utf-8"))
            self.assertEqual(r3_realm["endpoints"], [])
            r3_ng = (out / "relays/relay3/etc/nginx/conf.d/relay-local.conf").read_text(encoding="utf-8")
            self.assertIn(f"server_name {reparsed['domains']['landing_fqdn']};", r3_ng)
            self.assertIn("landing-fullchain.pem", r3_ng)
            r3_sb = json.loads((out / "relays/relay3/etc/sing-box/config.json").read_text(encoding="utf-8"))
            r3_tags = {ib["tag"]: ib for ib in r3_sb["inbounds"]}
            self.assertIn("relay-vless-bridge-in", r3_tags)
            self.assertEqual(r3_tags["relay-vless-bridge-in"]["listen_port"], 443)
            self.assertIn("relay-vless-backup-bridge-in", r3_tags)
            self.assertEqual(r3_tags["relay-vless-backup-bridge-in"]["listen_port"], 11443)
            r3_out = next(ob for ob in r3_sb["outbounds"] if ob["tag"] == "landing-reality-out")
            self.assertEqual(r3_out["uuid"], reparsed["secrets"]["vless_uuid"])
            self.assertEqual(r3_out["flow"], "xtls-rprx-vision")
            self.assertNotIn("multiplex", r3_out)
            r3_sysctl = (out / "relays/relay3/etc/sysctl.d/99-zz-kuroshio-relay.conf").read_text(encoding="utf-8")
            self.assertIn("net.ipv4.tcp_mtu_probing = 0", r3_sysctl)
            self.assertIn("net.ipv4.tcp_reordering = 40", r3_sysctl)
            r3_wait = (out / "relays/relay3/etc/systemd/system/systemd-networkd-wait-online.service.d/99-kuroshio-ipv4.conf").read_text(encoding="utf-8")
            self.assertIn("--any --operational-state=routable", r3_wait)

            # Verify high-loss circuit breaker in relay-watchdog
            self.assertTrue(mod._relay_kind_blocked({}, {"ok": True, "throttled": False, "high_loss": True, "effective_loss_pct": 30.0}, "relay"))
            self.assertFalse(mod._relay_kind_blocked({}, {"ok": True, "throttled": False, "high_loss": True, "effective_loss_pct": 30.0}, "ai"))
            self.assertTrue(mod._relay_kind_blocked({}, {"ok": True, "throttled": False, "high_loss": True, "effective_loss_pct": 50.0}, "ai"))
            self.assertTrue(mod._relay_kind_blocked({}, {"ok": True, "throttled": False, "high_loss": True, "effective_loss_pct": 18.0}, "relay"))
            self.assertFalse(mod._relay_kind_blocked({}, {"ok": True, "throttled": False, "high_loss": True, "effective_loss_pct": 18.0}, "ai"))
            self.assertFalse(mod._relay_kind_blocked({}, {"ok": True, "throttled": False, "high_loss": True, "effective_loss_pct": 18.0}, "hedge"))
            hk3_relay = {"throttle_enter_mbps": 3.0}
            degraded_st = {"ok": True, "throttled": False, "high_loss": False, "effective_loss_pct": 12.5, "bw_mbps": 4.23}
            self.assertTrue(mod._relay_kind_blocked(hk3_relay, degraded_st, "relay"))
            self.assertFalse(mod._relay_kind_blocked(hk3_relay, degraded_st, "ai"))
            self.assertFalse(mod._relay_kind_blocked(hk3_relay, degraded_st, "hedge"))
            clean_narrow_st = {"ok": True, "throttled": False, "high_loss": False, "effective_loss_pct": 0.0, "bw_mbps": 4.23}
            self.assertFalse(mod._relay_kind_blocked(hk3_relay, clean_narrow_st, "relay"))
            self.assertFalse(mod._relay_kind_blocked(hk3_relay, clean_narrow_st, "ai"))

    def test_relay_watchdog_solo_mode_probes_cn_isp(self) -> None:
        from unittest import mock

        spec = importlib.util.spec_from_file_location(
            "kuroshio_relay_watchdog_solo",
            REPO_ROOT / "server/landing/relay-watchdog.py",
        )
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)  # type: ignore[union-attr]

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_dir = root / "state"
            state_dir.mkdir(parents=True, exist_ok=True)
            rt_path = root / "cluster-runtime.json"
            rt_path.write_text(
                json.dumps({
                    "relays": [],
                    "telemetry": {"cn_isp_targets": [{"id": "ct", "label": "默认电信", "ip": "202.96.134.133"}]},
                    "paths": {"state_dir": str(state_dir)},
                }),
                encoding="utf-8",
            )
            override_targets = [
                {"id": "ct", "label": "广东电信", "ip": "202.96.134.133"},
                {"id": "cu", "label": "华东联通", "ip": "221.12.1.227"},
                {"id": "cm", "label": "广东移动", "ip": "211.136.192.6"},
            ]
            (state_dir / "user-settings.json").write_text(
                json.dumps({"telemetry": {"cn_isp_targets": override_targets}}),
                encoding="utf-8",
            )
            fake_isp = {
                "ct": {"id": "ct", "label": "广东电信", "host": "202.96.134.133", "ms": 160.3, "rtt_ms": 160.3, "loss_pct": 0.0, "ok": True},
                "cu": {"id": "cu", "label": "华东联通", "host": "221.12.1.227", "ms": 172.5, "rtt_ms": 172.5, "loss_pct": 0.0, "ok": True},
                "cm": {"id": "cm", "label": "广东移动", "host": "211.136.192.6", "ms": None, "rtt_ms": -1.0, "loss_pct": 100.0, "ok": False},
            }
            lock_path = root / "watchdog.lock"
            log_path = root / "relay-watchdog.log"
            with (
                mock.patch.object(mod, "RUNTIME_CFG_PATH", rt_path),
                mock.patch.object(mod, "LOCK_PATH", lock_path),
                mock.patch.object(mod, "LOG_PATH", log_path),
                mock.patch.object(mod, "probe_cn_isp_targets", return_value=fake_isp) as m_probe,
                mock.patch.object(mod, "update_probe_sentinels") as m_sent,
                mock.patch.object(mod, "sync_nft_throttled_sets") as m_nft,
                mock.patch.object(mod, "sync_floating_dns") as m_dns,
                mock.patch.object(mod, "notify") as m_notify,
            ):
                rc = mod.main()
            self.assertEqual(rc, 0)
            m_probe.assert_called_once_with(override_targets)
            m_sent.assert_not_called()
            m_nft.assert_not_called()
            m_dns.assert_not_called()
            m_notify.assert_not_called()

            st = json.loads((state_dir / "relay-state.json").read_text(encoding="utf-8"))
            self.assertEqual(st["relay_mode"], "solo")
            self.assertEqual(st["dns_sync"], "solo")
            self.assertEqual(st["relays"], {})
            self.assertEqual(st["relay_order"], [])
            self.assertEqual(st["cn_isp_rtt"], fake_isp)

            log_txt = log_path.read_text(encoding="utf-8")
            self.assertIn("mode=solo cn_isp(ct=160.3 cu=172.5)", log_txt)
            self.assertNotIn("cm=", log_txt)

    def test_update_cf_sub_prefers_client_verified_ips_over_origin_seeds(self) -> None:
        spec = importlib.util.spec_from_file_location(
            "kuroshio_update_cf_sub_score",
            REPO_ROOT / "server/landing/update-cf-sub.py",
        )
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)  # type: ignore[union-attr]

        candidates = ["172.64.229.156", "104.17.213.216", "172.66.44.10"]
        probe_cache = {
            "172.64.229.156": (True, 1.8),
            "104.17.213.216": (True, 2.4),
            "172.66.44.10": (True, 1.5),
        }
        client_rtt = {"104.17.213.216": 60.0}
        scored = mod.score_cf_candidates(candidates, probe_cache, client_rtt)
        ranked = [ip for ip, _ in sorted(scored, key=lambda x: x[1])]
        self.assertEqual(ranked[0], "104.17.213.216")

        # Trans-Pacific latency sample (850ms <= default 1200ms) must be retained
        pacific_rtt = {"104.17.213.216": 850.0}
        scored_pac = mod.score_cf_candidates(candidates, probe_cache, pacific_rtt)
        ranked_pac = [ip for ip, _ in sorted(scored_pac, key=lambda x: x[1])]
        self.assertEqual(ranked_pac[0], "172.66.44.10")
        self.assertIn(("104.17.213.216", 850.0), scored_pac)
        # Ensure unverified seeds carry penalty when a <=1200ms client sample exists
        self.assertGreater(dict(scored_pac)["172.66.44.10"], 350.0)

        # High-latency poisoned telemetry (>1200ms) must be dropped so origin RTT wins
        poisoned_rtt = {"104.17.213.216": 1450.0}
        scored_p = mod.score_cf_candidates(candidates, probe_cache, poisoned_rtt)
        ranked_p = [ip for ip, _ in sorted(scored_p, key=lambda x: x[1])]
        self.assertEqual(ranked_p[0], "172.66.44.10")
        self.assertEqual(dict(scored_p)["104.17.213.216"], 2.4)
        self.assertEqual(dict(scored_p)["172.66.44.10"], 1.5)


class TestMultiClusterClientConfig(unittest.TestCase):
    def test_render_client_config_includes_cluster_label(self) -> None:
        raw = make_default_config(domain="example.org", relays_count=0, generate_secrets=True)
        raw["landing"]["public_ipv4"] = "198.51.100.10"
        cfg = normalize_and_validate(raw)
        cli = render_client_config_json(cfg)
        self.assertEqual(cli.get("cluster_label"), cfg["landing"]["label"])

    def test_add_cluster_merges_idempotently_and_preserves_user_prefs(self) -> None:
        import argparse
        import stat

        mod_path = REPO_ROOT / "client/install_client.py"
        spec = importlib.util.spec_from_file_location("kuroshio_install_client", mod_path)
        mod = importlib.util.module_from_spec(spec)
        assert spec is not None and spec.loader is not None
        spec.loader.exec_module(mod)  # type: ignore[union-attr]

        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "config.json"
            src_us = Path(td) / "us-client.json"
            legacy_jp = {
                "brand_name": "Kuroshio",
                "base_domain": "example.com",
                "edge_host": "edge.example.com",
                "landing_host": "jp.example.com",
                "console_base_url": "https://edge.example.com/ops",
                "console_urls": ["https://edge.example.com/ops"],
                "sub_url_cf": "https://edge.example.com/sub/jp-demo/clash.yaml",
                "sub_url_direct": "https://jp.example.com/sub/jp-demo/clash.yaml",
                "api_bearer_token": "tok-jp-demo",
                "smart_proxy_port": 7898,
                "ai_accel_port": 7899,
                "hedged_escape_port": 7895,
                "tun_enable": True,
                "upstream_ports": [7897, 7890],
                "extra_no_proxy": [".corp.example.net"],
                "route_aliases": {"anthropic": "api.anthropic.com:443"},
                "cf_probe_seeds": ["198.51.100.1"],
            }
            target.write_text(json.dumps(legacy_jp, indent=2), encoding="utf-8")

            us_cfg = {
                "brand_name": "Kuroshio",
                "base_domain": ".Example.ORG.",
                "edge_host": "edge.example.org",
                "landing_host": "us.example.org",
                "console_base_url": "https://edge.example.org/ops",
                "console_urls": ["https://edge.example.org/ops"],
                "sub_url_cf": "https://edge.example.org/sub/us-demo/clash.yaml",
                "sub_url_direct": "https://us.example.org/sub/us-demo/clash.yaml",
                "api_bearer_token": "tok-us-demo",
                "tun_enable": False,
                "extra_no_proxy": [],
                "cf_probe_seeds": ["203.0.113.1"],
            }
            src_us.write_text(json.dumps(us_cfg, indent=2), encoding="utf-8")

            # First label the legacy JP cluster, then add US twice to verify idempotency.
            mod.cmd_add_cluster(argparse.Namespace(config=str(target), label="JP Test", target=str(target)))
            mod.cmd_add_cluster(argparse.Namespace(config=str(src_us), label="US Test", target=str(target)))
            mod.cmd_add_cluster(argparse.Namespace(config=str(src_us), label="", target=str(target)))

            mode = stat.S_IMODE(target.stat().st_mode)
            self.assertEqual(mode, 0o600)
            merged = json.loads(target.read_text(encoding="utf-8"))
            self.assertTrue(merged["tun_enable"])
            self.assertEqual(merged["extra_no_proxy"], [".corp.example.net"])
            self.assertEqual(merged["smart_proxy_port"], 7898)
            self.assertEqual(merged["route_aliases"], {"anthropic": "api.anthropic.com:443"})
            self.assertEqual(len(merged["clusters"]), 2)
            self.assertEqual(merged["clusters"][0]["base_domain"], "example.com")
            self.assertEqual(merged["clusters"][0]["label"], "JP Test")
            self.assertEqual(merged["clusters"][1]["base_domain"], "example.org")
            self.assertEqual(merged["clusters"][1]["label"], "US Test")


class TestStage1Optimizations(unittest.TestCase):
    @staticmethod
    def _load_mod(name: str, rel_path: str):
        spec = importlib.util.spec_from_file_location(name, REPO_ROOT / rel_path)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)  # type: ignore[union-attr]
        return mod

    def test_update_isp_geo_dual_stack_and_rollback(self) -> None:
        import stat
        from unittest import mock

        mod = self._load_mod("kuroshio_update_isp_geo", "server/landing/update-isp-geo.py")
        raw = "\n".join([
            "# comment",
            "192.0.2.5/24",
            "192.0.2.0/24",
            "2001:db8:1::1/48",
            "2001:db8:1::/48",
            "not-a-cidr",
        ])
        self.assertEqual(mod.parse_cidrs(raw), ["192.0.2.0/24", "2001:db8:1::/48"])

        # Cross-ISP exact overlap deduplication (shared 2-ISP and 3-ISP CIDRs fall back to default)
        cleaned, overlap_cnt = mod.dedupe_cross_isp_map({
            "ct": ["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8:1::/48"],
            "cu": ["198.51.100.0/24", "203.0.113.0/24", "2001:db8:2::/48"],
            "cmcc": ["203.0.113.0/24", "2001:db8:3::/48"],
        })
        self.assertEqual(overlap_cnt, 2)
        self.assertEqual(cleaned["ct"], ["192.0.2.0/24", "2001:db8:1::/48"])
        self.assertEqual(cleaned["cu"], ["2001:db8:2::/48"])
        self.assertEqual(cleaned["cmcc"], ["2001:db8:3::/48"])

        conf = mod.build_conf({
            "ct": ["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8:1::/48"],
            "cu": ["198.51.100.0/24", "203.0.113.0/24", "2001:db8:2::/48"],
            "cmcc": ["203.0.113.0/24", "2001:db8:3::/48"],
        })
        for snippet in (
            "map $ssl_client_verify $trusted_sub_client_ip",
            '"SUCCESS" $http_cf_connecting_ip;',
            'default   "";',
            "geo $trusted_sub_client_ip $detected_isp",
            "map $arg_isp $explicit_isp",
            'map "$explicit_isp:$detected_isp" $effective_sub_isp',
            "map $effective_sub_isp $sub_isp_suffix",
            '192.0.2.0/24 "ct";',
            '2001:db8:1::/48 "ct";',
            '2001:db8:2::/48 "cu";',
            '2001:db8:3::/48 "cmcc";',
        ):
            self.assertIn(snippet, conf)
        self.assertNotIn("198.51.100.0/24", conf)
        self.assertNotIn("203.0.113.0/24", conf)
        geo_entries = [ln.strip().split()[0] for ln in conf.splitlines() if ln.strip().endswith(('"ct";', '"cu";', '"cmcc";'))]
        self.assertEqual(len(geo_entries), len(set(geo_entries)))

        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "china-isp-geo.conf"
            target.write_text("# original\n", encoding="utf-8")
            # Guard: < 1000 effective CIDRs after overlap removal refuses to overwrite
            many_overlap = [f"2001:db8:{i:x}::/48" for i in range(600)]
            rc_low = mod.write_and_reload({"ct": many_overlap, "cu": many_overlap, "cmcc": []}, target)
            self.assertEqual(rc_low, 1)
            self.assertEqual(target.read_text(encoding="utf-8"), "# original\n")

            # Generate 1000 distinct IPv6 /48 CIDRs under RFC 3849 2001:db8::/32 plus 2 overlaps
            import io
            from contextlib import redirect_stdout
            many = [f"2001:db8:{i:x}::/48" for i in range(1000)]
            shared = ["198.51.100.0/24", "203.0.113.0/24"]
            fail_chk = mock.Mock(returncode=1, stderr="bad conf")
            with mock.patch.object(mod.subprocess, "run", return_value=fail_chk):
                rc_rb = mod.write_and_reload({"ct": many + shared, "cu": shared, "cmcc": shared[:1]}, target)
            self.assertEqual(rc_rb, 1)
            self.assertEqual(target.read_text(encoding="utf-8"), "# original\n")
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o644)

            ok_chk = mock.Mock(returncode=0, stderr="")
            out_buf = io.StringIO()
            with mock.patch.object(mod.subprocess, "run", return_value=ok_chk), redirect_stdout(out_buf):
                rc_ok = mod.write_and_reload({"ct": many + shared, "cu": shared, "cmcc": shared[:1]}, target)
            self.assertEqual(rc_ok, 0)
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o644)
            written = target.read_text(encoding="utf-8")
            self.assertIn('2001:db8::/48 "ct";', written)
            self.assertNotIn("198.51.100.0/24", written)
            self.assertNotIn("203.0.113.0/24", written)
            self.assertIn("overlap_default=2", out_buf.getvalue())

    def test_ai_egress_warmer_hosts_and_unbound_dns(self) -> None:
        import io
        import socket
        import struct
        import threading
        from contextlib import redirect_stdout
        from unittest import mock

        mod = self._load_mod("kuroshio_ai_warmer", "server/landing/ai-egress-warmer.py")
        expected_hosts = {
            "api.openai.com",
            "chatgpt.com",
            "api.anthropic.com",
            "claude.ai",
            "generativelanguage.googleapis.com",
            "aicode.googleapis.com",
            "cloudcode-pa.googleapis.com",
            "daily-cloudcode-pa.googleapis.com",
            "cloudaicompanion.googleapis.com",
            "jetski-webchannel.googleapis.com",
            "openrouter.ai",
            "api.x.ai",
            "api.github.com",
        }
        self.assertEqual(set(mod.CORE_AI_HOSTS), expected_hosts)

        def serve_fake_dns(answer_ips):
            srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            srv.bind(("127.0.0.1", 0))
            port = srv.getsockname()[1]

            def handler():
                try:
                    data, addr = srv.recvfrom(2048)
                    txid = data[:2]
                    q_end = mod._skip_dns_name(data, 12) + 4
                    question = data[12:q_end]
                    header = txid + struct.pack("!HHHHH", 0x8180, 1, len(answer_ips), 0, 0)
                    answers = b""
                    for ip_s in answer_ips:
                        answers += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(ip_s)
                    srv.sendto(header + question + answers, addr)
                finally:
                    srv.close()

            th = threading.Thread(target=handler, daemon=True)
            th.start()
            return port, th

        port1, th1 = serve_fake_dns(["10.0.0.5", "104.18.32.47"])
        res1 = mod.warm_unbound_dns("api.example.com", port=port1, timeout=1.5)
        th1.join(timeout=2.0)
        self.assertEqual(res1, "104.18.32.47")

        port2, th2 = serve_fake_dns(["127.0.0.1", "198.18.0.2"])
        res2 = mod.warm_unbound_dns("api.example.com", port=port2, timeout=1.5)
        th2.join(timeout=2.0)
        self.assertIsNone(res2)

        with tempfile.TemporaryDirectory() as td:
            rt_path = Path(td) / "rt.json"
            rt_path.write_text(
                json.dumps({"landing": {"enable_unbound_dot": True}, "paths": {"state_dir": td}}),
                encoding="utf-8",
            )
            buf = io.StringIO()
            with (
                mock.patch.object(mod, "RUNTIME_CFG_PATH", rt_path),
                mock.patch.object(mod, "warm_unbound_dns", return_value="104.18.32.47") as m_dns,
                mock.patch.object(mod, "warm_host", return_value=True) as m_tls,
                redirect_stdout(buf),
            ):
                rc = mod.main()
            self.assertEqual(rc, 0)
            self.assertEqual(m_dns.call_count, 13)
            self.assertEqual(m_tls.call_count, 13)
            self.assertIn("kuroshio-ai-warmer: dns=13/13 tls=13/13", buf.getvalue())

        # Verify direct-route filtering, recency ordering, >32 capacity, and dead-host backoff
        learned_domains = {f"z-ai-{i:02d}.example.invalid": {"route": "landing_first", "updated_at": 1000 + i} for i in range(30)}
        learned_domains["direct-skip.example.invalid"] = {"route": "direct", "updated_at": 99999}
        learned_domains["dead-backoff.example.invalid"] = {"route": "landing_first", "updated_at": 99998}
        picked = mod.select_warm_targets(
            {"domains": learned_domains},
            backoff={"dead-backoff.example.invalid": {"fails": 3, "skip_until": 5000.0}},
            now_ts=2000.0,
        )
        self.assertGreater(len(picked), 32)
        self.assertEqual(set(mod.CORE_AI_HOSTS) <= set(picked), True)
        self.assertNotIn("direct-skip.example.invalid", picked)
        self.assertNotIn("dead-backoff.example.invalid", picked)
        self.assertEqual(picked[len(mod.CORE_AI_HOSTS)], "z-ai-29.example.invalid")

    def test_anti_cn_guard_cold_starts_sticky_gfe_before_unbound(self) -> None:
        from unittest import mock

        mod = self._load_mod("kuroshio_anti_cn_sticky", "server/landing/anti-cn-guard.py")
        expected_gfe = [
            "generativelanguage.googleapis.com",
            "aicode.googleapis.com",
            "cloudcode-pa.googleapis.com",
            "daily-cloudcode-pa.googleapis.com",
            "cloudaicompanion.googleapis.com",
            "jetski-webchannel.googleapis.com",
            "play.googleapis.com",
        ]
        self.assertEqual(mod.DEFAULT_STICKY_GFE_HOSTS, expected_gfe)

        sb_cfg = {
            "dns": {
                "servers": [
                    {"tag": "sticky-hosts", "type": "hosts", "predefined": {}},
                    {"tag": "local-unbound", "type": "udp", "server": "127.0.0.1", "server_port": 5353},
                ]
            },
            "route": {
                "rules": [
                    {"action": "sniff"},
                    {"domain_suffix": ["googleapis.com"], "action": "resolve", "server": "local-unbound", "strategy": "ipv4_only"},
                    {"ip_is_private": True, "action": "reject"},
                ]
            },
        }

        def fake_getaddrinfo(host, port, family=0, socktype=0):
            return [(2, 1, 6, "", ("198.51.100.10", 443)), (2, 1, 6, "", ("203.0.113.20", 443))]

        def fake_probe(ip, host, timeout=1.5):
            return 35.0 if ip == "203.0.113.20" else 120.0

        with (
            mock.patch.object(mod.socket, "getaddrinfo", side_effect=fake_getaddrinfo),
            mock.patch.object(mod, "_probe_tls_ms", side_effect=fake_probe),
        ):
            changed, info = mod._refresh_sticky_hosts(sb_cfg)

        self.assertTrue(changed)
        self.assertTrue(info)
        predef = sb_cfg["dns"]["servers"][0]["predefined"]
        for host in expected_gfe:
            self.assertEqual(predef[host], ["203.0.113.20"])

        rules = sb_cfg["route"]["rules"]
        sticky_idx = next(i for i, r in enumerate(rules) if r.get("server") == "sticky-hosts")
        unbound_idx = next(i for i, r in enumerate(rules) if r.get("server") == "local-unbound")
        self.assertLess(sticky_idx, unbound_idx)
        self.assertEqual(rules[sticky_idx]["action"], "resolve")
        self.assertEqual(rules[sticky_idx]["strategy"], "ipv4_only")
        self.assertEqual(set(rules[sticky_idx]["domain"]), set(expected_gfe))

        # Existing non-empty predefined with <60ms IP keeps value and stays unchanged
        with (
            mock.patch.object(mod.socket, "getaddrinfo") as m_gai,
            mock.patch.object(mod, "_probe_tls_ms", return_value=25.0),
        ):
            changed2, _ = mod._refresh_sticky_hosts(sb_cfg)
        self.assertFalse(changed2)
        m_gai.assert_not_called()

        # Existing non-empty predefined missing a newly added default GFE host backfills it
        del predef["aicode.googleapis.com"]
        with (
            mock.patch.object(mod.socket, "getaddrinfo", side_effect=fake_getaddrinfo) as m_gai2,
            mock.patch.object(mod, "_probe_tls_ms", side_effect=fake_probe),
        ):
            changed3, _ = mod._refresh_sticky_hosts(sb_cfg)
        self.assertTrue(changed3)
        self.assertEqual(predef["aicode.googleapis.com"], ["203.0.113.20"])
        self.assertEqual(m_gai2.call_count, 1)
        rules3 = sb_cfg["route"]["rules"]
        sticky_rule3 = next(r for r in rules3 if r.get("server") == "sticky-hosts")
        self.assertIn("aicode.googleapis.com", sticky_rule3["domain"])

    def test_anti_cn_guard_debounce_prevents_spurious_reloads(self) -> None:
        from unittest import mock

        mod = self._load_mod("kuroshio_anti_cn_debounce", "server/landing/anti-cn-guard.py")

        def make_cfg(ip: str = "198.51.100.10") -> dict:
            return {
                "dns": {
                    "servers": [
                        {
                            "tag": "sticky-hosts",
                            "type": "hosts",
                            "predefined": {h: [ip] for h in mod.DEFAULT_STICKY_GFE_HOSTS},
                        },
                        {"tag": "local-unbound", "type": "udp", "server": "127.0.0.1", "server_port": 5353},
                    ]
                },
                "route": {
                    "rules": [
                        {"action": "sniff"},
                        {
                            "domain": sorted(mod.DEFAULT_STICKY_GFE_HOSTS),
                            "action": "resolve",
                            "server": "sticky-hosts",
                            "strategy": "ipv4_only",
                        },
                        {"domain_suffix": ["googleapis.com"], "action": "resolve", "server": "local-unbound", "strategy": "ipv4_only"},
                        {"ip_is_private": True, "action": "reject"},
                    ]
                },
            }

        def fake_getaddrinfo(host, port, family=0, socktype=0):
            return [(2, 1, 6, "", ("203.0.113.20", 443))]

        # 1) Sticky transient blip (None -> 22ms, and 85ms -> 22ms) stays put without getaddrinfo
        for first_ms in (None, 85.0):
            calls = {}

            def fake_blip(ip, host, timeout=1.5, _first=first_ms, _calls=calls):
                idx = _calls.get(host, 0)
                _calls[host] = idx + 1
                return _first if idx == 0 else 22.0

            cfg1 = make_cfg()
            with (
                mock.patch.object(mod.time, "sleep"),
                mock.patch.object(mod.socket, "getaddrinfo") as m_gai,
                mock.patch.object(mod, "_probe_tls_ms", side_effect=fake_blip),
            ):
                changed, _ = mod._refresh_sticky_hosts(cfg1)
            self.assertFalse(changed)
            m_gai.assert_not_called()

        # 2) Sticky hysteresis: 70ms vs 60ms (only 10ms faster < 15ms) does not switch; 70ms vs 45ms switches
        def fake_hyst_small(ip, host, timeout=1.5):
            return 70.0 if ip == "198.51.100.10" else 60.0

        cfg2 = make_cfg()
        with (
            mock.patch.object(mod.time, "sleep"),
            mock.patch.object(mod.socket, "getaddrinfo", side_effect=fake_getaddrinfo),
            mock.patch.object(mod, "_probe_tls_ms", side_effect=fake_hyst_small),
        ):
            changed_small, _ = mod._refresh_sticky_hosts(cfg2)
        self.assertFalse(changed_small)
        self.assertEqual(cfg2["dns"]["servers"][0]["predefined"]["aicode.googleapis.com"], ["198.51.100.10"])

        def fake_hyst_big(ip, host, timeout=1.5):
            return 70.0 if ip == "198.51.100.10" else 45.0

        cfg3 = make_cfg()
        with (
            mock.patch.object(mod.time, "sleep"),
            mock.patch.object(mod.socket, "getaddrinfo", side_effect=fake_getaddrinfo),
            mock.patch.object(mod, "_probe_tls_ms", side_effect=fake_hyst_big),
        ):
            changed_big, _ = mod._refresh_sticky_hosts(cfg3)
        self.assertTrue(changed_big)
        self.assertEqual(cfg3["dns"]["servers"][0]["predefined"]["aicode.googleapis.com"], ["203.0.113.20"])

        # 3) Sticky unreachable (None twice) or severely degraded (120ms twice vs 115ms) switches
        def fake_dead_cur(ip, host, timeout=1.5):
            return None if ip == "198.51.100.10" else 115.0

        cfg4 = make_cfg()
        with (
            mock.patch.object(mod.time, "sleep"),
            mock.patch.object(mod.socket, "getaddrinfo", side_effect=fake_getaddrinfo),
            mock.patch.object(mod, "_probe_tls_ms", side_effect=fake_dead_cur),
        ):
            changed_dead, _ = mod._refresh_sticky_hosts(cfg4)
        self.assertTrue(changed_dead)
        self.assertEqual(cfg4["dns"]["servers"][0]["predefined"]["aicode.googleapis.com"], ["203.0.113.20"])

        def fake_severe_cur(ip, host, timeout=1.5):
            return 120.0 if ip == "198.51.100.10" else 115.0

        cfg5 = make_cfg()
        with (
            mock.patch.object(mod.time, "sleep"),
            mock.patch.object(mod.socket, "getaddrinfo", side_effect=fake_getaddrinfo),
            mock.patch.object(mod, "_probe_tls_ms", side_effect=fake_severe_cur),
        ):
            changed_sev, _ = mod._refresh_sticky_hosts(cfg5)
        self.assertTrue(changed_sev)
        self.assertEqual(cfg5["dns"]["servers"][0]["predefined"]["aicode.googleapis.com"], ["203.0.113.20"])

        # 4) WARP endpoint 2-of-2 confirmation: transient failure on orig_ep retries orig_ep and stays
        orig_ep = mod.WARP_ENDPOINTS[0]
        alt_ep = mod.WARP_ENDPOINTS[1]
        warp_calls = []

        def fake_warp_recover(sb_cfg, cand, bad_regions, use_unbound):
            warp_calls.append(cand)
            if len(warp_calls) == 1:
                return False, "", "", "timeout"
            return True, "198.51.100.99", "US", "ip=198.51.100.99 loc=US warp_on=True"

        with (
            mock.patch.object(mod.time, "sleep"),
            mock.patch.object(mod, "_probe_warp_endpoint", side_effect=fake_warp_recover),
        ):
            w_ok, _, _, _, chosen = mod._select_warp_endpoint({}, orig_ep, {"CN"}, True)
        self.assertTrue(w_ok)
        self.assertEqual(chosen, orig_ep)
        self.assertEqual(warp_calls, [orig_ep, orig_ep])

        # Only after 2 consecutive failures on orig_ep does it fail over to alternate endpoint
        warp_calls2 = []

        def fake_warp_failover(sb_cfg, cand, bad_regions, use_unbound):
            warp_calls2.append(cand)
            if cand == orig_ep:
                return False, "", "", "timeout"
            return True, "203.0.113.99", "US", "ip=203.0.113.99 loc=US warp_on=True"

        with (
            mock.patch.object(mod.time, "sleep"),
            mock.patch.object(mod, "_probe_warp_endpoint", side_effect=fake_warp_failover),
        ):
            w_ok2, _, _, _, chosen2 = mod._select_warp_endpoint({}, orig_ep, {"CN"}, True)
        self.assertTrue(w_ok2)
        self.assertEqual(chosen2, alt_ep)
        self.assertEqual(warp_calls2, [orig_ep, orig_ep, alt_ep])

    def test_cu_seeds_and_update_cf_sub_env_override(self) -> None:
        import os
        from unittest import mock
        from kuroshio_lib.schema import DEFAULT_SEEDS_CU

        self.assertNotIn("198.41.200.53", DEFAULT_SEEDS_CU)
        p16s = {".".join(ip.split(".")[:2]) for ip in DEFAULT_SEEDS_CU}
        self.assertEqual(len(p16s), 4)

        with mock.patch.dict(os.environ, {"KUROSHIO_MAX_CLIENT_RTT_MS": "900"}):
            mod = self._load_mod("kuroshio_update_cf_sub_env", "server/landing/update-cf-sub.py")
            self.assertEqual(mod.MAX_VALID_CLIENT_RTT_MS, 900.0)

    def test_renderer_nginx_unbound_systemd_and_toml_order(self) -> None:
        from kuroshio_lib.renderer import render_landing_nginx_conf

        cfg = make_default_config(domain="example.org", relays_count=0, generate_secrets=True)
        cfg = normalize_and_validate(cfg)

        ng_legacy = render_landing_nginx_conf(cfg, modern_http2=False)
        self.assertIn("listen 127.0.0.1:9443 ssl http2 default_server;", ng_legacy)
        self.assertNotIn("http2 on;", ng_legacy)
        self.assertEqual(ng_legacy.count("error_log /dev/null;"), 2)
        self.assertIn("ssl_session_cache off;", ng_legacy)
        self.assertIn("error_log /var/log/nginx/error.log crit;", ng_legacy)
        self.assertIn("proxy_set_header X-Real-IP 127.0.0.1;", ng_legacy)
        self.assertIn('proxy_set_header X-Forwarded-For "";', ng_legacy)
        self.assertIn('proxy_set_header CF-Connecting-IP "";', ng_legacy)

        ng_modern = render_landing_nginx_conf(cfg, modern_http2=True)
        self.assertIn("listen 127.0.0.1:9443 ssl default_server;", ng_modern)
        self.assertNotIn("ssl http2", ng_modern)
        self.assertEqual(ng_modern.count("    http2 on;"), 3)

        toml_txt = render_cluster_toml(cfg)
        self.assertLess(toml_txt.find("relays = []"), toml_txt.find("[project]"))
        reparsed = parse_toml_fallback(toml_txt)
        self.assertEqual(reparsed["relays"], [])
        self.assertNotIn("relays", reparsed.get("client", {}))
        try:
            import tomllib  # type: ignore[import-not-found]
            std_parsed = tomllib.loads(toml_txt)
            self.assertEqual(std_parsed["relays"], [])
            self.assertNotIn("relays", std_parsed.get("client", {}))
        except ModuleNotFoundError:
            pass

        with tempfile.TemporaryDirectory() as td:
            out = Path(td)
            render_all(cfg, out)
            unbound_conf = (out / "landing/etc/unbound/unbound.conf.d/99-kuroshio.conf").read_text(encoding="utf-8")
            for directive in (
                "num-threads: 2",
                "so-reuseport: yes",
                "so-rcvbuf: 4m",
                "so-sndbuf: 4m",
                "cache-min-ttl: 180",
                "prefetch-key: yes",
                "harden-glue: yes",
                "hide-identity: yes",
                "hide-version: yes",
            ):
                self.assertIn(directive, unbound_conf)

            alert_unit = (out / "landing/etc/systemd/system/vps-alert@.service").read_text(encoding="utf-8")
            self.assertIn("TimeoutStartSec=55s", alert_unit)
            self.assertIn("kuroshio-notify.py", alert_unit)
            self.assertIn("--level", alert_unit)
            self.assertIn("crit", alert_unit)

            warmer_svc = (out / "landing/etc/systemd/system/ai-egress-warmer.service").read_text(encoding="utf-8")
            warmer_tmr = (out / "landing/etc/systemd/system/ai-egress-warmer.timer").read_text(encoding="utf-8")
            self.assertIn("OOMScoreAdjust=300", warmer_svc)
            self.assertIn("OnFailure=vps-alert@%N.service", warmer_svc)
            self.assertIn("ReadOnlyPaths=/etc/kuroshio /var/lib/kuroshio", warmer_svc)
            self.assertIn("OnUnitActiveSec=150s", warmer_tmr)

            sb_oom = (out / "landing/etc/systemd/system/sing-box.service.d/oom.conf").read_text(encoding="utf-8")
            self.assertIn("OOMScoreAdjust=-800", sb_oom)
            self.assertIn("LimitNOFILE=1048576", sb_oom)
            self.assertIn("MemoryHigh=1024M", sb_oom)
            self.assertIn("MemoryMax=1400M", sb_oom)
            self.assertIn("OnFailure=vps-alert@%N.service", sb_oom)
            self.assertIn("LogFilterPatterns=~(REALITY:", sb_oom)
            self.assertNotIn("i/o timeout", sb_oom)

            ub_oom = (out / "landing/etc/systemd/system/unbound.service.d/oom.conf").read_text(encoding="utf-8")
            self.assertIn("OOMScoreAdjust=-600", ub_oom)
            self.assertIn("MemoryHigh=96M", ub_oom)
            self.assertIn("MemoryMax=160M", ub_oom)
            self.assertIn("OnFailure=vps-alert@%N.service", ub_oom)

            ng_oom = (out / "landing/etc/systemd/system/nginx.service.d/oom.conf").read_text(encoding="utf-8")
            self.assertIn("OOMScoreAdjust=-500", ng_oom)
            self.assertIn("MemoryHigh=256M", ng_oom)
            self.assertIn("MemoryMax=384M", ng_oom)
            self.assertIn("OnFailure=vps-alert@%N.service", ng_oom)

            f2b_oom = (out / "landing/etc/systemd/system/fail2ban.service.d/oom.conf").read_text(encoding="utf-8")
            self.assertIn("OOMScoreAdjust=-300", f2b_oom)
            self.assertIn("MemoryHigh=128M", f2b_oom)
            self.assertIn("MemoryMax=256M", f2b_oom)

    def test_deploy_helpers_tar_bundle_versions_and_backup_paths(self) -> None:
        import io
        import tarfile

        mod = self._load_mod("kuroshio_deploy", "deploy.py")
        self.assertFalse(mod.is_modern_nginx_http2("nginx version: nginx/1.22.1"))
        self.assertTrue(mod.is_modern_nginx_http2("nginx version: nginx/1.25.1"))
        self.assertTrue(mod.is_modern_nginx_http2("nginx version: nginx/1.26.2"))
        self.assertEqual(mod.parse_systemd_version("systemd 252 (252.30-1~deb12u2)"), 252)
        self.assertEqual(mod.parse_systemd_version("systemd 255 (255.4-1ubuntu8)"), 255)

        stripped = mod.strip_log_filter_patterns("[Service]\nOOMScoreAdjust=-800\nLogFilterPatterns=~foo\n")
        self.assertIn("OOMScoreAdjust=-800", stripped)
        self.assertNotIn("LogFilterPatterns=", stripped)

        with tempfile.TemporaryDirectory() as td:
            py_file = Path(td) / "demo.py"
            py_file.write_text("print('ok')\n", encoding="utf-8")
            cfg_file = Path(td) / "oom.conf"
            cfg_file.write_text("LogFilterPatterns=~foo\nOOMScoreAdjust=-800\n", encoding="utf-8")
            sb_file = Path(td) / "config.json"
            sb_file.write_text("{}\n", encoding="utf-8")
            blob = mod._build_tar_bundle_bytes(
                [
                    (py_file, "/usr/local/bin/demo.py"),
                    (cfg_file, "/etc/systemd/system/sing-box.service.d/oom.conf"),
                    (sb_file, "/etc/sing-box/config.json"),
                ],
                text_overrides={
                    "/etc/systemd/system/sing-box.service.d/oom.conf": "OOMScoreAdjust=-800\n",
                    "/etc/nginx/conf.d/override-only.conf": "# gen\n",
                },
            )
            with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tf:
                members = {m.name: m for m in tf.getmembers()}
                self.assertIn("usr/local/bin/demo.py", members)
                self.assertEqual(members["usr/local/bin/demo.py"].uid, 0)
                self.assertEqual(members["usr/local/bin/demo.py"].gid, 0)
                self.assertEqual(members["usr/local/bin/demo.py"].uname, "root")
                self.assertEqual(members["usr/local/bin/demo.py"].gname, "root")
                self.assertEqual(members["usr/local/bin/demo.py"].mode, 0o755)
                self.assertGreater(members["usr/local/bin/demo.py"].mtime, 0)
                self.assertEqual(members["etc/sing-box/config.json"].mode, 0o600)
                self.assertGreater(members["etc/nginx/conf.d/override-only.conf"].mtime, 0)
                oom_body = tf.extractfile(members["etc/systemd/system/sing-box.service.d/oom.conf"]).read().decode("utf-8")
                self.assertEqual(oom_body, "OOMScoreAdjust=-800\n")

        deploy_src = (REPO_ROOT / "deploy.py").read_text(encoding="utf-8")
        self.assertIn("chown root:sing-box /etc/sing-box/config.json && chmod 0640 /etc/sing-box/config.json", deploy_src)
        self.assertIn("chmod 0600 /etc/sing-box/config.json", deploy_src)

        cmd = mod.build_remote_backup_cmd([
            "etc/unbound/unbound.conf.d",
            "etc/sysctl.d",
            "etc/logrotate.d/kuroshio",
            "etc/systemd/system/vps-alert@.service",
            "etc/systemd/system/ai-egress-warmer.service",
            "etc/systemd/system/ai-egress-warmer.timer",
            "usr/local/bin/update-isp-geo.py",
            "etc/systemd/system/*-fq.service",
            "etc/systemd/system/*.service.d",
        ])
        self.assertTrue(cmd.startswith("cd / && "))
        self.assertIn("etc/systemd/system/*-fq.service", cmd)
        self.assertIn("etc/systemd/system/*.service.d", cmd)
        self.assertIn('[ -e "$p" ]', cmd)

        # Verify KUROSHIO_SSH_BIND_ADDR injects -b, _push_tar_bundle fixes sing-box perms atomically,
        # and _push_binary_atomic skips upload when remote SHA-256 already matches.
        import hashlib
        from unittest import mock

        node = {"ssh_host": "203.0.113.10", "ssh_port": 45483, "ssh_user": "root"}
        with mock.patch.dict(os.environ, {"KUROSHIO_SSH_BIND_ADDR": "192.0.2.5"}, clear=False):
            args = mod._ssh_base_args(node)
        self.assertIn("-b", args)
        self.assertEqual(args[args.index("-b") + 1], "192.0.2.5")

        with tempfile.TemporaryDirectory() as td:
            bin_fp = Path(td) / "synthetic-bin"
            bin_data = b"synthetic-binary-content"
            bin_fp.write_bytes(bin_data)
            sha = hashlib.sha256(bin_data).hexdigest()

            fake_probe = mock.Mock(returncode=0, stdout=sha + "\n")
            with mock.patch.object(mod.subprocess, "run", return_value=fake_probe) as m_run:
                mod._push_binary_atomic(node, bin_fp, "/usr/local/bin/synthetic-bin")
            self.assertEqual(m_run.call_count, 1)
            self.assertIn("sha256sum", m_run.call_args[0][0][-1])

            with mock.patch.object(mod.subprocess, "run") as m_tar:
                mod._push_tar_bundle(node, [(bin_fp, "/etc/sing-box/config.json")])
            self.assertEqual(m_tar.call_count, 1)
            tar_cmd = m_tar.call_args[0][0][-1]
            self.assertIn("chown root:sing-box /etc/sing-box/config.json && chmod 0640 /etc/sing-box/config.json", tar_cmd)


class TestSelfUpdater(unittest.TestCase):
    @staticmethod
    def _load_updater():
        path = REPO_ROOT / "server/landing/kuroshio-self-update.py"
        spec = importlib.util.spec_from_file_location("kuroshio_self_update", path)
        mod = importlib.util.module_from_spec(spec)
        assert spec and spec.loader
        spec.loader.exec_module(mod)
        return mod

    def test_semver_tag_and_url_validation(self) -> None:
        u = self._load_updater()
        self.assertTrue(u.is_valid_version_tag("v1.3.7"))
        self.assertTrue(u.is_valid_version_tag("v2.0.0-rc.1"))
        self.assertFalse(u.is_valid_version_tag("1.3.7"))
        self.assertFalse(u.is_valid_version_tag("v1.3"))
        self.assertFalse(u.is_valid_version_tag("v1.3.7;id"))

        self.assertTrue(u.is_newer_version("v1.3.7", "v1.3.8"))
        self.assertTrue(u.is_newer_version("1.3.7", "v1.4.0"))
        self.assertTrue(u.is_newer_version("v1.4.0-rc.1", "v1.4.0"))
        self.assertTrue(u.is_newer_version("v1.4.0-alpha.2", "v1.4.0-alpha.10"))
        self.assertFalse(u.is_newer_version("v1.3.7", "v1.3.7"))
        self.assertFalse(u.is_newer_version("v1.4.0", "v1.3.9"))
        self.assertFalse(u.is_newer_version("v1.4.0", "v1.4.0-rc.1"))

        self.assertTrue(u.is_allowed_download_url("https://github.com/ZiPengWei/kuroshio/releases/download/v1.3.8/a", test_mode=False))
        self.assertTrue(u.is_allowed_download_url("https://objects.githubusercontent.com/abc", test_mode=False))
        self.assertTrue(u.is_allowed_download_url("https://release-assets.githubusercontent.com/abc", test_mode=False))
        self.assertFalse(u.is_allowed_download_url("https://github.com:8443/ZiPengWei/kuroshio/a", test_mode=False))
        self.assertFalse(u.is_allowed_download_url("https://example.com/evil", test_mode=False))
        self.assertFalse(u.is_allowed_download_url("http://127.0.0.1:8080/a", test_mode=False))
        self.assertTrue(u.is_allowed_download_url("http://127.0.0.1:8080/a", test_mode=True))
        self.assertFalse(u.is_allowed_download_url("http://127.0.0.1:80@example.com/x", test_mode=True))
        self.assertFalse(u._is_loopback_http("http://127.0.0.1:80@example.com/x"))
        self.assertFalse(u._is_loopback_http("http://localhost:8080\r\n/x"))
        self.assertFalse(u._is_loopback_http("http://127.0.0.1:99999/x"))

        # API URL 生产态锁定 api.github.com，禁止任意 HTTPS 与本机回环 HTTP
        self.assertTrue(u.is_allowed_api_url("https://api.github.com/repos/ZiPengWei/kuroshio/releases/latest", test_mode=False))
        self.assertFalse(u.is_allowed_api_url("https://api.github.com:8443/repos/ZiPengWei/kuroshio/releases/latest", test_mode=False))
        self.assertFalse(u.is_allowed_api_url("https://example.com/releases/latest", test_mode=False))
        self.assertFalse(u.is_allowed_api_url("https://example.com/releases/latest", test_mode=True))
        self.assertFalse(u.is_allowed_api_url("http://127.0.0.1:10090/internal", test_mode=False))
        self.assertFalse(u.is_allowed_api_url("http://127.0.0.1:80@example.com/x", test_mode=True))
        self.assertTrue(u.is_allowed_api_url("http://127.0.0.1:10090/releases/latest", test_mode=True))

        # 健康检查 URL 仅允许严格校验的本机回环 HTTP
        self.assertTrue(u._is_allowed_health_url("http://127.0.0.1:10090/console/api/auth/status"))
        self.assertFalse(u._is_allowed_health_url("http://127.0.0.1:80@example.com/health"))
        self.assertFalse(u._is_allowed_health_url("https://example.com/health"))

        # Release 页面 URL 白名单
        self.assertTrue(u._is_allowed_release_page_url("https://github.com/ZiPengWei/kuroshio/releases/tag/v1.4.0", test_mode=False))
        self.assertFalse(u._is_allowed_release_page_url("https://example.com/releases/tag/v1.4.0", test_mode=False))
        self.assertFalse(u._is_allowed_release_page_url("https://github.com:8443/x", test_mode=False))

        # 错误文本脱敏
        raw_err = (
            "GET https://demo:demo@example.com/sub/0123456789abcdef/clash.yaml "
            "and /rules/abcdef0123456789/landing_first Authorization: Bearer secret-tok-val "
            "{'hy2_password': 'MyPassValue', 'sub_token': 'tokValue123', 'api_token': 'keyValue'}"
        )
        red = u._redact_text(raw_err)
        self.assertNotIn("0123456789abcdef", red)
        self.assertNotIn("abcdef0123456789", red)
        self.assertNotIn("secret-tok-val", red)
        self.assertNotIn("MyPassValue", red)
        self.assertNotIn("tokValue123", red)
        self.assertNotIn("keyValue", red)
        self.assertNotIn("demo:demo@", red)
        self.assertIn("/sub/[REDACTED]/", red)
        self.assertIn("/rules/[REDACTED]/", red)
        self.assertIn("Bearer [REDACTED]", red)
        # 不误伤 12 位 SHA-256 摘要片段
        sha_msg = "SHA-256 校验失败: 期望 2f43acdac093... 实际 923d877ee133..."
        self.assertEqual(u._redact_text(sha_msg), sha_msg)

    def test_safe_extract_blocks_traversal_and_symlinks(self) -> None:
        import io
        import tarfile

        u = self._load_updater()
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            # 路径穿越 tar
            bad_trav = td_p / "trav.tar.gz"
            with tarfile.open(bad_trav, "w:gz") as tf:
                ti = tarfile.TarInfo(name="../escape.txt")
                data = b"nope"
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
            with self.assertRaises(ValueError):
                u.safe_extract_bundle(bad_trav, td_p / "out1")

            # 符号链接 tar
            bad_sym = td_p / "sym.tar.gz"
            with tarfile.open(bad_sym, "w:gz") as tf:
                ti = tarfile.TarInfo(name="server/landing/evil.py")
                ti.type = tarfile.SYMTYPE
                ti.linkname = "/etc/passwd"
                tf.addfile(ti)
            with self.assertRaises(ValueError):
                u.safe_extract_bundle(bad_sym, td_p / "out2")

            # 绝对路径 tar
            bad_abs = td_p / "abs.tar.gz"
            with tarfile.open(bad_abs, "w:gz") as tf:
                ti = tarfile.TarInfo(name="/etc/evil.py")
                data = b"nope"
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
            with self.assertRaises(ValueError):
                u.safe_extract_bundle(bad_abs, td_p / "out3")

            # ./../VERSION 绕过回归（禁止 lstrip("./") 洗白穿越前缀）
            bad_dotdot = td_p / "dotdot.tar.gz"
            with tarfile.open(bad_dotdot, "w:gz") as tf:
                ti = tarfile.TarInfo(name="./../VERSION")
                data = b"evil"
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
            with self.assertRaises(ValueError):
                u.safe_extract_bundle(bad_dotdot, td_p / "out4")

            # ./.. 同样必须拒绝而非静默忽略
            bad_dotdot_dir = td_p / "dotdot_dir.tar.gz"
            with tarfile.open(bad_dotdot_dir, "w:gz") as tf:
                ti = tarfile.TarInfo(name="./..")
                ti.type = tarfile.DIRTYPE
                tf.addfile(ti)
            with self.assertRaises(ValueError):
                u.safe_extract_bundle(bad_dotdot_dir, td_p / "out5")

            # 合法 ./ 前缀仍可正常解压
            good_dot = td_p / "good_dot.tar.gz"
            with tarfile.open(good_dot, "w:gz") as tf:
                ti = tarfile.TarInfo(name="./VERSION")
                data = b"1.4.0\n"
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
            extracted = u.safe_extract_bundle(good_dot, td_p / "out6")
            self.assertEqual(extracted, ["VERSION"])
            self.assertEqual((td_p / "out6" / "VERSION").read_text(encoding="utf-8"), "1.4.0\n")

    def test_end_to_end_mock_http_check_apply_tamper_bundle_and_rollback(self) -> None:
        import hashlib
        import http.server
        import io
        import os
        import tarfile
        import threading

        u = self._load_updater()

        def build_bundle_bytes() -> bytes:
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w:gz") as tf:
                def add_bytes(name: str, data: bytes, mode: int = 0o644) -> None:
                    ti = tarfile.TarInfo(name=name)
                    ti.size = len(data)
                    ti.mode = mode
                    tf.addfile(ti, io.BytesIO(data))

                add_bytes("VERSION", b"1.4.0\n")
                add_bytes("console-rs/index.html", b"<!doctype html><title>v1.4.0</title>\n")
                add_bytes(
                    "server/landing/update-cf-sub.py",
                    b"#!/usr/bin/env python3\nimport os, pathlib\n"
                    b"p = pathlib.Path(os.environ['KUROSHIO_UPDATE_BASE_DIR']) / 'var/lib/kuroshio/sub-refreshed.flag'\n"
                    b"p.write_text('ok', encoding='utf-8')\n",
                    mode=0o755,
                )
                for py_name in ("__init__.py", "crypto.py", "geo.py", "schema.py", "renderer.py"):
                    src = (REPO_ROOT / "kuroshio_lib" / py_name).read_bytes()
                    add_bytes(f"kuroshio_lib/{py_name}", src)
            return buf.getvalue()

        with tempfile.TemporaryDirectory() as td:
            base = Path(td) / "rootfs"
            for rel in (
                "etc/kuroshio",
                "etc/sing-box",
                "usr/local/bin",
                "usr/local/share/kuroshio-console",
                "var/lib/kuroshio",
                "run/lock",
            ):
                (base / rel).mkdir(parents=True, exist_ok=True)

            old_bin = b"\x7fELF-old-v1.3.7-binary"
            new_bin = b"\x7fELF-new-v1.4.0-binary"
            new_bin_sha = hashlib.sha256(new_bin).hexdigest()
            bundle_bytes = build_bundle_bytes()
            bundle_sha = hashlib.sha256(bundle_bytes).hexdigest()

            (base / "usr/local/bin/kuroshio-console").write_bytes(old_bin)
            os.chmod(base / "usr/local/bin/kuroshio-console", 0o755)
            (base / "usr/local/share/kuroshio-console/index.html").write_text("old-index", encoding="utf-8")
            (base / "etc/sing-box/clash-template.yaml").write_text("old-template\n", encoding="utf-8")
            (base / "usr/local/bin/update-cf-sub.py").write_text("# old sub\n", encoding="utf-8")
            os.chmod(base / "usr/local/bin/update-cf-sub.py", 0o755)

            cluster_cfg = normalize_and_validate(make_default_config(domain="example.com", relays_count=0, generate_secrets=True))
            (base / "var/lib/kuroshio/render-config.json").write_text(json.dumps(cluster_cfg), encoding="utf-8")
            (base / "etc/kuroshio/console-config.json").write_text(json.dumps({
                "version": "1.3.7",
                "update_repo": "ZiPengWei/kuroshio",
                "listen_addr": "127.0.0.1:10090",
                "state_dir": "/var/lib/kuroshio",
                "static_index": "/usr/local/share/kuroshio-console/index.html",
            }), encoding="utf-8")
            (base / "etc/kuroshio/cluster-runtime.json").write_text(json.dumps({
                "update_repo": "ZiPengWei/kuroshio",
                "paths": {
                    "state_dir": "/var/lib/kuroshio",
                    "clash_template": "/etc/sing-box/clash-template.yaml",
                    "update_sub_script": "/usr/local/bin/update-cf-sub.py",
                    "console_loopback_port": 10090,
                },
            }), encoding="utf-8")

            server_state = {"mode": "full", "health_ok": True}

            class Handler(http.server.BaseHTTPRequestHandler):
                def log_message(self, format, *args):  # noqa: A002
                    return

                def do_GET(self):  # noqa: N802
                    host = f"http://127.0.0.1:{self.server.server_port}"
                    if self.path == "/health":
                        code = 200 if server_state["health_ok"] else 503
                        body = json.dumps({"ok": server_state["health_ok"]}).encode("utf-8")
                        self.send_response(code)
                        self.send_header("Content-Type", "application/json")
                        self.end_headers()
                        self.wfile.write(body)
                        return
                    if self.path in ("/releases/latest", "/releases/tags/v1.4.0"):
                        assets = [
                            {"name": "kuroshio-console-linux-x86_64", "browser_download_url": f"{host}/dl/bin"},
                            {"name": "kuroshio-console-linux-x86_64.sha256", "browser_download_url": f"{host}/dl/bin.sha256"},
                        ]
                        if server_state["mode"] in ("full", "tampered"):
                            assets.extend([
                                {"name": "kuroshio-server-bundle.tar.gz", "browser_download_url": f"{host}/dl/bundle"},
                                {"name": "kuroshio-server-bundle.tar.gz.sha256", "browser_download_url": f"{host}/dl/bundle.sha256"},
                            ])
                        payload = {
                            "tag_name": "v1.4.0",
                            "published_at": "2026-12-25T00:00:00Z",
                            "html_url": f"{host}/releases/v1.4.0",
                            "body": "测试更新说明 v1.4.0",
                            "assets": assets,
                        }
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.end_headers()
                        self.wfile.write(json.dumps(payload).encode("utf-8"))
                        return
                    if self.path == "/dl/bin":
                        data = new_bin if server_state["mode"] != "tampered" else b"\x7fELF-tampered"
                    elif self.path == "/dl/bin.sha256":
                        data = f"{new_bin_sha}  kuroshio-console-linux-x86_64\n".encode("utf-8")
                    elif self.path == "/dl/bundle":
                        data = bundle_bytes
                    elif self.path == "/dl/bundle.sha256":
                        data = f"{bundle_sha}  kuroshio-server-bundle.tar.gz\n".encode("utf-8")
                    else:
                        self.send_response(404)
                        self.end_headers()
                        return
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(data)

            srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            port = srv.server_port
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()

            old_env = dict(os.environ)
            try:
                os.environ["KUROSHIO_UPDATE_BASE_DIR"] = str(base)
                os.environ["KUROSHIO_UPDATE_ARCH"] = "x86_64"
                os.environ["KUROSHIO_UPDATE_API_URL"] = f"http://127.0.0.1:{port}/releases/latest"
                os.environ["KUROSHIO_UPDATE_HEALTH_URL"] = f"http://127.0.0.1:{port}/health"
                os.environ["KUROSHIO_UPDATE_HEALTH_TIMEOUT_SEC"] = "1.2"
                os.environ["KUROSHIO_UPDATE_RESTART_CMD"] = f"{sys.executable} -c 'pass'"

                # 1. --check 发现新版本
                self.assertEqual(u.main(["--check", "--json"]), 0)
                st = json.loads((base / "var/lib/kuroshio/update-status.json").read_text(encoding="utf-8"))
                self.assertEqual(st["state"], "available")
                self.assertTrue(st["has_update"])
                self.assertEqual(st["latest_version"], "v1.4.0")
                self.assertTrue(st["has_server_bundle"])

                # 2. SHA-256 篡改拒绝且零改动
                server_state["mode"] = "tampered"
                self.assertEqual(u.main(["--apply", "--json"]), 1)
                st = json.loads((base / "var/lib/kuroshio/update-status.json").read_text(encoding="utf-8"))
                self.assertEqual(st["state"], "failed")
                self.assertEqual((base / "usr/local/bin/kuroshio-console").read_bytes(), old_bin)
                self.assertEqual((base / "usr/local/share/kuroshio-console/index.html").read_text(encoding="utf-8"), "old-index")

                # 3. 健康检查失败自动回滚（且触发文件被删除防 .path 死循环）
                server_state["mode"] = "full"
                server_state["health_ok"] = False
                trig = Path(td) / "update-trigger.json"
                trig.write_text(json.dumps({"target_version": "v1.4.0", "force": False}), encoding="utf-8")
                self.assertEqual(u.main(["--apply", "--trigger-file", str(trig), "--json"]), 1)
                self.assertFalse(trig.exists())
                st = json.loads((base / "var/lib/kuroshio/update-status.json").read_text(encoding="utf-8"))
                self.assertEqual(st["state"], "rolled_back")
                self.assertEqual((base / "usr/local/bin/kuroshio-console").read_bytes(), old_bin)
                self.assertEqual((base / "usr/local/share/kuroshio-console/index.html").read_text(encoding="utf-8"), "old-index")
                self.assertEqual((base / "etc/sing-box/clash-template.yaml").read_text(encoding="utf-8"), "old-template\n")

                # 4. 完整成功升级（原子替换 + 重渲染 clash-template.yaml + 刷新订阅 + 更新 version）
                server_state["health_ok"] = True
                self.assertEqual(u.main(["--apply", "--json"]), 0)
                st = json.loads((base / "var/lib/kuroshio/update-status.json").read_text(encoding="utf-8"))
                self.assertEqual(st["state"], "succeeded")
                self.assertEqual(st["current_version"], "v1.4.0")
                self.assertEqual((base / "usr/local/bin/kuroshio-console").read_bytes(), new_bin)
                self.assertIn("v1.4.0", (base / "usr/local/share/kuroshio-console/index.html").read_text(encoding="utf-8"))
                tpl = (base / "etc/sing-box/clash-template.yaml").read_text(encoding="utf-8")
                self.assertIn("proxies:", tpl)
                self.assertIn("proxy-groups:", tpl)
                self.assertTrue((base / "var/lib/kuroshio/sub-refreshed.flag").is_file())
                ccfg_after = json.loads((base / "etc/kuroshio/console-config.json").read_text(encoding="utf-8"))
                self.assertEqual(ccfg_after["version"], "1.4.0")

                # 5. 老 Release 无 server-bundle 兼容性（force=True 重装仅更新二进制）
                server_state["mode"] = "bin_only"
                (base / "usr/local/share/kuroshio-console/index.html").write_text("keep-me", encoding="utf-8")
                self.assertEqual(u.main(["--apply", "--force", "--json"]), 0)
                st = json.loads((base / "var/lib/kuroshio/update-status.json").read_text(encoding="utf-8"))
                self.assertEqual(st["state"], "succeeded")
                self.assertIn("未附带服务端脚本包", st["message"])
                self.assertEqual((base / "usr/local/share/kuroshio-console/index.html").read_text(encoding="utf-8"), "keep-me")
            finally:
                os.environ.clear()
                os.environ.update(old_env)
                srv.shutdown()
                srv.server_close()

    def test_schema_renderer_and_deploy_update_integration(self) -> None:
        cfg = make_default_config(domain="example.com", relays_count=0, generate_secrets=True)
        cfg = normalize_and_validate(cfg)
        self.assertEqual(cfg["project"]["update_repo"], "ZiPengWei/kuroshio")

        bad = make_default_config(domain="example.com", relays_count=0, generate_secrets=True)
        bad["project"]["update_repo"] = "invalid repo/../x"
        with self.assertRaises(ValueError):
            normalize_and_validate(bad)

        with tempfile.TemporaryDirectory() as td:
            out = Path(td)
            render_all(cfg, out)
            ccfg = json.loads((out / "landing/etc/kuroshio/console-config.json").read_text(encoding="utf-8"))
            rtcfg = json.loads((out / "landing/etc/kuroshio/cluster-runtime.json").read_text(encoding="utf-8"))
            self.assertEqual(ccfg["update_repo"], "ZiPengWei/kuroshio")
            self.assertIn("version", ccfg)
            self.assertEqual(rtcfg["update_repo"], "ZiPengWei/kuroshio")

            svc = (out / "landing/etc/systemd/system/kuroshio-self-update.service").read_text(encoding="utf-8")
            pth = (out / "landing/etc/systemd/system/kuroshio-self-update.path").read_text(encoding="utf-8")
            con_svc = (out / "landing/etc/systemd/system/kuroshio-console.service").read_text(encoding="utf-8")
            self.assertIn("Type=oneshot", svc)
            self.assertIn("TimeoutStartSec=300s", svc)
            self.assertIn("--trigger-file /var/lib/kuroshio/update-trigger.json", svc)
            self.assertIn("PathExists=/var/lib/kuroshio/update-trigger.json", pth)
            self.assertIn("Unit=kuroshio-self-update.service", pth)
            self.assertIn("ProtectSystem=strict", con_svc)
            self.assertIn("NoNewPrivileges=yes", con_svc)
            self.assertIn("ProtectHome=read-only", con_svc)
            self.assertIn("ProtectKernelTunables=yes", con_svc)
            self.assertIn("ProtectKernelModules=yes", con_svc)
            self.assertIn("ProtectControlGroups=yes", con_svc)
            self.assertIn("RestrictSUIDSGID=yes", con_svc)
            self.assertIn("RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK", con_svc)
            self.assertNotIn("/root/.acme.sh", con_svc)
            self.assertNotIn(" /run ", con_svc)
            self.assertIn("-/run/kuroshio-probe", con_svc)

        # examples/single-node.toml relays = [] 位于 [project] 之前
        solo_txt = (REPO_ROOT / "examples/single-node.toml").read_text(encoding="utf-8")
        self.assertLess(solo_txt.find("relays = []"), solo_txt.find("[project]"))

        deploy_src = (REPO_ROOT / "deploy.py").read_text(encoding="utf-8")
        self.assertIn("/var/lib/kuroshio/render-config.json", deploy_src)
        self.assertIn("kuroshio-self-update.path", deploy_src)
        self.assertIn('sub.add_parser("update"', deploy_src)

    def test_hub_config_validation_and_token_redaction(self) -> None:
        import copy

        raw = make_default_config("example.com", relays_count=0, generate_secrets=True)
        disabled_cfg = normalize_and_validate(raw)
        self.assertFalse(disabled_cfg["hub"]["enabled"])

        bad = copy.deepcopy(raw)
        bad["hub"] = {
            "enabled": True,
            "url": "http://hub.example.invalid",
            "cluster_id": "bad/id",
            "agent_token": "short",
            "heartbeat_sec": 3,
        }
        with self.assertRaises(ValueError):
            normalize_and_validate(bad)

        good = copy.deepcopy(raw)
        good["hub"] = {
            "enabled": True,
            "url": "https://hub.example.invalid/",
            "cluster_id": "jp-main",
            "agent_token": "synthetic-agent-token-0123456789abcdef",
            "heartbeat_sec": 30,
        }
        validated = normalize_and_validate(good)
        self.assertTrue(validated["hub"]["enabled"])
        self.assertEqual(validated["hub"]["url"], "https://hub.example.invalid")
        with tempfile.TemporaryDirectory() as td:
            out = Path(td)
            render_all(validated, out)
            ccfg_raw = (out / "landing/etc/kuroshio/console-config.json").read_text(encoding="utf-8")
            self.assertNotIn("synthetic-agent-token-0123456789abcdef", ccfg_raw)
            ccfg = json.loads(ccfg_raw)
            self.assertTrue(ccfg["hub"]["enabled"])
            self.assertEqual(ccfg["hub"]["cluster_id"], "jp-main")
            self.assertEqual(ccfg["hub"]["token_file"], "/var/lib/kuroshio/hub-agent-token")

    def test_solo_ai_primary_hysteria2_and_hy2_quic_windows(self) -> None:
        def group_block(yaml_txt: str, name: str) -> str:
            marker = f'  - name: "{name}"\n'
            start = yaml_txt.find(marker)
            self.assertNotEqual(start, -1, f"Missing proxy-group {name}")
            nxt = yaml_txt.find('\n  - name: "', start + len(marker))
            end_sec = yaml_txt.find("\nrule-providers:", start)
            end = min(x for x in (nxt, end_sec, len(yaml_txt)) if x != -1)
            return yaml_txt[start:end]

        def assert_all_hy2_have_windows(yaml_txt: str) -> None:
            proxies_end = yaml_txt.find("\nproxy-groups:")
            self.assertNotEqual(proxies_end, -1)
            proxies_sec = yaml_txt[: proxies_end + 1]
            hy2_blocks = [
                blk
                for blk in proxies_sec.split('\n  - name: "')[1:]
                if "\n    type: hysteria2\n" in blk
            ]
            self.assertGreater(len(hy2_blocks), 0, "Expected at least one hysteria2 proxy")
            for blk in hy2_blocks:
                lines = blk.splitlines()
                self.assertIn("    initial-stream-receive-window: 8388608", lines)
                self.assertIn("    max-stream-receive-window: 16777216", lines)
                self.assertIn("    initial-connection-receive-window: 20971520", lines)
                self.assertIn("    max-connection-receive-window: 33554432", lines)

        # 1. solo + hysteria2 primary
        raw_hy2 = load_config_file(REPO_ROOT / "examples/single-node.toml")
        raw_hy2.setdefault("routing", {})["solo_ai_primary"] = "hysteria2"
        cfg_hy2 = normalize_and_validate(raw_hy2)
        self.assertEqual(cfg_hy2["routing"]["solo_ai_primary"], "hysteria2")
        with tempfile.TemporaryDirectory() as td:
            out = Path(td)
            render_all(cfg_hy2, out)
            y = (out / "landing/etc/sing-box/clash-template.yaml").read_text(encoding="utf-8")
            assert_all_hy2_have_windows(y)
            ai_blk = group_block(y, "🛡️ AI 零丢包自动容灾")
            self.assertLess(ai_blk.find("Hysteria2 极速"), ai_blk.find("Reality 极稳"))
            self.assertNotIn("CF优选", ai_blk)
            hedge_blk = group_block(y, "🛡️ AI 异构逃生专组")
            self.assertLess(hedge_blk.find("Reality 极稳"), hedge_blk.find("Hysteria2 极速"))
            self.assertNotIn("CF优选", hedge_blk)
            ai_sel = group_block(y, "🤖 AI 服务")
            self.assertIn("Reality 极稳 (TCP直连)", ai_sel)
            self.assertIn("Hysteria2 极速 (UDP直连)", ai_sel)
            rt_blk = group_block(y, "⚡ 实时远程直出")
            self.assertLess(rt_blk.find("Reality 极稳"), rt_blk.find("Hysteria2 极速"))

        # 2. solo default / reality
        raw_def = load_config_file(REPO_ROOT / "examples/single-node.toml")
        cfg_def = normalize_and_validate(raw_def)
        self.assertEqual(cfg_def["routing"]["solo_ai_primary"], "reality")
        with tempfile.TemporaryDirectory() as td:
            out = Path(td)
            render_all(cfg_def, out)
            y = (out / "landing/etc/sing-box/clash-template.yaml").read_text(encoding="utf-8")
            assert_all_hy2_have_windows(y)
            ai_blk = group_block(y, "🛡️ AI 零丢包自动容灾")
            self.assertLess(ai_blk.find("Reality 极稳"), ai_blk.find("Hysteria2 极速"))
            hedge_blk = group_block(y, "🛡️ AI 异构逃生专组")
            self.assertLess(hedge_blk.find("Hysteria2 极速"), hedge_blk.find("Reality 极稳"))

        # 3. invalid value raises ValueError
        bad = load_config_file(REPO_ROOT / "examples/single-node.toml")
        bad.setdefault("routing", {})["solo_ai_primary"] = "ws"
        with self.assertRaises(ValueError):
            normalize_and_validate(bad)

        # 4. multi-relay ignores solo_ai_primary = hysteria2
        raw_multi = load_config_file(REPO_ROOT / "examples/multi-relay-pool.toml")
        raw_multi.setdefault("routing", {})["solo_ai_primary"] = "hysteria2"
        cfg_multi = normalize_and_validate(raw_multi)
        with tempfile.TemporaryDirectory() as td:
            out = Path(td)
            render_all(cfg_multi, out)
            y = (out / "landing/etc/sing-box/clash-template.yaml").read_text(encoding="utf-8")
            assert_all_hy2_have_windows(y)
            ai_blk = group_block(y, "🛡️ AI 零丢包自动容灾")
            self.assertLess(ai_blk.find("中转GIA主力"), ai_blk.find("Reality 极稳"))
            self.assertLess(ai_blk.find("Reality 极稳"), ai_blk.find("Hysteria2 极速"))
            hedge_blk = group_block(y, "🛡️ AI 异构逃生专组")
            self.assertLess(hedge_blk.find("Hysteria2 极速"), hedge_blk.find("中转GIA主力"))


class TestPersonalSettingsOverlayAndSync(unittest.TestCase):
    @staticmethod
    def _load_mod(name: str, rel_path: str):
        spec = importlib.util.spec_from_file_location(name, REPO_ROOT / rel_path)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)  # type: ignore[union-attr]
        return mod

    def test_schema_overlay_and_renderer_rules(self) -> None:
        from kuroshio_lib.schema import apply_user_settings_overlay, extract_personal_settings

        base = normalize_and_validate(make_default_config(domain="example.com", relays_count=1, generate_secrets=True))
        self.assertEqual(base["routing"]["relay_locked_domains"], [])
        self.assertEqual(base["routing"]["proxy_force_domains"], [])
        self.assertEqual(base["routing"]["media_offload_domains"], [])
        self.assertTrue(base["anti_cn"]["warp_google_scholar"])

        extracted = extract_personal_settings(base)
        self.assertNotIn("secrets", extracted)
        self.assertNotIn("cloudflare", {k for k in extracted if k == "api_token"})
        self.assertNotIn("api_token", extracted["cloudflare"])

        # Attempted secret override must be ignored
        orig_uuid = base["secrets"]["vless_uuid"]
        ov = {
            "secrets": {"vless_uuid": "00000000-0000-4000-8000-deadbeef0000"},
            "routing": {
                "direct_bypass_domains": ["https://Portal.Example.ORG/path", "intranet"],
                "proxy_force_domains": ["docs.example.net", "youtube.com"],
                "landing_locked_domains": ["ai-api.example.org"],
                "relay_locked_domains": ["locked.example.org"],
                "media_offload_domains": ["cdn.example.org"],
                "extra_lan_suffixes": ["corp", ".LAN"],
                "media_apps_via_landing": True,
                "solo_ai_primary": "hysteria2",
            },
            "client": {"tun_enable": True},
            "anti_cn": {
                "bad_regions": ["cn", "mo"],
                "warp_domains": ["news.example.org"],
                "warp_google_scholar": False,
                "enable_google_gfe_sticky": False,
            },
            "project": {"brand_name": "MyOps", "sub_profile_name": "MyOps-Sub"},
        }
        merged = apply_user_settings_overlay(base, ov)
        self.assertEqual(merged["secrets"]["vless_uuid"], orig_uuid)
        self.assertEqual(merged["routing"]["direct_bypass_domains"], ["portal.example.org", "intranet"])
        self.assertEqual(merged["routing"]["extra_lan_suffixes"], [".corp", ".lan"])
        self.assertFalse(merged["anti_cn"]["warp_google_scholar"])
        self.assertEqual(merged["anti_cn"]["bad_regions"], ["CN", "MO"])

        with tempfile.TemporaryDirectory() as td:
            out = Path(td)
            render_all(merged, out)
            y = (out / "landing/etc/sing-box/clash-template.yaml").read_text(encoding="utf-8")
            self.assertIn("  - DOMAIN-SUFFIX,portal.example.org,DIRECT", y)
            self.assertIn("  - DOMAIN-SUFFIX,docs.example.net,🚀 节点选择", y)
            self.assertIn("  - DOMAIN-SUFFIX,ai-api.example.org,🤖 AI 服务", y)
            self.assertIn("  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,ai-api.example.org)),REJECT", y)
            self.assertIn("  - DOMAIN-SUFFIX,locked.example.org,", y)
            self.assertIn("  - DOMAIN-SUFFIX,cdn.example.org,📺 视频与大流量分流", y)
            self.assertLess(y.find("DOMAIN-SUFFIX,docs.example.net,🚀 节点选择"), y.find("RULE-SET,direct,DIRECT"))
            self.assertLess(y.find("DOMAIN-SUFFIX,cdn.example.org,📺 视频与大流量分流"), y.find("DOMAIN-SUFFIX,hf.co,🤖 AI 服务"))
            self.assertIn("tun:\n  enable: true", y)

            # Rules remain strictly deduplicated
            rules_pos = y.find("\nrules:\n")
            rule_lines = [ln for ln in y[rules_pos:].splitlines()[1:] if ln.strip().startswith("- ")]
            self.assertEqual(len(rule_lines), len(set(rule_lines)))

            ccfg = json.loads((out / "landing/etc/kuroshio/console-config.json").read_text(encoding="utf-8"))
            self.assertIn("default_settings", ccfg)
            self.assertEqual(ccfg["update_sub_script"], "/usr/local/bin/update-cf-sub.py")
            self.assertTrue((out / "landing/etc/systemd/system/kuroshio-settings-sync.service").is_file())
            self.assertTrue((out / "landing/etc/systemd/system/kuroshio-settings-sync.path").is_file())

    def test_update_cf_sub_fast_renders_user_settings_and_skips_probe(self) -> None:
        import os
        from unittest import mock

        mod = self._load_mod("kuroshio_update_cf_sub_fast", "server/landing/update-cf-sub.py")
        base_cfg = normalize_and_validate(make_default_config(domain="example.com", relays_count=0, generate_secrets=True))
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_dir = root / "state"
            sub_dir = root / "sub"
            state_dir.mkdir(parents=True, exist_ok=True)
            sub_dir.mkdir(parents=True, exist_ok=True)
            out = root / "rendered"
            render_all(base_cfg, out)

            rt = json.loads((out / "landing/etc/kuroshio/cluster-runtime.json").read_text(encoding="utf-8"))
            rt["paths"]["state_dir"] = str(state_dir)
            rt["paths"]["sub_dir"] = str(sub_dir)
            rt["paths"]["clash_template"] = str(out / "landing/etc/sing-box/clash-template.yaml")
            rt_path = root / "runtime.json"
            rt_path.write_text(json.dumps(rt), encoding="utf-8")
            (state_dir / "render-config.json").write_text(json.dumps(base_cfg), encoding="utf-8")
            (state_dir / "user-settings.json").write_text(json.dumps({
                "routing": {
                    "direct_bypass_domains": ["portal.example.org"],
                    "proxy_force_domains": ["docs.example.net"],
                    "media_offload_domains": ["cdn.example.org"],
                    "solo_ai_primary": "hysteria2",
                },
                "client": {"tun_enable": True},
                "cloudflare": {"target_colo": "LAX"},
            }), encoding="utf-8")
            cached_slots = [
                {"slot": f"S{i+1}", "ip": ip, "rtt_ms": 20.0 + i, "label": f"S{i+1}"}
                for i, ip in enumerate(["172.64.229.50", "172.64.229.88", "104.18.42.150", "172.66.44.10"])
            ]
            (state_dir / "cf-preferred-state.json").write_text(json.dumps({
                "target_colo": "NRT",
                "slots": cached_slots,
                "by_isp": {k: cached_slots for k in ("default", "ct", "cmcc", "cu")},
            }), encoding="utf-8")

            with (
                mock.patch.object(mod, "RUNTIME_CFG_PATH", rt_path),
                mock.patch.object(mod, "LOCK_PATH", root / "sub.lock"),
                mock.patch.object(mod, "LIB_DIR", REPO_ROOT),
                mock.patch.object(mod, "probe_cf_edge_ip") as m_probe,
                mock.patch.dict(os.environ, {"KUROSHIO_RENDER_CONFIG": str(state_dir / "render-config.json")}),
            ):
                rc = mod.main(["--fast"])
            self.assertEqual(rc, 0)
            m_probe.assert_not_called()
            clash_yaml = (sub_dir / "clash.yaml").read_text(encoding="utf-8")
            self.assertIn("  - DOMAIN-SUFFIX,portal.example.org,DIRECT", clash_yaml)
            self.assertIn("  - DOMAIN-SUFFIX,docs.example.net,🚀 节点选择", clash_yaml)
            self.assertIn("  - DOMAIN-SUFFIX,cdn.example.org,📺 视频与大流量分流", clash_yaml)
            self.assertIn("tun:\n  enable: true", clash_yaml)
            cf_after = json.loads((state_dir / "cf-preferred-state.json").read_text(encoding="utf-8"))
            self.assertEqual(cf_after["target_colo"], "LAX")

    def test_anti_cn_guard_sync_settings_updates_lan_warp_and_removes_trigger(self) -> None:
        from unittest import mock

        mod = self._load_mod("kuroshio_anti_cn_sync_settings", "server/landing/anti-cn-guard.py")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_dir = root / "state"
            state_dir.mkdir(parents=True, exist_ok=True)
            sb_path = root / "sing-box.json"
            rt_path = root / "runtime.json"
            trig_path = root / "settings-sync.trigger"
            log_path = root / "anti-cn.log"

            sb_cfg = {
                "dns": {"servers": [{"tag": "sticky-hosts", "type": "hosts", "predefined": {}}]},
                "endpoints": [{"tag": "warp-egress", "type": "wireguard", "peers": [{"address": "162.159.192.1"}]}],
                "route": {
                    "rules": [
                        {"action": "sniff"},
                        {"protocol": "dns", "action": "hijack-dns"},
                        {"domain_suffix": [".local", ".lan"], "action": "reject"},
                        {"ip_is_private": True, "action": "reject"},
                        {"domain_suffix": ["old.example.org", "scholar.google.com"], "network": ["udp"], "port": [443], "action": "reject"},
                        {"domain_suffix": ["old.example.org", "scholar.google.com"], "outbound": "warp-egress"},
                    ]
                },
            }
            sb_path.write_text(json.dumps(sb_cfg), encoding="utf-8")
            rt_path.write_text(json.dumps({
                "paths": {"state_dir": str(state_dir)},
                "anti_cn": {"enabled": True, "enable_warp_outbound": True},
                "routing": {"extra_lan_suffixes": [".local"]},
            }), encoding="utf-8")
            (state_dir / "anti-cn-state.json").write_text(json.dumps({
                "poisoned_sources": [],
                "warp_health": {"ok": True},
            }), encoding="utf-8")
            (state_dir / "user-settings.json").write_text(json.dumps({
                "routing": {"extra_lan_suffixes": [".corp", ".internal"]},
                "anti_cn": {
                    "warp_domains": ["new.example.org"],
                    "warp_google_scholar": False,
                    "enable_google_gfe_sticky": False,
                },
            }), encoding="utf-8")
            trig_path.write_text("{}", encoding="utf-8")

            with (
                mock.patch.object(mod, "RUNTIME_CFG_PATH", rt_path),
                mock.patch.object(mod, "SINGBOX_CFG_PATH", sb_path),
                mock.patch.object(mod, "LOCK_PATH", root / "ops.lock"),
                mock.patch.object(mod, "LOG_PATH", log_path),
                mock.patch.object(mod, "_atomic_write_singbox", return_value=(True, "ok")) as m_write,
                mock.patch.object(mod.subprocess, "run") as m_run,
            ):
                rc = mod.main(["--sync-settings", "--trigger-file", str(trig_path)])

            self.assertEqual(rc, 0)
            self.assertFalse(trig_path.exists())
            m_write.assert_called_once()
            written_cfg = m_write.call_args[0][0]
            lan_rule = next(r for r in written_cfg["route"]["rules"] if r.get("action") == "reject" and "domain_suffix" in r and "network" not in r)
            self.assertEqual(lan_rule["domain_suffix"], [".corp", ".internal"])
            warp_rule = next(r for r in written_cfg["route"]["rules"] if r.get("outbound") == "warp-egress" and "domain_suffix" in r)
            self.assertEqual(warp_rule["domain_suffix"], ["new.example.org"])
            self.assertNotIn("old.example.org", warp_rule["domain_suffix"])
            self.assertNotIn("scholar.google.com", warp_rule["domain_suffix"])
            m_run.assert_called_once()

    def test_ci_workflow_disables_automatic_tag_and_macos_release(self) -> None:
        wf_path = REPO_ROOT / ".github" / "workflows" / "ci-release.yml"
        text = wf_path.read_text(encoding="utf-8")
        # 推送 v* 标签不再自动触发云端发版，仅保留手动 workflow_dispatch 应急开关
        on_section = text.split("\nconcurrency:", 1)[0]
        self.assertIn("branches: [main]", on_section)
        self.assertNotIn('tags: ["v*"]', on_section)
        self.assertNotIn("tags:", on_section)
        self.assertIn("workflow_dispatch:", on_section)
        self.assertIn("run_macos:", on_section)
        self.assertIn("publish_tag:", on_section)
        self.assertNotIn("startsWith(github.ref, 'refs/tags/v')", text)
        for job_header in ("verify-macos-app:", "build-musl:", "build-server-bundle:", "publish-release:"):
            self.assertIn(job_header, text)
            after = text.split(f"\n  {job_header}\n", 1)[1]
            job_block = re.split(r"\n  [a-z0-9-]+:\n", after, maxsplit=1)[0]
            if_line = next((line.strip() for line in job_block.splitlines() if line.strip().startswith("if:")), "")
            self.assertIn("github.event_name == 'workflow_dispatch'", if_line)
        # 手动 workflow_dispatch 下 action-gh-release 必须显式指定 tag_name
        self.assertIn("tag_name: ${{ inputs.publish_tag }}", text)

    def test_release_local_script_syntax_and_help(self) -> None:
        script_path = REPO_ROOT / "scripts" / "release_local.sh"
        desktop_build_path = REPO_ROOT / "client" / "desktop" / "scripts" / "build-desktop.sh"
        self.assertTrue(script_path.is_file())
        self.assertTrue(os.access(script_path, os.X_OK))
        res_syntax = subprocess.run(["bash", "-n", str(script_path)], capture_output=True, text=True, check=False)
        self.assertEqual(res_syntax.returncode, 0, res_syntax.stderr)
        res_desktop_syntax = subprocess.run(["bash", "-n", str(desktop_build_path)], capture_output=True, text=True, check=False)
        self.assertEqual(res_desktop_syntax.returncode, 0, res_desktop_syntax.stderr)
        res_help = subprocess.run(["bash", str(script_path), "--help"], capture_output=True, text=True, check=False)
        self.assertEqual(res_help.returncode, 0, res_help.stderr)
        self.assertIn("--build-only", res_help.stdout)
        self.assertIn("Kuroshio-Desktop-macOS", res_help.stdout)
        self.assertIn("Kuroshio-Desktop-Windows-x64-setup.exe", res_help.stdout)
        self.assertNotIn("Kuroshio-Gateway", script_path.read_text(encoding="utf-8"))

    def test_upstream_ports_schema_and_renderer_mixed_port(self) -> None:
        raw_default = load_config_file(REPO_ROOT / "examples/single-node.toml")
        cfg_default = normalize_and_validate(raw_default)
        self.assertEqual(cfg_default["client"]["upstream_ports"], [7897, 7890])
        with tempfile.TemporaryDirectory() as td:
            out = Path(td)
            render_all(cfg_default, out)
            yaml_txt = (out / "landing/etc/sing-box/clash-template.yaml").read_text(encoding="utf-8")
            self.assertIn("\nmixed-port: 7897\n", yaml_txt)

        raw_custom = load_config_file(REPO_ROOT / "examples/single-node.toml")
        raw_custom.setdefault("client", {})["upstream_ports"] = [17897, 7890, 17897]
        cfg_custom = normalize_and_validate(raw_custom)
        self.assertEqual(cfg_custom["client"]["upstream_ports"], [17897, 7890])
        with tempfile.TemporaryDirectory() as td:
            out = Path(td)
            render_all(cfg_custom, out)
            yaml_txt = (out / "landing/etc/sing-box/clash-template.yaml").read_text(encoding="utf-8")
            self.assertIn("\nmixed-port: 17897\n", yaml_txt)

        for bad_val in ("7897", [0], [70000], [True]):
            raw_bad = load_config_file(REPO_ROOT / "examples/single-node.toml")
            raw_bad.setdefault("client", {})["upstream_ports"] = bad_val
            with self.assertRaises(ValueError):
                normalize_and_validate(raw_bad)

    def test_python_clients_auto_detect_non_7897_proxy_port(self) -> None:
        import asyncio
        import socket
        from unittest import mock

        def load_mod(name: str, rel_path: str):
            spec = importlib.util.spec_from_file_location(name, REPO_ROOT / rel_path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod

        sp_mod = load_mod("kuroshio_smart_proxy_test", "client/smart_proxy.py")
        al_mod = load_mod("kuroshio_ai_learner_test", "client/ai_learner.py")

        sample_yaml = (
            "# mixed-port: 9999\n"
            "mixed-port: '17897' # custom\n"
            "socks-port: 17891\n"
            "proxies:\n"
            "  - name: synthetic\n"
            "    port: 443\n"
            "verge_mixed_port: 17898\n"
            "port: 17899\n"
        )
        self.assertEqual(sp_mod.parse_yaml_proxy_ports(sample_yaml), [17897, 17898, 17899])
        self.assertEqual(al_mod._parse_yaml_proxy_ports(sample_yaml), [17897, 17898, 17899])

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
            srv.bind(("127.0.0.1", 0))
            srv.listen(4)
            custom_port = srv.getsockname()[1]

            with tempfile.TemporaryDirectory() as td:
                fake_yaml = Path(td) / "clash-verge.yaml"
                fake_yaml.write_text(f"mixed-port: {custom_port}\nsocks-port: 10808\n", encoding="utf-8")

                cfg = {
                    "smart_proxy_port": 7898,
                    "hedged_escape_port": 7895,
                    "upstream_ports": [7897, 7890],
                }
                st = sp_mod.ProxyState(cfg)
                with (
                    mock.patch.object(sp_mod, "CLASH_CONFIG_CANDIDATES", (str(fake_yaml),)),
                    mock.patch.object(sp_mod, "read_scutil_proxy_endpoint", return_value=("127.0.0.1", 7898)),
                    mock.patch.object(sp_mod, "query_live_mihomo_port", return_value=None),
                ):
                    picked = asyncio.run(st.pick_active_upstream())
                    self.assertEqual(picked, ("127.0.0.1", custom_port))
                    self.assertEqual(st.remembered_upstream, ("127.0.0.1", custom_port))
                    self.assertEqual(st.upstream_state, "healthy")

                with (
                    mock.patch.object(al_mod, "CLASH_CONFIG_CANDIDATES", (str(fake_yaml),)),
                    mock.patch.object(al_mod, "_query_live_mihomo_port", return_value=None),
                    mock.patch.object(al_mod, "_read_scutil_loopback_port", return_value=None),
                ):
                    self.assertEqual(al_mod.resolve_proxy_port(cfg), custom_port)
                    self.assertEqual(al_mod.resolve_proxy_port(cfg, explicit_port=18888), 18888)

    def test_python_clients_support_clash_party_sockets_and_configs(self) -> None:
        import socket
        from unittest import mock

        def load_mod(name: str, rel_path: str):
            spec = importlib.util.spec_from_file_location(name, REPO_ROOT / rel_path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod

        sp_mod = load_mod("kuroshio_smart_proxy_party_test", "client/smart_proxy.py")
        al_mod = load_mod("kuroshio_ai_learner_party_test", "client/ai_learner.py")
        ng_mod = load_mod("kuroshio_net_guard_party_test", "client/net_guard.py")

        for mod in (sp_mod, al_mod, ng_mod):
            self.assertTrue(mod._is_party_sock_name("mihomo-party-501-12345.sock"))
            self.assertTrue(mod._is_party_sock_name("clash-party.sock"))
            self.assertFalse(mod._is_party_sock_name("mihomo-party-helper.sock"))
            self.assertFalse(mod._is_party_sock_name("clash-party-helper.sock"))
            self.assertFalse(mod._is_party_sock_name("helper.sock"))

        with tempfile.TemporaryDirectory(prefix="kp-") as td:
            base = Path(td)
            dead_sock = base / "mihomo-party-501-dead.sock"
            helper_sock = base / "mihomo-party-helper.sock"
            live_sock = base / "mihomo-party-501-live.sock"

            s_dead = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s_dead.bind(str(dead_sock))
            s_dead.close()
            # 人为将 dead_sock mtime 调得比 live_sock 更新，确认仍会跳过死 socket
            s_live = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s_live.bind(str(live_sock))
            s_live.listen(16)
            s_helper = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s_helper.bind(str(helper_sock))
            s_helper.listen(16)
            now = 2_000_000_000.0
            os.utime(live_sock, (now, now))
            os.utime(helper_sock, (now + 10, now + 10))
            os.utime(dead_sock, (now + 20, now + 20))
            real_listdir = os.listdir
            base_str = str(base)
            try:
                self.assertEqual(
                    sp_mod._pick_live_unix_socket([str(dead_sock), str(live_sock)]),
                    str(live_sock),
                )
                with (
                    mock.patch.object(sp_mod.tempfile, "gettempdir", return_value=base_str),
                    mock.patch.object(sp_mod.glob, "glob", return_value=[]),
                    mock.patch.object(al_mod.tempfile, "gettempdir", return_value=base_str),
                    mock.patch.object(al_mod.glob, "glob", return_value=[]),
                    mock.patch.object(ng_mod.tempfile, "gettempdir", return_value=base_str),
                    mock.patch.object(ng_mod.glob, "glob", return_value=[]),
                    mock.patch.object(
                        os,
                        "listdir",
                        side_effect=lambda d: real_listdir(base_str) if d == base_str else [],
                    ),
                ):
                    self.assertEqual(sp_mod._find_mihomo_socket(), str(live_sock))
                    self.assertEqual(al_mod._find_mihomo_socket(), str(live_sock))
                    self.assertEqual(ng_mod.find_mihomo_socket(), str(live_sock))
            finally:
                s_live.close()
                s_helper.close()

            # Clash Party work/config.yaml + mihomo.yaml 非 7897 端口读取
            party_dir = base / "mihomo-party"
            (party_dir / "work" / "prof1").mkdir(parents=True)
            work_cfg = party_dir / "work" / "config.yaml"
            mihomo_cfg = party_dir / "mihomo.yaml"
            prof_cfg = party_dir / "work" / "prof1" / "config.yaml"
            work_cfg.write_text("mixed-port: 18890\nsocks-port: 10808\n", encoding="utf-8")
            mihomo_cfg.write_text("mixed-port: 18891\n", encoding="utf-8")
            prof_cfg.write_text("mixed-port: 18892\n", encoding="utf-8")

            with (
                mock.patch.object(sp_mod, "CLASH_CONFIG_CANDIDATES", (str(work_cfg), str(mihomo_cfg))),
                mock.patch.object(sp_mod, "CLASH_PARTY_WORK_GLOBS", (str(party_dir / "work" / "*" / "config.yaml"),)),
                mock.patch.object(al_mod, "CLASH_CONFIG_CANDIDATES", (str(work_cfg), str(mihomo_cfg))),
                mock.patch.object(al_mod, "CLASH_PARTY_WORK_GLOBS", (str(party_dir / "work" / "*" / "config.yaml"),)),
            ):
                self.assertEqual(sp_mod.read_clash_configured_ports(), [18890, 18891, 18892])
                self.assertEqual(
                    [p.name for p in al_mod._expand_config_candidates()],
                    ["config.yaml", "mihomo.yaml", "config.yaml"],
                )

    def test_hub_phase2_client_profile_and_nginx_console_lockdown(self) -> None:
        import copy
        from kuroshio_lib.renderer import render_hub_client_profile, render_landing_nginx_conf

        raw = make_default_config(domain="example.org", relays_count=1, generate_secrets=True)
        raw["landing"]["public_ipv4"] = "198.51.100.10"
        raw["anti_cn"]["warp_private_key"] = "synthetic-warp-private-key-must-not-leak"
        raw["hub"] = {
            "enabled": True,
            "url": "https://hub.example.invalid",
            "cluster_id": "jp",
            "agent_token": "synthetic-hub-agent-token-0123456789",
            "heartbeat_sec": 30,
        }
        cfg = normalize_and_validate(raw)
        self.assertFalse(cfg["hub"]["expose_local_console"])

        # 最小客户端凭据绝不包含任何服务端私钥、管理密码或内部运维 Token
        profile = render_hub_client_profile(cfg)
        profile_txt = json.dumps(profile, ensure_ascii=False)
        for forbidden_key in (
            "landing_reality_private_key",
            "relay_reality_private_key",
            "warp_private_key",
            "probe_token",
            "ai_learner_token",
            "console_initial_password",
            "agent_token",
            "sub_token",
        ):
            self.assertNotIn(forbidden_key, profile_txt)
        for forbidden_val in (
            cfg["secrets"]["landing_reality_private_key"],
            cfg["secrets"]["relay_reality_private_key"],
            cfg["secrets"]["probe_token"],
            cfg["secrets"]["ai_learner_token"],
            cfg["secrets"]["console_initial_password"],
            cfg["hub"]["agent_token"],
            cfg["secrets"]["sub_token"],
            "synthetic-warp-private-key-must-not-leak",
        ):
            self.assertNotIn(forbidden_val, profile_txt)
        self.assertEqual(profile["client_credentials"]["vless_uuid"], cfg["secrets"]["vless_uuid"])
        self.assertEqual(
            profile["client_credentials"]["landing_reality_public_key"],
            cfg["secrets"]["landing_reality_public_key"],
        )

        # Hub 纳管默认关闭公网 /console/，仅保留 5 条 Token/Bearer 机器与规则集接口
        bp = cfg["console"]["base_path"]
        ngx_locked = render_landing_nginx_conf(cfg)
        for kept in (
            f"location = {bp}/api/ai-routes/list",
            f"location = {bp}/api/ai-routes/report",
            f"location = {bp}/api/cf-telemetry",
            f"location = {bp}/api/traffic-ledger/summary",
            f"location ^~ {bp}/rules/",
        ):
            self.assertEqual(ngx_locked.count(kept), 2)
        self.assertEqual(ngx_locked.count(f"location = {bp} {{\n        return 404;"), 2)
        self.assertEqual(ngx_locked.count(f"location ^~ {bp}/ {{\n        return 404;"), 2)
        self.assertNotIn(f"location = {bp}/api/login", ngx_locked)
        self.assertNotIn(f"location = {bp}/api/auth/login", ngx_locked)

        # 显式开启 expose_local_console 或单机模式时保留完整控制台，并修复限流路径为 /api/login
        raw_open = copy.deepcopy(raw)
        raw_open["hub"]["expose_local_console"] = True
        cfg_open = normalize_and_validate(raw_open)
        self.assertTrue(cfg_open["hub"]["expose_local_console"])
        ngx_open = render_landing_nginx_conf(cfg_open)
        self.assertEqual(ngx_open.count(f"location = {bp}/api/login"), 2)
        self.assertNotIn(f"location = {bp}/api/auth/login", ngx_open)

        raw_solo = make_default_config(domain="example.net", relays_count=0, generate_secrets=True)
        raw_solo["landing"]["public_ipv4"] = "198.51.100.20"
        cfg_solo = normalize_and_validate(raw_solo)
        self.assertTrue(cfg_solo["hub"]["expose_local_console"])
        ngx_solo = render_landing_nginx_conf(cfg_solo)
        self.assertEqual(ngx_solo.count(f"location = {cfg_solo['console']['base_path']}/api/login"), 2)
        self.assertNotIn("/api/auth/login", ngx_solo)

        # 阶段 3：allow_legacy_client_api = False 时彻底封禁公网 /console/*（含全部 5 条旧接口）
        raw_full_lock = copy.deepcopy(raw)
        raw_full_lock["hub"]["allow_legacy_client_api"] = False
        cfg_full_lock = normalize_and_validate(raw_full_lock)
        self.assertFalse(cfg_full_lock["hub"]["allow_legacy_client_api"])
        ngx_full_lock = render_landing_nginx_conf(cfg_full_lock)
        self.assertEqual(ngx_full_lock.count(f"location = {bp} {{\n        return 404;"), 2)
        self.assertEqual(ngx_full_lock.count(f"location ^~ {bp}/ {{\n        return 404;"), 2)
        for removed in ("/api/ai-routes/", "/api/cf-telemetry", "/api/traffic-ledger/summary", f"{bp}/rules/"):
            self.assertNotIn(removed, ngx_full_lock)
        cli_cfg = render_client_config_json(cfg_full_lock)
        self.assertEqual(cli_cfg["hub_url"], "https://hub.example.invalid")

        # install_client.py 合并 Hub 集群保留 is_hub / web_console_url 且不破坏已有普通集群
        ic_mod = self._load_mod("kuroshio_install_client_hub", "client/install_client.py")
        existing = {
            "brand_name": "Kuroshio",
            "base_domain": "jp.example.invalid",
            "edge_host": "edge.jp.example.invalid",
            "landing_host": "node.jp.example.invalid",
            "clusters": [
                {
                    "id": "jp.example.invalid",
                    "label": "JP",
                    "base_domain": "jp.example.invalid",
                    "edge_host": "edge.jp.example.invalid",
                    "landing_host": "node.jp.example.invalid",
                    "console_base_url": "https://edge.jp.example.invalid/console",
                    "console_urls": ["https://edge.jp.example.invalid/console"],
                    "sub_url_cf": "https://edge.jp.example.invalid/sub/tok/clash.yaml",
                    "api_bearer_token": "tok-jp",
                }
            ],
        }
        incoming_hub = {
            "brand_name": "Kuroshio Hub",
            "cluster_label": "Kuroshio Hub · 全集群融合",
            "is_hub": True,
            "base_domain": "hub.jp.example.invalid",
            "edge_host": "hub.jp.example.invalid",
            "landing_host": "",
            "web_console_url": "https://hub.jp.example.invalid/",
            "console_base_url": "https://hub.jp.example.invalid/client",
            "console_urls": ["https://hub.jp.example.invalid/client"],
            "sub_url_cf": "https://hub.jp.example.invalid/sub/hubtok/clash.yaml",
            "api_bearer_token": "tok-hub",
            "cf_probe_seeds": ["172.64.229.50"],
        }
        merged = ic_mod.merge_cluster_config(existing, incoming_hub)
        self.assertEqual(len(merged["clusters"]), 2)
        self.assertFalse(merged["clusters"][0].get("is_hub", False))
        self.assertTrue(merged["clusters"][1]["is_hub"])
        self.assertEqual(merged["clusters"][1]["web_console_url"], "https://hub.jp.example.invalid/")

    def test_deploy_landing_removes_legacy_sysctl_overrides(self) -> None:
        deploy_src = (REPO_ROOT / "deploy.py").read_text(encoding="utf-8")
        landing_block = deploy_src.split("def _deploy_landing", 1)[1].split("def _deploy_relay", 1)[0]
        cleanup_cmd = (
            "rm -f /etc/sysctl.d/99-proxy-turbo.conf "
            "/etc/sysctl.d/99-sec-hardening.conf "
            "/etc/sysctl.d/99-zz-vps-optimizer.conf && "
        )
        self.assertIn(cleanup_cmd, landing_block)
        self.assertLess(landing_block.index(cleanup_cmd), landing_block.index("sysctl --system"))
        self.assertNotIn("99-idc-", landing_block)
        self.assertNotIn("99-zz-idc-managed-ipv6.conf", landing_block)


if __name__ == "__main__":
    unittest.main()
