"""Unit & integration tests for Kuroshio CLI, crypto, TOML compat, schema, and renderer."""

import base64
import importlib.util
import json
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
            self.assertFalse((out / "landing/etc/systemd/system/relay-watchdog.timer").exists())
            ccfg = json.loads((out / "landing/etc/kuroshio/console-config.json").read_text(encoding="utf-8"))
            self.assertEqual(ccfg["relays_configured"], 0)
            self.assertEqual(len(ccfg["ledger_nodes"]), 1)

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
                self.assertIn(f'    - "{cfg_tun["domains"]["edge_fqdn"]}"', tun_skip_blk)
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
            self.assertIn("    type: url-test", direct_blk)
            self.assertLess(direct_blk.find("Hysteria2 极速 (UDP直连)"), direct_blk.find("Reality 极稳 (TCP直连)"))
            self.assertLess(direct_blk.find("Reality 极稳 (TCP直连)"), direct_blk.find("CF优选1"))

            vid_blk = group_block("📺 视频与大流量分流")
            self.assertLess(vid_blk.find("📺 视频大流量自动选快"), vid_blk.find("🧭 落地直连极速容灾"))
            self.assertIn('"🚀 节点选择"', vid_blk)

            land_nft = (out / "landing/etc/nftables.conf").read_text(encoding="utf-8")
            self.assertNotIn("flush ruleset", land_nft)
            self.assertIn("table inet raw", land_nft)
            self.assertIn("maxseg size set 1360", land_nft)
            self.assertTrue((out / "landing/etc/systemd/system/ssh.service.d/oom.conf").is_file())
            self.assertTrue((out / "landing/etc/systemd/system/nftables.service.d/override.conf").is_file())

            r1_nft = (out / "relays/relay1/etc/nftables.conf").read_text(encoding="utf-8")
            self.assertNotIn("flush ruleset", r1_nft)
            self.assertIn("table inet raw", r1_nft)
            self.assertIn("policy drop", r1_nft)
            self.assertIn("ct status dnat meta l4proto udp th dport 443 accept", r1_nft)
            self.assertIn("maxseg size set 1360", r1_nft)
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
        for tag in ("v1.3.7", "v1.3.6", "v1.3.5", "v1.3.4", "v1.3.3", "v1.3.2", "v1.3.1", "v1.3.0", "v1.2.0", "v1.1.0", "v1.0.0"):
            res = subprocess.run(
                [sys.executable, str(script), tag],
                capture_output=True, text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("简体中文", res.stdout, f"{tag} missing Chinese section")
            self.assertIn("English", res.stdout, f"{tag} missing English section")
            if tag in ("v1.3.7", "v1.3.6", "v1.3.5", "v1.3.4", "v1.3.3", "v1.3.2", "v1.3.1", "v1.3.0", "v1.2.0", "v1.1.0"):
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
            self.assertTrue((out / "landing/etc/nginx/snippets/china-isp-geo.conf").is_file())
            self.assertTrue((out / "relays/relay1/etc/systemd/system/kuroshio-relay.service").is_file())
            self.assertTrue((out / "relays/relay1/etc/systemd/system/kuroshio-singbox.service").is_file())
            sb = json.loads((out / "landing/etc/sing-box/config.json").read_text(encoding="utf-8"))
            self.assertTrue(any(r.get("override_port") == 9450 for r in sb["route"]["rules"]))

            # Verify h2mux persistent bridge rendering for ipv4_nat_bridge (relay3) vs dual_stack_dnat (relay1)
            land_in = next(ib for ib in sb["inbounds"] if ib["tag"] == "vless-reality-in")
            self.assertTrue(land_in.get("multiplex", {}).get("enabled"))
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
            self.assertEqual(r3_out["uuid"], mux_user["uuid"])
            self.assertNotIn("flow", r3_out)
            self.assertEqual(r3_out["multiplex"]["protocol"], "h2mux")
            self.assertTrue(r3_out["multiplex"]["enabled"])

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

        # High-latency poisoned telemetry (>450ms) must be dropped so healthy seeds win
        poisoned_rtt = {"104.17.213.216": 1071.0}
        scored_p = mod.score_cf_candidates(candidates, probe_cache, poisoned_rtt)
        ranked_p = [ip for ip, _ in sorted(scored_p, key=lambda x: x[1])]
        self.assertEqual(ranked_p[0], "172.66.44.10")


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


if __name__ == "__main__":
    unittest.main()
