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
from kuroshio_lib.renderer import render_all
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
        self.assertEqual(len(validated["relays"]), 3)
        self.assertEqual([r["id"] for r in validated["relays"]], ["hk1", "hk2", "hk3"])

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
    def test_hk3_preset_and_client_config_defaults(self) -> None:
        raw = load_config_file(REPO_ROOT / "examples/multi-relay-pool.toml")
        cfg = normalize_and_validate(raw)
        relays_by_id = {r["id"]: r for r in cfg["relays"]}
        hk3 = relays_by_id["hk3"]
        self.assertEqual(hk3["hy2_up_mbps"], 25)
        self.assertEqual(hk3["hy2_down_mbps"], 28)
        self.assertTrue(hk3["ai_exclusive"])
        self.assertFalse(relays_by_id["hk1"]["ai_exclusive"])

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
            hf_ai_pos = yaml_txt.find("DOMAIN-SUFFIX,hf.co,🤖 AI 服务")
            self.assertNotEqual(hf_ai_pos, -1, "Missing hf.co AI service rule")
            for cdn_dom in ("cdn.hf.co", "xethub.hf.co", "r2.cloudflarestorage.com"):
                cdn_pos = yaml_txt.find(cdn_dom)
                self.assertNotEqual(cdn_pos, -1, f"Missing CDN offload rule for {cdn_dom}")
                self.assertLess(cdn_pos, hf_ai_pos, f"{cdn_dom} must appear before hf.co AI rule")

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
            hk3 = next(r for r in rt["relays"] if r["id"] == "hk3")
            relay_fqdn = rt["domains"]["relay_floating_fqdn"]
            land_up = int(rt["landing"]["hy2_up_mbps"])
            land_down = int(rt["landing"]["hy2_down_mbps"])

            rewritten = mod.substitute_relay_tier_in_yaml(yaml_txt, relay_fqdn, hk3, "ai-exclusive")
            self.assertIn("# Kuroshio-Relay-Mode: ai-exclusive", rewritten)
            self.assertIn('up: "25 Mbps"', rewritten)
            self.assertIn('down: "28 Mbps"', rewritten)
            self.assertIn(f'up: "{land_up} Mbps"', rewritten)
            self.assertIn(f'down: "{land_down} Mbps"', rewritten)

            b64 = mod.build_base64_nodes(rt, ["104.16.1.1"], active_relay=hk3)
            decoded = base64.b64decode(b64).decode("utf-8")
            self.assertIn("upmbps=25&downmbps=28", decoded)
            self.assertIn(f"upmbps={land_up}&downmbps={land_down}", decoded)


if __name__ == "__main__":
    unittest.main()
