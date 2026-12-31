import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it, vi } from "vitest";

vi.mock("cloudflare:workers", () => ({
  DurableObject: class {},
}));

import hubWorker from "../src/index";
import {
  decryptAesGcm,
  encryptAesGcm,
  hashPassword,
  timingSafeEqualStr,
  verifyPassword,
} from "../src/crypto";
import { detectIspFromRequest } from "../src/isp";
import { isSafeHttpsUrl, maskSecret, normalizeWecomInput } from "../src/notify";
import {
  defaultPersonalSettings,
  mergeClusterSettings,
  normalizeClusterOverride,
  normalizePersonalSettings,
} from "../src/settings_merge";
import {
  discoverRegionZones,
  renderDomainPayloadYaml,
  renderMergedClashYaml,
  renderMergedNodesTxt,
  renderRuleProviderYaml,
  renderSingleClusterClashYaml,
  resolveCfIpsForIsp,
  sanitizeClientProfile,
  type ClusterSubInput,
} from "../src/sub_renderer";

describe("hub-cf crypto", () => {
  it("hashes and verifies PBKDF2 password", async () => {
    const h = await hashPassword("synthetic-pass-1234", undefined, 10_000);
    expect(await verifyPassword("synthetic-pass-1234", h.saltHex, h.hashHex, h.iterations)).toBe(true);
    expect(await verifyPassword("wrong-password", h.saltHex, h.hashHex, h.iterations)).toBe(false);
  });

  it("encrypts/decrypts AES-256-GCM and rejects tampering", async () => {
    const key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const enc = await encryptAesGcm(key, "synthetic-secret-payload");
    expect(enc.startsWith("v1:")).toBe(true);
    expect(await decryptAesGcm(key, enc)).toBe("synthetic-secret-payload");
    const tampered = enc.slice(0, -2) + (enc.endsWith("AA") ? "BB" : "AA");
    await expect(decryptAesGcm(key, tampered)).rejects.toThrow();
  });

  it("compares strings in constant time", async () => {
    expect(await timingSafeEqualStr("abc", "abc")).toBe(true);
    expect(await timingSafeEqualStr("abc", "abd")).toBe(false);
    expect(await timingSafeEqualStr("abc", "abcd")).toBe(false);
  });
});

describe("hub-cf settings merge", () => {
  it("merges global defaults with per-cluster overrides", () => {
    const g = normalizePersonalSettings({
      ...defaultPersonalSettings(),
      routing: {
        direct_bypass_domains: ["example.org", "intra"],
        solo_ai_primary: "reality",
      },
      anti_cn: {
        warp_domains: ["meta.ai"],
      },
    });
    const ov = normalizeClusterOverride({
      routing: { solo_ai_primary: "hysteria2" },
      anti_cn: { warp_domains: [] },
    });
    const eff = mergeClusterSettings(g, ov);
    expect(eff.routing.direct_bypass_domains).toEqual(["example.org", "intra"]);
    expect(eff.routing.solo_ai_primary).toBe("hysteria2");
    expect(eff.anti_cn.warp_domains).toEqual([]);
  });

  it("rejects conflicting domains and non-CF seeds", () => {
    expect(() =>
      normalizePersonalSettings({
        routing: {
          direct_bypass_domains: ["example.com"],
          proxy_force_domains: ["example.com"],
        },
      }),
    ).toThrow(/冲突/);

    expect(() =>
      normalizePersonalSettings({
        cloudflare: { preferred_seeds_ct: ["198.51.100.10"] },
      }),
    ).toThrow(/Cloudflare/);
  });
});

describe("hub-cf notify & security", () => {
  it("blocks SSRF private/metadata targets and http", () => {
    expect(isSafeHttpsUrl("http://example.com/hook")).toBe(false);
    expect(isSafeHttpsUrl("https://127.0.0.1/hook")).toBe(false);
    expect(isSafeHttpsUrl("https://169.254.169.254/latest")).toBe(false);
    expect(isSafeHttpsUrl("https://10.0.0.1/hook")).toBe(false);
    expect(isSafeHttpsUrl("https://user:pass@qyapi.weixin.qq.com/hook")).toBe(false);
    expect(isSafeHttpsUrl("https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=test", ["qyapi.weixin.qq.com"])).toBe(true);
  });

  it("expands bare wecom key and masks secrets", () => {
    const k = "01234567-89ab-cdef-0123-456789abcdef";
    const expanded = normalizeWecomInput(k);
    expect(expanded).toBe(`https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=${k}`);
    expect(maskSecret(expanded)).not.toContain(k);
  });

  it("has syntactically valid inline scripts in public/index.html", () => {
    const html = readFileSync(resolve(process.cwd(), "public/index.html"), "utf8");
    const matches = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/gi)];
    expect(matches.length).toBe(1);
    const script = matches[0][1];
    expect(() => new Function(script)).not.toThrow();
    expect(script).toContain("history.pushState");
    expect(script).not.toMatch(/location\.hash\s*=\s*next/);
    expect(script).toContain("new AbortController()");
    expect(script).toContain("function beginRequest(");
    expect(script).toContain("function isAbortError(");
    expect(script).toContain("detailCache");
  });
});

function makeSyntheticCluster(
  id: string,
  opts: { online: boolean; withRelay: boolean; soloAiPrimary?: "reality" | "hysteria2" | "cf_opt" },
): ClusterSubInput {
  const baseDom = `${id}.example.invalid`;
  const settings = normalizePersonalSettings({
    ...defaultPersonalSettings(),
    routing: { solo_ai_primary: opts.soloAiPrimary || "reality" },
  });
  const profile = sanitizeClientProfile(id, {
    schema_version: 1,
    cluster_id: id,
    brand_name: "Kuroshio",
    sub_profile_name: `Kuroshio-${id.toUpperCase()}`,
    region_badge: id.toUpperCase(),
    domains: {
      base_domain: baseDom,
      landing_fqdn: `node.${baseDom}`,
      ipv6_fqdn: `v6.${baseDom}`,
      edge_fqdn: `edge.${baseDom}`,
      relay_floating_fqdn: opts.withRelay ? `relay.${baseDom}` : "",
      relay_floating_v6_fqdn: opts.withRelay ? `relay-v6.${baseDom}` : "",
    },
    landing: {
      id: "landing",
      label: `Landing ${id.toUpperCase()}`,
      flag_emoji: opts.withRelay ? "🇯🇵" : "🇺🇸",
      region_code: opts.withRelay ? "JP" : "US",
      public_ipv4: opts.withRelay ? "198.51.100.10" : "198.51.100.20",
      public_ipv6: "",
      hy2_port_hop_range: "20000-40000",
      hy2_hop_interval_sec: 30,
      hy2_up_mbps: 40,
      hy2_down_mbps: 120,
    },
    relays: opts.withRelay
      ? [
          {
            id: "r1",
            label: "Relay 1",
            flag_emoji: "🇭🇰",
            region_code: "HK",
            priority: 1,
            fqdn: `r1.${baseDom}`,
            v6_fqdn: "",
            public_ipv4: "203.0.113.11",
            public_ipv6: "",
            network_mode: "dual_stack_dnat",
            direct_exit_port: 10443,
            backup_v4_port: 11443,
            hy2_up_mbps: 50,
            hy2_down_mbps: 300,
            ai_exclusive: false,
          },
        ]
      : [],
    client_credentials: {
      vless_uuid: "00000000-0000-4000-8000-000000000001",
      warp_uuid: "00000000-0000-4000-8000-000000000002",
      hy2_password: "synthetic-hy2-password",
      ws_path: "/ws-synthetic",
      landing_reality_public_key: "synthetic-landing-pub",
      landing_reality_short_id: "0123456789abcdef",
      relay_reality_public_key: opts.withRelay ? "synthetic-relay-pub" : "",
      relay_reality_short_id: opts.withRelay ? "fedcba9876543210" : "",
    },
    client: { upstream_ports: [7897], hedged_escape_port: 7895, tun_enable: false },
    anti_cn: { enable_warp_outbound: false },
  });
  return {
    cluster_id: id,
    label: `Cluster ${id.toUpperCase()}`,
    flag_emoji: opts.withRelay ? "🇯🇵" : "🇺🇸",
    region_badge: id.toUpperCase(),
    online: opts.online,
    profile,
    overview: {
      cf_state: {
        by_isp: {
          ct: [{ ip: "172.64.229.50" }, { ip: "172.64.229.88" }, { ip: "172.64.229.156" }, { ip: "104.18.42.150" }],
          cmcc: [{ ip: "104.17.213.216" }, { ip: "172.64.144.141" }, { ip: "104.18.38.98" }, { ip: "162.159.153.4" }],
          cu: [{ ip: "172.64.229.97" }, { ip: "104.17.24.10" }, { ip: "172.66.44.10" }, { ip: "104.18.32.47" }],
        },
      },
    },
    effectiveSettings: settings,
  };
}

interface ParsedProxyGroup {
  name: string;
  type: string;
  url: string;
  proxies: string[];
}

function parseAllProxyGroups(yaml: string): ParsedProxyGroup[] {
  const start = yaml.indexOf("\nproxy-groups:\n");
  if (start === -1) return [];
  const rest = yaml.slice(start + "\nproxy-groups:\n".length);
  const end = rest.indexOf("\nrule-providers:");
  const section = end === -1 ? rest : rest.slice(0, end);
  const blocks = section.split(/\n  - name: /);
  const out: ParsedProxyGroup[] = [];
  for (let i = 0; i < blocks.length; i++) {
    let raw = blocks[i];
    if (i === 0) {
      if (!raw.startsWith("  - name: ")) continue;
      raw = raw.slice("  - name: ".length);
    }
    const lines = raw.split("\n");
    const name = lines[0].trim().replace(/^"|"$/g, "");
    let type = "";
    let url = "";
    const proxies: string[] = [];
    let inProxies = false;
    for (const line of lines.slice(1)) {
      if (line.startsWith("    type: ")) type = line.slice("    type: ".length).trim();
      else if (line.startsWith("    url: ")) url = line.slice("    url: ".length).trim();
      else if (line.trim() === "proxies:") inProxies = true;
      else if (inProxies && line.startsWith("      - ")) {
        proxies.push(line.slice("      - ".length).trim().replace(/^"|"$/g, ""));
      } else if (inProxies && line.trim() !== "") {
        inProxies = false;
      }
    }
    out.push({ name, type, url, proxies });
  }
  return out;
}

function parseAllProxyNames(yaml: string): string[] {
  const start = yaml.indexOf("\nproxies:\n");
  if (start === -1) return [];
  const rest = yaml.slice(start + "\nproxies:\n".length);
  const end = rest.indexOf("\nproxy-groups:");
  const section = end === -1 ? rest : rest.slice(0, end);
  return [...section.matchAll(/^  - name: "([^"]+)"$/gm)].map((m) => m[1]);
}

function extractGroupBlock(yaml: string, groupName: string): string {
  const marker = `  - name: "${groupName}"`;
  const start = yaml.indexOf(marker);
  if (start === -1) return "";
  const rest = yaml.slice(start + marker.length);
  const nextGroup = rest.search(/\n  - name: "/);
  const nextTop = rest.search(/\nrule-providers:/);
  const candidates = [nextGroup, nextTop].filter((i) => i >= 0);
  const end = candidates.length > 0 ? Math.min(...candidates) : rest.length;
  return rest.slice(0, end);
}

describe("hub-cf ISP detection & subscriptions", () => {
  it("detects CT / CU / CMCC by ASN and honors explicit ?isp=", () => {
    const mkReq = (asn: number, urlStr: string) => {
      const req = new Request(urlStr) as Request & { cf?: { asn: number } };
      Object.defineProperty(req, "cf", { value: { asn } });
      return req;
    };
    const ctUrl = "https://hub.example.invalid/sub/tok/clash.yaml";
    expect(detectIspFromRequest(mkReq(4134, ctUrl), new URL(ctUrl))).toBe("ct");
    expect(detectIspFromRequest(mkReq(4837, ctUrl), new URL(ctUrl))).toBe("cu");
    expect(detectIspFromRequest(mkReq(9808, ctUrl), new URL(ctUrl))).toBe("cmcc");
    expect(detectIspFromRequest(mkReq(13335, ctUrl), new URL(ctUrl))).toBe("default");
    const overrideUrl = "https://hub.example.invalid/sub/tok/clash.yaml?isp=cmcc";
    expect(detectIspFromRequest(mkReq(4134, overrideUrl), new URL(overrideUrl))).toBe("cmcc");
  });

  it("strips server private keys and rejects control characters in client profile", () => {
    const cleaned = sanitizeClientProfile("jp", {
      domains: {
        base_domain: "jp.example.invalid",
        landing_fqdn: "node.jp.example.invalid",
        edge_fqdn: "edge.jp.example.invalid",
      },
      landing_reality_private_key: "PRIVATE-MUST-BE-DROPPED",
      relay_reality_private_key: "PRIVATE-MUST-BE-DROPPED",
      warp_private_key: "PRIVATE-MUST-BE-DROPPED",
      ssh_key: "PRIVATE-MUST-BE-DROPPED",
      probe_token: "PRIVATE-MUST-BE-DROPPED",
      console_initial_password: "PRIVATE-MUST-BE-DROPPED",
      client_credentials: {
        vless_uuid: "00000000-0000-4000-8000-000000000001",
        hy2_password: "synthetic-hy2-password",
        ws_path: "/ws-synthetic",
        landing_reality_public_key: "synthetic-pub",
        landing_reality_short_id: "0123456789abcdef",
        landing_reality_private_key: "PRIVATE-NESTED-MUST-BE-DROPPED",
      },
    });
    const rawStr = JSON.stringify(cleaned);
    expect(rawStr).not.toContain("PRIVATE-");
    expect(rawStr).not.toContain("private_key");
    expect(rawStr).not.toContain("ssh_key");
    expect(rawStr).not.toContain("probe_token");

    expect(() =>
      sanitizeClientProfile("jp", {
        domains: {
          landing_fqdn: "node.example.invalid\ninjected: true",
          edge_fqdn: "edge.example.invalid",
        },
        client_credentials: {
          vless_uuid: "00000000-0000-4000-8000-000000000001",
          hy2_password: "synthetic-hy2-password",
          ws_path: "/ws-ok",
          landing_reality_public_key: "pub",
          landing_reality_short_id: "sid",
        },
      }),
    ).toThrow(/控制字符/);
  });

  it("enforces strict region isolation across JP/HK/US while preserving relays and probe sentinels", () => {
    const jp = makeSyntheticCluster("jp", { online: true, withRelay: true });
    // 模拟临时 GeoIP 检测漂移为 CN，验证配置 region_code 优先保证专区稳定
    jp.overview = {
      ...jp.overview,
      anti_cn: { detected_region: "CN", detected_flag: "🇨🇳" },
      relay_state: { active_relay_id: "r1", relays: { r1: { region: "CN", flag_emoji: "🇨🇳" } } },
    };
    const lax = makeSyntheticCluster("lax", { online: true, withRelay: false, soloAiPrimary: "cf_opt" });

    // 自动发现三个完全隔离的区域专区
    const zones = discoverRegionZones([jp, lax]);
    expect(zones.map((z) => [z.zone_id, z.label])).toEqual([
      ["jp", "🇯🇵 日本专区"],
      ["hk", "🇭🇰 香港专区"],
      ["lax", "🇺🇸 美国专区"],
    ]);

    const res = renderMergedClashYaml({
      allClusters: [jp, lax],
      globalSettings: defaultPersonalSettings(),
      hubOrigin: "https://hub.example.invalid",
      hubSubToken: "synthetictoken0123456789",
      profileName: "Kuroshio-Hub",
      isp: "ct",
    });
    expect(res.activeClusterIds).toEqual(["jp", "lax"]);
    expect(res.yaml).toContain("# Kuroshio-Region-Isolation: strict");
    expect(res.yaml).toContain("# Active-Zones: jp,hk,lax");
    expect(res.yaml).toContain('"[JP] ');
    expect(res.yaml).toContain('"[HK] ');
    expect(res.yaml).toContain('"[LAX] ');

    const groups = parseAllProxyGroups(res.yaml);
    const groupMap = new Map(groups.map((g) => [g.name, g]));
    const proxyNames = parseAllProxyNames(res.yaml);
    expect(new Set(proxyNames).size, "proxy names must be unique").toBe(proxyNames.length);
    const validTargets = new Set([...proxyNames, ...groups.map((g) => g.name), "DIRECT", "REJECT"]);

    // 全量策略组引用完整性校验（0 悬空引用）
    for (const g of groups) {
      expect(g.proxies.length, `group ${g.name} must not be empty`).toBeGreaterThan(0);
      for (const p of g.proxies) {
        expect(validTargets.has(p), `group ${g.name} references unknown target ${p}`).toBe(true);
      }
    }

    // 顶层策略组彻底零跨区自动容灾
    expect(groupMap.has("🌐 跨集群自动容灾")).toBe(false);
    expect(groupMap.has("⚡ 跨集群自动选快")).toBe(false);
    expect(groupMap.get("🚀 节点选择")?.type).toBe("select");
    expect(groupMap.get("🚀 节点选择")?.proxies).toEqual([
      "🇯🇵 日本专区",
      "🇭🇰 香港专区",
      "🇺🇸 美国专区",
      "DIRECT",
    ]);
    expect(groupMap.get("🤖 AI 服务")?.type).toBe("select");
    expect(groupMap.get("🤖 AI 服务")?.proxies).toEqual([
      "🛡️ [JP] AI 零丢包容灾",
      "🛡️ [LAX] AI 零丢包容灾",
    ]);
    // 视频与大流量顶层组移除 🚀 节点选择，落地视频组严格零中转 fallback
    expect(groupMap.get("📺 视频与大流量分流")?.type).toBe("select");
    expect(groupMap.get("📺 视频与大流量分流")?.proxies).toEqual([
      "📺 [JP] 视频与大流量",
      "📺 [LAX] 视频与大流量",
      "🇭🇰 香港专区",
      "DIRECT",
    ]);
    const jpMedia = groupMap.get("📺 [JP] 视频与大流量")!;
    expect(jpMedia.type).toBe("fallback");
    expect(jpMedia.proxies).toEqual([
      "⚡ [JP] CF优选选快",
      "[JP] 🇯🇵 落地原生 · Reality 极稳 (TCP直连)",
      "[JP] 🇯🇵 落地原生 · Hysteria2 极速 (UDP直连)",
    ]);
    expect(groupMap.get("📺 [LAX] 视频与大流量")?.type).toBe("fallback");
    expect(groupMap.get("⚡ 实时远程直出")?.proxies?.[0]).toBe("🚀 节点选择");

    // 核心不变量：每一个 fallback 与 url-test 组内绝不能混入超过 1 个区域标签
    for (const g of groups) {
      if (g.type !== "fallback" && g.type !== "url-test") continue;
      const tags = new Set<string>();
      for (const p of g.proxies) {
        const m = p.match(/\[([A-Z0-9_-]+)\]/);
        if (m) tags.add(m[1]);
      }
      expect(tags.size, `auto group ${g.name} must stay single-region, got ${[...tags].join(",")}`).toBeLessThanOrEqual(1);
    }

    // 100% 保留日本经香港 GIA 中转节点与 relay-watchdog.py 探针哨兵 URL
    const jpAuto = groupMap.get("[JP] 自动最优")!;
    expect(jpAuto.url).toBe("https://node.jp.example.invalid/probe/relay-204");
    expect(jpAuto.proxies).toContain("[JP] 🇯🇵 落地原生 · 中转GIA主力 (TCP:443)");
    expect(jpAuto.proxies).toContain("[JP] 🚅 落地原生 · 中转GIA高速 (Hysteria2)");
    expect(jpAuto.proxies).toContain("[JP] 🇯🇵 落地原生 · 中转GIA备线 (TCP:11443)");

    const jpAi = groupMap.get("🛡️ [JP] AI 零丢包容灾")!;
    expect(jpAi.url).toBe("https://node.jp.example.invalid/probe/ai-204");
    expect(jpAi.proxies).toContain("[JP] 🇯🇵 落地原生 · 中转GIA主力 (TCP:443)");
    expect(jpAi.proxies).toContain("[JP] 🇯🇵 落地原生 · 中转GIA备线 (TCP:11443)");

    const jpHedge = groupMap.get("🛡️ [JP] AI 异构逃生")!;
    expect(jpHedge.url).toBe("https://node.jp.example.invalid/probe/hedge-204");
    const laxHedge = groupMap.get("🛡️ [LAX] AI 异构逃生")!;
    expect(laxHedge.url).toBe("https://www.gstatic.com/generate_204");
    const laxAuto = groupMap.get("[LAX] 自动最优")!;
    expect(laxAuto.url).toBe("https://www.gstatic.com/generate_204");

    // 🇭🇰 香港专区完整保留双协议直出
    const hkZone = groupMap.get("🇭🇰 香港专区")!;
    expect(hkZone.proxies).toContain("[HK] 🇭🇰 香港精品 · Reality 极稳直出");
    expect(hkZone.proxies).toContain("[HK] 🇭🇰 香港精品 · Hysteria2 极速直出");
    const hkAuto = groupMap.get("[HK] 自动最优")!;
    expect(hkAuto.url).toBe("https://www.gstatic.com/generate_204");
    expect(hkAuto.proxies).toEqual([
      "[HK] 🇭🇰 香港精品 · Reality 极稳直出",
      "[HK] 🇭🇰 香港精品 · Hysteria2 极速直出",
    ]);

    // 所有 AI 容灾组 100% 禁用 CF WS 且不包含香港直出
    for (const grp of [
      "🤖 AI 服务",
      "🛡️ AI 零丢包自动容灾",
      "🛡️ AI 异构逃生专组",
      "🛡️ [JP] AI 零丢包容灾",
      "🛡️ [JP] AI 异构逃生",
      "🛡️ [LAX] AI 零丢包容灾",
      "🛡️ [LAX] AI 异构逃生",
    ]) {
      const blk = extractGroupBlock(res.yaml, grp);
      expect(blk.length, `group ${grp} should exist`).toBeGreaterThan(0);
      expect(blk, `group ${grp} must not contain CF`).not.toMatch(/CF优选/);
      expect(blk, `group ${grp} must not contain HK`).not.toMatch(/\[HK\]|香港/);
    }

    // 动态区域规则集完整且优先级高于 learned-ai-direct / learned-ai-landing / openai.com
    for (const z of ["jp", "hk", "lax"]) {
      for (const lane of ["ai", "media", "auto"]) {
        expect(res.yaml).toContain(`region-${z}-${lane}:`);
        expect(res.yaml).toContain(`/rules/synthetictoken0123456789/region_${z}_${lane}.yaml`);
      }
    }
    const idxLearnedDirect = res.yaml.indexOf("RULE-SET,learned-ai-direct,DIRECT");
    const idxLearnedLanding = res.yaml.indexOf("RULE-SET,learned-ai-landing,🤖 AI 服务");
    const idxOpenAi = res.yaml.indexOf("DOMAIN-SUFFIX,openai.com,🤖 AI 服务");
    expect(res.yaml.indexOf("RULE-SET,region-jp-auto,🇯🇵 日本专区")).toBeLessThan(idxLearnedDirect);
    expect(res.yaml.indexOf("RULE-SET,region-hk-auto,🇭🇰 香港专区")).toBeLessThan(idxLearnedDirect);
    expect(res.yaml.indexOf("RULE-SET,region-lax-ai,🛡️ [LAX] AI 零丢包容灾")).toBeLessThan(idxLearnedDirect);
    expect(idxLearnedDirect).toBeLessThan(idxLearnedLanding);
    expect(idxLearnedLanding).toBeLessThan(idxOpenAi);

    // 校验 rules 中每条规则目标无悬空引用
    const rulesPart = res.yaml.slice(res.yaml.indexOf("\nrules:\n") + "\nrules:\n".length);
    for (const rawLine of rulesPart.split("\n")) {
      const line = rawLine.trim();
      if (!line.startsWith("- ")) continue;
      const ruleBody = line.slice(2);
      const parts = ruleBody.split(",");
      const target = parts[parts.length - 1] === "no-resolve" ? parts[parts.length - 2] : parts[parts.length - 1];
      expect(validTargets.has(target), `rule "${ruleBody}" references unknown target "${target}"`).toBe(true);
    }

    // 🧭 落地直连极速容灾仅包含纯叶子节点
    const directBlk = extractGroupBlock(res.yaml, "🧭 落地直连极速容灾");
    expect(directBlk).toContain("CF优选1");
    expect(directBlk).toContain("Reality 极稳");
    expect(directBlk).not.toContain("自动容灾");

    // sniffer.skip-domain 绝不包含 edge.* 或 hub.*
    const skipStart = res.yaml.indexOf("  skip-domain:");
    const dnsStart = res.yaml.indexOf("\ndns:");
    const skipBlock = res.yaml.slice(skipStart, dnsStart);
    expect(skipBlock).toContain("node.jp.example.invalid");
    expect(skipBlock).toContain("node.lax.example.invalid");
    expect(skipBlock).not.toContain("edge.");
    expect(skipBlock).not.toContain("hub.example.invalid");

    // fake-ip-filter 必须包含 hub.* 与 edge.*
    const fakeStart = res.yaml.indexOf("  fake-ip-filter:");
    const proxiesStart = res.yaml.indexOf("\nproxies:");
    const fakeBlock = res.yaml.slice(fakeStart, proxiesStart);
    expect(fakeBlock).toContain("hub.example.invalid");
    expect(fakeBlock).toContain("edge.jp.example.invalid");
    expect(fakeBlock).toContain("edge.lax.example.invalid");

    // 大流量 CDN 分流必须前置在 AI 规则之前
    expect(res.yaml.indexOf("DOMAIN-SUFFIX,cdn.hf.co")).toBeLessThan(
      res.yaml.indexOf("DOMAIN-SUFFIX,huggingface.co"),
    );

    // 离线自动摘除后同步移除离线专区的 region-* 规则，避免悬空引用
    const laxOff = makeSyntheticCluster("lax", { online: false, withRelay: false });
    const partial = renderMergedClashYaml({
      allClusters: [jp, laxOff],
      globalSettings: defaultPersonalSettings(),
      hubOrigin: "https://hub.example.invalid",
      hubSubToken: "synthetictoken0123456789",
      profileName: "Kuroshio-Hub",
      isp: "ct",
    });
    expect(partial.activeClusterIds).toEqual(["jp"]);
    expect(partial.excludedOfflineIds).toEqual(["lax"]);
    expect(partial.offlineFallback).toBe(false);
    expect(partial.yaml).not.toContain("region-lax-");
    expect(partial.yaml).toContain("region-jp-auto");
    expect(partial.yaml).toContain("region-hk-auto");

    const jpOff = makeSyntheticCluster("jp", { online: false, withRelay: true });
    const allOff = renderMergedClashYaml({
      allClusters: [jpOff, laxOff],
      globalSettings: defaultPersonalSettings(),
      hubOrigin: "https://hub.example.invalid",
      hubSubToken: "synthetictoken0123456789",
      profileName: "Kuroshio-Hub",
      isp: "ct",
    });
    expect(allOff.offlineFallback).toBe(true);
    expect(allOff.activeClusterIds).toEqual(["jp", "lax"]);

    const incOff = renderMergedClashYaml({
      allClusters: [jp, laxOff],
      globalSettings: defaultPersonalSettings(),
      hubOrigin: "https://hub.example.invalid",
      hubSubToken: "synthetictoken0123456789",
      profileName: "Kuroshio-Hub",
      isp: "ct",
      includeOffline: true,
    });
    expect(incOff.activeClusterIds).toEqual(["jp", "lax"]);
  });

  it("renders single-cluster YAML, Base64 nodes, region payloads, and Rule Providers", () => {
    const jp = makeSyntheticCluster("jp", { online: true, withRelay: true });
    const lax = makeSyntheticCluster("lax", { online: true, withRelay: false });
    const singleYaml = renderSingleClusterClashYaml({
      cluster: jp,
      hubOrigin: "https://hub.example.invalid",
      hubSubToken: "synthetictoken0123456789",
      isp: "cmcc",
    });
    expect(singleYaml).toContain("104.17.213.216");
    expect(singleYaml).toContain("中转GIA主力 (TCP:443)");
    expect(singleYaml).toContain("香港精品 · Reality 极稳直出");
    expect(singleYaml).toContain("https://node.jp.example.invalid/probe/relay-204");
    expect(singleYaml).toContain("https://node.jp.example.invalid/probe/ai-204");
    expect(singleYaml).toContain("https://node.jp.example.invalid/probe/hedge-204");
    expect(singleYaml).toContain("https://hub.example.invalid/rules/synthetictoken0123456789/landing_first.yaml");
    expect(extractGroupBlock(singleYaml, "🤖 AI 服务")).not.toContain("CF优选");
    const singleMediaBlk = extractGroupBlock(singleYaml, "📺 视频与大流量分流");
    expect(singleMediaBlk).not.toContain("🚀 节点选择");
    expect(singleMediaBlk).not.toContain("中转GIA");

    const mergedNodes = renderMergedNodesTxt({ allClusters: [jp, lax], isp: "cu" });
    const decoded = Buffer.from(mergedNodes.body.trim(), "base64").toString("utf8");
    expect(decoded).toContain("vless://");
    expect(decoded).toContain("hysteria2://");
    expect(decoded).toContain(encodeURIComponent("[JP]"));
    expect(decoded).toContain(encodeURIComponent("中转GIA主力"));
    expect(decoded).toContain(encodeURIComponent("中转GIA高速Hy2"));
    expect(decoded).toContain(encodeURIComponent("[HK]"));
    expect(decoded).toContain(encodeURIComponent("精品直出Hy2"));
    expect(decoded).toContain(encodeURIComponent("[LAX]"));

    const payload = renderDomainPayloadYaml(["Example.COM", "example.com", "sub.demo.org", "  "]);
    expect(payload).toBe("payload:\n  - '+.example.com'\n  - '+.sub.demo.org'\n");
    expect(renderDomainPayloadYaml([])).toBe("payload:\n  - '+.invalid.kuroshio.local'\n");

    const ruleLanding = renderRuleProviderYaml(
      [
        { domain: "api.example.org", route: "landing_first" },
        { domain: "auto.example.org", route: "auto" },
        { domain: "ign.example.org", route: "landing_first", ignored: 1 },
      ],
      "landing_first.yaml",
    );
    expect(ruleLanding).toContain("'+.api.example.org'");
    expect(ruleLanding).toContain("'+.auto.example.org'");
    expect(ruleLanding).not.toContain("ign.example.org");

    const ruleEmpty = renderRuleProviderYaml([], "direct");
    expect(ruleEmpty).toContain("'+.invalid.kuroshio.local'");

    // 验证 relay_state.active_relay 字段兼容（如 hk1 50/300 -> 切到 hk3 25/28）
    const multiRelay = makeSyntheticCluster("jp", { online: true, withRelay: true });
    multiRelay.profile.relays = [
      {
        ...multiRelay.profile.relays[0],
        id: "hk1",
        priority: 1,
        hy2_up_mbps: 50,
        hy2_down_mbps: 300,
      },
      {
        ...multiRelay.profile.relays[0],
        id: "hk3",
        priority: 3,
        hy2_up_mbps: 25,
        hy2_down_mbps: 28,
      },
    ];
    multiRelay.overview = {
      ...multiRelay.overview,
      relay_state: { active_relay: "hk3", relays: { hk3: { region: "HK", flag_emoji: "🇭🇰" } } },
    };
    const hk3Yaml = renderSingleClusterClashYaml({
      cluster: multiRelay,
      hubOrigin: "https://hub.example.invalid",
      hubSubToken: "synthetictoken0123456789",
      isp: "ct",
    });
    expect(hk3Yaml).toContain('up: "25 Mbps"');
    expect(hk3Yaml).toContain('down: "28 Mbps"');
    expect(hk3Yaml).not.toContain('down: "300 Mbps"');
    expect(renderRuleProviderYaml([], "unknown_route")).toBeNull();
  });

  it("prioritizes Hub client CF telemetry and tags merged YAML as relay-mode hub", () => {
    const jp = makeSyntheticCluster("jp", { online: true, withRelay: true });
    const lax = makeSyntheticCluster("lax", { online: true, withRelay: false });
    const ips = resolveCfIpsForIsp(jp.overview, jp.effectiveSettings, "ct", {
      ct: [{ ip: "104.18.12.34", rtt_ms: 48.2 }],
      default: [{ ip: "162.159.10.20", rtt_ms: 90.0 }],
    });
    expect(ips[0]).toBe("104.18.12.34");
    expect(ips.length).toBe(4);

    const merged = renderMergedClashYaml({
      allClusters: [jp, lax],
      globalSettings: defaultPersonalSettings(),
      hubOrigin: "https://hub.example.invalid",
      hubSubToken: "synthetictoken0123456789",
      profileName: "Kuroshio-Hub",
      isp: "ct",
      hubTelemetryByIsp: { ct: [{ ip: "104.18.12.34", rtt_ms: 48.2 }] },
    });
    expect(merged.yaml).toContain("# Kuroshio-Relay-Mode: hub");
    expect(merged.yaml).toContain('server: "104.18.12.34"');
  });
});

describe("hub-cf ledger calibration API", () => {
  function makeMockEnv(sessionRow: Record<string, unknown> | null, rpcRes: { ok: boolean; data_json?: string; error?: string }) {
    const audits: string[] = [];
    const rpcCalls: { cmd: string; payload: string }[] = [];
    const env = {
      DB: {
        prepare(sql: string) {
          let bound: unknown[] = [];
          return {
            bind(...args: unknown[]) {
              bound = args;
              return this;
            },
            async first() {
              if (sql.includes("FROM admin_sessions")) return sessionRow;
              return null;
            },
            async run() {
              if (sql.includes("INSERT INTO audit_events")) {
                audits.push(String(bound[2] ?? ""));
              }
              return { meta: { changes: 1 } };
            },
            async all() {
              return { results: [] };
            },
          };
        },
        async batch() {
          return [];
        },
      },
      CLUSTER_ROOMS: {
        idFromName(name: string) {
          return name;
        },
        getByName() {
          return {
            async sendCommand(cmd: string, payload: string) {
              rpcCalls.push({ cmd, payload });
              return rpcRes;
            },
            async disconnectAgent() {},
          };
        },
        get() {
          return {
            async sendCommand(cmd: string, payload: string) {
              rpcCalls.push({ cmd, payload });
              return rpcRes;
            },
            async disconnectAgent() {},
          };
        },
      },
      ASSETS: { async fetch() { return new Response("ok"); } },
    } as unknown as Parameters<typeof hubWorker.fetch>[1];
    return { env, audits, rpcCalls };
  }

  it("enforces auth, validates node_id, and forwards ledger calibration RPC", async () => {
    const unauth = makeMockEnv(null, { ok: true });
    const r401 = await hubWorker.fetch(
      new Request("https://hub.example.invalid/api/clusters/jp/ledger", {
        method: "POST",
        headers: { "Content-Type": "application/json", Origin: "https://hub.example.invalid" },
        body: JSON.stringify({ node_id: "hk1" }),
      }),
      unauth.env,
      {} as ExecutionContext,
    );
    expect(r401.status).toBe(401);

    const authedSession = {
      username: "admin",
      csrf_token: "synthetic-csrf-1234",
      expires_at: Math.floor(Date.now() / 1000) + 3600,
    };
    const bad = makeMockEnv(authedSession, { ok: true });
    const r400 = await hubWorker.fetch(
      new Request("https://hub.example.invalid/api/clusters/jp/ledger", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: "https://hub.example.invalid",
          Cookie: "__Host-kuroshio_hub_sid=synthetic-sid",
          "X-CSRF-Token": "synthetic-csrf-1234",
        },
        body: JSON.stringify({ quota_gb: 2 }),
      }),
      bad.env,
      {} as ExecutionContext,
    );
    expect(r400.status).toBe(400);

    const okMock = makeMockEnv(authedSession, {
      ok: true,
      data_json: JSON.stringify({ traffic_ledger: [{ id: "hk1", quota_gb: 2 }] }),
    });
    const r200 = await hubWorker.fetch(
      new Request("https://hub.example.invalid/api/clusters/jp/ledger", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: "https://hub.example.invalid",
          Cookie: "__Host-kuroshio_hub_sid=synthetic-sid",
          "X-CSRF-Token": "synthetic-csrf-1234",
        },
        body: JSON.stringify({ node_id: "hk1", mode: "monthly", quota_gb: 2, calibrate_used_gb: 0.5 }),
      }),
      okMock.env,
      {} as ExecutionContext,
    );
    expect(r200.status).toBe(200);
    const body = (await r200.json()) as { ok: boolean; traffic_ledger: { id: string }[] };
    expect(body.ok).toBe(true);
    expect(body.traffic_ledger[0].id).toBe("hk1");
    expect(okMock.rpcCalls[0].cmd).toBe("update_ledger_config");
    expect(okMock.audits).toContain("ledger_calibrate");
  });

  it("isolates cloudflare.target_colo per cluster region_badge when global is not AUTO", () => {
    const g = normalizePersonalSettings({
      ...defaultPersonalSettings(),
      cloudflare: { target_colo: "NRT" },
    });
    const mergedLax = mergeClusterSettings(g, normalizeClusterOverride({}), "US / LAX");
    expect(mergedLax.cloudflare.target_colo).toBe("LAX");

    const mergedExplicit = mergeClusterSettings(
      g,
      normalizeClusterOverride({ cloudflare: { target_colo: "SJC" } }),
      "US / LAX",
    );
    expect(mergedExplicit.cloudflare.target_colo).toBe("SJC");

    const mergedGlobalAuto = mergeClusterSettings(
      defaultPersonalSettings(),
      normalizeClusterOverride({}),
      "US / LAX",
    );
    expect(mergedGlobalAuto.cloudflare.target_colo).toBe("AUTO");
  });
});
