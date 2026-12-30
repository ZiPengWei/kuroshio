"use strict";

const assert = require("node:assert/strict");
const test = require("node:test");
const {
  buildSortedProxyGroups,
  buildTerminalProxyCommand,
  buildTrayMenuTemplate,
  buildTrayTooltip,
  computeMenuFingerprint,
  escapeMenuLabel,
} = require("../electron/trayMenu.cjs");

function findItem(items, matcher) {
  return items.find((it) =>
    typeof matcher === "string" ? it.label === matcher : matcher(it),
  );
}

function makeHubState(overrides = {}) {
  return {
    platform: "darwin",
    config: {
      system_proxy: true,
      tun_enabled: false,
      proxy_mode: "rule",
      active_profile_id: "p-hub",
      ports: { mixed_port: 7897 },
      profiles: [
        {
          id: "p-hub",
          name: "Kuroshio-Hub.yaml",
          kind: "hub",
          subscription_kind: "kuroshio_hub",
          is_hub: true,
          url: "https://example.invalid/sub/synthetic-token",
          node_count: 18,
        },
        {
          id: "p-ext",
          name: "机场 A & B",
          kind: "remote",
          subscription_kind: "external",
          is_hub: false,
          url: "https://other.example.invalid/sub",
          node_count: 42,
        },
      ],
    },
    subscription: {
      profile_id: "p-hub",
      profile_name: "Kuroshio-Hub.yaml",
      subscription_kind: "kuroshio_hub",
      is_kuroshio: true,
      is_hub: true,
      hub_zones: ["🇯🇵 日本专区", "🇭🇰 香港专区", "🇺🇸 美国专区"],
    },
    snapshot: {
      proxy_mode: "rule",
      hub_web_url: "https://hub.example.invalid/",
      gateway: { ai_active: 3 },
      traffic: { down_bps: 20480, up_bps: 5120, active_connections: 12 },
    },
    proxies: {
      proxies: {
        GLOBAL: {
          all: [
            "🚀 节点选择",
            "🤖 AI 服务",
            "📺 视频与大流量分流",
            "🇯🇵 日本专区",
            "DIRECT",
          ],
        },
        "🚀 节点选择": {
          type: "Selector",
          now: "🇯🇵 日本专区",
          all: ["🇯🇵 日本专区", "🇭🇰 香港专区", "🇺🇸 美国专区"],
        },
        "🤖 AI 服务": {
          type: "URLTest",
          now: "JP-Reality",
          all: ["JP-Reality", "US-Hy2"],
        },
        "📺 视频与大流量分流": {
          type: "Selector",
          now: "DIRECT",
          all: ["DIRECT", "JP-CF"],
        },
        "🇯🇵 日本专区": {
          type: "Selector",
          now: "JP-Reality",
          all: ["JP-Reality", "JP-CF"],
        },
        "🔒 隐藏容灾": {
          type: "Fallback",
          hidden: true,
          now: "JP-Reality",
          all: ["JP-Reality"],
        },
        "JP-Reality": { history: [{ delay: 42 }] },
        "JP-CF": { history: [{ delay: 0 }] },
        "US-Hy2": { history: [] },
      },
    },
    serviceStatus: { reachable: true, installed: true },
    ...overrides,
  };
}

test("buildSortedProxyGroups respects GLOBAL.all order and separates primary/sub/hidden", () => {
  const { primaryGroups, subGroups, hiddenGroups } = buildSortedProxyGroups(
    makeHubState().proxies,
  );
  assert.deepEqual(
    primaryGroups.map((g) => g.name),
    ["🚀 节点选择", "🤖 AI 服务", "📺 视频与大流量分流"],
  );
  assert.deepEqual(
    subGroups.map((g) => g.name),
    ["🇯🇵 日本专区"],
  );
  assert.deepEqual(
    hiddenGroups.map((g) => g.name),
    ["🔒 隐藏容灾"],
  );
});

test("Hub tray menu includes modes, checked zones, cascaded groups, profiles, toggles, and Kuroshio tools", () => {
  const calls = [];
  const tpl = buildTrayMenuTemplate(makeHubState(), {
    onSetMode: (m) => calls.push(["mode", m]),
    onSwitchZone: (z) => calls.push(["zone", z]),
    onSelectProxy: (g, m) => calls.push(["select", g, m]),
    onTestGroup: (g) => calls.push(["test", g]),
    onActivateProfile: (id) => calls.push(["profile", id]),
    onSetTakeoverMode: (m) => calls.push(["takeover", m]),
    onRunCfOptimize: () => calls.push(["cf"]),
    onOpenHubWeb: (u) => calls.push(["hubweb", u]),
  });

  // Status summary with AI pool
  assert.ok(findItem(tpl, (i) => i.label && i.label.includes("黑潮 Hub")));
  assert.ok(findItem(tpl, (i) => i.label && i.label.includes("AI热池 3")));

  // Modes
  const rule = findItem(tpl, "规则模式（Rule）");
  const global = findItem(tpl, "全局模式（Global）");
  assert.equal(rule.type, "radio");
  assert.equal(rule.checked, true);
  assert.equal(global.checked, false);
  global.click();
  assert.deepEqual(calls.pop(), ["mode", "global"]);

  // Zones
  const jpZone = findItem(tpl, (i) => i.label && i.label.startsWith("🇯🇵 日本专区"));
  const hkZone = findItem(tpl, (i) => i.label && i.label.startsWith("🇭🇰 香港专区"));
  assert.equal(jpZone.checked, true);
  assert.equal(hkZone.checked, false);
  hkZone.click();
  assert.deepEqual(calls.pop(), ["zone", "🇭🇰 香港专区"]);

  // Nodes submenu: Selector selectable, URLTest disabled, delay labels rendered
  const nodeMenu = findItem(tpl, "节点选择").submenu;
  assert.equal(nodeMenu.length, 4);
  const mainGroupMenu = nodeMenu[0].submenu;
  mainGroupMenu[0].click();
  assert.deepEqual(calls.pop(), ["test", "🚀 节点选择"]);

  const aiGroupMenu = nodeMenu[1].submenu;
  const aiFirstMember = aiGroupMenu[2];
  assert.equal(aiFirstMember.enabled, false);
  assert.equal(aiFirstMember.checked, true);
  assert.ok(aiFirstMember.label.includes("42 ms"));

  const jpSubMenu = nodeMenu[3].submenu;
  const jpCf = jpSubMenu[3];
  assert.equal(jpCf.enabled, true);
  assert.ok(jpCf.label.includes("超时"));
  jpCf.click();
  assert.deepEqual(calls.pop(), ["select", "🇯🇵 日本专区", "JP-CF"]);

  // Profiles submenu
  const profMenu = findItem(tpl, "切换订阅").submenu;
  assert.equal(profMenu[0].checked, true);
  assert.equal(profMenu[1].checked, false);
  profMenu[1].click();
  assert.deepEqual(calls.pop(), ["profile", "p-ext"]);
  assert.equal(findItem(profMenu, "刷新当前订阅").enabled, true);

  // Four-state takeover radios
  const sysProxy = findItem(tpl, "仅系统代理（:7897）");
  const mixedTun = findItem(tpl, "混合 TUN（系统代理 + TUN 兜底）");
  const globalTun = findItem(tpl, "全局 TUN（全机强制严格接管）");
  const offMode = findItem(tpl, "关闭代理接管");
  assert.equal(sysProxy.type, "radio");
  assert.equal(sysProxy.checked, true);
  assert.equal(mixedTun.checked, false);
  assert.equal(globalTun.checked, false);
  assert.equal(offMode.checked, false);
  mixedTun.click();
  assert.deepEqual(calls.pop(), ["takeover", "mixed_tun"]);
  globalTun.click();
  assert.deepEqual(calls.pop(), ["takeover", "global_tun"]);

  // Kuroshio tools visible
  const tools = findItem(tpl, "快捷工具").submenu;
  findItem(tools, "立即 CF 优选测速").click();
  assert.deepEqual(calls.pop(), ["cf"]);
  findItem(tools, "打开 Hub 网页总控台").click();
  assert.deepEqual(calls.pop(), ["hubweb", "https://hub.example.invalid/"]);
});

test("External subscription hides zones, AI pool, CF optimize, VPS ledger, and Hub console", () => {
  const extState = makeHubState({
    subscription: {
      profile_id: "p-ext",
      profile_name: "机场 A & B",
      subscription_kind: "external",
      is_kuroshio: false,
      is_hub: false,
      hub_zones: [],
    },
    config: {
      ...makeHubState().config,
      active_profile_id: "p-ext",
    },
    serviceStatus: { reachable: false, installed: false },
  });
  const tpl = buildTrayMenuTemplate(extState, {
    onNavigate: (p) => assert.equal(p, "settings"),
  });

  assert.equal(
    findItem(tpl, (i) => i.label && i.label.includes("AI热池")),
    undefined,
  );
  assert.equal(
    findItem(tpl, (i) => i.label && i.label.includes("日本专区（")),
    undefined,
  );
  const tools = findItem(tpl, "快捷工具").submenu;
  assert.equal(findItem(tools, "立即 CF 优选测速"), undefined);
  assert.equal(findItem(tools, "刷新 VPS 流量账本"), undefined);
  assert.equal(findItem(tools, "打开 Hub 网页总控台"), undefined);

  // TUN prompts settings when service unreachable
  const mixedPrompt = findItem(tpl, "混合 TUN（需安装特权服务）");
  const globalPrompt = findItem(tpl, "全局 TUN（需安装特权服务）");
  assert.ok(mixedPrompt);
  assert.ok(globalPrompt);
  mixedPrompt.click();
  globalPrompt.click();
});

test("Takeover mode checked states distinguish mixed_tun, global_tun, and off", () => {
  const mixedTpl = buildTrayMenuTemplate(
    makeHubState({
      config: { ...makeHubState().config, system_proxy: true, tun_enabled: true, tun_mode: "mixed" },
      snapshot: { ...makeHubState().snapshot, takeover_mode: "mixed_tun" },
    }),
    {},
  );
  assert.equal(findItem(mixedTpl, "混合 TUN（系统代理 + TUN 兜底）").checked, true);
  assert.equal(findItem(mixedTpl, "全局 TUN（全机强制严格接管）").checked, false);
  assert.ok(
    buildTrayTooltip(
      makeHubState({
        config: { ...makeHubState().config, system_proxy: true, tun_enabled: true, tun_mode: "mixed" },
      }),
    ).includes("混合 TUN"),
  );

  const globalTpl = buildTrayMenuTemplate(
    makeHubState({
      config: { ...makeHubState().config, system_proxy: false, tun_enabled: true, tun_mode: "global" },
      snapshot: { ...makeHubState().snapshot, takeover_mode: "global_tun" },
    }),
    {},
  );
  assert.equal(findItem(globalTpl, "全局 TUN（全机强制严格接管）").checked, true);
  assert.equal(findItem(globalTpl, "仅系统代理（:7897）").checked, false);
  assert.ok(
    buildTrayTooltip(
      makeHubState({
        config: { ...makeHubState().config, system_proxy: false, tun_enabled: true, tun_mode: "global" },
      }),
    ).includes("全局 TUN"),
  );
});

test("Windows ampersand escaping, terminal command, tooltip, and fingerprint stability", () => {
  assert.equal(escapeMenuLabel("A & B", "win32"), "A && B");
  assert.equal(escapeMenuLabel("A & B", "darwin"), "A & B");
  assert.ok(buildTerminalProxyCommand(7897, "darwin").startsWith("export https_proxy="));
  assert.ok(buildTerminalProxyCommand(7897, "win32").includes("$env:HTTP_PROXY="));

  const tip = buildTrayTooltip(makeHubState());
  assert.ok(tip.includes("RULE"));
  assert.ok(tip.includes("仅系统代理"));
  assert.ok(tip.includes("↓ 20.0 KB/s"));

  const fp1 = computeMenuFingerprint(buildTrayMenuTemplate(makeHubState(), {}));
  const fp2 = computeMenuFingerprint(buildTrayMenuTemplate(makeHubState(), {}));
  assert.equal(fp1, fp2);
  const fp3 = computeMenuFingerprint(
    buildTrayMenuTemplate(
      makeHubState({
        config: { ...makeHubState().config, system_proxy: false },
      }),
      {},
    ),
  );
  assert.notEqual(fp1, fp3);
});
