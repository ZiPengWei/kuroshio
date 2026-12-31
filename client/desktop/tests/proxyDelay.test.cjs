const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { test } = require("node:test");
const ts = require("typescript");

function loadProxyDelayModule() {
  const filePath = path.join(__dirname, "../src/lib/proxyDelay.ts");
  const source = fs.readFileSync(filePath, "utf8");
  const compiled = ts.transpileModule(source, {
    compilerOptions: {
      module: ts.ModuleKind.CommonJS,
      target: ts.ScriptTarget.ES2022,
    },
  }).outputText;
  const mod = { exports: {} };
  const fn = new Function("exports", "require", "module", compiled);
  fn(mod.exports, require, mod);
  return mod.exports;
}

const { resolveProxyDelay } = loadProxyDelayModule();

test("resolveProxyDelay recursively resolves nested groups to latest leaf delay", () => {
  const map = {
    "🇯🇵 日本专区": {
      type: "Selector",
      now: "[JP] 自动最优",
      all: ["[JP] 自动最优"],
      history: [],
    },
    "[JP] 自动最优": {
      type: "Fallback",
      now: "[JP] 中转GIA主力",
      all: ["[JP] 中转GIA主力"],
      history: [],
    },
    "[JP] 中转GIA主力": {
      type: "Vless",
      history: [{ delay: 476 }, { delay: 162 }, { delay: 91 }],
    },
  };
  const res = resolveProxyDelay("🇯🇵 日本专区", map, new Set());
  assert.deepEqual(res, {
    delay: 91,
    isTimedOut: false,
    resolvedLeaf: "[JP] 中转GIA主力",
  });
});

test("resolveProxyDelay propagates leaf timeout from history or timedOutSet", () => {
  const map = {
    "🇺🇸 美国专区": {
      type: "Selector",
      now: "leaf-us",
      all: ["leaf-us"],
      history: [{ delay: 150 }],
    },
    "leaf-us": {
      type: "Hysteria2",
      history: [{ delay: 0 }],
    },
  };
  const res = resolveProxyDelay("🇺🇸 美国专区", map, new Set());
  assert.equal(res.delay, 0);
  assert.equal(res.isTimedOut, true);
  assert.equal(res.resolvedLeaf, "leaf-us");

  const mapNoHist = {
    "🇺🇸 美国专区": {
      type: "Selector",
      now: "leaf-us-2",
      all: ["leaf-us-2"],
      history: [],
    },
    "leaf-us-2": {
      type: "Vless",
    },
  };
  const resTimed = resolveProxyDelay("🇺🇸 美国专区", mapNoHist, new Set(["leaf-us-2"]));
  assert.equal(resTimed.delay, 0);
  assert.equal(resTimed.isTimedOut, true);
  assert.equal(resTimed.resolvedLeaf, "leaf-us-2");
});

test("resolveProxyDelay terminates on cycles and keeps DIRECT own history", () => {
  const map = {
    "loop-a": { type: "Selector", now: "loop-b", all: ["loop-b"], history: [] },
    "loop-b": { type: "Selector", now: "loop-a", all: ["loop-a"], history: [] },
    "direct-grp": { type: "Selector", now: "DIRECT", all: ["DIRECT"], history: [] },
    DIRECT: { type: "Direct", history: [{ delay: 26 }] },
  };
  assert.equal(resolveProxyDelay("loop-a", map, new Set()).delay, 0);
  const directGrp = resolveProxyDelay("direct-grp", map, new Set());
  assert.equal(directGrp.resolvedLeaf, "DIRECT");
  assert.equal(directGrp.delay, 0);
  assert.equal(resolveProxyDelay("DIRECT", map, new Set()).delay, 26);
});
