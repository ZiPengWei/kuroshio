const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { test } = require("node:test");
const ts = require("typescript");

function loadVpsLedgerModule() {
  const filePath = path.join(__dirname, "../src/lib/vpsLedger.ts");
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

const { groupVpsLedgerByCluster, filterLedgerGroups } = loadVpsLedgerModule();

const multiNodes = [
  { id: "jp:jp", label: "[JP] 日本原生主力", cluster_id: "jp", cluster_label: "日本原生主力", mode: "monthly", quota_gb: 2048, used_gb: 1751.22, day_used_gb: 12.3, month_used_gb: 1751.22, pct: 85.5, next_reset_cst: "" },
  { id: "jp:hk1", label: "[JP] HK1 主力", cluster_id: "jp", cluster_label: "日本原生主力", mode: "monthly", quota_gb: 600, used_gb: 602.52, day_used_gb: 0, month_used_gb: 602.52, pct: 100.4, next_reset_cst: "" },
  { id: "lax:lax", label: "[LAX] 美国洛杉矶 CN2 GIA", cluster_id: "lax", cluster_label: "美国洛杉矶 CN2 GIA", mode: "monthly", quota_gb: 1024, used_gb: 1.0, day_used_gb: 0.2, month_used_gb: 1.0, pct: 0.1, next_reset_cst: "" },
];

test("groupVpsLedgerByCluster defaults to all clusters and pins US cluster when US zone is active", () => {
  const groups = groupVpsLedgerByCluster(multiNodes, "🇺🇸 美国专区");
  assert.equal(groups.length, 2);
  assert.equal(groups[0].clusterId, "lax");
  assert.equal(groups[0].title, "🇺🇸 美国集群");
  assert.equal(groups[0].isActiveZone, true);
  assert.equal(groups[0].nodes[0].displayLabel, "美国洛杉矶 CN2 GIA");
  assert.equal(groups[1].clusterId, "jp");
  assert.equal(groups[1].title, "🇯🇵 日本集群");
  assert.equal(groups[1].isActiveZone, false);
  assert.equal(groups[1].nodes[0].displayLabel, "日本原生主力");
});

test("groupVpsLedgerByCluster pins JP cluster for JP and HK zones", () => {
  for (const zone of ["🇯🇵 日本专区", "🇭🇰 香港专区"]) {
    const groups = groupVpsLedgerByCluster(multiNodes, zone);
    assert.equal(groups[0].clusterId, "jp");
    assert.equal(groups[0].isActiveZone, true);
    assert.equal(groups[1].clusterId, "lax");
    assert.equal(groups[1].isActiveZone, false);
  }
});

test("filterLedgerGroups supports all and active scopes with safe fallback", () => {
  const groupsUs = groupVpsLedgerByCluster(multiNodes, "🇺🇸 美国专区");
  assert.equal(filterLedgerGroups(groupsUs, "all").length, 2);
  const onlyUs = filterLedgerGroups(groupsUs, "active");
  assert.equal(onlyUs.length, 1);
  assert.equal(onlyUs[0].clusterId, "lax");

  const groupsUnknown = groupVpsLedgerByCluster(multiNodes, "");
  assert.equal(filterLedgerGroups(groupsUnknown, "active").length, 2);
});

test("groupVpsLedgerByCluster handles single cluster without cluster_id cleanly", () => {
  const single = [
    { id: "node1", label: "主节点", cluster_id: "", mode: "unlimited", quota_gb: 0, used_gb: 5.5, day_used_gb: 1.0, month_used_gb: 5.5, pct: 0, next_reset_cst: "" },
  ];
  const groups = groupVpsLedgerByCluster(single, "🇯🇵 日本专区");
  assert.equal(groups.length, 1);
  assert.equal(groups[0].clusterId, "default");
  assert.equal(groups[0].nodes[0].displayLabel, "主节点");
});
