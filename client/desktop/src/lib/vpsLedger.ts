import type { VpsTrafficNode } from "./tauri";

export interface LedgerClusterNode extends VpsTrafficNode {
  displayLabel: string;
}

export interface LedgerClusterGroup {
  clusterId: string;
  title: string;
  isActiveZone: boolean;
  nodes: LedgerClusterNode[];
}

function normalizeClusterId(raw?: string): string {
  const clean = (raw || "").trim().toLowerCase();
  return clean || "default";
}

function resolveClusterTitle(clusterId: string, clusterLabel?: string): string {
  if (clusterId === "jp") return "🇯🇵 日本集群";
  if (clusterId === "lax" || clusterId === "us") return "🇺🇸 美国集群";
  if (clusterId === "hk") return "🇭🇰 香港集群";
  const label = (clusterLabel || "").trim();
  if (label) return label;
  if (clusterId === "default") return "VPS 节点";
  return clusterId.toUpperCase();
}

function stripClusterPrefix(label: string): string {
  const trimmed = (label || "").trim();
  const stripped = trimmed.replace(/^\[[A-Z0-9_-]+\]\s*/i, "").trim();
  return stripped || trimmed;
}

function matchActiveZone(
  clusterId: string,
  title: string,
  nodes: VpsTrafficNode[],
  activeZone: string,
): boolean {
  const zone = (activeZone || "").trim().toLowerCase();
  if (!zone) return false;

  const isUsZone = zone.includes("美国") || zone.includes("lax") || zone.includes("us");
  const isJpOrHkZone =
    zone.includes("日本") || zone.includes("jp") || zone.includes("香港") || zone.includes("hk");

  const combinedText = `${title} ${nodes.map((n) => `${n.label} ${n.cluster_label || ""}`).join(" ")}`.toLowerCase();

  if (isUsZone) {
    return (
      clusterId === "lax" ||
      clusterId === "us" ||
      combinedText.includes("美国") ||
      combinedText.includes("lax")
    );
  }
  if (isJpOrHkZone) {
    return (
      clusterId === "jp" ||
      clusterId === "hk" ||
      combinedText.includes("日本") ||
      combinedText.includes("香港")
    );
  }
  return false;
}

export function groupVpsLedgerByCluster(
  nodes: VpsTrafficNode[],
  activeZone: string,
): LedgerClusterGroup[] {
  if (!Array.isArray(nodes) || nodes.length === 0) {
    return [];
  }

  const order: string[] = [];
  const buckets = new Map<string, VpsTrafficNode[]>();
  for (const node of nodes) {
    const cid = normalizeClusterId(node.cluster_id);
    if (!buckets.has(cid)) {
      buckets.set(cid, []);
      order.push(cid);
    }
    buckets.get(cid)!.push(node);
  }

  const multiCluster = order.length >= 2;
  const groups: LedgerClusterGroup[] = order.map((clusterId) => {
    const rawNodes = buckets.get(clusterId)!;
    const firstLabel = rawNodes.find((n) => (n.cluster_label || "").trim())?.cluster_label;
    const title = resolveClusterTitle(clusterId, firstLabel);
    const isActiveZone = matchActiveZone(clusterId, title, rawNodes, activeZone);
    return {
      clusterId,
      title,
      isActiveZone,
      nodes: rawNodes.map((n) => ({
        ...n,
        displayLabel:
          multiCluster || /^\[[A-Z0-9_-]+\]\s*/i.test((n.label || "").trim())
            ? stripClusterPrefix(n.label)
            : n.label,
      })),
    };
  });

  if (multiCluster) {
    const activeGroups = groups.filter((g) => g.isActiveZone);
    const otherGroups = groups.filter((g) => !g.isActiveZone);
    return [...activeGroups, ...otherGroups];
  }
  return groups;
}

export function filterLedgerGroups(
  groups: LedgerClusterGroup[],
  scope: "all" | "active",
): LedgerClusterGroup[] {
  if (scope === "all") return groups;
  const matched = groups.filter((g) => g.isActiveZone);
  return matched.length > 0 ? matched : groups;
}
