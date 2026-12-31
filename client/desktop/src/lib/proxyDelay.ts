const BUILTIN_TARGETS = new Set([
  "DIRECT",
  "REJECT",
  "REJECT-DROP",
  "COMPATIBLE",
  "PASS",
]);

export interface ProxyInfoLike {
  name?: string;
  type?: string;
  now?: string;
  all?: string[];
  hidden?: boolean;
  history?: { delay: number }[];
}

export interface ResolvedProxyDelay {
  delay: number;
  isTimedOut: boolean;
  resolvedLeaf: string | null;
}

function readEntryOwnDelay(
  name: string,
  info: ProxyInfoLike | undefined,
  timedOutSet: Set<string>,
): { delay: number; isTimedOut: boolean; hasHistory: boolean } {
  const hist = info?.history;
  const hasHistory = Array.isArray(hist) && hist.length > 0;
  const delay = hasHistory ? Number(hist[hist.length - 1]?.delay ?? 0) : 0;
  const isTimedOut =
    delay <= 0 && (hasHistory || timedOutSet.has(name));
  return { delay, isTimedOut, hasHistory };
}

export function resolveProxyDelay(
  name: string,
  proxiesMap: Record<string, ProxyInfoLike> | undefined | null,
  timedOutSet: Set<string>,
): ResolvedProxyDelay {
  const info = proxiesMap?.[name];
  const own = readEntryOwnDelay(name, info, timedOutSet);

  if (!info || !Array.isArray(info.all) || !info.now) {
    return {
      delay: own.delay,
      isTimedOut: own.isTimedOut,
      resolvedLeaf: null,
    };
  }

  const visited = new Set<string>([name]);
  let curName = info.now;
  let resolvedLeaf: string | null = null;

  for (let i = 0; i < 10; i += 1) {
    if (!curName || visited.has(curName)) {
      break;
    }
    visited.add(curName);
    if (BUILTIN_TARGETS.has(curName)) {
      resolvedLeaf = curName;
      break;
    }
    const curInfo = proxiesMap?.[curName];
    if (curInfo && Array.isArray(curInfo.all) && curInfo.now) {
      curName = curInfo.now;
      continue;
    }
    resolvedLeaf = curName;
    break;
  }

  if (!resolvedLeaf || BUILTIN_TARGETS.has(resolvedLeaf)) {
    return {
      delay: own.delay,
      isTimedOut: own.isTimedOut,
      resolvedLeaf,
    };
  }

  const leaf = readEntryOwnDelay(
    resolvedLeaf,
    proxiesMap?.[resolvedLeaf],
    timedOutSet,
  );
  if (leaf.hasHistory || timedOutSet.has(resolvedLeaf)) {
    return {
      delay: leaf.delay,
      isTimedOut: leaf.isTimedOut,
      resolvedLeaf,
    };
  }
  return {
    delay: own.delay,
    isTimedOut: own.isTimedOut,
    resolvedLeaf,
  };
}
