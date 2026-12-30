import {
  buildSessionCookie,
  checkLoginRateLimit,
  clearLoginFailures,
  clientIp,
  createSession,
  destroySession,
  isAccessConfigured,
  isInitialized,
  jsonResponse,
  recordLoginFailure,
  requireAuth,
  setAdminCredentials,
  validateRequestSession,
  verifyAdminCredentials,
} from "./auth";
import {
  buildAggregatedTrafficLedger,
  buildClientGatewayConfigJson,
  getHubCfTelemetrySummary,
  rotateHubClientConfig,
  saveHubCfTelemetry,
  validateAiReportDomainAcrossFleet,
  verifyClientBearer,
} from "./client_gateway";
import { buildClusterSyncBundle, ClusterRoom } from "./cluster_room";
import { randomHex, sha256Hex, timingSafeEqualStr } from "./crypto";
import { detectIspFromRequest, normalizeIspParam } from "./isp";
import { getNotifyView, saveNotifyConfig, sendHubNotification, type HubEnv } from "./notify";
import {
  isValidDomain,
  mergeClusterSettings,
  normalizeClusterOverride,
  normalizeDomain,
  normalizePersonalSettings,
} from "./settings_merge";
import {
  discoverRegionZones,
  renderDomainPayloadYaml,
  renderMergedClashYaml,
  renderMergedNodesTxt,
  renderRuleProviderYaml,
  renderSingleClusterClashYaml,
  renderSingleClusterNodesTxt,
} from "./sub_renderer";
import {
  buildFallbackSnapshotPayload,
  ensureHubSubConfig,
  loadAiRouteItems,
  loadSubDataFromDb,
  rotateHubSubConfig,
} from "./subscriptions";

export { ClusterRoom };

const CLUSTER_ID_RE = /^[a-z0-9][a-z0-9_-]{0,23}$/;
const ALLOWED_ACTIONS = new Set(["update-cf", "run-watchdog", "run-anticn"]);
const ALLOWED_AI_ROUTES = new Set(["landing_first", "relay_direct", "cf_opt", "direct"]);
const ALLOWED_REGION_LANES = new Set(["auto", "ai", "media"]);
const REGION_RULE_ROUTE_RE = /^region_([a-z0-9][a-z0-9_-]{0,23})_(auto|ai|media)(?:\.yaml)?$/i;
const VERSION_TAG_RE = /^v\d+\.\d+\.\d+(?:-[A-Za-z0-9.]+)?$/;

function nowSec(): number {
  return Math.floor(Date.now() / 1000);
}

async function readJson<T = Record<string, unknown>>(req: Request): Promise<T | null> {
  try {
    return (await req.json()) as T;
  } catch {
    return null;
  }
}

async function appendAudit(
  env: HubEnv,
  level: "info" | "warn" | "error",
  clusterId: string,
  eventType: string,
  message: string,
  actor: string,
): Promise<void> {
  await env.DB.prepare(
    "INSERT INTO audit_events (level, cluster_id, event_type, message, actor, created_at) VALUES (?, ?, ?, ?, ?, ?)",
  )
    .bind(level, clusterId, eventType, message.slice(0, 400), actor.slice(0, 64), nowSec())
    .run();
}

function getClusterStub(env: HubEnv, clusterId: string): DurableObjectStub<ClusterRoom> {
  return env.CLUSTER_ROOMS.getByName(clusterId);
}

async function pushSyncToClusters(
  env: HubEnv,
  clusterIds: string[],
): Promise<Array<{ cluster_id: string; ok: boolean; error?: string; applied_rev?: number }>> {
  const tasks = clusterIds.map(async (clusterId) => {
    try {
      const stub = getClusterStub(env, clusterId);
      const online = await stub.isConnected();
      if (!online) {
        return { cluster_id: clusterId, ok: false, error: "离线（重连后自动同步）" };
      }
      const bundle = await buildClusterSyncBundle(env, clusterId);
      const res = await stub.pushConfigSync(JSON.stringify(bundle), bundle.revision);
      return { cluster_id: clusterId, ...res };
    } catch (err) {
      return {
        cluster_id: clusterId,
        ok: false,
        error: err instanceof Error ? err.message : String(err),
      };
    }
  });
  return Promise.all(tasks);
}

async function listAllClusterIds(env: HubEnv): Promise<string[]> {
  const rows = await env.DB.prepare("SELECT cluster_id FROM clusters ORDER BY cluster_id ASC").all<{
    cluster_id: string;
  }>();
  return (rows.results ?? []).map((r) => r.cluster_id);
}

async function bumpGlobalRevision(env: HubEnv, actor: string): Promise<number> {
  const ts = nowSec();
  await env.DB.prepare(
    "UPDATE global_settings SET revision = revision + 1, updated_at = ?, updated_by = ? WHERE id = 1",
  )
    .bind(ts, actor)
    .run();
  const row = await env.DB.prepare("SELECT revision FROM global_settings WHERE id = 1").first<{
    revision: number;
  }>();
  return row?.revision ?? 1;
}

async function pushSubSnapshotsToOnlineClusters(
  env: HubEnv,
  hubOrigin: string,
  clusterIds?: string[],
): Promise<Array<{ cluster_id: string; ok: boolean; error?: string }>> {
  const ids = clusterIds ?? (await listAllClusterIds(env));
  return Promise.all(
    ids.map(async (clusterId) => {
      try {
        const stub = getClusterStub(env, clusterId);
        const online = await stub.isConnected();
        if (!online) {
          return { cluster_id: clusterId, ok: false, error: "离线" };
        }
        const payload = await buildFallbackSnapshotPayload(env, hubOrigin, clusterId);
        if (!payload) {
          return { cluster_id: clusterId, ok: false, error: "暂无已同步凭据" };
        }
        const res = await stub.pushSubSnapshot(payload);
        return { cluster_id: clusterId, ...res };
      } catch (err) {
        return {
          cluster_id: clusterId,
          ok: false,
          error: err instanceof Error ? err.message : String(err),
        };
      }
    }),
  );
}

async function buildSubscriptionAdminView(env: HubEnv, hubOrigin: string): Promise<Record<string, unknown>> {
  const subCfg = await ensureHubSubConfig(env);
  const rows = await env.DB.prepare(
    `SELECT c.cluster_id, c.label, c.flag_emoji, c.region_badge, c.online, c.relays_configured,
            p.profile_hash, p.updated_at AS profile_updated_at
     FROM clusters c
     LEFT JOIN cluster_client_profiles p ON c.cluster_id = p.cluster_id
     ORDER BY c.created_at ASC`,
  ).all<{
    cluster_id: string;
    label: string;
    flag_emoji: string;
    region_badge: string;
    online: number;
    relays_configured: number;
    profile_hash: string | null;
    profile_updated_at: number | null;
  }>();

  const originClean = hubOrigin.replace(/\/+$/, "");
  const tok = subCfg.sub_token;
  const clusterItems = (rows.results ?? []).map((r) => {
    const hasProfile = Boolean(r.profile_hash);
    return {
      cluster_id: r.cluster_id,
      label: r.label,
      flag_emoji: r.flag_emoji,
      region_badge: r.region_badge,
      online: Boolean(r.online),
      relays_configured: r.relays_configured,
      has_profile: hasProfile,
      profile_hash_prefix: r.profile_hash ? r.profile_hash.slice(0, 12) : "",
      profile_updated_at: r.profile_updated_at || 0,
      clash_url: hasProfile ? `${originClean}/sub/${tok}/${r.cluster_id}/clash.yaml` : "",
      nodes_url: hasProfile ? `${originClean}/sub/${tok}/${r.cluster_id}/nodes.txt` : "",
    };
  });

  const synced = clusterItems.filter((c) => c.has_profile);
  const onlineSynced = synced.filter((c) => c.online);
  return {
    hub_sub_token: tok,
    profile_name: subCfg.profile_name,
    updated_at: subCfg.updated_at,
    updated_by: subCfg.updated_by,
    merged_clash_url: `${originClean}/sub/${tok}/clash.yaml`,
    merged_nodes_url: `${originClean}/sub/${tok}/nodes.txt`,
    rule_providers: {
      landing_first: `${originClean}/rules/${tok}/landing_first.yaml`,
      relay_direct: `${originClean}/rules/${tok}/relay_direct.yaml`,
      cf_opt: `${originClean}/rules/${tok}/cf_opt.yaml`,
      direct: `${originClean}/rules/${tok}/direct.yaml`,
    },
    total_clusters: clusterItems.length,
    synced_clusters: synced.length,
    active_in_pool: onlineSynced.length > 0 ? onlineSynced.length : synced.length,
    offline_fallback_active: synced.length > 0 && onlineSynced.length === 0,
    clusters: clusterItems,
  };
}

async function handlePublicSubOrRules(
  request: Request,
  env: HubEnv,
  url: URL,
): Promise<Response> {
  const path = url.pathname;
  const method = request.method.toUpperCase();
  if (method !== "GET" && method !== "HEAD") {
    return new Response("Method Not Allowed", { status: 405 });
  }

  const subCfg = await ensureHubSubConfig(env);

  // Rule Providers: /rules/:token/:route
  const ruleMatch = path.match(/^\/rules\/([^/]+)\/([^/]+)$/);
  if (ruleMatch) {
    const [, suppliedTok, rawRoute] = ruleMatch;
    if (!(await timingSafeEqualStr(suppliedTok, subCfg.sub_token))) {
      return new Response("Not Found", { status: 404 });
    }
    const regionMatch = rawRoute.match(REGION_RULE_ROUTE_RE);
    if (regionMatch) {
      const zoneId = regionMatch[1].toLowerCase();
      const lane = regionMatch[2].toLowerCase();
      const rows = await env.DB.prepare(
        "SELECT domain FROM region_domain_rules WHERE zone_id = ? AND lane = ? ORDER BY domain ASC",
      )
        .bind(zoneId, lane)
        .all<{ domain: string }>();
      const regionYaml = renderDomainPayloadYaml((rows.results ?? []).map((r) => r.domain));
      return new Response(method === "HEAD" ? null : regionYaml, {
        status: 200,
        headers: {
          "Content-Type": "text/yaml; charset=utf-8",
          "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
          "X-Content-Type-Options": "nosniff",
          "X-Kuroshio-Hub": "1",
        },
      });
    }
    const items = await loadAiRouteItems(env);
    const yaml = renderRuleProviderYaml(items, rawRoute);
    if (!yaml) {
      return new Response("Not Found", { status: 404 });
    }
    return new Response(method === "HEAD" ? null : yaml, {
      status: 200,
      headers: {
        "Content-Type": "text/yaml; charset=utf-8",
        "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
        "X-Content-Type-Options": "nosniff",
        "X-Kuroshio-Hub": "1",
      },
    });
  }

  // Merged: /sub/:token/(clash.yaml|nodes.txt)
  const mergedMatch = path.match(/^\/sub\/([^/]+)\/(clash\.yaml|nodes\.txt)$/);
  // Single cluster: /sub/:token/:cluster_id/(clash.yaml|nodes.txt)
  const singleMatch = path.match(
    /^\/sub\/([^/]+)\/([a-z0-9][a-z0-9_-]{0,23})\/(clash\.yaml|nodes\.txt)$/,
  );

  if (!mergedMatch && !singleMatch) {
    return new Response("Not Found", { status: 404 });
  }

  const suppliedTok = (mergedMatch || singleMatch)![1];
  if (!(await timingSafeEqualStr(suppliedTok, subCfg.sub_token))) {
    return new Response("Not Found", { status: 404 });
  }

  const isp = detectIspFromRequest(request, url);
  const includeOffline =
    url.searchParams.get("include_offline") === "1" ||
    url.searchParams.get("include_offline") === "true";
  const { globalSettings, allClusters, hubTelemetryByIsp } = await loadSubDataFromDb(env);

  if (mergedMatch) {
    const kind = mergedMatch[2];
    if (allClusters.length === 0) {
      return jsonResponse({ ok: false, error: "尚无集群同步客户端凭据，请先完成 Agent 同步" }, 503);
    }
    if (kind === "clash.yaml") {
      const res = renderMergedClashYaml({
        allClusters,
        globalSettings,
        hubOrigin: url.origin,
        hubSubToken: subCfg.sub_token,
        profileName: subCfg.profile_name,
        isp,
        includeOffline,
        hubTelemetryByIsp,
      });
      return new Response(method === "HEAD" ? null : res.yaml, {
        status: 200,
        headers: {
          "Content-Type": "text/yaml; charset=utf-8",
          "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
          "Content-Disposition": `attachment; filename="${subCfg.profile_name}.yaml"`,
          "profile-update-interval": "4",
          "X-Content-Type-Options": "nosniff",
          "X-Kuroshio-ISP": isp,
          "X-Kuroshio-Hub": "1",
          "X-Kuroshio-Active-Clusters": res.activeClusterIds.join(","),
        },
      });
    }
    const res = renderMergedNodesTxt({
      allClusters,
      isp,
      includeOffline,
      hubTelemetryByIsp,
    });
    return new Response(method === "HEAD" ? null : res.body, {
      status: 200,
      headers: {
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
        "Content-Disposition": `attachment; filename="${subCfg.profile_name}-nodes.txt"`,
        "profile-update-interval": "4",
        "X-Content-Type-Options": "nosniff",
        "X-Kuroshio-ISP": isp,
        "X-Kuroshio-Hub": "1",
        "X-Kuroshio-Active-Clusters": res.activeClusterIds.join(","),
      },
    });
  }

  const [, , clusterId, kind] = singleMatch!;
  const target = allClusters.find((c) => c.cluster_id === clusterId);
  if (!target) {
    return jsonResponse({ ok: false, error: `集群 ${clusterId} 尚未同步客户端凭据或不存在` }, 503);
  }
  const singleProfileName = target.profile.sub_profile_name || `${subCfg.profile_name}-${clusterId}`;
  if (kind === "clash.yaml") {
    const yaml = renderSingleClusterClashYaml({
      cluster: target,
      hubOrigin: url.origin,
      hubSubToken: subCfg.sub_token,
      isp,
      hubTelemetryByIsp,
    });
    return new Response(method === "HEAD" ? null : yaml, {
      status: 200,
      headers: {
        "Content-Type": "text/yaml; charset=utf-8",
        "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
        "Content-Disposition": `attachment; filename="${singleProfileName}.yaml"`,
        "profile-update-interval": "4",
        "X-Content-Type-Options": "nosniff",
        "X-Kuroshio-ISP": isp,
        "X-Kuroshio-Hub": "1",
        "X-Kuroshio-Cluster": clusterId,
      },
    });
  }
  const nodesTxt = renderSingleClusterNodesTxt(target, isp, hubTelemetryByIsp);
  return new Response(method === "HEAD" ? null : nodesTxt, {
    status: 200,
    headers: {
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
      "Content-Disposition": `attachment; filename="${singleProfileName}-nodes.txt"`,
      "profile-update-interval": "4",
      "X-Content-Type-Options": "nosniff",
      "X-Kuroshio-ISP": isp,
      "X-Kuroshio-Hub": "1",
      "X-Kuroshio-Cluster": clusterId,
    },
  });
}

async function pushCfTelemetryToOnlineClusters(
  env: HubEnv,
  payloadJson: string,
  clusterIds?: string[],
): Promise<Array<{ cluster_id: string; ok: boolean; error?: string }>> {
  const ids = clusterIds ?? (await listAllClusterIds(env));
  return Promise.all(
    ids.map(async (clusterId) => {
      try {
        const stub = getClusterStub(env, clusterId);
        if (!(await stub.isConnected())) {
          return { cluster_id: clusterId, ok: false, error: "离线" };
        }
        const res = await stub.pushCfTelemetry(payloadJson);
        return { cluster_id: clusterId, ...res };
      } catch (err) {
        return {
          cluster_id: clusterId,
          ok: false,
          error: err instanceof Error ? err.message : String(err),
        };
      }
    }),
  );
}

const CLIENT_ALLOWED_AI_ROUTES = new Map<string, string>([
  ["landing_first", "landing_first"],
  ["jp_gia", "landing_first"],
  ["learned-ai-jp", "landing_first"],
  ["learned-ai-landing", "landing_first"],
  ["relay_direct", "relay_direct"],
  ["hk_gia", "relay_direct"],
  ["learned-ai-hk", "relay_direct"],
  ["learned-ai-relay", "relay_direct"],
  ["cf_opt", "cf_opt"],
  ["learned-ai-cf", "cf_opt"],
  ["direct", "direct"],
  ["learned-ai-direct", "direct"],
  ["auto", "landing_first"],
]);

async function handleClientGatewayApi(
  request: Request,
  env: HubEnv,
  url: URL,
  ctx?: ExecutionContext,
): Promise<Response> {
  if (!(await verifyClientBearer(env, request))) {
    return jsonResponse({ ok: false, error: "Bearer Token 无效" }, 401);
  }
  const method = request.method.toUpperCase();
  const m = url.pathname.match(
    /^\/client\/(?:([a-z0-9][a-z0-9_-]{0,23})\/)?api\/(traffic-ledger\/summary|ai-routes\/list|ai-routes\/report|cf-telemetry)$/,
  );
  if (!m) {
    return jsonResponse({ ok: false, error: "Not Found" }, 404);
  }
  const clusterFilter = m[1] || undefined;
  const subRoute = m[2];

  if (subRoute === "traffic-ledger/summary" && method === "GET") {
    const nodes = await buildAggregatedTrafficLedger(env, clusterFilter);
    return jsonResponse({ ok: true, nodes });
  }

  if (subRoute === "ai-routes/list" && method === "GET") {
    const rows = await env.DB.prepare(
      "SELECT domain FROM ai_routes WHERE ignored = 0 ORDER BY domain ASC",
    ).all<{ domain: string }>();
    const domains = (rows.results ?? []).map((r) => r.domain);
    return jsonResponse({ ok: true, domains });
  }

  if (subRoute === "ai-routes/report" && method === "POST") {
    const body = await readJson<{
      domain?: string;
      route?: string;
      rtt_ms?: number;
      process?: string;
      evidence?: string;
      winner_reason?: string;
      bench?: unknown;
    }>(request);
    if (!body) return jsonResponse({ ok: false, error: "请求体必须为 JSON" }, 400);

    const domRes = await validateAiReportDomainAcrossFleet(env, body.domain || "", url.origin);
    if (!domRes.ok) {
      return jsonResponse({ ok: false, error: domRes.error }, 400);
    }
    const routeKey = CLIENT_ALLOWED_AI_ROUTES.get((body.route || "").trim().toLowerCase());
    if (!routeKey) {
      return jsonResponse(
        { ok: false, error: "无效路由目标（仅支持 landing_first / relay_direct / cf_opt / direct）" },
        400,
      );
    }

    const existing = await env.DB.prepare(
      "SELECT locked, ignored FROM ai_routes WHERE domain = ?",
    )
      .bind(domRes.domain)
      .first<{ locked: number; ignored: number }>();

    if (!existing?.ignored && !existing?.locked) {
      const ts = nowSec();
      const rtt = Number.isFinite(Number(body.rtt_ms)) ? Math.max(0, Math.round(Number(body.rtt_ms) * 10) / 10) : 0;
      const proc = String(body.process || "").slice(0, 64);
      const evidence = String(body.evidence || "").slice(0, 160);
      const reason = String(body.winner_reason || "").slice(0, 160);
      const benchJson = body.bench !== undefined ? JSON.stringify(body.bench).slice(0, 1024) : "null";
      const srcCluster = clusterFilter || "hub-client";

      await env.DB.prepare(
        "INSERT INTO ai_routes (domain, route, locked, ignored, rtt_ms, process, evidence, winner_reason, bench_json, source_cluster, first_seen, updated_at) VALUES (?, ?, 0, 0, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(domain) DO UPDATE SET route=excluded.route, rtt_ms=excluded.rtt_ms, process=excluded.process, evidence=excluded.evidence, winner_reason=excluded.winner_reason, bench_json=excluded.bench_json, source_cluster=excluded.source_cluster, updated_at=excluded.updated_at",
      )
        .bind(domRes.domain, routeKey, rtt, proc, evidence, reason, benchJson, srcCluster, ts, ts)
        .run();

      await bumpGlobalRevision(env, "client-gateway");
      await appendAudit(
        env,
        "info",
        clusterFilter || "",
        "ai_route_report",
        `客户端上报 AI 路由 ${domRes.domain} -> ${routeKey}`,
        "client",
      );
      if (ctx) {
        ctx.waitUntil(
          (async () => {
            const ids = await listAllClusterIds(env);
            await pushSyncToClusters(env, ids);
            await pushSubSnapshotsToOnlineClusters(env, url.origin, ids);
          })(),
        );
      }
    }

    const cntRow = await env.DB.prepare(
      "SELECT COUNT(*) AS cnt FROM ai_routes WHERE ignored = 0",
    ).first<{ cnt: number }>();
    return jsonResponse({ ok: true, count: cntRow?.cnt ?? 0 });
  }

  if (subRoute === "cf-telemetry" && method === "POST") {
    const body = await readJson<{ samples?: unknown }>(request);
    if (!body) return jsonResponse({ ok: false, error: "请求体必须为 JSON" }, 400);
    const hdrIsp = normalizeIspParam(request.headers.get("X-Kuroshio-ISP"));
    const isp = hdrIsp ?? detectIspFromRequest(request, url);
    try {
      const saved = await saveHubCfTelemetry(env, isp, body.samples);
      const targets = clusterFilter ? [clusterFilter] : undefined;
      if (ctx) {
        ctx.waitUntil(
          (async () => {
            await pushCfTelemetryToOnlineClusters(
              env,
              JSON.stringify({ isp, samples: saved.samples }),
              targets,
            );
            await pushSubSnapshotsToOnlineClusters(env, url.origin, targets);
          })(),
        );
      }
      return jsonResponse({ ok: true, accepted: saved.accepted, isp, rebuilt: true });
    } catch (err) {
      return jsonResponse({ ok: false, error: err instanceof Error ? err.message : "遥测校验失败" }, 400);
    }
  }

  return jsonResponse({ ok: false, error: "Method Not Allowed" }, 405);
}

async function handleApi(
  request: Request,
  env: HubEnv,
  url: URL,
  ctx?: ExecutionContext,
): Promise<Response> {
  const path = url.pathname;
  const method = request.method.toUpperCase();

  // --- Auth endpoints ---
  if (path === "/api/auth/status" && method === "GET") {
    const initialized = await isInitialized(env);
    const sess = await validateRequestSession(env, request);
    const brandName = env.HUB_BRAND_NAME || "Kuroshio Hub";
    const accessEnabled = isAccessConfigured(env);
    if (sess) {
      return jsonResponse({
        ok: true,
        initialized,
        authenticated: true,
        username: sess.username,
        csrf_token: sess.csrfToken,
        via_access: sess.viaAccess,
        access_enabled: accessEnabled,
        brand_name: brandName,
      });
    }
    // 未登录态严格最小暴露
    return jsonResponse({
      ok: true,
      initialized,
      authenticated: false,
      username: "",
      csrf_token: "",
      via_access: false,
      access_enabled: accessEnabled,
      brand_name: brandName,
    });
  }

  if (path === "/api/auth/setup" && method === "POST") {
    if (await isInitialized(env)) {
      return jsonResponse({ ok: false, error: "管理员账号已初始化，请直接登录" }, 409);
    }
    const body = await readJson<{ username?: string; password?: string; remember?: boolean }>(request);
    if (!body?.password) {
      return jsonResponse({ ok: false, error: "请填写密码" }, 400);
    }
    try {
      const username = (body.username || "admin").trim();
      await setAdminCredentials(env, username, body.password);
      const { sid, csrfToken, ttl } = await createSession(env, username, Boolean(body.remember));
      await appendAudit(env, "info", "", "setup", `初始化管理员账号 ${username}`, username);
      return jsonResponse(
        { ok: true, username, csrf_token: csrfToken },
        200,
        { "Set-Cookie": buildSessionCookie(request, sid, ttl) },
      );
    } catch (err) {
      return jsonResponse({ ok: false, error: err instanceof Error ? err.message : "初始化失败" }, 400);
    }
  }

  if (path === "/api/auth/login" && method === "POST") {
    const ip = clientIp(request);
    const limited = await checkLoginRateLimit(env, ip);
    if (limited) return jsonResponse({ ok: false, error: limited }, 429);
    const body = await readJson<{ username?: string; password?: string; remember?: boolean }>(request);
    if (!body?.password) {
      return jsonResponse({ ok: false, error: "请填写密码" }, 400);
    }
    const username = await verifyAdminCredentials(env, body.username, body.password);
    if (!username) {
      await recordLoginFailure(env, ip);
      return jsonResponse({ ok: false, error: "账号或密码错误" }, 401);
    }
    await clearLoginFailures(env, ip);
    const { sid, csrfToken, ttl } = await createSession(env, username, Boolean(body.remember));
    return jsonResponse(
      { ok: true, username, csrf_token: csrfToken },
      200,
      { "Set-Cookie": buildSessionCookie(request, sid, ttl) },
    );
  }

  if (path === "/api/auth/logout" && method === "POST") {
    await destroySession(env, request);
    return jsonResponse({ ok: true }, 200, { "Set-Cookie": buildSessionCookie(request, "", 0) });
  }

  if (path === "/api/auth/change-password" && method === "POST") {
    const auth = await requireAuth(env, request, true);
    if ("error" in auth) return auth.error;
    const body = await readJson<{
      current_password?: string;
      new_password?: string;
      new_username?: string;
    }>(request);
    if (!body?.current_password || !body?.new_password) {
      return jsonResponse({ ok: false, error: "请填写原密码与新密码" }, 400);
    }
    const verified = await verifyAdminCredentials(env, undefined, body.current_password);
    if (!verified) {
      return jsonResponse({ ok: false, error: "原密码不正确" }, 401);
    }
    try {
      const nextUser = (body.new_username || verified).trim();
      await setAdminCredentials(env, nextUser, body.new_password);
      await env.DB.prepare("DELETE FROM admin_sessions").run();
      const { sid, csrfToken, ttl } = await createSession(env, nextUser, false);
      await appendAudit(env, "info", "", "change_password", "管理员已修改登录凭据", nextUser);
      return jsonResponse(
        { ok: true, username: nextUser, csrf_token: csrfToken },
        200,
        { "Set-Cookie": buildSessionCookie(request, sid, ttl) },
      );
    } catch (err) {
      return jsonResponse({ ok: false, error: err instanceof Error ? err.message : "修改失败" }, 400);
    }
  }

  // --- Agent pairing & WebSocket upgrade ---
  if (path === "/api/agent/register" && method === "POST") {
    const body = await readJson<{
      join_token?: string;
      label?: string;
      flag_emoji?: string;
      region_badge?: string;
      base_domain?: string;
      landing_host?: string;
      edge_host?: string;
      console_version?: string;
    }>(request);
    const joinTok = body?.join_token?.trim() || "";
    if (!joinTok) {
      return jsonResponse({ ok: false, error: "缺少 join_token" }, 400);
    }
    const tokHash = await sha256Hex(joinTok);
    const now = nowSec();
    const row = await env.DB.prepare(
      "SELECT cluster_id, label, expires_at, used_at FROM join_tokens WHERE token_hash = ?",
    )
      .bind(tokHash)
      .first<{ cluster_id: string; label: string; expires_at: number; used_at: number }>();
    if (!row || row.used_at > 0 || row.expires_at < now) {
      return jsonResponse({ ok: false, error: "配对码无效或已过期" }, 401);
    }
    const agentToken = randomHex(24);
    const agentHash = await sha256Hex(agentToken);
    const defaultGrace = Number(env.OFFLINE_GRACE_SEC || "120") || 120;
    await env.DB.batch([
      env.DB.prepare("UPDATE join_tokens SET used_at = ? WHERE token_hash = ?").bind(now, tokHash),
      env.DB.prepare(
        "INSERT INTO clusters (cluster_id, label, flag_emoji, region_badge, base_domain, landing_host, edge_host, agent_token_hash, console_version, offline_grace_sec, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(cluster_id) DO UPDATE SET agent_token_hash=excluded.agent_token_hash, label=COALESCE(NULLIF(excluded.label,''), clusters.label), updated_at=excluded.updated_at",
      ).bind(
        row.cluster_id,
        (body?.label || row.label || row.cluster_id).slice(0, 64),
        (body?.flag_emoji || "🌐").slice(0, 8),
        (body?.region_badge || "AUTO").slice(0, 24),
        (body?.base_domain || "").slice(0, 128),
        (body?.landing_host || "").slice(0, 128),
        (body?.edge_host || "").slice(0, 128),
        agentHash,
        (body?.console_version || "").slice(0, 32),
        defaultGrace,
        now,
        now,
      ),
    ]);
    await appendAudit(env, "info", row.cluster_id, "register", `集群 ${row.cluster_id} 完成配对接入`, "agent");
    return jsonResponse({
      ok: true,
      cluster_id: row.cluster_id,
      agent_token: agentToken,
      hub_url: url.origin,
    });
  }

  if (path === "/agent/ws" && method === "GET") {
    const clusterId = (url.searchParams.get("cluster_id") || "").trim().toLowerCase();
    if (!CLUSTER_ID_RE.test(clusterId)) {
      return jsonResponse({ ok: false, error: "cluster_id 无效" }, 400);
    }
    const authHeader = request.headers.get("Authorization") || "";
    const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
    if (!token) {
      return jsonResponse({ ok: false, error: "缺少 Bearer Token" }, 401);
    }
    const row = await env.DB.prepare(
      "SELECT agent_token_hash FROM clusters WHERE cluster_id = ?",
    )
      .bind(clusterId)
      .first<{ agent_token_hash: string }>();
    if (!row) {
      return jsonResponse({ ok: false, error: "集群未登记" }, 401);
    }
    const suppliedHash = await sha256Hex(token);
    if (!(await timingSafeEqualStr(suppliedHash, row.agent_token_hash))) {
      return jsonResponse({ ok: false, error: "Agent Token 无效" }, 401);
    }
    const stub = getClusterStub(env, clusterId);
    const forwardUrl = new URL(request.url);
    forwardUrl.searchParams.set("cluster_id", clusterId);
    return stub.fetch(new Request(forwardUrl.toString(), request));
  }

  // --- All remaining /api/* endpoints require authenticated admin session ---
  const needCsrf = method !== "GET" && method !== "HEAD";
  const auth = await requireAuth(env, request, needCsrf);
  if ("error" in auth) return auth.error;
  const actor = auth.session.username;

  if (path === "/api/fleet" && method === "GET") {
    const gRow = await env.DB.prepare(
      "SELECT revision, updated_at, updated_by FROM global_settings WHERE id = 1",
    ).first<{ revision: number; updated_at: number; updated_by: string }>();
    const clusterRows = await env.DB.prepare(
      `SELECT c.cluster_id, c.label, c.flag_emoji, c.region_badge, c.base_domain,
              c.landing_host, c.edge_host, c.console_version, c.relays_configured,
              c.maintenance_muted, c.offline_grace_sec, c.online, c.last_seen_at,
              c.last_disconnect_at, c.last_alerted_at, c.applied_config_rev,
              s.overview_json, s.update_json, s.updated_at AS snapshot_updated_at,
              o.revision AS override_rev
       FROM clusters c
       LEFT JOIN cluster_snapshots s ON c.cluster_id = s.cluster_id
       LEFT JOIN cluster_overrides o ON c.cluster_id = o.cluster_id
       ORDER BY c.created_at ASC`,
    ).all<Record<string, unknown>>();

    const gRev = gRow?.revision ?? 1;
    const clusters = (clusterRows.results ?? []).map((r) => {
      let overview: unknown = {};
      let update: unknown = {};
      try {
        overview = JSON.parse(String(r.overview_json || "{}"));
      } catch {
        overview = {};
      }
      try {
        update = JSON.parse(String(r.update_json || "{}"));
      } catch {
        update = {};
      }
      const oRev = Number(r.override_rev || 0);
      const targetRev = gRev * 10000 + oRev;
      return {
        cluster_id: r.cluster_id,
        label: r.label,
        flag_emoji: r.flag_emoji,
        region_badge: r.region_badge,
        base_domain: r.base_domain,
        landing_host: r.landing_host,
        edge_host: r.edge_host,
        console_version: r.console_version,
        relays_configured: r.relays_configured,
        maintenance_muted: Boolean(r.maintenance_muted),
        offline_grace_sec: r.offline_grace_sec,
        online: Boolean(r.online),
        last_seen_at: r.last_seen_at,
        last_disconnect_at: r.last_disconnect_at,
        last_alerted_at: r.last_alerted_at,
        applied_config_rev: r.applied_config_rev,
        target_config_rev: targetRev,
        config_synced: Number(r.applied_config_rev || 0) >= targetRev,
        snapshot_updated_at: r.snapshot_updated_at || 0,
        overview,
        update,
      };
    });

    const auditRows = await env.DB.prepare(
      "SELECT id, level, cluster_id, event_type, message, actor, created_at FROM audit_events ORDER BY id DESC LIMIT 30",
    ).all<Record<string, unknown>>();

    return jsonResponse({
      ok: true,
      global_revision: gRev,
      global_updated_at: gRow?.updated_at ?? 0,
      clusters,
      audit_events: auditRows.results ?? [],
    });
  }

  if (path === "/api/clusters" && method === "POST") {
    const body = await readJson<{
      cluster_id?: string;
      label?: string;
      flag_emoji?: string;
      region_badge?: string;
      base_domain?: string;
      landing_host?: string;
      edge_host?: string;
      offline_grace_sec?: number;
    }>(request);
    const clusterId = (body?.cluster_id || "").trim().toLowerCase();
    if (!CLUSTER_ID_RE.test(clusterId)) {
      return jsonResponse({ ok: false, error: "cluster_id 须为 1..24 位小写字母/数字/_/-" }, 400);
    }
    const label = (body?.label || clusterId.toUpperCase()).trim().slice(0, 64);
    const flagEmoji = (body?.flag_emoji || "🌐").trim().slice(0, 8);
    const regionBadge = (body?.region_badge || "AUTO").trim().slice(0, 24);
    const baseDomain = (body?.base_domain || "").trim().toLowerCase().slice(0, 128);
    const landingHost = (body?.landing_host || "").trim().toLowerCase().slice(0, 128);
    const edgeHost = (body?.edge_host || "").trim().toLowerCase().slice(0, 128);
    const defaultGrace = Number(env.OFFLINE_GRACE_SEC || "120") || 120;
    const graceSec = Math.max(15, Math.min(3600, Number(body?.offline_grace_sec || defaultGrace) || defaultGrace));

    const existing = await env.DB.prepare("SELECT cluster_id FROM clusters WHERE cluster_id = ?")
      .bind(clusterId)
      .first();
    if (existing) {
      return jsonResponse({ ok: false, error: `集群 ${clusterId} 已存在` }, 409);
    }

    const agentToken = randomHex(24);
    const agentHash = await sha256Hex(agentToken);
    const joinToken = randomHex(18);
    const joinHash = await sha256Hex(joinToken);
    const now = nowSec();
    await env.DB.batch([
      env.DB.prepare(
        "INSERT INTO clusters (cluster_id, label, flag_emoji, region_badge, base_domain, landing_host, edge_host, agent_token_hash, offline_grace_sec, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
      ).bind(
        clusterId,
        label,
        flagEmoji,
        regionBadge,
        baseDomain,
        landingHost,
        edgeHost,
        agentHash,
        graceSec,
        now,
        now,
      ),
      env.DB.prepare(
        "INSERT INTO join_tokens (token_hash, cluster_id, label, expires_at, used_at, created_at) VALUES (?, ?, ?, ?, 0, ?)",
      ).bind(joinHash, clusterId, label, now + 86400, now),
    ]);
    await appendAudit(env, "info", clusterId, "create_cluster", `新增集群 ${label} (${clusterId})`, actor);

    const tomlSnippet = `[hub]
enabled = true
url = "${url.origin}"
cluster_id = "${clusterId}"
agent_token = "${agentToken}"
heartbeat_sec = 30`;

    return jsonResponse({
      ok: true,
      cluster_id: clusterId,
      agent_token: agentToken,
      join_token: joinToken,
      join_expires_at: now + 86400,
      toml_snippet: tomlSnippet,
    });
  }

  // /api/clusters/:id/...
  const clusterMatch = path.match(/^\/api\/clusters\/([a-z0-9][a-z0-9_-]{0,23})(?:\/(.*))?$/);
  if (clusterMatch) {
    const clusterId = clusterMatch[1];
    const sub = clusterMatch[2] || "";

    if (sub === "" && method === "DELETE") {
      const stub = getClusterStub(env, clusterId);
      await stub.disconnectAgent();
      await env.DB.batch([
        env.DB.prepare("DELETE FROM cluster_client_profiles WHERE cluster_id = ?").bind(clusterId),
        env.DB.prepare("DELETE FROM cluster_snapshots WHERE cluster_id = ?").bind(clusterId),
        env.DB.prepare("DELETE FROM cluster_overrides WHERE cluster_id = ?").bind(clusterId),
        env.DB.prepare("DELETE FROM join_tokens WHERE cluster_id = ?").bind(clusterId),
        env.DB.prepare("DELETE FROM clusters WHERE cluster_id = ?").bind(clusterId),
      ]);
      await appendAudit(env, "warn", clusterId, "delete_cluster", `已移除集群 ${clusterId}`, actor);
      return jsonResponse({ ok: true, deleted: clusterId });
    }

    if (sub === "rotate-token" && method === "POST") {
      const agentToken = randomHex(24);
      const agentHash = await sha256Hex(agentToken);
      const res = await env.DB.prepare(
        "UPDATE clusters SET agent_token_hash = ?, online = 0, updated_at = ? WHERE cluster_id = ?",
      )
        .bind(agentHash, nowSec(), clusterId)
        .run();
      if (!res.meta.changes) return jsonResponse({ ok: false, error: "集群不存在" }, 404);
      await getClusterStub(env, clusterId).disconnectAgent();
      await appendAudit(env, "warn", clusterId, "rotate_token", `已轮换集群 ${clusterId} Agent Token`, actor);
      return jsonResponse({ ok: true, cluster_id: clusterId, agent_token: agentToken });
    }

    if (sub === "maintenance" && method === "POST") {
      const body = await readJson<{ maintenance_muted?: boolean; offline_grace_sec?: number }>(request);
      const row = await env.DB.prepare(
        "SELECT maintenance_muted, offline_grace_sec FROM clusters WHERE cluster_id = ?",
      )
        .bind(clusterId)
        .first<{ maintenance_muted: number; offline_grace_sec: number }>();
      if (!row) return jsonResponse({ ok: false, error: "集群不存在" }, 404);
      const muted =
        body?.maintenance_muted !== undefined ? (body.maintenance_muted ? 1 : 0) : row.maintenance_muted;
      const grace =
        body?.offline_grace_sec !== undefined
          ? Math.max(15, Math.min(3600, Math.floor(Number(body.offline_grace_sec) || 120)))
          : row.offline_grace_sec;
      await env.DB.prepare(
        "UPDATE clusters SET maintenance_muted = ?, offline_grace_sec = ?, updated_at = ? WHERE cluster_id = ?",
      )
        .bind(muted, grace, nowSec(), clusterId)
        .run();
      await appendAudit(
        env,
        "info",
        clusterId,
        "maintenance",
        `更新维护静默=${Boolean(muted)} 防抖=${grace}s`,
        actor,
      );
      return jsonResponse({ ok: true, maintenance_muted: Boolean(muted), offline_grace_sec: grace });
    }

    if (sub === "overview" && method === "GET") {
      const stub = getClusterStub(env, clusterId);
      const res = await stub.sendCommand("get_overview", JSON.stringify({ include_nodes: true }), 12_000);
      if (res.ok) {
        return jsonResponse({ ok: true, live: true, data: res.data_json ? JSON.parse(res.data_json) : {} });
      }
      const snap = await env.DB.prepare(
        "SELECT overview_json, updated_at FROM cluster_snapshots WHERE cluster_id = ?",
      )
        .bind(clusterId)
        .first<{ overview_json: string; updated_at: number }>();
      if (snap?.overview_json && snap.overview_json !== "{}") {
        return jsonResponse({
          ok: true,
          live: false,
          snapshot_updated_at: snap.updated_at,
          warning: res.error,
          data: JSON.parse(snap.overview_json),
        });
      }
      return jsonResponse({ ok: false, error: res.error || "暂无快照" }, 502);
    }

    if (sub === "history" && method === "GET") {
      const range = url.searchParams.get("range") === "7d" ? "7d" : "24h";
      const res = await getClusterStub(env, clusterId).sendCommand("get_history", JSON.stringify({ range }), 12_000);
      if (!res.ok) return jsonResponse({ ok: false, error: res.error }, 502);
      const data = res.data_json ? (JSON.parse(res.data_json) as Record<string, unknown>) : {};
      return jsonResponse({ ok: true, range, ...data });
    }

    if (sub === "logs" && method === "GET") {
      const source = url.searchParams.get("source") || "anti-cn-guard";
      const lines = Math.max(10, Math.min(300, Number(url.searchParams.get("lines") || "100") || 100));
      const res = await getClusterStub(env, clusterId).sendCommand("get_logs", JSON.stringify({ source, lines }), 15_000);
      if (!res.ok) return jsonResponse({ ok: false, error: res.error }, 502);
      const data = res.data_json ? (JSON.parse(res.data_json) as Record<string, unknown>) : {};
      return jsonResponse({ ok: true, ...data });
    }

    const actionMatch = sub.match(/^actions\/([a-z-]+)$/);
    if (actionMatch && method === "POST") {
      const action = actionMatch[1];
      if (!ALLOWED_ACTIONS.has(action)) {
        return jsonResponse({ ok: false, error: `不支持的操作: ${action}` }, 400);
      }
      const res = await getClusterStub(env, clusterId).sendCommand("run_action", JSON.stringify({ action }), 90_000);
      if (!res.ok) return jsonResponse({ ok: false, error: res.error }, 502);
      await appendAudit(env, "info", clusterId, "action", `触发操作 ${action}`, actor);
      const data = res.data_json ? (JSON.parse(res.data_json) as Record<string, unknown>) : {};
      return jsonResponse({ ok: true, ...data });
    }

    if (sub === "ledger" && method === "POST") {
      const body = await readJson<Record<string, unknown>>(request);
      const nodeId = typeof body?.node_id === "string" ? body.node_id.trim() : "";
      if (!nodeId) {
        return jsonResponse({ ok: false, error: "缺少必要字段 node_id" }, 400);
      }
      const res = await getClusterStub(env, clusterId).sendCommand(
        "update_ledger_config",
        JSON.stringify({ ...body, node_id: nodeId }),
        15_000,
      );
      if (!res.ok) return jsonResponse({ ok: false, error: res.error || "账本校准失败" }, 502);
      await appendAudit(env, "info", clusterId, "ledger_calibrate", `校准节点 ${nodeId} 流量配额`, actor);
      const data = res.data_json ? (JSON.parse(res.data_json) as Record<string, unknown>) : {};
      return jsonResponse({ ok: true, ...data });
    }

    if (sub === "update/check" && method === "POST") {
      const res = await getClusterStub(env, clusterId).sendCommand("update_check", "{}", 25_000);
      if (!res.ok) return jsonResponse({ ok: false, error: res.error }, 502);
      return jsonResponse({ ok: true, update: res.data_json ? JSON.parse(res.data_json) : {} });
    }

    if (sub === "update/apply" && method === "POST") {
      const body = await readJson<{ target_version?: string; force?: boolean }>(request);
      const target = body?.target_version?.trim() || "";
      if (target && !VERSION_TAG_RE.test(target)) {
        return jsonResponse({ ok: false, error: "版本号格式非法（须为 vX.Y.Z）" }, 400);
      }
      const res = await getClusterStub(env, clusterId).sendCommand(
        "update_apply",
        JSON.stringify({ target_version: target || null, force: Boolean(body?.force), requested_by: actor }),
        20_000,
      );
      if (!res.ok) return jsonResponse({ ok: false, error: res.error }, 502);
      await appendAudit(
        env,
        "info",
        clusterId,
        "update_apply",
        `触发自更新 ${target || "latest"}`,
        actor,
      );
      return jsonResponse({ ok: true, update: res.data_json ? JSON.parse(res.data_json) : {} }, 202);
    }
  }

  if (path === "/api/fleet/update/apply" && method === "POST") {
    const body = await readJson<{ target_version?: string; force?: boolean; cluster_ids?: string[] }>(request);
    const target = body?.target_version?.trim() || "";
    if (target && !VERSION_TAG_RE.test(target)) {
      return jsonResponse({ ok: false, error: "版本号格式非法（须为 vX.Y.Z）" }, 400);
    }
    const ids =
      Array.isArray(body?.cluster_ids) && body.cluster_ids.length > 0
        ? body.cluster_ids.filter((id) => CLUSTER_ID_RE.test(id))
        : await listAllClusterIds(env);
    const results = await Promise.all(
      ids.map(async (cid) => {
        const res = await getClusterStub(env, cid).sendCommand(
          "update_apply",
          JSON.stringify({ target_version: target || null, force: Boolean(body?.force), requested_by: actor }),
          20_000,
        );
        return { cluster_id: cid, ok: res.ok, error: res.error };
      }),
    );
    await appendAudit(
      env,
      "info",
      "",
      "fleet_update",
      `批量升级 ${ids.join(",")} -> ${target || "latest"}`,
      actor,
    );
    return jsonResponse({ ok: true, results }, 202);
  }

  // --- Global settings & per-cluster overlay ---
  if (path === "/api/settings/global" && method === "GET") {
    const row = await env.DB.prepare(
      "SELECT revision, settings_json, updated_at, updated_by FROM global_settings WHERE id = 1",
    ).first<{ revision: number; settings_json: string; updated_at: number; updated_by: string }>();
    let parsed: unknown = {};
    try {
      parsed = JSON.parse(row?.settings_json || "{}");
    } catch {
      parsed = {};
    }
    return jsonResponse({
      ok: true,
      revision: row?.revision ?? 1,
      updated_at: row?.updated_at ?? 0,
      updated_by: row?.updated_by ?? "",
      settings: normalizePersonalSettings(parsed),
    });
  }

  if (path === "/api/settings/global" && method === "POST") {
    const body = await readJson<Record<string, unknown>>(request);
    if (!body) return jsonResponse({ ok: false, error: "请求体必须为 JSON" }, 400);
    try {
      const normalized = normalizePersonalSettings(body);
      const rev = await bumpGlobalRevision(env, actor);
      await env.DB.prepare(
        "UPDATE global_settings SET settings_json = ? WHERE id = 1",
      )
        .bind(JSON.stringify(normalized))
        .run();
      await appendAudit(env, "info", "", "settings_global", `保存全局配置 (rev ${rev})`, actor);
      const ids = await listAllClusterIds(env);
      const syncResults = await pushSyncToClusters(env, ids);
      if (ctx) ctx.waitUntil(pushSubSnapshotsToOnlineClusters(env, url.origin, ids));
      return jsonResponse({
        ok: true,
        revision: rev,
        settings: normalized,
        sync: syncResults,
      });
    } catch (err) {
      return jsonResponse({ ok: false, error: err instanceof Error ? err.message : "校验失败" }, 400);
    }
  }

  const ovMatch = path.match(/^\/api\/settings\/clusters\/([a-z0-9][a-z0-9_-]{0,23})$/);
  if (ovMatch) {
    const clusterId = ovMatch[1];
    if (method === "GET") {
      const gRow = await env.DB.prepare("SELECT settings_json FROM global_settings WHERE id = 1").first<{
        settings_json: string;
      }>();
      const oRow = await env.DB.prepare(
        "SELECT revision, override_json, updated_at, updated_by FROM cluster_overrides WHERE cluster_id = ?",
      )
        .bind(clusterId)
        .first<{ revision: number; override_json: string; updated_at: number; updated_by: string }>();
      const globalSettings = normalizePersonalSettings(JSON.parse(gRow?.settings_json || "{}"));
      const override = normalizeClusterOverride(JSON.parse(oRow?.override_json || "{}"));
      const effective = mergeClusterSettings(globalSettings, override);
      return jsonResponse({
        ok: true,
        cluster_id: clusterId,
        revision: oRow?.revision ?? 0,
        updated_at: oRow?.updated_at ?? 0,
        override,
        effective,
      });
    }

    if (method === "POST") {
      const exists = await env.DB.prepare("SELECT cluster_id FROM clusters WHERE cluster_id = ?")
        .bind(clusterId)
        .first();
      if (!exists) return jsonResponse({ ok: false, error: "集群不存在" }, 404);
      const body = await readJson<Record<string, unknown>>(request);
      if (!body) return jsonResponse({ ok: false, error: "请求体必须为 JSON" }, 400);
      try {
        const override = normalizeClusterOverride(body);
        const gRow = await env.DB.prepare("SELECT settings_json FROM global_settings WHERE id = 1").first<{
          settings_json: string;
        }>();
        const globalSettings = normalizePersonalSettings(JSON.parse(gRow?.settings_json || "{}"));
        const effective = mergeClusterSettings(globalSettings, override);
        const ts = nowSec();
        await env.DB.prepare(
          "INSERT INTO cluster_overrides (cluster_id, revision, override_json, updated_at, updated_by) VALUES (?, 1, ?, ?, ?) ON CONFLICT(cluster_id) DO UPDATE SET revision = cluster_overrides.revision + 1, override_json = excluded.override_json, updated_at = excluded.updated_at, updated_by = excluded.updated_by",
        )
          .bind(clusterId, JSON.stringify(override), ts, actor)
          .run();
        await appendAudit(env, "info", clusterId, "settings_override", `更新集群 ${clusterId} 覆写配置`, actor);
        const [sync] = await pushSyncToClusters(env, [clusterId]);
        if (ctx) ctx.waitUntil(pushSubSnapshotsToOnlineClusters(env, url.origin, [clusterId]));
        return jsonResponse({ ok: true, cluster_id: clusterId, override, effective, sync });
      } catch (err) {
        return jsonResponse({ ok: false, error: err instanceof Error ? err.message : "校验失败" }, 400);
      }
    }

    if (method === "DELETE") {
      await env.DB.prepare("DELETE FROM cluster_overrides WHERE cluster_id = ?").bind(clusterId).run();
      await appendAudit(env, "info", clusterId, "settings_override_reset", `清空集群 ${clusterId} 覆写（恢复继承全局）`, actor);
      const [sync] = await pushSyncToClusters(env, [clusterId]);
      if (ctx) ctx.waitUntil(pushSubSnapshotsToOnlineClusters(env, url.origin, [clusterId]));
      return jsonResponse({ ok: true, cluster_id: clusterId, sync });
    }
  }

  // --- Global AI routes ---
  if (path === "/api/ai-routes" && method === "GET") {
    const rows = await env.DB.prepare(
      "SELECT domain, route, locked, ignored, rtt_ms, process, evidence, winner_reason, bench_json, source_cluster, first_seen, updated_at FROM ai_routes ORDER BY domain ASC",
    ).all<Record<string, unknown>>();
    const domains: Record<string, unknown> = {};
    const ignored: string[] = [];
    for (const r of rows.results ?? []) {
      if (r.ignored) ignored.push(String(r.domain));
      else {
        let bench: unknown = null;
        if (typeof r.bench_json === "string" && r.bench_json.trim() && r.bench_json.trim() !== "null") {
          try {
            bench = JSON.parse(r.bench_json);
          } catch {
            bench = null;
          }
        }
        domains[String(r.domain)] = {
          route: r.route,
          locked: Boolean(r.locked),
          rtt_ms: r.rtt_ms,
          process: r.process,
          evidence: r.evidence,
          winner_reason: r.winner_reason,
          bench,
          source_cluster: r.source_cluster,
          first_seen: r.first_seen,
          updated_at: r.updated_at,
        };
      }
    }
    return jsonResponse({ ok: true, ai_routes: { domains, ignored } });
  }

  if (path === "/api/ai-routes/upsert" && method === "POST") {
    const body = await readJson<{ domain?: string; route?: string; locked?: boolean }>(request);
    const domain = normalizeDomain(body?.domain || "");
    const route = (body?.route || "").trim();
    if (!isValidDomain(domain, false)) {
      return jsonResponse({ ok: false, error: `非法域名: ${body?.domain || ""}` }, 400);
    }
    if (!ALLOWED_AI_ROUTES.has(route)) {
      return jsonResponse({ ok: false, error: `不支持的路由策略: ${route}` }, 400);
    }
    const ts = nowSec();
    await env.DB.prepare(
      "INSERT INTO ai_routes (domain, route, locked, ignored, rtt_ms, process, evidence, winner_reason, bench_json, source_cluster, first_seen, updated_at) VALUES (?, ?, ?, 0, 0, 'hub', 'manual', 'hub_manual', 'null', 'hub', ?, ?) ON CONFLICT(domain) DO UPDATE SET route=excluded.route, locked=excluded.locked, ignored=0, updated_at=excluded.updated_at",
    )
      .bind(domain, route, body?.locked !== false ? 1 : 0, ts, ts)
      .run();
    const rev = await bumpGlobalRevision(env, actor);
    await appendAudit(env, "info", "", "ai_route_upsert", `AI 路由 ${domain} -> ${route}`, actor);
    const sync = await pushSyncToClusters(env, await listAllClusterIds(env));
    if (ctx) ctx.waitUntil(pushSubSnapshotsToOnlineClusters(env, url.origin));
    return jsonResponse({ ok: true, domain, route, revision: rev, sync });
  }

  if (path === "/api/ai-routes/unignore" && method === "POST") {
    const body = await readJson<{ domain?: string }>(request);
    const domain = normalizeDomain(body?.domain || "");
    await env.DB.prepare("DELETE FROM ai_routes WHERE domain = ? AND ignored = 1").bind(domain).run();
    await bumpGlobalRevision(env, actor);
    const sync = await pushSyncToClusters(env, await listAllClusterIds(env));
    if (ctx) ctx.waitUntil(pushSubSnapshotsToOnlineClusters(env, url.origin));
    return jsonResponse({ ok: true, domain, sync });
  }

  const aiDelMatch = path.match(/^\/api\/ai-routes\/([^/]+)$/);
  if (aiDelMatch && method === "DELETE") {
    const domain = normalizeDomain(decodeURIComponent(aiDelMatch[1]));
    const ignore = url.searchParams.get("ignore") === "true" || url.searchParams.get("ignore") === "1";
    const ts = nowSec();
    if (ignore) {
      await env.DB.prepare(
        "INSERT INTO ai_routes (domain, route, locked, ignored, first_seen, updated_at) VALUES (?, 'landing_first', 0, 1, ?, ?) ON CONFLICT(domain) DO UPDATE SET ignored=1, updated_at=excluded.updated_at",
      )
        .bind(domain, ts, ts)
        .run();
    } else {
      await env.DB.prepare("DELETE FROM ai_routes WHERE domain = ?").bind(domain).run();
    }
    await bumpGlobalRevision(env, actor);
    await appendAudit(env, "info", "", "ai_route_delete", `${ignore ? "忽略" : "删除"} AI 域名 ${domain}`, actor);
    const sync = await pushSyncToClusters(env, await listAllClusterIds(env));
    if (ctx) ctx.waitUntil(pushSubSnapshotsToOnlineClusters(env, url.origin));
    return jsonResponse({ ok: true, domain, ignore, sync });
  }

  // --- Region Domain Rules (Strict region isolation per-domain pinning) ---
  if (path === "/api/region-rules" && method === "GET") {
    const { allClusters } = await loadSubDataFromDb(env);
    const onlineByCluster = new Map(allClusters.map((c) => [c.cluster_id, c.online]));
    const zones = discoverRegionZones(allClusters).map((z) => ({
      ...z,
      online: Boolean(onlineByCluster.get(z.cluster_id)),
    }));
    const rows = await env.DB.prepare(
      "SELECT domain, zone_id, lane, note, updated_at, updated_by FROM region_domain_rules ORDER BY zone_id ASC, domain ASC",
    ).all<{
      domain: string;
      zone_id: string;
      lane: string;
      note: string;
      updated_at: number;
      updated_by: string;
    }>();
    return jsonResponse({ ok: true, zones, rules: rows.results ?? [] });
  }

  if (path === "/api/region-rules/upsert" && method === "POST") {
    const body = await readJson<{
      domain?: string;
      domains?: string[] | string;
      zone_id?: string;
      lane?: string;
      note?: string;
    }>(request);
    if (!body) return jsonResponse({ ok: false, error: "请求体必须为 JSON" }, 400);

    const { allClusters } = await loadSubDataFromDb(env);
    if (allClusters.length === 0) {
      return jsonResponse({ ok: false, error: "尚无已同步客户端凭据的集群，请先完成 Agent 同步" }, 400);
    }
    const zones = discoverRegionZones(allClusters);
    const zoneId = (body.zone_id || "").trim().toLowerCase();
    if (!zones.some((z) => z.zone_id === zoneId)) {
      return jsonResponse({ ok: false, error: `未知区域专区: ${body.zone_id || ""}` }, 400);
    }
    const lane = (body.lane || "auto").trim().toLowerCase();
    if (!ALLOWED_REGION_LANES.has(lane)) {
      return jsonResponse({ ok: false, error: `不支持的通道: ${body.lane || ""}（仅支持 auto / ai / media）` }, 400);
    }
    const note = String(body.note || "").trim().slice(0, 120);

    const rawList: string[] = [];
    if (Array.isArray(body.domains)) {
      for (const item of body.domains) rawList.push(String(item || ""));
    } else if (typeof body.domains === "string") {
      rawList.push(...body.domains.split(/[\r\n,]+/));
    }
    if (typeof body.domain === "string" && body.domain.trim()) {
      rawList.push(...body.domain.split(/[\r\n,]+/));
    }
    const cleanedInputs = Array.from(
      new Set(rawList.map((s) => s.trim()).filter(Boolean)),
    );
    if (cleanedInputs.length === 0) {
      return jsonResponse({ ok: false, error: "请填写至少一个域名" }, 400);
    }
    if (cleanedInputs.length > 200) {
      return jsonResponse({ ok: false, error: "单次最多提交 200 个域名" }, 400);
    }

    const validDomains: string[] = [];
    const seen = new Set<string>();
    for (const raw of cleanedInputs) {
      const check = await validateAiReportDomainAcrossFleet(env, raw, url.origin);
      if (!check.ok) {
        return jsonResponse({ ok: false, error: `${raw}: ${check.error}` }, 400);
      }
      if (!seen.has(check.domain)) {
        seen.add(check.domain);
        validDomains.push(check.domain);
      }
    }

    const ts = nowSec();
    await env.DB.batch(
      validDomains.map((dom) =>
        env.DB.prepare(
          "INSERT INTO region_domain_rules (domain, zone_id, lane, note, updated_at, updated_by) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(domain) DO UPDATE SET zone_id = excluded.zone_id, lane = excluded.lane, note = excluded.note, updated_at = excluded.updated_at, updated_by = excluded.updated_by",
        ).bind(dom, zoneId, lane, note, ts, actor),
      ),
    );
    await appendAudit(
      env,
      "info",
      "",
      "region_rule_upsert",
      `区域分流绑定 ${validDomains.length} 项 -> ${zoneId} (${lane})`,
      actor,
    );
    return jsonResponse({
      ok: true,
      upserted: validDomains,
      count: validDomains.length,
      zone_id: zoneId,
      lane,
    });
  }

  const regionDelMatch = path.match(/^\/api\/region-rules\/([^/]+)$/);
  if (regionDelMatch && method === "DELETE") {
    const domain = normalizeDomain(decodeURIComponent(regionDelMatch[1]));
    if (!domain) {
      return jsonResponse({ ok: false, error: "域名无效" }, 400);
    }
    await env.DB.prepare("DELETE FROM region_domain_rules WHERE domain = ?").bind(domain).run();
    await appendAudit(env, "info", "", "region_rule_delete", `删除区域分流规则 ${domain}`, actor);
    return jsonResponse({ ok: true, domain });
  }

  // --- Subscriptions admin endpoints (Stage 2) ---
  if (path === "/api/subscriptions" && method === "GET") {
    return jsonResponse({ ok: true, ...(await buildSubscriptionAdminView(env, url.origin)) });
  }

  if (path === "/api/subscriptions/rotate-token" && method === "POST") {
    const body = await readJson<{ profile_name?: string }>(request);
    try {
      const next = await rotateHubSubConfig(env, actor, body?.profile_name);
      await appendAudit(env, "warn", "", "sub_rotate_token", `轮换融合订阅 Token（名称=${next.profile_name}）`, actor);
      if (ctx) ctx.waitUntil(pushSubSnapshotsToOnlineClusters(env, url.origin));
      return jsonResponse({ ok: true, ...(await buildSubscriptionAdminView(env, url.origin)) });
    } catch (err) {
      return jsonResponse({ ok: false, error: err instanceof Error ? err.message : "轮换失败" }, 400);
    }
  }

  if (path === "/api/subscriptions/push-snapshots" && method === "POST") {
    const results = await pushSubSnapshotsToOnlineClusters(env, url.origin);
    const okCount = results.filter((r) => r.ok).length;
    await appendAudit(env, "info", "", "sub_push_snapshots", `推送本地兜底订阅快照: ${okCount}/${results.length} 成功`, actor);
    return jsonResponse({ ok: true, results });
  }

  // --- Client Gateway admin endpoints (Stage 3) ---
  if (path === "/api/client-gateway" && method === "GET") {
    const [cfgInfo, telemetry] = await Promise.all([
      buildClientGatewayConfigJson(env, url.origin),
      getHubCfTelemetrySummary(env),
    ]);
    return jsonResponse({
      ok: true,
      client_token: cfgInfo.token,
      hub_url: url.origin,
      updated_at: cfgInfo.updated_at,
      updated_by: cfgInfo.updated_by,
      client_config: cfgInfo.config,
      cf_telemetry: telemetry,
    });
  }

  if (path === "/api/client-gateway/rotate-token" && method === "POST") {
    await rotateHubClientConfig(env, actor);
    await appendAudit(env, "warn", "", "client_rotate_token", "轮换 macOS 网关客户端 Bearer Token", actor);
    const [cfgInfo, telemetry] = await Promise.all([
      buildClientGatewayConfigJson(env, url.origin),
      getHubCfTelemetrySummary(env),
    ]);
    return jsonResponse({
      ok: true,
      client_token: cfgInfo.token,
      hub_url: url.origin,
      updated_at: cfgInfo.updated_at,
      updated_by: cfgInfo.updated_by,
      client_config: cfgInfo.config,
      cf_telemetry: telemetry,
    });
  }

  // --- Notify endpoints ---
  if (path === "/api/notify" && method === "GET") {
    return jsonResponse({ ok: true, notify: await getNotifyView(env) });
  }

  if (path === "/api/notify" && method === "POST") {
    const body = await readJson<Record<string, unknown>>(request);
    if (!body) return jsonResponse({ ok: false, error: "请求体必须为 JSON" }, 400);
    try {
      const view = await saveNotifyConfig(env, body, actor);
      await appendAudit(env, "info", "", "notify_save", `更新全局告警渠道: ${view.provider}`, actor);
      return jsonResponse({ ok: true, notify: view });
    } catch (err) {
      return jsonResponse({ ok: false, error: err instanceof Error ? err.message : "保存失败" }, 400);
    }
  }

  if (path === "/api/notify/test" && method === "POST") {
    const res = await sendHubNotification(
      env,
      "🔔 Kuroshio Hub 测试告警",
      `发送者：${actor}\n时间：${new Date().toISOString()}`,
    );
    if (!res.sent) return jsonResponse({ ok: false, error: res.message }, 502);
    return jsonResponse({ ok: true, message: res.message, notify: await getNotifyView(env) });
  }

  return jsonResponse({ ok: false, error: "Not Found" }, 404);
}

export default {
  async fetch(request: Request, env: HubEnv, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(request.url);
    try {
      if (url.pathname.startsWith("/sub/") || url.pathname.startsWith("/rules/")) {
        return await handlePublicSubOrRules(request, env, url);
      }
      if (url.pathname.startsWith("/client/")) {
        return await handleClientGatewayApi(request, env, url, ctx);
      }
      if (url.pathname.startsWith("/api/") || url.pathname === "/agent/ws") {
        return await handleApi(request, env, url, ctx);
      }
      const assetResp = await env.ASSETS.fetch(request);
      const ct = assetResp.headers.get("content-type") || "";
      if (ct.includes("text/html")) {
        const headers = new Headers(assetResp.headers);
        headers.set(
          "Content-Security-Policy",
          "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'",
        );
        headers.set("Cache-Control", "no-store");
        headers.set("X-Frame-Options", "DENY");
        headers.set("X-Content-Type-Options", "nosniff");
        headers.set("Referrer-Policy", "no-referrer");
        return new Response(assetResp.body, {
          status: assetResp.status,
          statusText: assetResp.statusText,
          headers,
        });
      }
      return assetResp;
    } catch (err) {
      console.error(
        JSON.stringify({
          msg: "unhandled_worker_error",
          path: url.pathname,
          method: request.method,
          error: err instanceof Error ? err.message : String(err),
        }),
      );
      return jsonResponse({ ok: false, error: "内部服务异常" }, 500);
    }
  },
} satisfies ExportedHandler<HubEnv>;
