import { DurableObject } from "cloudflare:workers";
import { sendHubNotification, type HubEnv } from "./notify";
import {
  mergeClusterSettings,
  normalizeClusterOverride,
  normalizePersonalSettings,
  type PartialClusterOverride,
} from "./settings_merge";
import {
  buildFallbackSnapshotPayload,
  saveEncryptedClientProfile,
} from "./subscriptions";

interface WsAttachment {
  clusterId: string;
  connId: string;
  connectedAt: number;
}

interface PendingRpc {
  resolve: (value: { ok: boolean; data_json?: string; error?: string }) => void;
  timer: ReturnType<typeof setTimeout>;
}

interface AgentMessage {
  type?: string;
  id?: string;
  ok?: boolean;
  data?: unknown;
  error?: string;
  console_version?: string;
  relays_configured?: number;
  applied_config_rev?: number;
  overview?: unknown;
  update?: unknown;
  settings?: unknown;
  client_profile?: unknown;
  client_profile_hash?: string;
}

interface SyncBundlePayload {
  revision: number;
  settings: unknown;
  ai_routes: {
    domains: Record<string, unknown>;
    ignored: string[];
  };
}

export async function buildClusterSyncBundle(
  env: HubEnv,
  clusterId: string,
): Promise<SyncBundlePayload> {
  const gRow = await env.DB.prepare(
    "SELECT revision, settings_json FROM global_settings WHERE id = 1",
  ).first<{ revision: number; settings_json: string }>();
  const oRow = await env.DB.prepare(
    "SELECT revision, override_json FROM cluster_overrides WHERE cluster_id = ?",
  )
    .bind(clusterId)
    .first<{ revision: number; override_json: string }>();
  const cRow = await env.DB.prepare(
    "SELECT region_badge FROM clusters WHERE cluster_id = ?",
  )
    .bind(clusterId)
    .first<{ region_badge: string }>();

  let globalRaw: unknown = {};
  let overrideRaw: unknown = {};
  try {
    globalRaw = JSON.parse(gRow?.settings_json || "{}");
  } catch {
    globalRaw = {};
  }
  try {
    overrideRaw = JSON.parse(oRow?.override_json || "{}");
  } catch {
    overrideRaw = {};
  }

  const globalSettings = normalizePersonalSettings(globalRaw);
  const clusterOverride: PartialClusterOverride = normalizeClusterOverride(overrideRaw);
  const effective = mergeClusterSettings(globalSettings, clusterOverride, cRow?.region_badge);

  const aiRows = await env.DB.prepare(
    "SELECT domain, route, locked, ignored, rtt_ms, process, evidence, winner_reason, bench_json, first_seen, updated_at FROM ai_routes ORDER BY domain ASC",
  ).all<{
    domain: string;
    route: string;
    locked: number;
    ignored: number;
    rtt_ms: number;
    process: string;
    evidence: string;
    winner_reason: string;
    bench_json: string;
    first_seen: number;
    updated_at: number;
  }>();

  const domains: Record<string, unknown> = {};
  const ignored: string[] = [];
  for (const r of aiRows.results ?? []) {
    if (r.ignored) {
      ignored.push(r.domain);
    } else {
      let bench: unknown = null;
      try {
        bench = JSON.parse(r.bench_json || "null");
      } catch {
        bench = null;
      }
      domains[r.domain] = {
        route: r.route,
        rtt_ms: r.rtt_ms,
        locked: Boolean(r.locked),
        retest: false,
        process: r.process,
        evidence: r.evidence,
        winner_reason: r.winner_reason,
        bench,
        first_seen: r.first_seen,
        updated_at: r.updated_at,
      };
    }
  }

  const revision = (gRow?.revision ?? 1) * 10000 + (oRow?.revision ?? 0);
  return {
    revision,
    settings: effective,
    ai_routes: { domains, ignored },
  };
}

export class ClusterRoom extends DurableObject<HubEnv> {
  private pending = new Map<string, PendingRpc>();

  constructor(ctx: DurableObjectState, env: HubEnv) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      this.ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS room_state (
          k TEXT PRIMARY KEY,
          v TEXT NOT NULL
        )
      `);
    });
  }

  private getState(key: string): string | null {
    const rows = this.ctx.storage.sql
      .exec<{ v: string }>("SELECT v FROM room_state WHERE k = ?", key)
      .toArray();
    return rows[0]?.v ?? null;
  }

  private setState(key: string, value: string): void {
    this.ctx.storage.sql.exec(
      "INSERT INTO room_state (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
      key,
      value,
    );
  }

  private deleteState(key: string): void {
    this.ctx.storage.sql.exec("DELETE FROM room_state WHERE k = ?", key);
  }

  private getActiveSocket(): WebSocket | null {
    const sockets = this.ctx.getWebSockets();
    if (sockets.length === 0) return null;
    // 取最新连接的 socket
    let best: WebSocket | null = null;
    let bestAt = -1;
    for (const ws of sockets) {
      const att = ws.deserializeAttachment() as WsAttachment | null;
      const at = att?.connectedAt ?? 0;
      if (at >= bestAt) {
        bestAt = at;
        best = ws;
      }
    }
    return best;
  }

  override async fetch(request: Request): Promise<Response> {
    if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
      return new Response("Expected WebSocket Upgrade", { status: 426 });
    }
    const url = new URL(request.url);
    const clusterId = url.searchParams.get("cluster_id")?.trim() || "";
    if (!clusterId) {
      return new Response("Missing cluster_id", { status: 400 });
    }
    if (url.origin && url.origin.startsWith("https://")) {
      this.setState("hub_origin", url.origin);
    }

    // 关闭旧连接，避免同一集群保留僵尸 socket 误触发断连告警
    for (const oldWs of this.ctx.getWebSockets()) {
      try {
        oldWs.close(1000, "replaced");
      } catch {
        // ignore
      }
    }

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    const connId = crypto.randomUUID();
    const now = Date.now();
    this.ctx.acceptWebSocket(server, [clusterId]);
    server.serializeAttachment({
      clusterId,
      connId,
      connectedAt: now,
    } satisfies WsAttachment);
    this.setState("cluster_id", clusterId);
    this.setState("active_conn_id", connId);
    this.deleteState("pending_offline_since");
    await this.ctx.storage.deleteAlarm();

    const nowSec = Math.floor(now / 1000);
    await this.env.DB.prepare(
      "UPDATE clusters SET online = 1, last_seen_at = ?, updated_at = ? WHERE cluster_id = ?",
    )
      .bind(nowSec, nowSec, clusterId)
      .run();

    // 若之前发过失联告警，自动推送恢复通知
    if (this.getState("offline_alerted") === "1") {
      this.deleteState("offline_alerted");
      const cRow = await this.env.DB.prepare(
        "SELECT label FROM clusters WHERE cluster_id = ?",
      )
        .bind(clusterId)
        .first<{ label: string }>();
      const label = cRow?.label || clusterId;
      await this.env.DB.prepare(
        "INSERT INTO audit_events (level, cluster_id, event_type, message, actor, created_at) VALUES ('info', ?, 'online', ?, 'hub', ?)",
      )
        .bind(clusterId, `集群 ${label} (${clusterId}) 已恢复上线`, nowSec)
        .run();
      this.ctx.waitUntil(
        sendHubNotification(
          this.env,
          "✅ Kuroshio Hub 集群恢复上线",
          `集群：${label} (${clusterId})\n时间：${new Date(now).toISOString()}`,
        ),
      );
    }

    console.log(
      JSON.stringify({ msg: "agent_ws_connected", cluster_id: clusterId, conn_id: connId }),
    );
    return new Response(null, { status: 101, webSocket: client });
  }

  override async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
    if (typeof message !== "string") return;
    let parsed: AgentMessage;
    try {
      parsed = JSON.parse(message) as AgentMessage;
    } catch {
      return;
    }

    const att = ws.deserializeAttachment() as WsAttachment | null;
    const clusterId = att?.clusterId || this.getState("cluster_id") || "";
    if (!clusterId) return;

    const nowSec = Math.floor(Date.now() / 1000);

    if (parsed.type === "ping") {
      try {
        ws.send(JSON.stringify({ type: "pong", ts: nowSec }));
      } catch {
        // ignore
      }
      return;
    }

    if (parsed.type === "rpc_res" && parsed.id) {
      const waiter = this.pending.get(parsed.id);
      if (waiter) {
        clearTimeout(waiter.timer);
        this.pending.delete(parsed.id);
        waiter.resolve({
          ok: Boolean(parsed.ok),
          data_json: parsed.data !== undefined ? JSON.stringify(parsed.data) : undefined,
          error: parsed.error,
        });
      }
      return;
    }

    if (parsed.type === "hello" || parsed.type === "heartbeat") {
      const version = typeof parsed.console_version === "string" ? parsed.console_version.slice(0, 32) : "";
      const relaysCount =
        typeof parsed.relays_configured === "number" ? Math.max(0, Math.floor(parsed.relays_configured)) : 0;
      const appliedRev =
        typeof parsed.applied_config_rev === "number" ? Math.max(0, Math.floor(parsed.applied_config_rev)) : 0;

      await this.env.DB.prepare(
        "UPDATE clusters SET online = 1, last_seen_at = ?, updated_at = ?, console_version = COALESCE(NULLIF(?, ''), console_version), relays_configured = ?, applied_config_rev = CASE WHEN ? > 0 THEN ? ELSE applied_config_rev END WHERE cluster_id = ?",
      )
        .bind(nowSec, nowSec, version, relaysCount, appliedRev, appliedRev, clusterId)
        .run();

      if (parsed.overview !== undefined || parsed.update !== undefined || parsed.settings !== undefined) {
        const overviewJson = JSON.stringify(parsed.overview ?? {});
        const updateJson = JSON.stringify(parsed.update ?? {});
        const settingsJson = JSON.stringify(parsed.settings ?? {});
        await this.env.DB.prepare(
          "INSERT INTO cluster_snapshots (cluster_id, overview_json, update_json, settings_json, updated_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT(cluster_id) DO UPDATE SET overview_json = CASE WHEN excluded.overview_json = '{}' THEN cluster_snapshots.overview_json ELSE excluded.overview_json END, update_json = CASE WHEN excluded.update_json = '{}' THEN cluster_snapshots.update_json ELSE excluded.update_json END, settings_json = CASE WHEN excluded.settings_json = '{}' THEN cluster_snapshots.settings_json ELSE excluded.settings_json END, updated_at = excluded.updated_at",
        )
          .bind(clusterId, overviewJson, updateJson, settingsJson, nowSec)
          .run();
      }

      if (parsed.type === "hello") {
        // 阶段 2：接收最小客户端连接凭据，白名单清洗后 AES-256-GCM 加密入库
        if (parsed.client_profile !== undefined) {
          try {
            const pRes = await saveEncryptedClientProfile(
              this.env,
              clusterId,
              parsed.client_profile,
            );
            if (pRes.updated) {
              await this.env.DB.prepare(
                "INSERT INTO audit_events (level, cluster_id, event_type, message, actor, created_at) VALUES ('info', ?, 'profile_sync', ?, 'agent', ?)",
              )
                .bind(clusterId, `客户端凭据已加密同步 (hash=${pRes.profile_hash.slice(0, 12)})`, nowSec)
                .run();
            }
          } catch (err) {
            console.error(
              JSON.stringify({
                msg: "client_profile_sync_failed",
                cluster_id: clusterId,
                error: err instanceof Error ? err.message : String(err),
              }),
            );
          }
        }

        // 建连即检查修订版是否落后，自动推送最新全局+覆写配置与 AI 路由
        try {
          const bundle = await buildClusterSyncBundle(this.env, clusterId);
          if (appliedRev < bundle.revision) {
            ws.send(
              JSON.stringify({
                type: "rpc_req",
                id: crypto.randomUUID(),
                op: "sync_config",
                params: bundle,
              }),
            );
          }
        } catch (err) {
          console.error(
            JSON.stringify({
              msg: "hello_sync_failed",
              cluster_id: clusterId,
              error: err instanceof Error ? err.message : String(err),
            }),
          );
        }

        // 异步推送最新本地兜底订阅快照（失败不阻塞建连）
        const hubOrigin = this.getState("hub_origin") || "";
        if (hubOrigin) {
          this.ctx.waitUntil(
            (async () => {
              try {
                const payload = await buildFallbackSnapshotPayload(this.env, hubOrigin, clusterId);
                if (payload) {
                  await this.pushSubSnapshot(payload);
                }
              } catch (err) {
                console.error(
                  JSON.stringify({
                    msg: "hello_sub_snapshot_failed",
                    cluster_id: clusterId,
                    error: err instanceof Error ? err.message : String(err),
                  }),
                );
              }
            })(),
          );
        }
      }
    }
  }

  private async handleDisconnect(ws: WebSocket): Promise<void> {
    const att = ws.deserializeAttachment() as WsAttachment | null;
    const activeConnId = this.getState("active_conn_id");
    // 旧连接被新连接替换时直接忽略，不误置离线或设告警
    if (att?.connId && activeConnId && att.connId !== activeConnId) {
      return;
    }

    for (const [id, waiter] of this.pending.entries()) {
      clearTimeout(waiter.timer);
      waiter.resolve({ ok: false, error: "集群 Agent 连接已断开" });
      this.pending.delete(id);
    }

    const clusterId = att?.clusterId || this.getState("cluster_id") || "";
    if (!clusterId) return;

    const nowMs = Date.now();
    const nowSec = Math.floor(nowMs / 1000);
    await this.env.DB.prepare(
      "UPDATE clusters SET online = 0, last_disconnect_at = ?, updated_at = ? WHERE cluster_id = ?",
    )
      .bind(nowSec, nowSec, clusterId)
      .run();

    const row = await this.env.DB.prepare(
      "SELECT maintenance_muted, offline_grace_sec FROM clusters WHERE cluster_id = ?",
    )
      .bind(clusterId)
      .first<{ maintenance_muted: number; offline_grace_sec: number }>();

    if (!row || row.maintenance_muted) {
      return;
    }
    const defaultGrace = Number(this.env.OFFLINE_GRACE_SEC || "120") || 120;
    const graceSec = Math.max(15, Math.min(3600, row.offline_grace_sec || defaultGrace));
    this.setState("pending_offline_since", String(nowSec));
    await this.ctx.storage.setAlarm(nowMs + graceSec * 1000);
    console.log(
      JSON.stringify({ msg: "agent_ws_disconnected_alarm_scheduled", cluster_id: clusterId, grace_sec: graceSec }),
    );
  }

  override async webSocketClose(ws: WebSocket): Promise<void> {
    await this.handleDisconnect(ws);
  }

  override async webSocketError(ws: WebSocket): Promise<void> {
    await this.handleDisconnect(ws);
  }

  override async alarm(): Promise<void> {
    const clusterId = this.getState("cluster_id") || "";
    if (!clusterId) return;
    if (this.getActiveSocket()) {
      this.deleteState("pending_offline_since");
      return;
    }
    if (this.getState("offline_alerted") === "1") return;

    const row = await this.env.DB.prepare(
      "SELECT label, maintenance_muted, last_seen_at, online FROM clusters WHERE cluster_id = ?",
    )
      .bind(clusterId)
      .first<{ label: string; maintenance_muted: number; last_seen_at: number; online: number }>();
    if (!row || row.maintenance_muted || row.online === 1) return;

    const nowSec = Math.floor(Date.now() / 1000);
    this.setState("offline_alerted", "1");
    await this.env.DB.prepare(
      "UPDATE clusters SET last_alerted_at = ?, updated_at = ? WHERE cluster_id = ?",
    )
      .bind(nowSec, nowSec, clusterId)
      .run();

    const lastSeenStr = row.last_seen_at ? new Date(row.last_seen_at * 1000).toISOString() : "从未在线";
    await this.env.DB.prepare(
      "INSERT INTO audit_events (level, cluster_id, event_type, message, actor, created_at) VALUES ('error', ?, 'offline_alert', ?, 'hub', ?)",
    )
      .bind(clusterId, `集群 ${row.label} (${clusterId}) 失联超过防抖阈值`, nowSec)
      .run();

    await sendHubNotification(
      this.env,
      "🚨 Kuroshio Hub 集群失联告警",
      `集群：${row.label} (${clusterId})\n最后在线：${lastSeenStr}\n请检查 VPS 运行态或网络连通性。`,
    );
  }

  async isConnected(): Promise<boolean> {
    return this.getActiveSocket() !== null;
  }

  async sendCommand(
    op: string,
    params_json = "{}",
    timeoutMs = 15_000,
  ): Promise<{ ok: boolean; data_json?: string; error?: string }> {
    const ws = this.getActiveSocket();
    if (!ws) {
      return { ok: false, error: "集群当前离线（未建立 WebSocket 连接）" };
    }
    let params: unknown = {};
    try {
      params = JSON.parse(params_json || "{}");
    } catch {
      params = {};
    }
    const id = crypto.randomUUID();
    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        resolve({ ok: false, error: `Agent 指令超时 (${Math.round(timeoutMs / 1000)}s)` });
      }, timeoutMs);
      this.pending.set(id, { resolve, timer });
      try {
        ws.send(JSON.stringify({ type: "rpc_req", id, op, params }));
      } catch (err) {
        clearTimeout(timer);
        this.pending.delete(id);
        resolve({ ok: false, error: err instanceof Error ? err.message : "发送指令失败" });
      }
    });
  }

  async pushConfigSync(
    bundle_json: string,
    revision: number,
  ): Promise<{ ok: boolean; error?: string; applied_rev?: number }> {
    const res = await this.sendCommand("sync_config", bundle_json, 25_000);
    if (!res.ok) return { ok: false, error: res.error };
    const clusterId = this.getState("cluster_id") || "";
    if (clusterId) {
      const nowSec = Math.floor(Date.now() / 1000);
      await this.env.DB.prepare(
        "UPDATE clusters SET applied_config_rev = ?, updated_at = ? WHERE cluster_id = ?",
      )
        .bind(revision, nowSec, clusterId)
        .run();
    }
    return { ok: true, applied_rev: revision };
  }

  async pushSubSnapshot(
    snapshot_json: string,
  ): Promise<{ ok: boolean; error?: string }> {
    const res = await this.sendCommand("save_sub_snapshot", snapshot_json, 20_000);
    if (!res.ok) return { ok: false, error: res.error };
    return { ok: true };
  }

  async pushCfTelemetry(
    payload_json: string,
  ): Promise<{ ok: boolean; error?: string }> {
    const res = await this.sendCommand("ingest_cf_telemetry", payload_json, 15_000);
    if (!res.ok) return { ok: false, error: res.error };
    return { ok: true };
  }

  async disconnectAgent(): Promise<void> {
    for (const ws of this.ctx.getWebSockets()) {
      try {
        ws.close(4001, "revoked");
      } catch {
        // ignore
      }
    }
    await this.ctx.storage.deleteAlarm();
  }
}
