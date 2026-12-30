import { decryptAesGcm, encryptAesGcm, hmacSha256Base64 } from "./crypto";
import { isPublicIpv4 } from "./settings_merge";

export type HubEnv = Env & {
  HUB_ENCRYPTION_KEY?: string;
  CF_ACCESS_TEAM_DOMAIN?: string;
  CF_ACCESS_AUD?: string;
};

export type NotifyProvider =
  | "none"
  | "wecom"
  | "telegram"
  | "bark"
  | "dingtalk"
  | "feishu"
  | "webhook";

export interface NotifySecretPayload {
  wecom_webhook?: string;
  telegram_bot_token?: string;
  telegram_chat_id?: string;
  bark_url?: string;
  dingtalk_webhook?: string;
  dingtalk_secret?: string;
  feishu_webhook?: string;
  feishu_secret?: string;
  webhook_url?: string;
}

export interface NotifyPublicView {
  provider: NotifyProvider;
  configured: boolean;
  masked_target: string;
  telegram_chat_id: string;
  has_secret: boolean;
  updated_at: number;
}

export function maskSecret(raw: string): string {
  const t = raw.trim();
  if (!t) return "";
  if (t.length <= 16) return "********";
  const keyIdx = t.indexOf("key=");
  if (keyIdx !== -1) {
    const prefix = t.slice(0, keyIdx + 4);
    const val = t.slice(keyIdx + 4);
    if (val.length > 8) return `${prefix}${val.slice(0, 4)}***${val.slice(-4)}`;
  }
  return `${t.slice(0, 12)}***${t.slice(-4)}`;
}

export function normalizeWecomInput(raw: string): string {
  const t = raw.trim();
  if (!t) return "";
  if (!t.startsWith("http") && t.length >= 32 && t.length <= 40 && /^[0-9a-fA-F-]+$/.test(t)) {
    return `https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=${t}`;
  }
  return t;
}

export function isSafeHttpsUrl(raw: string, allowedHosts: string[] = []): boolean {
  let u: URL;
  try {
    u = new URL(raw.trim());
  } catch {
    return false;
  }
  if (u.protocol !== "https:") return false;
  if (u.username || u.password) return false;
  if (u.port && u.port !== "443") return false;
  const host = u.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (!host || host === "localhost" || host === "::1" || host.endsWith(".local") || host.endsWith(".internal")) {
    return false;
  }
  if (/^\d+\.\d+\.\d+\.\d+$/.test(host) && !isPublicIpv4(host)) {
    return false;
  }
  if (host.includes(":") && (host.startsWith("fc") || host.startsWith("fd") || host.startsWith("fe80") || host === "::")) {
    return false;
  }
  if (allowedHosts.length > 0 && !allowedHosts.includes(host)) {
    return false;
  }
  return true;
}

export async function getNotifyView(env: HubEnv): Promise<NotifyPublicView> {
  const row = await env.DB.prepare(
    "SELECT provider, encrypted_payload, masked_target, telegram_chat_id, has_secret, updated_at FROM notify_config WHERE id = 1",
  ).first<{
    provider: string;
    encrypted_payload: string;
    masked_target: string;
    telegram_chat_id: string;
    has_secret: number;
    updated_at: number;
  }>();
  const provider = (row?.provider || "none") as NotifyProvider;
  return {
    provider,
    configured: provider !== "none" && Boolean(row?.encrypted_payload),
    masked_target: row?.masked_target || "",
    telegram_chat_id: row?.telegram_chat_id || "",
    has_secret: Boolean(row?.has_secret),
    updated_at: row?.updated_at || 0,
  };
}

export async function saveNotifyConfig(
  env: HubEnv,
  input: Record<string, unknown>,
  actor: string,
): Promise<NotifyPublicView> {
  const provider = String(input.provider ?? "none").trim().toLowerCase() as NotifyProvider;
  const validProviders: NotifyProvider[] = [
    "none",
    "wecom",
    "telegram",
    "bark",
    "dingtalk",
    "feishu",
    "webhook",
  ];
  if (!validProviders.includes(provider)) {
    throw new Error(`不支持的通知渠道: ${provider}`);
  }
  const now = Math.floor(Date.now() / 1000);
  if (provider === "none") {
    await env.DB.prepare(
      "UPDATE notify_config SET provider='none', encrypted_payload='', masked_target='', telegram_chat_id='', has_secret=0, updated_at=?, updated_by=? WHERE id = 1",
    )
      .bind(now, actor)
      .run();
    return getNotifyView(env);
  }

  const encKey = env.HUB_ENCRYPTION_KEY?.trim() || "";
  if (encKey.length < 16) {
    throw new Error("未配置 HUB_ENCRYPTION_KEY Secret，无法加密保存告警凭据");
  }

  let existing: NotifySecretPayload = {};
  const prevRow = await env.DB.prepare(
    "SELECT provider, encrypted_payload FROM notify_config WHERE id = 1",
  ).first<{ provider: string; encrypted_payload: string }>();
  if (prevRow?.provider === provider && prevRow.encrypted_payload) {
    try {
      existing = JSON.parse(await decryptAesGcm(encKey, prevRow.encrypted_payload)) as NotifySecretPayload;
    } catch {
      existing = {};
    }
  }

  const payload: NotifySecretPayload = { ...existing };
  let maskedTarget = "";
  let chatId = "";
  let hasSecret = 0;

  if (provider === "wecom") {
    const raw = normalizeWecomInput(String(input.wecom_webhook ?? ""));
    const finalUrl = raw || existing.wecom_webhook || "";
    if (!isSafeHttpsUrl(finalUrl, ["qyapi.weixin.qq.com"])) {
      throw new Error("企业微信 Webhook 必须为合法 https://qyapi.weixin.qq.com/... 地址或有效 Key");
    }
    payload.wecom_webhook = finalUrl;
    maskedTarget = maskSecret(finalUrl);
  } else if (provider === "telegram") {
    const tok = String(input.telegram_bot_token ?? "").trim() || existing.telegram_bot_token || "";
    const cid = String(input.telegram_chat_id ?? "").trim() || existing.telegram_chat_id || "";
    if (!tok || !/^\d{6,14}:[A-Za-z0-9_-]{25,}$/.test(tok)) {
      throw new Error("Telegram Bot Token 格式无效");
    }
    if (!cid || !/^-?\d{4,20}$/.test(cid)) {
      throw new Error("Telegram Chat ID 格式无效");
    }
    payload.telegram_bot_token = tok;
    payload.telegram_chat_id = cid;
    maskedTarget = maskSecret(tok);
    chatId = cid;
    hasSecret = 1;
  } else if (provider === "bark") {
    const finalUrl = String(input.bark_url ?? "").trim() || existing.bark_url || "";
    if (!isSafeHttpsUrl(finalUrl)) {
      throw new Error("Bark URL 必须为公网 HTTPS 地址");
    }
    payload.bark_url = finalUrl;
    maskedTarget = maskSecret(finalUrl);
  } else if (provider === "dingtalk") {
    const finalUrl = String(input.dingtalk_webhook ?? "").trim() || existing.dingtalk_webhook || "";
    const sec = String(input.dingtalk_secret ?? "").trim() || existing.dingtalk_secret || "";
    if (!isSafeHttpsUrl(finalUrl, ["oapi.dingtalk.com"])) {
      throw new Error("钉钉 Webhook 必须为 https://oapi.dingtalk.com/... 地址");
    }
    payload.dingtalk_webhook = finalUrl;
    payload.dingtalk_secret = sec;
    maskedTarget = maskSecret(finalUrl);
    hasSecret = sec ? 1 : 0;
  } else if (provider === "feishu") {
    const finalUrl = String(input.feishu_webhook ?? "").trim() || existing.feishu_webhook || "";
    const sec = String(input.feishu_secret ?? "").trim() || existing.feishu_secret || "";
    if (!isSafeHttpsUrl(finalUrl, ["open.feishu.cn", "open.larksuite.com"])) {
      throw new Error("飞书 Webhook 必须为 https://open.feishu.cn/... 或 open.larksuite.com");
    }
    payload.feishu_webhook = finalUrl;
    payload.feishu_secret = sec;
    maskedTarget = maskSecret(finalUrl);
    hasSecret = sec ? 1 : 0;
  } else if (provider === "webhook") {
    const finalUrl = String(input.webhook_url ?? "").trim() || existing.webhook_url || "";
    if (!isSafeHttpsUrl(finalUrl)) {
      throw new Error("自定义 Webhook 必须为公网 HTTPS 地址");
    }
    payload.webhook_url = finalUrl;
    maskedTarget = maskSecret(finalUrl);
  }

  const encrypted = await encryptAesGcm(encKey, JSON.stringify(payload));
  await env.DB.prepare(
    "UPDATE notify_config SET provider=?, encrypted_payload=?, masked_target=?, telegram_chat_id=?, has_secret=?, updated_at=?, updated_by=? WHERE id = 1",
  )
    .bind(provider, encrypted, maskedTarget, chatId, hasSecret, now, actor)
    .run();

  return getNotifyView(env);
}

export async function sendHubNotification(
  env: HubEnv,
  title: string,
  body: string,
): Promise<{ sent: boolean; message: string }> {
  const row = await env.DB.prepare(
    "SELECT provider, encrypted_payload FROM notify_config WHERE id = 1",
  ).first<{ provider: string; encrypted_payload: string }>();
  const provider = (row?.provider || "none") as NotifyProvider;
  if (provider === "none" || !row?.encrypted_payload) {
    return { sent: false, message: "未配置告警通知渠道" };
  }
  const encKey = env.HUB_ENCRYPTION_KEY?.trim() || "";
  if (encKey.length < 16) {
    return { sent: false, message: "缺少 HUB_ENCRYPTION_KEY，无法解密告警配置" };
  }
  let payload: NotifySecretPayload;
  try {
    payload = JSON.parse(await decryptAesGcm(encKey, row.encrypted_payload)) as NotifySecretPayload;
  } catch {
    return { sent: false, message: "告警配置解密失败" };
  }

  const text = `${title}\n${body}`.trim();
  const abort = new AbortController();
  const timer = setTimeout(() => abort.abort(), 8000);
  try {
    let resp: Response;
    if (provider === "wecom" && payload.wecom_webhook) {
      resp = await fetch(payload.wecom_webhook, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ msgtype: "text", text: { content: text } }),
        signal: abort.signal,
      });
    } else if (provider === "telegram" && payload.telegram_bot_token && payload.telegram_chat_id) {
      const apiUrl = `https://api.telegram.org/bot${payload.telegram_bot_token}/sendMessage`;
      resp = await fetch(apiUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ chat_id: payload.telegram_chat_id, text }),
        signal: abort.signal,
      });
    } else if (provider === "bark" && payload.bark_url) {
      resp = await fetch(payload.bark_url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ title, body, group: "KuroshioHub" }),
        signal: abort.signal,
      });
    } else if (provider === "dingtalk" && payload.dingtalk_webhook) {
      let target = payload.dingtalk_webhook;
      if (payload.dingtalk_secret) {
        const ts = Date.now();
        const sign = encodeURIComponent(await hmacSha256Base64(payload.dingtalk_secret, `${ts}\n${payload.dingtalk_secret}`));
        target += `${target.includes("?") ? "&" : "?"}timestamp=${ts}&sign=${sign}`;
      }
      resp = await fetch(target, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ msgtype: "text", text: { content: text } }),
        signal: abort.signal,
      });
    } else if (provider === "feishu" && payload.feishu_webhook) {
      const bodyObj: Record<string, unknown> = {
        msg_type: "text",
        content: { text },
      };
      if (payload.feishu_secret) {
        const ts = Math.floor(Date.now() / 1000).toString();
        bodyObj.timestamp = ts;
        bodyObj.sign = await hmacSha256Base64(`${ts}\n${payload.feishu_secret}`, "");
      }
      resp = await fetch(payload.feishu_webhook, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(bodyObj),
        signal: abort.signal,
      });
    } else if (provider === "webhook" && payload.webhook_url) {
      resp = await fetch(payload.webhook_url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ source: "kuroshio-hub", title, body, ts: Math.floor(Date.now() / 1000) }),
        signal: abort.signal,
      });
    } else {
      return { sent: false, message: "告警渠道凭据不完整" };
    }

    if (!resp.ok) {
      return { sent: false, message: `通知渠道返回 HTTP ${resp.status}` };
    }
    return { sent: true, message: `已通过 ${provider} 发送通知` };
  } catch (err) {
    return { sent: false, message: err instanceof Error ? err.message : "通知发送异常" };
  } finally {
    clearTimeout(timer);
  }
}
