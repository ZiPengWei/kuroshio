import {
  base64ToBytes,
  hashPassword,
  randomHex,
  sha256Hex,
  timingSafeEqualStr,
  verifyPassword,
} from "./crypto";
import type { HubEnv } from "./notify";

export const SESSION_COOKIE_HTTPS = "__Host-kuroshio_hub_sid";
export const SESSION_COOKIE_HTTP = "kuroshio_hub_sid";
const SESSION_TTL_SHORT = 12 * 3600;
const SESSION_TTL_REMEMBER = 30 * 24 * 3600;
const MAX_FAILS = 10;
const FAIL_WINDOW_SEC = 15 * 60;
const LOCK_SEC = 15 * 60;

export interface SessionInfo {
  username: string;
  csrfToken: string;
  viaAccess: boolean;
}

interface JwkEntry {
  kid?: string;
  kty?: string;
  n?: string;
  e?: string;
  alg?: string;
}

let cachedJwks: { domain: string; fetchedAt: number; keys: JwkEntry[] } | null = null;

function base64UrlDecode(s: string): Uint8Array {
  const norm = s.replace(/-/g, "+").replace(/_/g, "/");
  const padded = norm + "=".repeat((4 - (norm.length % 4)) % 4);
  return base64ToBytes(padded);
}

export function isAccessConfigured(env: HubEnv): boolean {
  return Boolean(env.CF_ACCESS_TEAM_DOMAIN?.trim() && env.CF_ACCESS_AUD?.trim());
}

async function verifyAccessJwt(env: HubEnv, req: Request): Promise<string | null> {
  const team = env.CF_ACCESS_TEAM_DOMAIN?.trim().replace(/^https?:\/\//, "").replace(/\/+$/, "");
  const aud = env.CF_ACCESS_AUD?.trim();
  if (!team || !aud) return null;
  const jwt = req.headers.get("CF-Access-Jwt-Assertion")?.trim();
  if (!jwt) return null;
  const parts = jwt.split(".");
  if (parts.length !== 3) return null;

  try {
    const header = JSON.parse(new TextDecoder().decode(base64UrlDecode(parts[0]))) as {
      alg?: string;
      kid?: string;
    };
    const payload = JSON.parse(new TextDecoder().decode(base64UrlDecode(parts[1]))) as {
      iss?: string;
      aud?: string | string[];
      exp?: number;
      nbf?: number;
      email?: string;
      sub?: string;
    };
    if (header.alg !== "RS256" || !header.kid) return null;

    const now = Math.floor(Date.now() / 1000);
    if (!payload.exp || payload.exp < now) return null;
    if (payload.nbf && payload.nbf > now + 30) return null;

    const expectedIss = `https://${team}`;
    if (payload.iss !== expectedIss) return null;

    const audList = Array.isArray(payload.aud) ? payload.aud : [payload.aud ?? ""];
    if (!audList.includes(aud)) return null;

    if (!cachedJwks || cachedJwks.domain !== team || now - cachedJwks.fetchedAt > 3600) {
      const resp = await fetch(`${expectedIss}/cdn-cgi/access/certs`, {
        headers: { Accept: "application/json" },
      });
      if (!resp.ok) return null;
      const body = (await resp.json()) as { keys?: JwkEntry[] };
      cachedJwks = { domain: team, fetchedAt: now, keys: body.keys ?? [] };
    }

    const jwk = cachedJwks.keys.find((k) => k.kid === header.kid && k.kty === "RSA");
    if (!jwk) return null;

    const key = await crypto.subtle.importKey(
      "jwk",
      jwk as JsonWebKey,
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["verify"],
    );
    const sig = base64UrlDecode(parts[2]);
    const data = new TextEncoder().encode(`${parts[0]}.${parts[1]}`);
    const valid = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, sig as BufferSource, data);
    if (!valid) return null;

    return (payload.email || payload.sub || "cf-access").slice(0, 80);
  } catch {
    return null;
  }
}

export function extractSessionCookie(req: Request): string | null {
  const cookieHeader = req.headers.get("cookie") ?? "";
  for (const part of cookieHeader.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k === SESSION_COOKIE_HTTPS || k === SESSION_COOKIE_HTTP) {
      return v || null;
    }
  }
  return null;
}

export function buildSessionCookie(req: Request, sid: string, maxAgeSec: number): string {
  const isHttps = new URL(req.url).protocol === "https:";
  const name = isHttps ? SESSION_COOKIE_HTTPS : SESSION_COOKIE_HTTP;
  const secureFlag = isHttps ? "; Secure" : "";
  return `${name}=${sid}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAgeSec}${secureFlag}`;
}

export function isOriginAllowed(req: Request): boolean {
  const origin = req.headers.get("origin");
  if (!origin) return true;
  try {
    const reqUrl = new URL(req.url);
    const oriUrl = new URL(origin);
    return oriUrl.origin === reqUrl.origin;
  } catch {
    return false;
  }
}

export async function isInitialized(env: HubEnv): Promise<boolean> {
  const row = await env.DB.prepare("SELECT id FROM admin_users WHERE id = 1").first();
  return Boolean(row);
}

export async function validateRequestSession(
  env: HubEnv,
  req: Request,
): Promise<SessionInfo | null> {
  const sid = extractSessionCookie(req);
  if (sid) {
    const tokenHash = await sha256Hex(sid);
    const now = Math.floor(Date.now() / 1000);
    const row = await env.DB.prepare(
      "SELECT username, csrf_token, expires_at FROM admin_sessions WHERE token_hash = ?",
    )
      .bind(tokenHash)
      .first<{ username: string; csrf_token: string; expires_at: number }>();
    if (row && row.expires_at > now) {
      return {
        username: row.username,
        csrfToken: row.csrf_token,
        viaAccess: false,
      };
    }
  }

  // 若启用 Cloudflare Access，校验 CF-Access-Jwt-Assertion 签发免密会话（CSRF 仍由同源 + Access 保护）
  if (isAccessConfigured(env)) {
    const email = await verifyAccessJwt(env, req);
    if (email) {
      const csrf = (await sha256Hex(`access:${email}:${env.CF_ACCESS_AUD ?? ""}`)).slice(0, 32);
      return { username: email, csrfToken: csrf, viaAccess: true };
    }
  }
  return null;
}

export async function requireAuth(
  env: HubEnv,
  req: Request,
  needCsrf: boolean,
): Promise<{ session: SessionInfo } | { error: Response }> {
  if (!isOriginAllowed(req)) {
    return {
      error: jsonResponse({ ok: false, error: "Origin 不在允许列表" }, 403),
    };
  }
  const sess = await validateRequestSession(env, req);
  if (!sess) {
    return {
      error: jsonResponse({ ok: false, error: "未登录或会话已过期" }, 401),
    };
  }
  if (needCsrf && !sess.viaAccess) {
    const supplied = req.headers.get("X-CSRF-Token")?.trim() ?? "";
    if (!supplied || !(await timingSafeEqualStr(supplied, sess.csrfToken))) {
      return {
        error: jsonResponse({ ok: false, error: "CSRF 校验失败" }, 403),
      };
    }
  }
  return { session: sess };
}

export function clientIp(req: Request): string {
  return (
    req.headers.get("CF-Connecting-IP")?.trim() ||
    req.headers.get("X-Forwarded-For")?.split(",")[0]?.trim() ||
    "unknown"
  );
}

export async function checkLoginRateLimit(env: HubEnv, ip: string): Promise<string | null> {
  const ipHash = await sha256Hex(`login:${ip}`);
  const now = Math.floor(Date.now() / 1000);
  const row = await env.DB.prepare(
    "SELECT fail_count, window_start, locked_until FROM login_attempts WHERE ip_hash = ?",
  )
    .bind(ipHash)
    .first<{ fail_count: number; window_start: number; locked_until: number }>();
  if (row && row.locked_until > now) {
    return `登录失败次数过多，请 ${Math.ceil((row.locked_until - now) / 60)} 分钟后重试`;
  }
  return null;
}

export async function recordLoginFailure(env: HubEnv, ip: string): Promise<void> {
  const ipHash = await sha256Hex(`login:${ip}`);
  const now = Math.floor(Date.now() / 1000);
  const row = await env.DB.prepare(
    "SELECT fail_count, window_start FROM login_attempts WHERE ip_hash = ?",
  )
    .bind(ipHash)
    .first<{ fail_count: number; window_start: number }>();

  let count = 1;
  let winStart = now;
  if (row && now - row.window_start <= FAIL_WINDOW_SEC) {
    count = row.fail_count + 1;
    winStart = row.window_start;
  }
  const lockedUntil = count >= MAX_FAILS ? now + LOCK_SEC : 0;
  await env.DB.prepare(
    "INSERT INTO login_attempts (ip_hash, fail_count, window_start, locked_until) VALUES (?, ?, ?, ?) ON CONFLICT(ip_hash) DO UPDATE SET fail_count=excluded.fail_count, window_start=excluded.window_start, locked_until=excluded.locked_until",
  )
    .bind(ipHash, count, winStart, lockedUntil)
    .run();
}

export async function clearLoginFailures(env: HubEnv, ip: string): Promise<void> {
  const ipHash = await sha256Hex(`login:${ip}`);
  await env.DB.prepare("DELETE FROM login_attempts WHERE ip_hash = ?").bind(ipHash).run();
}

export async function createSession(
  env: HubEnv,
  username: string,
  remember: boolean,
): Promise<{ sid: string; csrfToken: string; ttl: number }> {
  const sid = randomHex(32);
  const csrfToken = randomHex(24);
  const tokenHash = await sha256Hex(sid);
  const now = Math.floor(Date.now() / 1000);
  const ttl = remember ? SESSION_TTL_REMEMBER : SESSION_TTL_SHORT;
  await env.DB.prepare(
    "INSERT INTO admin_sessions (token_hash, username, csrf_token, expires_at, created_at) VALUES (?, ?, ?, ?, ?)",
  )
    .bind(tokenHash, username, csrfToken, now + ttl, now)
    .run();
  // 顺手清理过期会话
  await env.DB.prepare("DELETE FROM admin_sessions WHERE expires_at <= ?").bind(now).run();
  return { sid, csrfToken, ttl };
}

export async function destroySession(env: HubEnv, req: Request): Promise<void> {
  const sid = extractSessionCookie(req);
  if (!sid) return;
  const tokenHash = await sha256Hex(sid);
  await env.DB.prepare("DELETE FROM admin_sessions WHERE token_hash = ?").bind(tokenHash).run();
}

export async function setAdminCredentials(
  env: HubEnv,
  username: string,
  password: string,
): Promise<void> {
  const u = username.trim() || "admin";
  if (!/^[A-Za-z0-9._-]{2,32}$/.test(u)) {
    throw new Error("用户名须为 2..32 位字母/数字/._-");
  }
  if (password.length < 8 || password.length > 128) {
    throw new Error("密码长度须为 8..128 字符");
  }
  const hashed = await hashPassword(password);
  const now = Math.floor(Date.now() / 1000);
  await env.DB.prepare(
    "INSERT INTO admin_users (id, username, password_salt, password_hash, iterations, updated_at) VALUES (1, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET username=excluded.username, password_salt=excluded.password_salt, password_hash=excluded.password_hash, iterations=excluded.iterations, updated_at=excluded.updated_at",
  )
    .bind(u, hashed.saltHex, hashed.hashHex, hashed.iterations, now)
    .run();
}

export async function verifyAdminCredentials(
  env: HubEnv,
  username: string | undefined,
  password: string,
): Promise<string | null> {
  const row = await env.DB.prepare(
    "SELECT username, password_salt, password_hash, iterations FROM admin_users WHERE id = 1",
  ).first<{ username: string; password_salt: string; password_hash: string; iterations: number }>();
  if (!row) return null;
  if (username && username.trim() && !(await timingSafeEqualStr(username.trim(), row.username))) {
    return null;
  }
  const ok = await verifyPassword(password, row.password_salt, row.password_hash, row.iterations);
  return ok ? row.username : null;
}

export function jsonResponse(body: unknown, status = 200, extraHeaders?: Record<string, string>): Response {
  const headers = new Headers({
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
  });
  if (extraHeaders) {
    for (const [k, v] of Object.entries(extraHeaders)) headers.set(k, v);
  }
  return new Response(JSON.stringify(body), { status, headers });
}
