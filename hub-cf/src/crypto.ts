// Web Crypto 通用工具（兼容 Cloudflare Workers 与 Node 22 Vitest）

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim().toLowerCase();
  if (!/^[0-9a-f]*$/.test(clean) || clean.length % 2 !== 0) {
    throw new Error("非法十六进制字符串");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

export function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

export function randomHex(byteLen: number): string {
  const buf = new Uint8Array(byteLen);
  crypto.getRandomValues(buf);
  return bytesToHex(buf);
}

export async function sha256Bytes(input: string | Uint8Array): Promise<Uint8Array> {
  const data = typeof input === "string" ? encoder.encode(input) : input;
  const buf = await crypto.subtle.digest("SHA-256", data as BufferSource);
  return new Uint8Array(buf);
}

export async function sha256Hex(input: string | Uint8Array): Promise<string> {
  return bytesToHex(await sha256Bytes(input));
}

export function constantTimeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  const subtleAny = crypto.subtle as {
    timingSafeEqual?: (x: BufferSource, y: BufferSource) => boolean;
  };
  if (typeof subtleAny.timingSafeEqual === "function" && a.byteLength === b.byteLength) {
    return subtleAny.timingSafeEqual(a as BufferSource, b as BufferSource);
  }
  if (a.byteLength !== b.byteLength) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

export async function timingSafeEqualStr(a: string, b: string): Promise<boolean> {
  // 先对双方做 SHA-256 摘要，消除长度差异导致的时序侧信道
  const [ha, hb] = await Promise.all([sha256Bytes(a), sha256Bytes(b)]);
  return constantTimeEqualBytes(ha, hb);
}

export const PBKDF2_DEFAULT_ITERATIONS = 100_000;

export async function hashPassword(
  password: string,
  saltHex?: string,
  iterations: number = PBKDF2_DEFAULT_ITERATIONS,
): Promise<{ saltHex: string; hashHex: string; iterations: number }> {
  const salt = saltHex ? hexToBytes(saltHex) : crypto.getRandomValues(new Uint8Array(16));
  const keyMat = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"],
  );
  const derived = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      hash: "SHA-256",
      salt: salt as BufferSource,
      iterations,
    },
    keyMat,
    256,
  );
  return {
    saltHex: bytesToHex(salt),
    hashHex: bytesToHex(new Uint8Array(derived)),
    iterations,
  };
}

export async function verifyPassword(
  password: string,
  saltHex: string,
  expectedHashHex: string,
  iterations: number,
): Promise<boolean> {
  if (!password || !saltHex || !expectedHashHex) {
    return false;
  }
  try {
    const actual = await hashPassword(password, saltHex, iterations);
    return constantTimeEqualBytes(hexToBytes(actual.hashHex), hexToBytes(expectedHashHex));
  } catch {
    return false;
  }
}

async function importAesKey(secret: string): Promise<CryptoKey> {
  const trimmed = secret.trim();
  if (trimmed.length < 16) {
    throw new Error("HUB_ENCRYPTION_KEY 未配置或长度不足（至少 16 字符）");
  }
  let raw: Uint8Array;
  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    raw = hexToBytes(trimmed);
  } else {
    raw = await sha256Bytes(trimmed);
  }
  return crypto.subtle.importKey("raw", raw as BufferSource, { name: "AES-GCM" }, false, [
    "encrypt",
    "decrypt",
  ]);
}

export async function encryptAesGcm(secret: string, plaintext: string): Promise<string> {
  const key = await importAesKey(secret);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    encoder.encode(plaintext),
  );
  return `v1:${bytesToBase64(iv)}:${bytesToBase64(new Uint8Array(ct))}`;
}

export async function decryptAesGcm(secret: string, payload: string): Promise<string> {
  const parts = payload.split(":");
  if (parts.length !== 3 || parts[0] !== "v1") {
    throw new Error("密文格式非法");
  }
  const key = await importAesKey(secret);
  const iv = base64ToBytes(parts[1]);
  const ct = base64ToBytes(parts[2]);
  if (iv.byteLength !== 12) {
    throw new Error("密文 IV 长度非法");
  }
  const pt = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: iv as BufferSource },
    key,
    ct as BufferSource,
  );
  return decoder.decode(pt);
}

export async function hmacSha256Base64(secret: string, message: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, encoder.encode(message));
  return bytesToBase64(new Uint8Array(sig));
}
