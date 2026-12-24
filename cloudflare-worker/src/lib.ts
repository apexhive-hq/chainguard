export const WORKER_VERSION = '1.0.0';

export const STRICT_HEX_RE = /^0x[0-9a-fA-F]+$/;
export const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;

export const SECURITY_HEADERS: Record<string, string> = {
  'content-security-policy':
    "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'; form-action 'none'",
  'x-frame-options': 'DENY',
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
  'permissions-policy': 'camera=(), microphone=(), geolocation=()'
};

export function isPlaceholder(value: string | undefined | null): boolean {
  return typeof value !== 'string' || value.length === 0 || value.includes('REPLACE_WITH_YOUR_');
}

export function parseStrictHexBigInt(value: unknown): bigint {
  if (typeof value !== 'string' || !STRICT_HEX_RE.test(value)) {
    throw new Error('Malformed or non-hex quantity');
  }
  return BigInt(value);
}

export function confirmationsOf(headBlock: bigint, txBlock: bigint): bigint {
  return headBlock >= txBlock ? headBlock - txBlock + 1n : 0n;
}

export function healthPayload(): { ok: true; product: string; version: string } {
  return { ok: true, product: 'chainguard', version: WORKER_VERSION };
}

export function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      ...SECURITY_HEADERS,
      'content-type': 'application/json; charset=utf-8'
    }
  });
}

function parseIpv4(raw: string): [number, number, number, number] | null {
  const m = /^(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})$/.exec(raw);
  if (!m) return null;
  const nums: [number, number, number, number] = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
  if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return nums;
}

function isObfuscatedNumericIpv4Host(clean: string): boolean {
  if (/^(?:\d+|0x[0-9a-f]+)$/i.test(clean)) return true;
  if (/^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){1,3}$/i.test(clean)) return true;
  return false;
}

function isPrivateIpv4([a, b]: [number, number, number, number]): boolean {
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 0) return true;
  if (a === 192 && b === 88) return true;
  if (a === 192 && b === 168) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a === 198 && b === 51) return true;
  if (a === 203 && b === 0) return true;
  if (a >= 224) return true;
  return false;
}

function parseIpv6Groups(raw: string): number[] | null {
  let working = raw.split('%')[0]?.toLowerCase() ?? '';
  if (!working) return null;
  const lastColon = working.lastIndexOf(':');
  if (lastColon !== -1 && working.slice(lastColon + 1).includes('.')) {
    const v4 = parseIpv4(working.slice(lastColon + 1));
    if (!v4) return null;
    working = `${working.slice(0, lastColon)}:${((v4[0] << 8) | v4[1]).toString(16)}:${((v4[2] << 8) | v4[3]).toString(16)}`;
  }
  const dbl = working.indexOf('::');
  if (dbl !== -1) {
    if (working.indexOf('::', dbl + 2) !== -1) return null;
    const left = working.slice(0, dbl) ? working.slice(0, dbl).split(':') : [];
    const right = working.slice(dbl + 2) ? working.slice(dbl + 2).split(':') : [];
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    const expanded = [...left, ...Array<string>(missing).fill('0'), ...right];
    const nums = expanded.map((h) => (/^[0-9a-f]{1,4}$/.test(h) ? Number.parseInt(h, 16) : Number.NaN));
    return nums.some((n) => !Number.isInteger(n)) ? null : nums;
  }
  const parts = working.split(':');
  if (parts.length !== 8) return null;
  const nums = parts.map((h) => (/^[0-9a-f]{1,4}$/.test(h) ? Number.parseInt(h, 16) : Number.NaN));
  return nums.some((n) => !Number.isInteger(n)) ? null : nums;
}

export function isPrivateOrReservedIp(hostOrIp: string): boolean {
  const clean = hostOrIp.replace(/^\[|\]$/g, '').split('%')[0]!.trim().replace(/\.+$/, '').toLowerCase();
  if (!clean) return true;
  const v4 = parseIpv4(clean);
  if (v4) return isPrivateIpv4(v4);
  if (isObfuscatedNumericIpv4Host(clean)) return true;
  if (clean.includes(':')) {
    const g = parseIpv6Groups(clean);
    if (!g || g.length !== 8) return true;
    const z0 = g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0;
    if (z0 && g[5] === 0 && g[6] === 0 && (g[7] === 0 || g[7] === 1)) return true;
    if (z0 && g[5] === 0xffff) return true;
    if (z0 && g[5] === 0) return true;
    if (g[0] === 0x64 && g[1] === 0xff9b && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0) return true;
    if (g[0] === 0x64 && g[1] === 0xff9b && g[2] === 1) return true;
    if (((g[0] ?? 0) & 0xfe00) === 0xfc00) return true;
    if (((g[0] ?? 0) & 0xffc0) === 0xfe80) return true;
    if (((g[0] ?? 0) & 0xff00) === 0xff00) return true;
    if (g[0] === 0x2001 && g[1] === 0xdb8) return true;
    return false;
  }
  return false;
}

export function assertSafeHttpsUrl(raw: string): URL {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new Error('Invalid webhook URL');
  }
  if (url.protocol !== 'https:') throw new Error('Webhook URL must use https');
  if (url.username || url.password) throw new Error('Webhook URL must not contain credentials');
  const host = url.hostname.replace(/^\[|\]$/g, '').toLowerCase().replace(/\.+$/, '');
  if (!host || host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.internal') || host === 'metadata.google.internal') {
    throw new Error('Webhook host is blocked');
  }
  if (isPrivateOrReservedIp(host)) throw new Error('Webhook host is a private or reserved address');
  return url;
}

export async function signWebhookHmac(body: string, secret: string, timestamp: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(`${timestamp}.${body}`));
  const hex = [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, '0')).join('');
  return `sha256=${hex}`;
}

const PEM_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g;
const NAMED_SECRET_RE =
  /((?:api[_-]?key|token|secret|password|access[_-]?token|webhook[_-]?secret|hmac[_-]?secret)\s*[:=]\s*)([^\s,;]+)/gi;
const TOKEN_PREFIX_RE = /\b(?:sk-|rk-|ghp_|github_pat_|xoxb-|xoxp-|sk_live_|sk_test_|whsec_)[A-Za-z0-9._-]{8,}/g;

export function redactSecrets(input: string): string {
  return input
    .replace(PEM_RE, '[REDACTED_PEM]')
    .replace(NAMED_SECRET_RE, '$1[REDACTED]')
    .replace(TOKEN_PREFIX_RE, '[REDACTED_TOKEN]');
}

export type LookupFn = (
  hostname: string,
  options: { all: true }
) => Promise<Array<{ address: string; family: number }>>;

export async function assertSafeHttpsTarget(raw: string, lookup?: LookupFn): Promise<URL> {
  const url = assertSafeHttpsUrl(raw);
  const host = url.hostname.replace(/^\[|\]$/g, '');
  if (!lookup) return url;
  if (/^[0-9a-fA-F:.]+$/.test(host) && (host.includes(':') || /^\d+\.\d+\.\d+\.\d+$/.test(host))) {
    return url;
  }
  const records = await lookup(host, { all: true });
  if (!records.length) throw new Error('Webhook host DNS lookup returned no records');
  for (const rec of records) {
    if (isPrivateOrReservedIp(rec.address)) {
      throw new Error('Webhook host resolved to a private or reserved address');
    }
  }
  return url;
}
