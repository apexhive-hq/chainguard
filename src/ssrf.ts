import { lookup as dnsLookup } from 'node:dns/promises';
import { isIP } from 'node:net';

export type LookupFn = (
  hostname: string,
  options: { all: true }
) => Promise<Array<{ address: string; family: number }>>;

export class SsrfBlockedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SsrfBlockedError';
  }
}

const BLOCKED_HOSTS = new Set([
  'localhost',
  'localhost.',
  '0.0.0.0',
  '::',
  '[::]',
  '::1',
  '[::1]',
  'metadata.google.internal',
  'metadata'
]);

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

  if (isIP(clean) === 6 || clean.includes(':')) {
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
    if (g[0] === 0x2001 && g[1] === 2) return true;
    if (g[0] === 0x2002 && g[1] !== undefined && g[2] !== undefined) {
      const ip: [number, number, number, number] = [
        (g[1] >> 8) & 0xff,
        g[1] & 0xff,
        (g[2] >> 8) & 0xff,
        g[2] & 0xff
      ];
      if (isPrivateIpv4(ip)) return true;
    }
    return false;
  }
  return false;
}

function isBlockedHostname(host: string): boolean {
  const h = host.replace(/^\[|\]$/g, '').toLowerCase().replace(/\.+$/, '');
  if (!h) return true;
  if (BLOCKED_HOSTS.has(h) || BLOCKED_HOSTS.has(host.toLowerCase())) return true;
  if (h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.internal')) return true;
  return false;
}

export function assertSafeHttpsUrl(raw: string): URL {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new SsrfBlockedError('Invalid webhook URL');
  }
  if (url.protocol !== 'https:') {
    throw new SsrfBlockedError('Webhook URL must use https');
  }
  if (url.username || url.password) {
    throw new SsrfBlockedError('Webhook URL must not contain credentials');
  }
  const host = url.hostname;
  if (isBlockedHostname(host)) {
    throw new SsrfBlockedError('Webhook host is blocked');
  }
  const bare = host.replace(/^\[|\]$/g, '');
  if (isPrivateOrReservedIp(bare)) {
    throw new SsrfBlockedError('Webhook host is a private or reserved address');
  }
  return url;
}

export async function assertSafeHttpsTarget(raw: string, lookup: LookupFn = dnsLookup): Promise<URL> {
  const url = assertSafeHttpsUrl(raw);
  const host = url.hostname.replace(/^\[|\]$/g, '');
  if (isIP(host) !== 0) return url;
  let records: Array<{ address: string; family: number }>;
  try {
    records = await lookup(host, { all: true });
  } catch {
    throw new SsrfBlockedError('Webhook host DNS lookup failed');
  }
  if (!records.length) {
    throw new SsrfBlockedError('Webhook host DNS lookup returned no records');
  }
  for (const rec of records) {
    if (isPrivateOrReservedIp(rec.address)) {
      throw new SsrfBlockedError('Webhook host resolved to a private or reserved address');
    }
  }
  return url;
}
