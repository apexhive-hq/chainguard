import { createHmac, timingSafeEqual } from 'node:crypto';
import { redactSecrets } from './redact.js';
import { assertSafeHttpsTarget, SsrfBlockedError, type LookupFn } from './ssrf.js';

export interface SignedWebhook {
  body: string;
  timestamp: string;
  signature: string;
}

export function signWebhook(body: string, secret: string, timestamp = new Date().toISOString()): SignedWebhook {
  if (!secret) throw new Error('Webhook HMAC secret is required');
  const signature = createHmac('sha256', secret).update(`${timestamp}.${body}`, 'utf8').digest('hex');
  return { body, timestamp, signature: `sha256=${signature}` };
}

export function verifyWebhookSignature(input: {
  body: string;
  secret: string;
  timestamp: string;
  signature: string;
}): boolean {
  const expected = signWebhook(input.body, input.secret, input.timestamp).signature;
  const given = input.signature;
  const a = Buffer.from(expected);
  const b = Buffer.from(given);
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

export interface DeliverWebhookOptions {
  url: string;
  secret: string;
  payload: unknown;
  fetch?: typeof fetch;
  lookup?: LookupFn;
  timeoutMs?: number;
}

export async function deliverWebhook(options: DeliverWebhookOptions): Promise<{ ok: true; status: number } | { ok: false; error: string }> {
  try {
    const url = await assertSafeHttpsTarget(options.url, options.lookup);
    const body = JSON.stringify(options.payload);
    const signed = signWebhook(body, options.secret);
    const fetchFn = options.fetch ?? fetch;
    const res = await fetchFn(url.toString(), {
      method: 'POST',
      headers: {
        'content-type': 'application/json; charset=utf-8',
        'x-chainguard-signature': signed.signature,
        'x-chainguard-timestamp': signed.timestamp
      },
      body,
      signal: AbortSignal.timeout(options.timeoutMs ?? 5000),
      redirect: 'manual'
    });
    if (res.status >= 300 && res.status < 400) {
      return { ok: false, error: 'Webhook redirect was not followed' };
    }
    if (!res.ok) {
      return { ok: false, error: `Webhook HTTP ${res.status}` };
    }
    return { ok: true, status: res.status };
  } catch (err) {
    const message = err instanceof SsrfBlockedError || err instanceof Error ? err.message : 'Webhook delivery failed';
    return { ok: false, error: redactSecrets(message) };
  }
}
