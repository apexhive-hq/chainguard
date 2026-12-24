import {
  WORKER_VERSION,
  assertSafeHttpsTarget,
  confirmationsOf,
  isPlaceholder,
  parseStrictHexBigInt,
  redactSecrets,
  signWebhookHmac,
  type LookupFn
} from './lib.js';
import {
  WATCHED_TOPIC0_LIST,
  decodeWatchedLog,
  normalizeAddress,
  parseDecimalBigInt,
  replayId,
  type Alert,
  type RawLog
} from './events.js';

export interface Env {
  REPLAY_LOCK: DurableObjectNamespace;
  PRODUCT_ID: string;
  CHAIN_ID: string;
  BASE_USDC_CONTRACT: string;
  BASE_RPC_URLS: string;
  WATCH_ADDRESSES: string;
  USDC_TRANSFER_THRESHOLD_ATOMIC: string;
  WEBHOOK_URL: string;
  MIN_CONFIRMATIONS: string;
  ALLOWED_ORIGINS: string;
  WEBHOOK_HMAC_SECRET?: string;
}

export type FetchFn = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;

export interface ScheduledDeps {
  fetch?: FetchFn;
  lookup?: LookupFn;
}

export interface ScheduledResult {
  skipped: boolean;
  reason: string;
  fromBlock?: string;
  toBlock?: string;
  headBlock?: string;
  alerts: Alert[];
  skippedReplays: number;
  skippedUnconfirmed: number;
  webhookDelivered: number;
  webhookFailed: number;
  errors: string[];
}

const DO_NAME = 'chainguard-replay';

export async function claimReplayId(env: Env, id: string): Promise<boolean> {
  const stub = env.REPLAY_LOCK.get(env.REPLAY_LOCK.idFromName(DO_NAME));
  const res = await stub.fetch(
    new Request('https://replay-lock/claim', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ id })
    })
  );
  if (!res.ok) throw new Error(`Replay lock claim failed: HTTP ${res.status}`);
  const body = (await res.json()) as { claimed?: boolean };
  return body.claimed === true;
}

export async function readBlockCursor(env: Env): Promise<bigint | null> {
  const stub = env.REPLAY_LOCK.get(env.REPLAY_LOCK.idFromName(DO_NAME));
  const res = await stub.fetch(new Request('https://replay-lock/cursor', { method: 'GET' }));
  if (!res.ok) throw new Error(`Replay lock cursor read failed: HTTP ${res.status}`);
  const body = (await res.json()) as { cursor?: string | null };
  if (body.cursor === null || body.cursor === undefined || body.cursor === '') return null;
  return parseDecimalBigInt(body.cursor, 'cursor');
}

export async function writeBlockCursor(env: Env, cursor: bigint): Promise<void> {
  const stub = env.REPLAY_LOCK.get(env.REPLAY_LOCK.idFromName(DO_NAME));
  const res = await stub.fetch(
    new Request('https://replay-lock/cursor', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ cursor: cursor.toString(10) })
    })
  );
  if (!res.ok) throw new Error(`Replay lock cursor write failed: HTTP ${res.status}`);
}

async function rpcCallWithFailover(
  rpcUrls: string[],
  method: string,
  params: unknown[],
  deps: ScheduledDeps
): Promise<unknown> {
  const fetchFn = deps.fetch ?? fetch;
  const errors: string[] = [];
  for (const url of rpcUrls) {
    try {
      const safe = await assertSafeHttpsTarget(url, deps.lookup);
      const res = await fetchFn(safe.toString(), {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
        signal: AbortSignal.timeout(3500),
        redirect: 'manual'
      });
      if (res.status >= 300 && res.status < 400) {
        errors.push(`${safe.host}: RPC HTTP redirect ${res.status} was not followed`);
        continue;
      }
      if (!res.ok) {
        errors.push(`${safe.host}: RPC HTTP ${res.status}`);
        continue;
      }
      const json = (await res.json()) as { result?: unknown; error?: { message?: string } };
      if (json.error) {
        errors.push(`${safe.host}: ${redactSecrets(json.error.message ?? 'error')}`);
        continue;
      }
      if (!('result' in json)) {
        errors.push(`${safe.host}: missing result`);
        continue;
      }
      return json.result;
    } catch (err) {
      errors.push(redactSecrets(err instanceof Error ? err.message : 'unknown'));
    }
  }
  throw new Error(`All RPC endpoints failed: ${errors.join(' | ')}`);
}

async function deliverAlertWebhook(env: Env, alert: Alert, deps: ScheduledDeps): Promise<void> {
  const secret = env.WEBHOOK_HMAC_SECRET;
  if (!secret) throw new Error('missing_webhook_secret');
  const url = await assertSafeHttpsTarget(env.WEBHOOK_URL, deps.lookup);
  const body = JSON.stringify({ product: 'chainguard', version: WORKER_VERSION, alert });
  const timestamp = new Date().toISOString();
  const signature = await signWebhookHmac(body, secret, timestamp);
  const fetchFn = deps.fetch ?? fetch;
  const res = await fetchFn(url.toString(), {
    method: 'POST',
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'x-chainguard-signature': signature,
      'x-chainguard-timestamp': timestamp
    },
    body,
    signal: AbortSignal.timeout(5000),
    redirect: 'manual'
  });
  if (res.status >= 300 && res.status < 400) {
    throw new Error('Webhook redirect was not followed');
  }
  if (!res.ok) throw new Error(`Webhook HTTP ${res.status}`);
}

function emptyResult(skipped: boolean, reason: string): ScheduledResult {
  return {
    skipped,
    reason,
    alerts: [],
    skippedReplays: 0,
    skippedUnconfirmed: 0,
    webhookDelivered: 0,
    webhookFailed: 0,
    errors: []
  };
}

export async function handleScheduled(env: Env, deps: ScheduledDeps = {}): Promise<ScheduledResult> {
  if (
    isPlaceholder(env.WATCH_ADDRESSES) ||
    isPlaceholder(env.USDC_TRANSFER_THRESHOLD_ATOMIC) ||
    isPlaceholder(env.WEBHOOK_URL)
  ) {
    return emptyResult(true, 'placeholders_present');
  }
  if (!env.WEBHOOK_HMAC_SECRET) {
    return emptyResult(true, 'missing_webhook_secret');
  }

  try {
    await assertSafeHttpsTarget(env.WEBHOOK_URL, deps.lookup);
  } catch (err) {
    const result = emptyResult(true, 'webhook_url_blocked');
    result.errors.push(redactSecrets(err instanceof Error ? err.message : 'blocked webhook URL'));
    return result;
  }

  let chainId: bigint;
  let minConfs: bigint;
  let threshold: bigint;
  let usdcContract: string;
  let addresses: string[];
  const rpcUrls = env.BASE_RPC_URLS.split(',').map((s) => s.trim()).filter(Boolean);
  try {
    chainId = parseDecimalBigInt(env.CHAIN_ID, 'CHAIN_ID');
    minConfs = parseDecimalBigInt(env.MIN_CONFIRMATIONS || '2', 'MIN_CONFIRMATIONS');
    if (minConfs < 1n) throw new Error('MIN_CONFIRMATIONS must be >= 1');
    threshold = parseDecimalBigInt(env.USDC_TRANSFER_THRESHOLD_ATOMIC, 'USDC_TRANSFER_THRESHOLD_ATOMIC');
    usdcContract = normalizeAddress(env.BASE_USDC_CONTRACT);
    const parts = env.WATCH_ADDRESSES.split(',').map((s) => s.trim()).filter(Boolean);
    if (parts.length === 0) throw new Error('WATCH_ADDRESSES must contain at least one address');
    addresses = parts.map((a) => normalizeAddress(a));
    if (rpcUrls.length === 0) throw new Error('BASE_RPC_URLS must contain at least one HTTPS RPC URL');
    for (const rpc of rpcUrls) {
      await assertSafeHttpsTarget(rpc, deps.lookup);
    }
  } catch (err) {
    const result = emptyResult(true, 'invalid_configuration');
    result.errors.push(redactSecrets(err instanceof Error ? err.message : 'invalid configuration'));
    return result;
  }

  const result = emptyResult(false, 'scanned');
  try {
    const headHex = (await rpcCallWithFailover(rpcUrls, 'eth_blockNumber', [], deps)) as string;
    const headBlock = parseStrictHexBigInt(headHex);
    result.headBlock = headBlock.toString(10);
    const safeHead = headBlock >= minConfs - 1n ? headBlock - (minConfs - 1n) : 0n;
    const cursor = await readBlockCursor(env);
    const fromBlock = cursor === null ? safeHead : cursor + 1n;
    const toBlock = safeHead;
    result.fromBlock = fromBlock.toString(10);
    result.toBlock = toBlock.toString(10);
    if (toBlock < fromBlock) {
      result.reason = 'no_new_blocks';
      return result;
    }

    const logAddresses = [...new Set([...addresses, usdcContract])];
    const raw = (await rpcCallWithFailover(
      rpcUrls,
      'eth_getLogs',
      [
        {
          fromBlock: `0x${fromBlock.toString(16)}`,
          toBlock: `0x${toBlock.toString(16)}`,
          address: logAddresses,
          topics: [[...WATCHED_TOPIC0_LIST]]
        }
      ],
      deps
    )) as RawLog[];
    if (!Array.isArray(raw)) {
      throw new Error('eth_getLogs returned a non-array result');
    }

    for (const log of raw) {
      try {
        const txBlock = parseStrictHexBigInt(log.blockNumber);
        if (confirmationsOf(headBlock, txBlock) < minConfs) {
          result.skippedUnconfirmed += 1;
          continue;
        }
        const alert = decodeWatchedLog({
          chainId,
          log,
          usdcContract,
          usdcThresholdAtomic: threshold
        });
        if (!alert) continue;
        const id = replayId(chainId, log);
        const claimed = await claimReplayId(env, id);
        if (!claimed) {
          result.skippedReplays += 1;
          continue;
        }
        result.alerts.push(alert);
        try {
          await deliverAlertWebhook(env, alert, deps);
          result.webhookDelivered += 1;
        } catch (err) {
          result.webhookFailed += 1;
          result.errors.push(redactSecrets(err instanceof Error ? err.message : 'webhook failed'));
        }
      } catch (err) {
        result.errors.push(redactSecrets(err instanceof Error ? err.message : 'log decode failed'));
      }
    }

    await writeBlockCursor(env, toBlock);
    result.reason = `scanned ${fromBlock.toString(10)}-${toBlock.toString(10)}`;
    return result;
  } catch (err) {
    result.skipped = true;
    result.reason = 'scan_failed';
    result.errors.push(redactSecrets(err instanceof Error ? err.message : 'scan failed'));
    return result;
  }
}

/** In-memory Durable Object namespace for unit tests (no Cloudflare runtime). */
export function createMemoryReplayLock(): DurableObjectNamespace {
  const seen = new Map<string, string>();
  let cursor: string | null = null;
  const stub = {
    async fetch(request: Request): Promise<Response> {
      const url = new URL(request.url);
      if (request.method === 'POST' && url.pathname === '/claim') {
        const body = (await request.json()) as { id?: string };
        if (typeof body.id !== 'string' || body.id.length === 0) {
          return Response.json({ ok: false, error: 'id required' }, { status: 400 });
        }
        if (seen.has(body.id)) return Response.json({ ok: true, claimed: false });
        seen.set(body.id, new Date().toISOString());
        return Response.json({ ok: true, claimed: true });
      }
      if (request.method === 'GET' && url.pathname === '/cursor') {
        return Response.json({ ok: true, cursor });
      }
      if (request.method === 'POST' && url.pathname === '/cursor') {
        const body = (await request.json()) as { cursor?: string };
        if (typeof body.cursor !== 'string' || !/^(0|[1-9]\d*)$/.test(body.cursor)) {
          return Response.json({ ok: false, error: 'cursor required' }, { status: 400 });
        }
        cursor = body.cursor;
        return Response.json({ ok: true, cursor });
      }
      return Response.json({ ok: false, error: 'not found' }, { status: 404 });
    }
  };
  const ns = {
    idFromName(_name: string) {
      return { toString: () => DO_NAME } as DurableObjectId;
    },
    get(_id: DurableObjectId) {
      return stub as unknown as DurableObjectStub;
    },
    _seen: seen,
    _resetCursor() {
      cursor = null;
    }
  };
  return ns as unknown as DurableObjectNamespace;
}
