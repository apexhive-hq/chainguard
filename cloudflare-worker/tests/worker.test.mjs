import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import {
  WORKER_VERSION,
  assertSafeHttpsUrl,
  confirmationsOf,
  healthPayload,
  isPlaceholder,
  isPrivateOrReservedIp,
  parseStrictHexBigInt,
  redactSecrets,
  signWebhookHmac
} from '../dist/lib.js';
import { handleRequest } from '../dist/index.js';
import { createMemoryReplayLock, handleScheduled } from '../dist/scheduled.js';

const workerRoot = join(dirname(fileURLToPath(import.meta.url)), '..');
const fixture = JSON.parse(readFileSync(join(workerRoot, '..', 'examples', 'demo-logs.json'), 'utf8'));

const baseEnv = {
  REPLAY_LOCK: {},
  PRODUCT_ID: 'chainguard',
  CHAIN_ID: '8453',
  BASE_USDC_CONTRACT: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
  BASE_RPC_URLS: 'https://mainnet.base.org',
  WATCH_ADDRESSES: 'REPLACE_WITH_YOUR_WATCH_ADDRESSES',
  USDC_TRANSFER_THRESHOLD_ATOMIC: 'REPLACE_WITH_YOUR_USDC_THRESHOLD_ATOMIC',
  WEBHOOK_URL: 'REPLACE_WITH_YOUR_WEBHOOK_URL',
  MIN_CONFIRMATIONS: '2',
  ALLOWED_ORIGINS: ''
};

function configuredEnv(overrides = {}) {
  return {
    ...baseEnv,
    REPLAY_LOCK: createMemoryReplayLock(),
    WATCH_ADDRESSES: '0x1111111111111111111111111111111111111111',
    USDC_TRANSFER_THRESHOLD_ATOMIC: '10000000000',
    WEBHOOK_URL: 'https://hooks.example.com/hook',
    WEBHOOK_HMAC_SECRET: 'test-secret',
    BASE_RPC_URLS: 'https://rpc.example.com',
    ...overrides
  };
}

function mockChainFetch(options = {}) {
  const calls = [];
  const webhooks = [];
  const head = options.headBlock ?? fixture.headBlock;
  const logs = options.logs ?? fixture.logs;
  const fetchFn = async (input, init = {}) => {
    const url = String(input);
    const method = init.method ?? 'GET';
    calls.push({ url, method, body: init.body ? String(init.body) : '' });
    if (url.includes('rpc.example.com')) {
      const payload = JSON.parse(String(init.body ?? '{}'));
      if (payload.method === 'eth_blockNumber') {
        return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: head }), { status: 200 });
      }
      if (payload.method === 'eth_getLogs') {
        return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: logs }), { status: 200 });
      }
      return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, error: { message: 'unknown method' } }), { status: 200 });
    }
    if (url.includes('hooks.example.com')) {
      webhooks.push({
        url,
        body: String(init.body ?? ''),
        signature: new Headers(init.headers).get('x-chainguard-signature'),
        timestamp: new Headers(init.headers).get('x-chainguard-timestamp')
      });
      return new Response('ok', { status: 200 });
    }
    return new Response('unexpected', { status: 500 });
  };
  const lookup = async () => [{ address: '1.1.1.1', family: 4 }];
  return { fetchFn, lookup, calls, webhooks };
}

test('worker version is 1.0.0 and /api/health exposes it', async () => {
  assert.equal(WORKER_VERSION, '1.0.0');
  assert.deepEqual(healthPayload(), { ok: true, product: 'chainguard', version: '1.0.0' });
  const res = await handleRequest(new Request('https://chainguard.example/api/health'), baseEnv);
  assert.equal(res.status, 200);
  assert.match(res.headers.get('content-type') ?? '', /application\/json/);
  assert.equal(res.headers.get('x-frame-options'), 'DENY');
  const body = await res.json();
  assert.equal(body.version, '1.0.0');
  assert.equal(body.ok, true);
});

test('worker entrypoint does not export a non-function VERSION constant', () => {
  const index = readFileSync(join(workerRoot, 'src', 'index.ts'), 'utf8');
  assert.equal(/export\s+const\s+VERSION\b/.test(index), false);
  const wrangler = readFileSync(join(workerRoot, 'wrangler.toml'), 'utf8');
  assert.match(wrangler, /REPLACE_WITH_YOUR_WATCH_ADDRESSES/);
  assert.match(wrangler, /REPLACE_WITH_YOUR_USDC_THRESHOLD_ATOMIC/);
  assert.match(wrangler, /REPLACE_WITH_YOUR_WEBHOOK_URL/);
  assert.equal(isPlaceholder(baseEnv.WATCH_ADDRESSES), true);
  assert.equal(isPlaceholder('0x1111111111111111111111111111111111111111'), false);
});

test('worker BigInt parsing fails closed and computes confirmations without Number', () => {
  assert.equal(parseStrictHexBigInt('0x1000'), 4096n);
  assert.throws(() => parseStrictHexBigInt('nope'));
  assert.equal(confirmationsOf(4096n, 4095n), 2n);
  assert.ok(!(tryBad()));
  function tryBad() {
    try {
      parseStrictHexBigInt(undefined);
      return true;
    } catch {
      return false;
    }
  }
});

test('worker SSRF blocks http, loopback, IPv6-mapped, NAT64, and 198.18.0.0/15', () => {
  assert.equal(isPrivateOrReservedIp('198.18.0.9'), true);
  assert.equal(isPrivateOrReservedIp('::ffff:127.0.0.1'), true);
  assert.equal(isPrivateOrReservedIp('64:ff9b::1'), true);
  assert.throws(() => assertSafeHttpsUrl('http://example.com'));
  assert.throws(() => assertSafeHttpsUrl('https://127.0.0.1/hook'));
  assert.throws(() => assertSafeHttpsUrl('https://[::ffff:192.168.0.1]/hook'));
  assert.equal(assertSafeHttpsUrl('https://example.com/hook').protocol, 'https:');
});

test('worker HMAC and redaction helpers work in Node', async () => {
  const sig = await signWebhookHmac('{}', 'secret', '2026-11-29T00:00:00.000Z');
  assert.match(sig, /^sha256=[0-9a-f]{64}$/);
  assert.equal(redactSecrets('api_key=abcd1234secret token=ghp_abcdefghijk').includes('ghp_abcdefghijk'), false);
});

test('favicon returns 204 and unknown routes return 404', async () => {
  const favicon = await handleRequest(new Request('https://chainguard.example/favicon.ico'), baseEnv);
  assert.equal(favicon.status, 204);
  const missing = await handleRequest(new Request('https://chainguard.example/nope'), baseEnv);
  assert.equal(missing.status, 404);
});

test('handleScheduled fails closed on placeholders and never calls fetch', async () => {
  let fetches = 0;
  const result = await handleScheduled(baseEnv, {
    fetch: async () => {
      fetches += 1;
      return new Response('nope', { status: 500 });
    }
  });
  assert.equal(result.skipped, true);
  assert.equal(result.reason, 'placeholders_present');
  assert.equal(fetches, 0);
  assert.equal(result.alerts.length, 0);
  assert.equal(result.webhookDelivered, 0);
});

test('handleScheduled fails closed when the webhook secret is missing', async () => {
  let fetches = 0;
  const result = await handleScheduled(
    configuredEnv({ WEBHOOK_HMAC_SECRET: undefined }),
    {
      fetch: async () => {
        fetches += 1;
        return new Response('nope', { status: 500 });
      }
    }
  );
  assert.equal(result.skipped, true);
  assert.equal(result.reason, 'missing_webhook_secret');
  assert.equal(fetches, 0);
});

test('handleScheduled fails closed on a private webhook URL before any RPC', async () => {
  let fetches = 0;
  const result = await handleScheduled(configuredEnv({ WEBHOOK_URL: 'https://127.0.0.1/hook' }), {
    fetch: async () => {
      fetches += 1;
      return new Response('nope', { status: 500 });
    }
  });
  assert.equal(result.skipped, true);
  assert.equal(result.reason, 'webhook_url_blocked');
  assert.equal(fetches, 0);
  assert.ok(result.errors.length >= 1);
});

test('handleScheduled decodes getLogs, delivers HMAC webhooks, and uses the Durable Object to prevent replays', async () => {
  const env = configuredEnv();
  const mock = mockChainFetch();
  const first = await handleScheduled(env, { fetch: mock.fetchFn, lookup: mock.lookup });
  assert.equal(first.skipped, false, first.errors.join(' | '));
  assert.equal(first.errors.length, 0, first.errors.join(' | '));
  assert.equal(first.alerts.length, 5);
  assert.equal(first.skippedReplays, 1);
  assert.equal(first.skippedUnconfirmed, 1);
  assert.equal(first.webhookDelivered, 5);
  assert.equal(first.webhookFailed, 0);
  assert.equal(mock.webhooks.length, 5);
  for (const hook of mock.webhooks) {
    assert.match(hook.signature ?? '', /^sha256=[0-9a-f]{64}$/);
    const payload = JSON.parse(hook.body);
    assert.equal(payload.product, 'chainguard');
    assert.equal(payload.version, '1.0.0');
    assert.ok(payload.alert.type);
  }
  const types = first.alerts.map((a) => a.type).sort();
  assert.deepEqual(types, ['AdminChanged', 'OwnershipTransferred', 'RoleGranted', 'Upgraded', 'UsdcTransferThreshold']);
  assert.equal(mock.calls.some((c) => c.body.includes('eth_getLogs')), true);
  assert.equal(mock.calls.some((c) => c.body.includes('eth_blockNumber')), true);

  env.REPLAY_LOCK._resetCursor();
  const secondMock = mockChainFetch();
  const second = await handleScheduled(env, { fetch: secondMock.fetchFn, lookup: secondMock.lookup });
  assert.equal(second.skipped, false, second.errors.join(' | '));
  assert.equal(second.alerts.length, 0);
  assert.ok(second.skippedReplays >= 5);
  assert.equal(second.webhookDelivered, 0);
});

test('handleScheduled fails closed on malformed RPC block numbers', async () => {
  const env = configuredEnv();
  const mock = mockChainFetch({ headBlock: 'not-hex' });
  const result = await handleScheduled(env, { fetch: mock.fetchFn, lookup: mock.lookup });
  assert.equal(result.skipped, true);
  assert.equal(result.reason, 'scan_failed');
  assert.ok(result.errors.some((e) => /hex|Malformed/i.test(e)));
  assert.equal(result.webhookDelivered, 0);
  assert.equal(mock.webhooks.length, 0);
});
