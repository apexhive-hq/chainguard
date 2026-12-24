import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync, existsSync, mkdtempSync, rmSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { test } from 'node:test';
import { confirmationsOf, parseStrictHexBigInt, tryParseStrictHexBigInt, normalizeAddress, HexParseError } from '../dist/hex.js';
import { decodeWatchedLog, replayId, TOPICS } from '../dist/events.js';
import { isPrivateOrReservedIp, assertSafeHttpsUrl, assertSafeHttpsTarget, SsrfBlockedError } from '../dist/ssrf.js';
import { redactSecrets } from '../dist/redact.js';
import { signWebhook, verifyWebhookSignature, deliverWebhook } from '../dist/webhook.js';
import { openReplayStore } from '../dist/state.js';
import { rpcCallWithFailover, RpcUnavailableError } from '../dist/rpc.js';
import { loadDemoFixture, runOfflineDemo, CLI_VERSION, demoFixturePath, packageRootFrom } from '../dist/demo.js';
import { parseConfigObject, BASE_USDC_CONTRACT } from '../dist/config.js';
import { scanRange } from '../dist/watcher.js';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');

test('CLI_VERSION matches package.json', () => {
  const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
  assert.equal(CLI_VERSION, pkg.version);
  assert.equal(CLI_VERSION, '1.0.0');
});

test('parseStrictHexBigInt accepts canonical hex', () => {
  assert.equal(parseStrictHexBigInt('0x0'), 0n);
  assert.equal(parseStrictHexBigInt('0x10'), 16n);
  assert.equal(parseStrictHexBigInt('0xffe'), 4094n);
  assert.equal(parseStrictHexBigInt('0x4a817c800'), 20000000000n);
});

test('parseStrictHexBigInt fails closed on malformed values', () => {
  for (const bad of [undefined, null, '', '10', '0x', '0xzz', '0x 1', 16, 0x10, '0xGHI', 'ff', 'NaN']) {
    assert.equal(tryParseStrictHexBigInt(bad), null);
    assert.throws(() => parseStrictHexBigInt(bad), HexParseError);
  }
});

test('confirmations use BigInt and fail closed instead of NaN bypass', () => {
  assert.equal(confirmationsOf(4096n, 4096n), 1n);
  assert.equal(confirmationsOf(4096n, 4095n), 2n);
  assert.equal(confirmationsOf(4096n, 4097n), 0n);
  assert.equal(confirmationsOf(100n, 1n), 100n);
  const minConfs = 2n;
  const malformed = tryParseStrictHexBigInt('not-hex');
  assert.equal(malformed, null);
  assert.ok(malformed === null || !(malformed >= minConfs), 'missing hex must not satisfy minConfirmations');
});

test('normalizeAddress rejects short or invalid addresses', () => {
  assert.equal(normalizeAddress('0x1111111111111111111111111111111111111111'), '0x1111111111111111111111111111111111111111');
  assert.throws(() => normalizeAddress('0x1'), HexParseError);
  assert.throws(() => normalizeAddress('1111111111111111111111111111111111111111'), HexParseError);
});

function padAddr(addr) {
  return `0x${'0'.repeat(24)}${addr.slice(2).toLowerCase()}`;
}

test('decodeWatchedLog covers all five high-risk event types', () => {
  const chainId = 8453n;
  const vault = '0x1111111111111111111111111111111111111111';
  const usdc = BASE_USDC_CONTRACT;
  const base = { transactionHash: `0x${'11'.repeat(32)}`, logIndex: '0x0', blockNumber: '0xff0' };

  const ownership = decodeWatchedLog({
    chainId,
    usdcContract: usdc,
    usdcThresholdAtomic: 10000000000n,
    log: {
      address: vault,
      topics: [TOPICS.OwnershipTransferred, padAddr('0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'), padAddr('0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb')],
      data: '0x',
      ...base
    }
  });
  assert.equal(ownership?.type, 'OwnershipTransferred');
  assert.equal(ownership?.details.newOwner, '0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb');

  const upgraded = decodeWatchedLog({
    chainId,
    usdcContract: usdc,
    usdcThresholdAtomic: 10000000000n,
    log: {
      address: vault,
      topics: [TOPICS.Upgraded, padAddr('0xcccccccccccccccccccccccccccccccccccccccc')],
      data: '0x',
      ...base
    }
  });
  assert.equal(upgraded?.type, 'Upgraded');

  const role = decodeWatchedLog({
    chainId,
    usdcContract: usdc,
    usdcThresholdAtomic: 10000000000n,
    log: {
      address: vault,
      topics: [TOPICS.RoleGranted, `0x${'00'.repeat(32)}`, padAddr('0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'), padAddr('0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa')],
      data: '0x',
      ...base
    }
  });
  assert.equal(role?.type, 'RoleGranted');

  const adminData = `${padAddr('0xdddddddddddddddddddddddddddddddddddddddd')}${padAddr('0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee').slice(2)}`;
  const admin = decodeWatchedLog({
    chainId,
    usdcContract: usdc,
    usdcThresholdAtomic: 10000000000n,
    log: { address: vault, topics: [TOPICS.AdminChanged], data: adminData, ...base }
  });
  assert.equal(admin?.type, 'AdminChanged');
  assert.equal(admin?.details.newAdmin, '0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee');
});

test('USDC Transfer alerts only when value is at or above the BigInt threshold', () => {
  const chainId = 8453n;
  const usdc = BASE_USDC_CONTRACT;
  const mk = (valueHex) =>
    decodeWatchedLog({
      chainId,
      usdcContract: usdc,
      usdcThresholdAtomic: 10000000000n,
      log: {
        address: usdc,
        topics: [
          TOPICS.Transfer,
          padAddr('0x1234567890abcdef1234567890abcdef12345678'),
          padAddr('0xabcdef1234567890abcdef1234567890abcdef12')
        ],
        data: valueHex,
        transactionHash: `0x${'22'.repeat(32)}`,
        logIndex: '0x1',
        blockNumber: '0xff0'
      }
    });
  const over = mk('0x00000000000000000000000000000000000000000000000000000004a817c800');
  assert.equal(over?.type, 'UsdcTransferThreshold');
  assert.equal(over?.details.valueAtomic, '20000000000');
  const exact = mk('0x00000000000000000000000000000000000000000000000000000002540be400');
  assert.equal(exact?.type, 'UsdcTransferThreshold');
  const under = mk('0x0000000000000000000000000000000000000000000000000000000000000001');
  assert.equal(under, null);
  const otherToken = decodeWatchedLog({
    chainId,
    usdcContract: usdc,
    usdcThresholdAtomic: 10000000000n,
    log: {
      address: '0x2222222222222222222222222222222222222222',
      topics: [TOPICS.Transfer, padAddr('0x1234567890abcdef1234567890abcdef12345678'), padAddr('0xabcdef1234567890abcdef1234567890abcdef12')],
      data: '0x00000000000000000000000000000000000000000000000000000004a817c800',
      transactionHash: `0x${'23'.repeat(32)}`,
      logIndex: '0x0',
      blockNumber: '0xff0'
    }
  });
  assert.equal(otherToken, null);
});

test('offline demo fixture yields five alerts, one replay, and one unconfirmed skip', () => {
  const path = join(root, 'examples', 'demo-logs.json');
  const demo = runOfflineDemo(loadDemoFixture(path));
  assert.equal(demo.errors.length, 0);
  assert.equal(demo.alerts.length, 5);
  assert.equal(demo.skippedReplays, 1);
  assert.equal(demo.skippedUnconfirmed, 1);
  const types = demo.alerts.map((a) => a.type).sort();
  assert.deepEqual(types, ['AdminChanged', 'OwnershipTransferred', 'RoleGranted', 'Upgraded', 'UsdcTransferThreshold']);
});

test('demoFixturePath from dist/demo.js stays inside the package root (does not climb to the parent of chainguard)', () => {
  const moduleUrl = pathToFileURL(join(root, 'dist', 'demo.js')).href;
  const pkgRoot = packageRootFrom(moduleUrl);
  const resolved = demoFixturePath(moduleUrl);
  assert.equal(pkgRoot, root);
  assert.equal(resolved, join(root, 'examples', 'demo-logs.json'));
  assert.equal(existsSync(resolved), true);
  const climbedOut = join(root, '..', 'examples', 'demo-logs.json');
  assert.notEqual(resolved, climbedOut);
  loadDemoFixture(resolved);
});

test('replay store claims each txHash+logIndex+chainId only once', () => {
  const store = openReplayStore(':memory:');
  try {
    const id = replayId(8453n, { transactionHash: `0x${'ab'.repeat(32)}`, logIndex: '0xa' });
    assert.equal(id, `8453:0x${'ab'.repeat(32)}:10`);
    assert.equal(store.claim(id), true);
    assert.equal(store.claim(id), false);
    assert.equal(store.claim(id + ':other'), true);
  } finally {
    store.close();
  }
});

test('SSRF allows only https and blocks private, loopback, mapped, NAT64, and 198.18.0.0/15', () => {
  assert.equal(isPrivateOrReservedIp('127.0.0.1'), true);
  assert.equal(isPrivateOrReservedIp('10.0.0.1'), true);
  assert.equal(isPrivateOrReservedIp('192.168.1.1'), true);
  assert.equal(isPrivateOrReservedIp('172.16.0.1'), true);
  assert.equal(isPrivateOrReservedIp('169.254.169.254'), true);
  assert.equal(isPrivateOrReservedIp('0.0.0.0'), true);
  assert.equal(isPrivateOrReservedIp('198.18.0.1'), true);
  assert.equal(isPrivateOrReservedIp('198.19.255.255'), true);
  assert.equal(isPrivateOrReservedIp('::1'), true);
  assert.equal(isPrivateOrReservedIp('::ffff:127.0.0.1'), true);
  assert.equal(isPrivateOrReservedIp('::ffff:c0a8:1'), true);
  assert.equal(isPrivateOrReservedIp('64:ff9b::7f00:1'), true);
  assert.equal(isPrivateOrReservedIp('64:ff9b:1::7f00:1'), true);
  assert.equal(isPrivateOrReservedIp('2130706433'), true);
  assert.equal(isPrivateOrReservedIp('0x7f000001'), true);
  assert.equal(isPrivateOrReservedIp('8.8.8.8'), false);
  assert.equal(isPrivateOrReservedIp('1.1.1.1'), false);

  const blocked = [
    'http://example.com/hook',
    'https://localhost/hook',
    'https://127.0.0.1/hook',
    'https://10.1.2.3/hook',
    'https://192.168.0.5/hook',
    'https://[::1]/hook',
    'https://[::ffff:127.0.0.1]/hook',
    'https://[64:ff9b::7f00:1]/hook',
    'https://[64:ff9b:1::7f00:1]/hook',
    'https://198.18.0.1/hook',
    'https://198.19.0.1/hook',
    'https://user:pass@example.com/hook'
  ];
  for (const url of blocked) {
    assert.throws(() => assertSafeHttpsUrl(url), SsrfBlockedError, url);
  }
  assert.equal(assertSafeHttpsUrl('https://example.com/hook').hostname, 'example.com');
});

test('SSRF blocks DNS records that resolve to private or mapped addresses', async () => {
  await assert.rejects(
    () => assertSafeHttpsTarget('https://evil.example', async () => [{ address: '127.0.0.1', family: 4 }]),
    SsrfBlockedError
  );
  await assert.rejects(
    () => assertSafeHttpsTarget('https://evil.example', async () => [{ address: '::ffff:10.0.0.1', family: 6 }]),
    SsrfBlockedError
  );
  await assert.rejects(
    () => assertSafeHttpsTarget('https://evil.example', async () => [{ address: '64:ff9b::8.8.8.8', family: 6 }]),
    SsrfBlockedError
  );
  const url = await assertSafeHttpsTarget('https://hooks.example.com/p', async () => [{ address: '1.1.1.1', family: 4 }]);
  assert.equal(url.hostname, 'hooks.example.com');
});

test('redactSecrets strips PEM, API keys, and token prefixes', () => {
  const pem = '-----BEGIN PRIVATE KEY-----\nMIISECRETKEYDATA\n-----END PRIVATE KEY-----';
  const text = `authorization: Bearer ghp_abcdefghijklmnopqrstu api_key=sk-abcdefghijklmnop secret=whsec_1234567890 ${pem}`;
  const redacted = redactSecrets(text);
  assert.equal(redacted.includes('MIISECRETKEYDATA'), false);
  assert.equal(redacted.includes('ghp_abcdefghijklmnopqrstu'), false);
  assert.equal(redacted.includes('sk-abcdefghijklmnop'), false);
  assert.equal(redacted.includes('whsec_1234567890'), false);
  assert.equal(redacted.includes('[REDACTED_PEM]'), true);
});

test('HMAC webhook signatures verify with timing-safe compare and reject the wrong secret', () => {
  const signed = signWebhook('{"ok":true}', 'super-secret', '2026-11-29T12:00:00.000Z');
  assert.equal(signed.signature.startsWith('sha256='), true);
  assert.equal(
    verifyWebhookSignature({
      body: '{"ok":true}',
      secret: 'super-secret',
      timestamp: '2026-11-29T12:00:00.000Z',
      signature: signed.signature
    }),
    true
  );
  assert.equal(
    verifyWebhookSignature({
      body: '{"ok":true}',
      secret: 'wrong',
      timestamp: '2026-11-29T12:00:00.000Z',
      signature: signed.signature
    }),
    false
  );
});

test('deliverWebhook refuses SSRF destinations and does not follow redirects', async () => {
  const blocked = await deliverWebhook({
    url: 'https://127.0.0.1/hook',
    secret: 'secret',
    payload: { a: 1 }
  });
  assert.equal(blocked.ok, false);
  assert.match(blocked.error, /private|reserved|blocked|https/i);

  const redirectFetch = async () => new Response(null, { status: 302, headers: { location: 'http://127.0.0.1/' } });
  const redirected = await deliverWebhook({
    url: 'https://example.com/hook',
    secret: 'secret',
    payload: { a: 1 },
    fetch: redirectFetch,
    lookup: async () => [{ address: '1.1.1.1', family: 4 }]
  });
  assert.equal(redirected.ok, false);
});

test('multi-RPC failover skips failed nodes and concatenates every failure reason', async () => {
  const calls = [];
  const fetchFn = async (url) => {
    calls.push(url);
    if (url.includes('dead-a') || url.includes('dead-b')) {
      return new Response('no', { status: 525 });
    }
    return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: '0x10' }), {
      status: 200,
      headers: { 'content-type': 'application/json' }
    });
  };
  const result = await rpcCallWithFailover(
    {
      rpcUrls: ['https://dead-a.example/rpc', 'https://dead-b.example/rpc', 'https://live.example/rpc'],
      fetch: fetchFn,
      lookup: async () => [{ address: '1.1.1.1', family: 4 }],
      skipUrlSafety: false
    },
    'eth_blockNumber',
    []
  );
  assert.equal(result, '0x10');
  assert.equal(calls.length, 3);

  await assert.rejects(
    () =>
      rpcCallWithFailover(
        {
          rpcUrls: ['https://dead-a.example/rpc', 'https://dead-b.example/rpc'],
          fetch: fetchFn,
          lookup: async () => [{ address: '1.1.1.1', family: 4 }]
        },
        'eth_blockNumber',
        []
      ),
    (err) => {
      assert.ok(err instanceof RpcUnavailableError);
      assert.match(err.message, /dead-a\.example/);
      assert.match(err.message, /dead-b\.example/);
      assert.match(err.message, /525/);
      return true;
    }
  );
});

test('scanRange claims new alerts, skips replays, and uses injected RPC logs', async () => {
  const fixture = loadDemoFixture(join(root, 'examples', 'demo-logs.json'));
  const config = parseConfigObject({
    chainId: '8453',
    rpcUrls: ['https://rpc.example/'],
    addresses: ['0x1111111111111111111111111111111111111111'],
    usdc: { contract: BASE_USDC_CONTRACT, thresholdAtomic: '10000000000' },
    minConfirmations: '2',
    statePath: ':memory:'
  });
  const store = openReplayStore(':memory:');
  const fetchFn = async (_url, init) => {
    const body = JSON.parse(String(init.body));
    if (body.method === 'eth_getLogs') {
      return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: fixture.logs }), { status: 200 });
    }
    return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: fixture.headBlock }), { status: 200 });
  };
  try {
    const first = await scanRange({
      config,
      store,
      fromBlock: 0n,
      toBlock: 4096n,
      headBlock: 4096n,
      fetch: fetchFn,
      lookup: async () => [{ address: '1.1.1.1', family: 4 }],
      deliver: false
    });
    assert.equal(first.errors.length, 0);
    assert.equal(first.alerts.length, 5);
    assert.equal(first.skippedReplays, 1);
    const second = await scanRange({
      config,
      store,
      fromBlock: 0n,
      toBlock: 4096n,
      headBlock: 4096n,
      fetch: fetchFn,
      lookup: async () => [{ address: '1.1.1.1', family: 4 }],
      deliver: false
    });
    assert.equal(second.alerts.length, 0);
    assert.ok(second.skippedReplays >= 5);
  } finally {
    store.close();
  }
});

test('CLI --help and --version match the documented interface', () => {
  const help = spawnSync(process.execPath, [join(root, 'dist', 'cli.js'), '--help'], { encoding: 'utf8' });
  assert.equal(help.status, 0);
  for (const flag of ['--demo', '--config', '--state', '--once', '--json', '--out', '--version', '-v', '--help', '-h', 'watch', 'init']) {
    assert.match(help.stdout, new RegExp(flag.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')));
  }
  const ver = spawnSync(process.execPath, [join(root, 'dist', 'cli.js'), '--version'], { encoding: 'utf8' });
  assert.equal(ver.status, 0);
  assert.equal(ver.stdout.trim(), '1.0.0');
  const readme = readFileSync(join(root, 'README.md'), 'utf8');
  for (const flag of ['--demo', '--config <path>', '--state <path>', '--once', '--json', '--out <path>', '--version', '-v', '--help', '-h']) {
    assert.ok(readme.includes(flag), `README missing ${flag}`);
  }
  assert.ok(readme.includes('npx -y @apexhive.hq/chainguard watch --demo'));
  assert.ok(existsSync(join(root, 'LICENSE')));
  const block = readme.match(/```text\r?\n([\s\S]*?)```/);
  assert.ok(block, 'README is missing a text help block');
  assert.equal(help.stdout.replace(/\r\n/g, '\n').trimEnd(), block[1].replace(/\r\n/g, '\n').trimEnd());
  assert.match(help.stdout, /Notes:/);
});

test('CLI executes when invoked through a symlinked bin name', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'chainguard-bin-'));
  const linkPath = join(dir, 'chainguard');
  let linked = false;
  try {
    symlinkSync(join(root, 'dist', 'cli.js'), linkPath, 'file');
    linked = true;
  } catch (err) {
    if (err && typeof err === 'object' && 'code' in err && (err.code === 'EPERM' || err.code === 'EACCES')) {
      rmSync(dir, { recursive: true, force: true });
      t.skip('symlink creation requires elevated privilege on this host');
      return;
    }
    throw err;
  }
  try {
    assert.equal(linked, true);
    const res = spawnSync(process.execPath, [linkPath, '--version'], { encoding: 'utf8' });
    assert.equal(res.status, 0);
    assert.equal(res.stdout.trim(), '1.0.0');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
