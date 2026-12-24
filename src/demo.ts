import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { BASE_CHAIN_ID, BASE_USDC_CONTRACT, parseConfigObject, type ChainguardConfig } from './config.js';
import { decodeWatchedLog, replayId, type Alert, type RawLog } from './events.js';
import { confirmationsOf, parseStrictHexBigInt } from './hex.js';
import { openReplayStore } from './state.js';

export const CLI_VERSION = '1.0.0';

export function packageRootFrom(metaUrl: string): string {
  // Compiled files live in dist/. Go up exactly one directory to the package root.
  // Do not also call dirname() on new URL('..', metaUrl) — that climbs out of the package.
  return resolve(dirname(fileURLToPath(metaUrl)), '..');
}

export function demoFixturePath(metaUrl: string): string {
  return join(packageRootFrom(metaUrl), 'examples', 'demo-logs.json');
}

export interface DemoFixture {
  chainId: string;
  headBlock: string;
  minConfirmations: string;
  usdcContract: string;
  usdcThresholdAtomic: string;
  logs: RawLog[];
}

export function loadDemoFixture(path: string): DemoFixture {
  return JSON.parse(readFileSync(path, 'utf8')) as DemoFixture;
}

export function runOfflineDemo(fixture: DemoFixture): {
  alerts: Alert[];
  skippedReplays: number;
  skippedUnconfirmed: number;
  errors: string[];
} {
  const store = openReplayStore(':memory:');
  const chainId = BigInt(fixture.chainId);
  const headBlock = parseStrictHexBigInt(fixture.headBlock);
  const minConfirmations = BigInt(fixture.minConfirmations);
  const usdcContract = fixture.usdcContract.toLowerCase();
  const usdcThresholdAtomic = BigInt(fixture.usdcThresholdAtomic);
  const alerts: Alert[] = [];
  let skippedReplays = 0;
  let skippedUnconfirmed = 0;
  const errors: string[] = [];
  try {
    for (const log of fixture.logs) {
      try {
        const txBlock = parseStrictHexBigInt(log.blockNumber);
        if (confirmationsOf(headBlock, txBlock) < minConfirmations) {
          skippedUnconfirmed += 1;
          continue;
        }
        const alert = decodeWatchedLog({
          chainId,
          log,
          usdcContract,
          usdcThresholdAtomic
        });
        if (!alert) continue;
        if (!store.claim(replayId(chainId, log))) {
          skippedReplays += 1;
          continue;
        }
        alerts.push(alert);
      } catch (err) {
        errors.push(err instanceof Error ? err.message : 'decode failed');
      }
    }
  } finally {
    store.close();
  }
  return { alerts, skippedReplays, skippedUnconfirmed, errors };
}

export function demoConfig(): ChainguardConfig {
  return parseConfigObject({
    chainId: BASE_CHAIN_ID.toString(10),
    addresses: ['0x1111111111111111111111111111111111111111'],
    usdc: { contract: BASE_USDC_CONTRACT, thresholdAtomic: '10000000000' },
    statePath: ':memory:'
  });
}
